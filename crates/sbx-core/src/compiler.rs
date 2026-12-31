use std::collections::{BTreeMap, BTreeSet, HashMap};

use regex::{Regex, RegexBuilder};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::model::{
    ArrayPatchMode, ArrayPatchOp, CompileDiagnostic, CompiledConfig, DetourBinding,
    DiagnosticSeverity, DnsModule, EntityId, GroupKind, GroupSpec, GroupsModule, InfraModule,
    IngressModule, Module, ModulePayload, ModuleRef, OriginKind, PatchModule, Profile,
    ProfileMode, RoutingModule, SourceMap, SourceOrigin, SourceSnapshot, SystemProxyIntent,
    namespaced_tag,
};

#[derive(Debug, Error)]
pub enum CompileError {
    #[error("missing module `{kind:?}/{id}` referenced by profile")]
    MissingModule {
        kind: crate::model::ModuleKind,
        id: EntityId,
    },
    #[error("missing snapshot for source `{0}`")]
    MissingSnapshot(EntityId),
    #[error("invalid regex `{pattern}`: {source}")]
    InvalidRegex {
        pattern: String,
        #[source]
        source: regex::Error,
    },
    #[error("detour binding cycle detected: {0}")]
    DetourCycle(String),
    #[error("invalid patch pointer `{pointer}`: {reason}")]
    InvalidPatchPointer { pointer: String, reason: String },
    #[error("passthrough profile config must be a JSON object")]
    InvalidPassthroughConfig,
    #[error("tier 3 deprecated sing-box configuration rejected: {0}")]
    DeprecatedConfig(String),
    #[error("unsafe host execution field rejected at `{pointer}`: {reason}")]
    UnsafeHostExecution { pointer: String, reason: String },
    #[error("unknown outbound/endpoint tag `{tag}` referenced in {context}")]
    UnknownOutboundTag { tag: String, context: String },
}

#[derive(Debug, Clone)]
pub struct CompileOptions {
    pub inject_managed_api: bool,
    pub managed_api_tag: String,
    pub managed_api_listen: String,
    pub managed_api_port: u16,
    pub managed_api_secret: String,
    pub disabled_sources: BTreeSet<EntityId>,
    /// Optional runtime TUN override (`None` = follow profile Ingress, `Some(true)` = ensure a
    /// TUN inbound is present, `Some(false)` = strip TUN inbounds).
    pub tun_override: Option<bool>,
    /// Optional custom TUN inbound JSON object (e.g. from workspace `ingress/tun-default`) used
    /// when `tun_override == Some(true)` and the profile has no TUN inbound of its own.
    pub default_tun_inbound: Option<Value>,
}

impl Default for CompileOptions {
    fn default() -> Self {
        Self {
            inject_managed_api: true,
            managed_api_tag: "sbx-managed-api".to_owned(),
            managed_api_listen: "127.0.0.1".to_owned(),
            managed_api_port: 0,
            managed_api_secret: String::new(),
            disabled_sources: BTreeSet::new(),
            tun_override: None,
            default_tun_inbound: None,
        }
    }
}

pub struct CompileInput<'a> {
    pub profile: &'a Profile,
    pub modules: &'a BTreeMap<ModuleRef, Module>,
    pub snapshots: &'a BTreeMap<EntityId, SourceSnapshot>,
    pub options: CompileOptions,
}

#[derive(Debug, Clone)]
struct NodeMeta {
    source_id: Option<EntityId>,
    raw_tag: Option<String>,
    compiled_tag: String,
    node_type: String,
    is_endpoint: bool,
}

/// Deterministic Profile -> CompiledConfig compiler.
pub fn compile_profile(input: &CompileInput<'_>) -> Result<CompiledConfig, CompileError> {
    let mut source_map = SourceMap::default();
    let mut diagnostics = Vec::new();
    let mut system_proxy_intent: Option<SystemProxyIntent> = None;

    let mut doc = match &input.profile.mode {
        ProfileMode::Composed {
            sources,
            modules,
            inline_patch,
        } => compile_composed(
            input,
            sources,
            modules,
            inline_patch.as_ref(),
            &mut source_map,
            &mut diagnostics,
            &mut system_proxy_intent,
        )?,
        ProfileMode::Passthrough {
            config,
            overlay_modules,
        } => compile_passthrough(
            input,
            config,
            overlay_modules,
            &mut source_map,
            &mut diagnostics,
            &mut system_proxy_intent,
        )?,
    };

    if let Some(tun_enabled) = input.options.tun_override {
        apply_tun_override(
            &mut doc,
            &input.profile.id,
            tun_enabled,
            input.options.default_tun_inbound.as_ref(),
            &mut source_map,
        );
    }

    if input.options.inject_managed_api {
        inject_managed_api(&mut doc, &input.options, &mut source_map);
    }

    populate_source_map_tags(&doc, &mut source_map);

    reject_host_execution_fields(&doc)?;
    detect_detour_cycles(&doc)?;

    let deprecated = sbx_schema::check_tier3_deprecated(&doc);
    if !deprecated.is_empty() {
        let summary = deprecated
            .iter()
            .map(|issue| format!("{}: {}", issue.pointer, issue.message))
            .collect::<Vec<_>>()
            .join("; ");
        return Err(CompileError::DeprecatedConfig(summary));
    }

    let has_tun = detect_has_tun(&doc);
    let canonical_json =
        serde_json::to_string_pretty(&doc).expect("serde_json::Value serialization is infallible");
    let sha256 = hex::encode(Sha256::digest(canonical_json.as_bytes()));

    Ok(CompiledConfig {
        profile_id: input.profile.id.clone(),
        json: doc,
        canonical_json,
        sha256,
        source_map,
        diagnostics,
        system_proxy_intent,
        has_tun,
    })
}

/// Parses sing-box check, runtime, or schema error text (e.g. `outbounds[2]`, `outbound[0]`,
/// `outbound/vless[sub1/hk-1]`, `rule-set[0]`, `route.rules[1]`, or `/route/rules/1`) into an
/// RFC 6901 pointer and attributes it via `source_map`.
pub fn attribute_error<'a>(source_map: &'a SourceMap, error_text: &str) -> Option<&'a SourceOrigin> {
    const TOP_LEVEL_SECTIONS: &str = "outbounds|endpoints|inbounds|route|dns|services|experimental|log|ntp|certificate_providers|certificate|http_clients|network_namespaces";
    const FLEX_HEADS: &str = "outbounds?|endpoints?|inbounds?|route|dns|services?|experimental|log|ntp|certificate[-_]providers?|certificate|http[-_]clients?|network[-_]namespaces?|rule[-_]sets?|rules?|servers?";

    let lower_text = error_text.to_ascii_lowercase();
    let dns_context = lower_text.contains("dns");

    // 1. Collect candidate RFC 6901 pointers from `/section/...` and `section[/subtype][idx_or_tag].field` forms.
    let ptr_re = Regex::new(&format!(
        r"(/(?:{TOP_LEVEL_SECTIONS})(?:/[A-Za-z0-9_.~%-]+)*)"
    ))
    .expect("valid static regex");

    let flex_re = Regex::new(&format!(
        r"(?:^|[\s:,(\x22'`])((?:{FLEX_HEADS})(?:/[A-Za-z0-9_-]+)?(?:\[[^\[\]\r\n]+\]|\.[A-Za-z0-9_-]+)+)"
    ))
    .expect("valid static regex");

    let mut candidates: Vec<(bool, String)> = Vec::new();
    for cap in ptr_re.captures_iter(error_text) {
        if let Some(m) = cap.get(1) {
            let trimmed = m.as_str().trim_end_matches(['.', ':', ',', ';']);
            if !trimmed.is_empty() {
                candidates.push((false, trimmed.to_owned()));
            }
        }
    }
    for cap in flex_re.captures_iter(error_text) {
        if let Some(m) = cap.get(1) {
            let ptrs = flex_path_to_pointers(m.as_str(), dns_context, source_map);
            candidates.extend(ptrs);
        }
    }

    // Prefer non-root matches over root `""`, primary over alt fallback, and deeper paths first.
    candidates.sort_by(|(alt_a, a), (alt_b, b)| {
        let non_root_a = lookup_non_root(source_map, a).is_some();
        let non_root_b = lookup_non_root(source_map, b).is_some();
        non_root_b
            .cmp(&non_root_a)
            .then_with(|| alt_a.cmp(alt_b))
            .then_with(|| {
                let depth_a = a.matches('/').count();
                let depth_b = b.matches('/').count();
                depth_b.cmp(&depth_a)
            })
    });

    for (_, candidate) in &candidates {
        if let Some(origin) = source_map.lookup(candidate) {
            return Some(origin);
        }
    }

    // 2. Fallback: section-qualified `[<tag>]` expressions (e.g. `outbound[sub1/landing]`).
    let section_tag_re = Regex::new(&format!(
        r"(?:^|[\s:,(\x22'`])(?:{FLEX_HEADS})(?:/[A-Za-z0-9_-]+)?\[([^\[\]\r\n]+)\]"
    ))
    .expect("valid static regex");
    for cap in section_tag_re.captures_iter(error_text) {
        if let Some(tag_match) = cap.get(1)
            && let Some(origin) = source_map.lookup_tag(tag_match.as_str().trim())
        {
            return Some(origin);
        }
    }

    // 3. Fallback: bare top-level section mentions followed by colon/space (e.g. `log: invalid level`, `route: ...`).
    let bare_re = Regex::new(&format!(r"(?:^|[\s,(])({FLEX_HEADS})(?:[:\s]|$)"))
        .expect("valid static regex");
    for cap in bare_re.captures_iter(error_text) {
        if let Some(m) = cap.get(1)
            && let Some((base_ptr, _)) = normalize_head_segment(m.as_str(), dns_context)
            && let Some(origin) = source_map.lookup(base_ptr)
        {
            return Some(origin);
        }
    }

    // 4. Fallback for arbitrary RFC 6901 pointers explicitly present in `source_map` (excluding `""`).
    let any_ptr_re =
        Regex::new(r"(/[A-Za-z0-9_.~%-]+(?:/[A-Za-z0-9_.~%-]+)*)").expect("valid static regex");
    for cap in any_ptr_re.captures_iter(error_text) {
        if let Some(m) = cap.get(1) {
            let trimmed = m.as_str().trim_end_matches(['.', ':', ',', ';']);
            if let Some(origin) = lookup_non_root(source_map, trimmed) {
                return Some(origin);
            }
        }
    }

    // 5. Fallback: bare `[<compiled_tag>]` reverse lookup (ignoring log level timestamps like `FATAL[0000]`).
    let bracket_tag_re =
        Regex::new(r"([A-Za-z]*)\[([^\[\]\r\n]+)\]").expect("valid static regex");
    for cap in bracket_tag_re.captures_iter(error_text) {
        let prefix = cap.get(1).map_or("", |m| m.as_str());
        if matches!(
            prefix,
            "FATAL" | "ERROR" | "WARN" | "WARNING" | "INFO" | "DEBUG" | "TRACE" | "PANIC"
        ) {
            continue;
        }
        if let Some(tag_match) = cap.get(2)
            && let Some(origin) = source_map.lookup_tag(tag_match.as_str().trim())
        {
            return Some(origin);
        }
    }

    None
}

fn lookup_non_root<'a>(source_map: &'a SourceMap, pointer: &str) -> Option<&'a SourceOrigin> {
    if !pointer.is_empty()
        && let Some(exact) = source_map.entries.get(pointer)
    {
        return Some(exact);
    }
    let mut current = pointer;
    while let Some((parent, _)) = current.rsplit_once('/') {
        if parent.is_empty() {
            break;
        }
        if let Some(found) = source_map.entries.get(parent) {
            return Some(found);
        }
        current = parent;
    }
    None
}

fn normalize_head_segment(raw_head: &str, dns_context: bool) -> Option<(&'static str, Option<&'static str>)> {
    let head_only = raw_head
        .split_once('/')
        .map_or(raw_head, |(h, _)| h)
        .to_ascii_lowercase();
    let has_subtype = raw_head.contains('/');
    match head_only.as_str() {
        "outbounds" | "outbound" => Some(("/outbounds", None)),
        "endpoints" | "endpoint" => Some(("/endpoints", None)),
        "inbounds" | "inbound" => Some(("/inbounds", None)),
        "route" => Some(("/route", None)),
        "dns" => {
            if has_subtype {
                // `dns/https[dns-remote]` or `dns/local[0]` targets `/dns/servers`
                Some(("/dns/servers", None))
            } else {
                Some(("/dns", None))
            }
        }
        "services" | "service" => Some(("/services", None)),
        "experimental" => Some(("/experimental", None)),
        "log" => Some(("/log", None)),
        "ntp" => Some(("/ntp", None)),
        "certificate" => Some(("/certificate", None)),
        "certificate_providers"
        | "certificate_provider"
        | "certificate-providers"
        | "certificate-provider" => Some(("/certificate_providers", None)),
        "http_clients" | "http_client" | "http-clients" | "http-client" => {
            Some(("/http_clients", None))
        }
        "network_namespaces"
        | "network_namespace"
        | "network-namespaces"
        | "network-namespace" => Some(("/network_namespaces", None)),
        "rule_set" | "rule-set" | "rule_sets" | "rule-sets" => Some(("/route/rule_set", None)),
        "rules" | "rule" => {
            if dns_context {
                Some(("/dns/rules", Some("/route/rules")))
            } else {
                Some(("/route/rules", Some("/dns/rules")))
            }
        }
        "servers" | "server" => Some(("/dns/servers", None)),
        _ => None,
    }
}

fn normalize_child_segment<'a>(current_pointer: &str, seg: &'a str) -> &'a str {
    match (current_pointer, seg) {
        ("/route", "rule-set" | "rule_sets" | "rule-sets") => "rule_set",
        ("/route" | "/dns", "rule") => "rules",
        ("/dns", "server") => "servers",
        _ => seg,
    }
}

fn flex_path_to_pointers(
    raw: &str,
    dns_context: bool,
    source_map: &SourceMap,
) -> Vec<(bool, String)> {
    let split_pos = raw.find(['.', '[']).unwrap_or(raw.len());
    let head = &raw[..split_pos];
    let rest = &raw[split_pos..];

    let Some((primary_base, alt_base)) = normalize_head_segment(head, dns_context) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    if let Some(p) = build_flex_pointer(primary_base, rest, source_map) {
        out.push((false, p));
    }
    if let Some(alt) = alt_base
        && let Some(p) = build_flex_pointer(alt, rest, source_map)
    {
        out.push((true, p));
    }
    out
}

fn build_flex_pointer(base: &str, rest: &str, source_map: &SourceMap) -> Option<String> {
    let mut pointer = base.to_owned();
    let mut chars = rest.chars();
    let mut seg = String::new();

    while let Some(ch) = chars.next() {
        match ch {
            '.' => {
                if !seg.is_empty() {
                    let norm = normalize_child_segment(&pointer, &seg);
                    pointer.push('/');
                    pointer.push_str(&escape_json_pointer_token(norm));
                    seg.clear();
                }
            }
            '[' => {
                if !seg.is_empty() {
                    let bare_seg = seg.split_once('/').map_or(seg.as_str(), |(h, _)| h);
                    let norm = normalize_child_segment(&pointer, bare_seg);
                    pointer.push('/');
                    pointer.push_str(&escape_json_pointer_token(norm));
                    seg.clear();
                }
                let mut inner = String::new();
                let mut closed = false;
                for next in chars.by_ref() {
                    if next == ']' {
                        closed = true;
                        break;
                    }
                    inner.push(next);
                }
                let trimmed = inner.trim();
                if !closed || trimmed.is_empty() {
                    return None;
                }
                if trimmed.chars().all(|c| c.is_ascii_digit()) {
                    pointer.push('/');
                    pointer.push_str(trimmed);
                } else if let Some(resolved_ptr) = source_map.pointer_for_tag(trimmed) {
                    pointer = resolved_ptr.to_owned();
                } else {
                    return None;
                }
            }
            _ => seg.push(ch),
        }
    }
    if !seg.is_empty() {
        let trimmed_seg = seg.trim_end_matches(['.', ':', ',', ';']);
        if !trimmed_seg.is_empty() {
            let norm = normalize_child_segment(&pointer, trimmed_seg);
            pointer.push('/');
            pointer.push_str(&escape_json_pointer_token(norm));
        }
    }
    if pointer.is_empty() {
        None
    } else {
        Some(pointer)
    }
}

// ---------------------------------------------------------------------------
// Composed Profile Compilation
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn compile_composed(
    input: &CompileInput<'_>,
    sources: &[EntityId],
    module_refs: &[ModuleRef],
    inline_patch: Option<&PatchModule>,
    source_map: &mut SourceMap,
    diagnostics: &mut Vec<CompileDiagnostic>,
    system_proxy_intent: &mut Option<SystemProxyIntent>,
) -> Result<Value, CompileError> {
    let resolved_modules = resolve_modules(module_refs, input.modules)?;

    let mut resolved_snapshots = Vec::with_capacity(sources.len());
    for src_id in sources {
        if input.options.disabled_sources.contains(src_id) {
            continue;
        }
        let snap = input
            .snapshots
            .get(src_id)
            .ok_or_else(|| CompileError::MissingSnapshot(src_id.clone()))?;
        resolved_snapshots.push((src_id, snap));
    }

    // 1. Sources: namespace & deduplicate outbounds and endpoints in profile order,
    //    then rewrite intra-Source `detour` fields to their namespaced compiled tags.
    let mut outbounds: Vec<Value> = Vec::new();
    let mut outbound_meta: Vec<Option<NodeMeta>> = Vec::new();
    let mut endpoints: Vec<Value> = Vec::new();
    let mut endpoint_meta: Vec<Option<NodeMeta>> = Vec::new();
    let mut source_nodes: Vec<NodeMeta> = Vec::new();
    let mut used_tags: BTreeSet<String> = BTreeSet::new();

    for (src_id, snap) in &resolved_snapshots {
        let ob_start = outbounds.len();
        let ep_start = endpoints.len();
        let mut raw_to_compiled: HashMap<String, String> = HashMap::new();

        for (raw_idx, item) in snap.outbounds.iter().enumerate() {
            let Some(mut obj) = item.as_object().cloned() else {
                diagnostics.push(CompileDiagnostic {
                    severity: DiagnosticSeverity::Warning,
                    message: format!(
                        "source `{src_id}` outbound at index {raw_idx} is not a JSON object; skipping"
                    ),
                    pointer: None,
                    origin: Some(SourceOrigin {
                        kind: OriginKind::Source,
                        id: src_id.to_string(),
                        detail: Some(format!("outbound[{raw_idx}]")),
                    }),
                });
                continue;
            };

            let out_idx = outbounds.len();
            let pointer = format!("/outbounds/{out_idx}");
            let (raw_tag, compiled_tag) = allocate_source_tag(
                src_id,
                &obj,
                raw_idx,
                &pointer,
                &mut used_tags,
                diagnostics,
            );
            raw_to_compiled
                .entry(raw_tag.clone())
                .or_insert_with(|| compiled_tag.clone());
            let node_type = obj
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            obj.insert("tag".to_owned(), Value::String(compiled_tag.clone()));
            outbounds.push(Value::Object(obj));

            let is_group = matches!(node_type.as_str(), "selector" | "urltest");
            let meta = NodeMeta {
                source_id: Some((*src_id).clone()),
                raw_tag: Some(raw_tag),
                compiled_tag: compiled_tag.clone(),
                node_type: node_type.clone(),
                is_endpoint: false,
            };
            if is_proxy_candidate_type(&node_type) {
                source_nodes.push(meta.clone());
            }
            outbound_meta.push(if is_group { None } else { Some(meta) });

            source_map.record(
                pointer,
                SourceOrigin {
                    kind: OriginKind::Source,
                    id: src_id.to_string(),
                    detail: Some(compiled_tag),
                },
            );
        }

        for (raw_idx, item) in snap.endpoints.iter().enumerate() {
            let Some(mut obj) = item.as_object().cloned() else {
                diagnostics.push(CompileDiagnostic {
                    severity: DiagnosticSeverity::Warning,
                    message: format!(
                        "source `{src_id}` endpoint at index {raw_idx} is not a JSON object; skipping"
                    ),
                    pointer: None,
                    origin: Some(SourceOrigin {
                        kind: OriginKind::Source,
                        id: src_id.to_string(),
                        detail: Some(format!("endpoint[{raw_idx}]")),
                    }),
                });
                continue;
            };

            let ep_idx = endpoints.len();
            let pointer = format!("/endpoints/{ep_idx}");
            let (raw_tag, compiled_tag) = allocate_source_tag(
                src_id,
                &obj,
                raw_idx,
                &pointer,
                &mut used_tags,
                diagnostics,
            );
            raw_to_compiled
                .entry(raw_tag.clone())
                .or_insert_with(|| compiled_tag.clone());
            let node_type = obj
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            obj.insert("tag".to_owned(), Value::String(compiled_tag.clone()));
            endpoints.push(Value::Object(obj));

            let meta = NodeMeta {
                source_id: Some((*src_id).clone()),
                raw_tag: Some(raw_tag),
                compiled_tag: compiled_tag.clone(),
                node_type,
                is_endpoint: true,
            };
            source_nodes.push(meta.clone());
            endpoint_meta.push(Some(meta));

            source_map.record(
                pointer,
                SourceOrigin {
                    kind: OriginKind::Source,
                    id: src_id.to_string(),
                    detail: Some(compiled_tag),
                },
            );
        }

        for ob in &mut outbounds[ob_start..] {
            rewrite_intra_source_detour(ob, &raw_to_compiled);
        }
        for ep in &mut endpoints[ep_start..] {
            rewrite_intra_source_detour(ep, &raw_to_compiled);
        }
    }

    // 2. Groups modules: extra_outbounds, extra_endpoints, GroupSpec expansion, DetourBindings.
    let group_modules: Vec<(&Module, &GroupsModule)> = resolved_modules
        .iter()
        .filter_map(|m| match &m.payload {
            ModulePayload::Groups(g) => Some((*m, g)),
            _ => None,
        })
        .collect();

    // First collect all extra_outbounds & extra_endpoints and track all known tags (including planned groups).
    let mut all_known_tags = used_tags.clone();
    for (module, gm) in &group_modules {
        for extra in &gm.extra_outbounds {
            let idx = outbounds.len();
            let pointer = format!("/outbounds/{idx}");
            let tag = extra
                .as_object()
                .and_then(|o| o.get("tag"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let node_type = extra
                .as_object()
                .and_then(|o| o.get("type"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            if !tag.is_empty() {
                if !used_tags.insert(tag.clone()) {
                    diagnostics.push(CompileDiagnostic {
                        severity: DiagnosticSeverity::Warning,
                        message: format!("duplicate outbound tag `{tag}` from groups module `{}`", module.id),
                        pointer: Some(pointer.clone()),
                        origin: Some(module_origin(module, "groups:extra_outbound")),
                    });
                }
                all_known_tags.insert(tag.clone());
            }
            outbounds.push(extra.clone());
            outbound_meta.push(if matches!(node_type.as_str(), "selector" | "urltest") {
                None
            } else {
                Some(NodeMeta {
                    source_id: None,
                    raw_tag: None,
                    compiled_tag: tag,
                    node_type,
                    is_endpoint: false,
                })
            });
            source_map.record(pointer, module_origin(module, "groups:extra_outbound"));
        }

        for extra in &gm.extra_endpoints {
            let idx = endpoints.len();
            let pointer = format!("/endpoints/{idx}");
            let tag = extra
                .as_object()
                .and_then(|o| o.get("tag"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let node_type = extra
                .as_object()
                .and_then(|o| o.get("type"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            if !tag.is_empty() {
                if !used_tags.insert(tag.clone()) {
                    diagnostics.push(CompileDiagnostic {
                        severity: DiagnosticSeverity::Warning,
                        message: format!("duplicate endpoint tag `{tag}` from groups module `{}`", module.id),
                        pointer: Some(pointer.clone()),
                        origin: Some(module_origin(module, "groups:extra_endpoint")),
                    });
                }
                all_known_tags.insert(tag.clone());
            }
            endpoints.push(extra.clone());
            endpoint_meta.push(Some(NodeMeta {
                source_id: None,
                raw_tag: None,
                compiled_tag: tag,
                node_type,
                is_endpoint: true,
            }));
            source_map.record(pointer, module_origin(module, "groups:extra_endpoint"));
        }

        for spec in &gm.groups {
            all_known_tags.insert(spec.tag.clone());
        }
    }

    // Expand GroupSpecs.
    for (module, gm) in &group_modules {
        for spec in &gm.groups {
            let idx = outbounds.len();
            let pointer = format!("/outbounds/{idx}");
            let origin = module_origin(module, &format!("groups:{}", spec.tag));
            if !used_tags.insert(spec.tag.clone()) {
                diagnostics.push(CompileDiagnostic {
                    severity: DiagnosticSeverity::Warning,
                    message: format!(
                        "duplicate group tag `{}` in groups module `{}`",
                        spec.tag, module.id
                    ),
                    pointer: Some(pointer.clone()),
                    origin: Some(origin.clone()),
                });
            }
            let group_val = expand_group_spec(
                spec,
                &source_nodes,
                &all_known_tags,
                &input.options.disabled_sources,
                &pointer,
                &origin,
                diagnostics,
            )?;
            outbounds.push(group_val);
            outbound_meta.push(None);
            source_map.record(pointer, origin);
        }
    }

    // Apply DetourBindings across non-group outbounds and endpoints.
    for (module, gm) in &group_modules {
        apply_detour_bindings(
            &gm.detour_bindings,
            &module.id,
            &all_known_tags,
            &input.options.disabled_sources,
            &mut outbounds,
            &outbound_meta,
            &mut endpoints,
            &endpoint_meta,
            source_map,
        )?;
    }

    // 3. Ingress modules.
    let mut inbounds: Vec<Value> = Vec::new();
    for module in &resolved_modules {
        if let ModulePayload::Ingress(ingress) = &module.payload {
            apply_ingress_append(
                ingress,
                module,
                &mut inbounds,
                system_proxy_intent,
                source_map,
            );
        }
    }

    // 4. Routing modules.
    let mut route_options: Map<String, Value> = Map::new();
    let mut route_rules: Vec<Value> = Vec::new();
    let mut route_rule_set: Vec<Value> = Vec::new();
    let mut route_final: Option<String> = None;
    for module in &resolved_modules {
        if let ModulePayload::Routing(routing) = &module.payload {
            apply_routing_accumulate(
                routing,
                module,
                &mut route_options,
                &mut route_rules,
                &mut route_rule_set,
                &mut route_final,
                source_map,
            );
        }
    }

    // 5. DNS modules.
    let mut dns_options: Map<String, Value> = Map::new();
    let mut dns_servers: Vec<Value> = Vec::new();
    let mut dns_rules: Vec<Value> = Vec::new();
    let mut dns_final: Option<String> = None;
    for module in &resolved_modules {
        if let ModulePayload::Dns(dns) = &module.payload {
            apply_dns_accumulate(
                dns,
                module,
                &mut dns_options,
                &mut dns_servers,
                &mut dns_rules,
                &mut dns_final,
                source_map,
            );
        }
    }

    // 6. Infra modules.
    let mut log_val: Option<Value> = None;
    let mut ntp_val: Option<Value> = None;
    let mut certificate_val: Option<Value> = None;
    let mut certificate_providers: Vec<Value> = Vec::new();
    let mut http_clients: Vec<Value> = Vec::new();
    let mut network_namespaces: Vec<Value> = Vec::new();
    let mut services: Vec<Value> = Vec::new();
    let mut experimental: Map<String, Value> = Map::new();

    for module in &resolved_modules {
        if let ModulePayload::Infra(infra) = &module.payload {
            apply_infra_accumulate(
                infra,
                module,
                &mut log_val,
                &mut ntp_val,
                &mut certificate_val,
                &mut certificate_providers,
                &mut http_clients,
                &mut network_namespaces,
                &mut services,
                &mut experimental,
                source_map,
            );
        }
    }

    // 7. Assemble canonical root JSON object in deterministic key order.
    let mut root = Map::new();
    if let Some(v) = log_val {
        root.insert("log".to_owned(), v);
    }
    let dns_obj = build_dns_object(dns_options, dns_servers, dns_rules, dns_final);
    if !dns_obj.is_empty() {
        root.insert("dns".to_owned(), Value::Object(dns_obj));
    }
    if let Some(v) = ntp_val {
        root.insert("ntp".to_owned(), v);
    }
    if let Some(v) = certificate_val {
        root.insert("certificate".to_owned(), v);
    }
    if !certificate_providers.is_empty() {
        root.insert(
            "certificate_providers".to_owned(),
            Value::Array(certificate_providers),
        );
    }
    if !http_clients.is_empty() {
        root.insert("http_clients".to_owned(), Value::Array(http_clients));
    }
    if !network_namespaces.is_empty() {
        root.insert(
            "network_namespaces".to_owned(),
            Value::Array(network_namespaces),
        );
    }
    if !inbounds.is_empty() {
        root.insert("inbounds".to_owned(), Value::Array(inbounds));
    }
    if !outbounds.is_empty() {
        root.insert("outbounds".to_owned(), Value::Array(outbounds));
    }
    if !endpoints.is_empty() {
        root.insert("endpoints".to_owned(), Value::Array(endpoints));
    }
    let route_obj = build_route_object(route_options, route_rules, route_rule_set, route_final);
    if !route_obj.is_empty() {
        root.insert("route".to_owned(), Value::Object(route_obj));
    }
    if !services.is_empty() {
        root.insert("services".to_owned(), Value::Array(services));
    }
    if !experimental.is_empty() {
        root.insert("experimental".to_owned(), Value::Object(experimental));
    }

    let mut doc = Value::Object(root);

    // 8. Apply Patch modules in profile order, followed by inline_patch.
    for module in &resolved_modules {
        if let ModulePayload::Patch(patch) = &module.payload {
            let origin = module_origin(module, "patch");
            apply_patch_module(&mut doc, patch, &origin, source_map)?;
        }
    }
    if let Some(patch) = inline_patch {
        let origin = SourceOrigin {
            kind: OriginKind::Profile,
            id: input.profile.id.to_string(),
            detail: Some("inline_patch".to_owned()),
        };
        apply_patch_module(&mut doc, patch, &origin, source_map)?;
    }

    Ok(doc)
}

// ---------------------------------------------------------------------------
// Passthrough Profile Compilation
// ---------------------------------------------------------------------------

fn compile_passthrough(
    input: &CompileInput<'_>,
    config: &Value,
    overlay_refs: &[ModuleRef],
    source_map: &mut SourceMap,
    diagnostics: &mut Vec<CompileDiagnostic>,
    system_proxy_intent: &mut Option<SystemProxyIntent>,
) -> Result<Value, CompileError> {
    if !config.is_object() {
        return Err(CompileError::InvalidPassthroughConfig);
    }
    let resolved_overlays = resolve_modules(overlay_refs, input.modules)?;

    let mut doc = config.clone();
    source_map.record(
        "",
        SourceOrigin {
            kind: OriginKind::Profile,
            id: input.profile.id.to_string(),
            detail: Some("passthrough".to_owned()),
        },
    );

    let mut replaced_base_ingress = false;
    let all_overlay_group_tags: BTreeSet<String> = resolved_overlays
        .iter()
        .filter_map(|m| match &m.payload {
            ModulePayload::Groups(gm) => Some(gm),
            _ => None,
        })
        .flat_map(|gm| {
            gm.groups
                .iter()
                .map(|g| g.tag.clone())
                .chain(
                    gm.extra_outbounds
                        .iter()
                        .filter_map(|o| o.as_object()?.get("tag")?.as_str().map(str::to_owned)),
                )
                .chain(
                    gm.extra_endpoints
                        .iter()
                        .filter_map(|e| e.as_object()?.get("tag")?.as_str().map(str::to_owned)),
                )
                .filter(|t| !t.is_empty())
        })
        .collect();

    for module in &resolved_overlays {
        match &module.payload {
            ModulePayload::Ingress(ingress) => {
                let origin = module_origin(module, "ingress");
                let root = doc.as_object_mut().expect("doc is object");
                if !replaced_base_ingress {
                    replaced_base_ingress = true;
                    remove_source_map_prefix(source_map, "/inbounds");
                    if ingress.inbounds.is_empty() {
                        root.remove("inbounds");
                    } else {
                        for idx in 0..ingress.inbounds.len() {
                            source_map.record(format!("/inbounds/{idx}"), origin.clone());
                        }
                        source_map.record("/inbounds", origin);
                        root.insert("inbounds".to_owned(), Value::Array(ingress.inbounds.clone()));
                    }
                    *system_proxy_intent = ingress.system_proxy.clone();
                } else {
                    if !ingress.inbounds.is_empty() {
                        let arr = ensure_array_field(root, "inbounds");
                        for inbound in &ingress.inbounds {
                            let idx = arr.len();
                            arr.push(inbound.clone());
                            source_map.record(format!("/inbounds/{idx}"), origin.clone());
                        }
                    }
                    if let Some(sp) = &ingress.system_proxy {
                        *system_proxy_intent = Some(sp.clone());
                    }
                }
            }
            ModulePayload::Patch(patch) => {
                let origin = module_origin(module, "patch");
                apply_patch_module(&mut doc, patch, &origin, source_map)?;
            }
            ModulePayload::Groups(gm) => {
                merge_groups_into_doc(
                    &mut doc,
                    gm,
                    module,
                    &all_overlay_group_tags,
                    &input.options.disabled_sources,
                    source_map,
                    diagnostics,
                )?;
            }
            ModulePayload::Routing(routing) => {
                merge_routing_into_doc(&mut doc, routing, module, source_map);
            }
            ModulePayload::Dns(dns) => {
                merge_dns_into_doc(&mut doc, dns, module, source_map);
            }
            ModulePayload::Infra(infra) => {
                merge_infra_into_doc(&mut doc, infra, module, source_map);
            }
        }
    }

    Ok(doc)
}

#[allow(clippy::too_many_arguments)]
fn merge_groups_into_doc(
    doc: &mut Value,
    gm: &GroupsModule,
    module: &Module,
    overlay_known_tags: &BTreeSet<String>,
    disabled_sources: &BTreeSet<EntityId>,
    source_map: &mut SourceMap,
    diagnostics: &mut Vec<CompileDiagnostic>,
) -> Result<(), CompileError> {
    let root = doc.as_object_mut().expect("doc is object");

    let mut outbounds = match root.remove("outbounds") {
        Some(Value::Array(arr)) => arr,
        _ => Vec::new(),
    };
    let mut endpoints = match root.remove("endpoints") {
        Some(Value::Array(arr)) => arr,
        _ => Vec::new(),
    };

    let planned_group_tags: BTreeSet<&str> = gm.groups.iter().map(|g| g.tag.as_str()).collect();
    let base_outbound_count = outbounds.len();
    let base_endpoint_count = endpoints.len();

    // Upsert extra_outbounds in-place by matching `tag` so overlaying `direct` (or a custom node)
    // onto an existing Passthrough config never creates duplicate outbound tags.
    for extra in &gm.extra_outbounds {
        let tag = extra
            .as_object()
            .and_then(|o| o.get("tag"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let existing_idx = if tag.is_empty() {
            None
        } else {
            outbounds.iter().position(|ob| {
                ob.as_object()
                    .and_then(|o| o.get("tag"))
                    .and_then(Value::as_str)
                    == Some(tag.as_str())
            })
        };
        let idx = match existing_idx {
            Some(i) => {
                remove_source_map_prefix(source_map, &format!("/outbounds/{i}"));
                outbounds[i] = extra.clone();
                i
            }
            None => {
                let i = outbounds.len();
                outbounds.push(extra.clone());
                i
            }
        };
        source_map.record(
            format!("/outbounds/{idx}"),
            module_origin(module, "groups:extra_outbound"),
        );
    }

    for extra in &gm.extra_endpoints {
        let tag = extra
            .as_object()
            .and_then(|o| o.get("tag"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let existing_idx = if tag.is_empty() {
            None
        } else {
            endpoints.iter().position(|ep| {
                ep.as_object()
                    .and_then(|o| o.get("tag"))
                    .and_then(Value::as_str)
                    == Some(tag.as_str())
            })
        };
        let idx = match existing_idx {
            Some(i) => {
                remove_source_map_prefix(source_map, &format!("/endpoints/{i}"));
                endpoints[i] = extra.clone();
                i
            }
            None => {
                let i = endpoints.len();
                endpoints.push(extra.clone());
                i
            }
        };
        source_map.record(
            format!("/endpoints/{idx}"),
            module_origin(module, "groups:extra_endpoint"),
        );
    }

    let mut candidate_nodes: Vec<NodeMeta> = Vec::new();
    let mut outbound_meta: Vec<Option<NodeMeta>> = Vec::with_capacity(outbounds.len());
    let mut endpoint_meta: Vec<Option<NodeMeta>> = Vec::with_capacity(endpoints.len());
    let mut known_tags: BTreeSet<String> = overlay_known_tags.clone();

    for (idx, ob) in outbounds.iter().enumerate() {
        let tag = ob
            .as_object()
            .and_then(|o| o.get("tag"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let node_type = ob
            .as_object()
            .and_then(|o| o.get("type"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if !tag.is_empty() {
            known_tags.insert(tag.clone());
        }
        if matches!(node_type.as_str(), "selector" | "urltest") {
            outbound_meta.push(None);
        } else {
            let meta = NodeMeta {
                source_id: None,
                raw_tag: None,
                compiled_tag: tag.clone(),
                node_type: node_type.clone(),
                is_endpoint: false,
            };
            if idx < base_outbound_count
                && is_proxy_candidate_type(&node_type)
                && !planned_group_tags.contains(tag.as_str())
            {
                candidate_nodes.push(meta.clone());
            }
            outbound_meta.push(Some(meta));
        }
    }

    for (idx, ep) in endpoints.iter().enumerate() {
        let tag = ep
            .as_object()
            .and_then(|o| o.get("tag"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let node_type = ep
            .as_object()
            .and_then(|o| o.get("type"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if !tag.is_empty() {
            known_tags.insert(tag.clone());
        }
        let meta = NodeMeta {
            source_id: None,
            raw_tag: None,
            compiled_tag: tag,
            node_type,
            is_endpoint: true,
        };
        if idx < base_endpoint_count {
            candidate_nodes.push(meta.clone());
        }
        endpoint_meta.push(Some(meta));
    }

    for spec in &gm.groups {
        known_tags.insert(spec.tag.clone());
    }

    for spec in &gm.groups {
        let existing_idx = outbounds.iter().position(|ob| {
            ob.as_object()
                .and_then(|o| o.get("tag"))
                .and_then(Value::as_str)
                == Some(spec.tag.as_str())
        });
        let idx = existing_idx.unwrap_or(outbounds.len());
        let pointer = format!("/outbounds/{idx}");
        let origin = module_origin(module, &format!("groups:{}", spec.tag));
        let group_val = expand_group_spec(
            spec,
            &candidate_nodes,
            &known_tags,
            disabled_sources,
            &pointer,
            &origin,
            diagnostics,
        )?;
        match existing_idx {
            Some(i) => {
                remove_source_map_prefix(source_map, &pointer);
                outbounds[i] = group_val;
                outbound_meta[i] = None;
            }
            None => {
                outbounds.push(group_val);
                outbound_meta.push(None);
            }
        }
        source_map.record(pointer, origin);
    }

    apply_detour_bindings(
        &gm.detour_bindings,
        &module.id,
        &known_tags,
        disabled_sources,
        &mut outbounds,
        &outbound_meta,
        &mut endpoints,
        &endpoint_meta,
        source_map,
    )?;

    if !outbounds.is_empty() {
        root.insert("outbounds".to_owned(), Value::Array(outbounds));
    }
    if !endpoints.is_empty() {
        root.insert("endpoints".to_owned(), Value::Array(endpoints));
    }
    Ok(())
}

fn merge_routing_into_doc(
    doc: &mut Value,
    routing: &RoutingModule,
    module: &Module,
    source_map: &mut SourceMap,
) {
    let root = doc.as_object_mut().expect("doc is object");
    let route = root
        .entry("route".to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    if !route.is_object() {
        *route = Value::Object(Map::new());
    }
    let route_obj = route.as_object_mut().expect("ensured object");
    let origin = module_origin(module, "routing");
    if !routing.options.is_empty()
        || !routing.rules.is_empty()
        || !routing.rule_set.is_empty()
        || routing.final_outbound.is_some()
    {
        source_map.record("/route", origin.clone());
    }

    for (k, v) in &routing.options {
        route_obj.insert(k.clone(), v.clone());
        source_map.record(
            format!("/route/{}", escape_json_pointer_token(k)),
            origin.clone(),
        );
    }
    if !routing.rules.is_empty() {
        let rules = ensure_array_field(route_obj, "rules");
        for rule in &routing.rules {
            let idx = rules.len();
            rules.push(rule.clone());
            source_map.record(format!("/route/rules/{idx}"), origin.clone());
        }
    }
    if !routing.rule_set.is_empty() {
        let rule_set = ensure_array_field(route_obj, "rule_set");
        for rs in &routing.rule_set {
            let idx = rule_set.len();
            rule_set.push(rs.clone());
            source_map.record(format!("/route/rule_set/{idx}"), origin.clone());
        }
    }
    if let Some(f) = &routing.final_outbound {
        route_obj.insert("final".to_owned(), Value::String(f.clone()));
        source_map.record("/route/final", origin);
    }
}

fn merge_dns_into_doc(
    doc: &mut Value,
    dns: &DnsModule,
    module: &Module,
    source_map: &mut SourceMap,
) {
    let root = doc.as_object_mut().expect("doc is object");
    let dns_val = root
        .entry("dns".to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    if !dns_val.is_object() {
        *dns_val = Value::Object(Map::new());
    }
    let dns_obj = dns_val.as_object_mut().expect("ensured object");
    let origin = module_origin(module, "dns");
    if !dns.options.is_empty()
        || !dns.servers.is_empty()
        || !dns.rules.is_empty()
        || dns.final_server.is_some()
    {
        source_map.record("/dns", origin.clone());
    }

    for (k, v) in &dns.options {
        dns_obj.insert(k.clone(), v.clone());
        source_map.record(
            format!("/dns/{}", escape_json_pointer_token(k)),
            origin.clone(),
        );
    }
    if !dns.servers.is_empty() {
        let servers = ensure_array_field(dns_obj, "servers");
        for srv in &dns.servers {
            let idx = servers.len();
            servers.push(srv.clone());
            source_map.record(format!("/dns/servers/{idx}"), origin.clone());
        }
    }
    if !dns.rules.is_empty() {
        let rules = ensure_array_field(dns_obj, "rules");
        for rule in &dns.rules {
            let idx = rules.len();
            rules.push(rule.clone());
            source_map.record(format!("/dns/rules/{idx}"), origin.clone());
        }
    }
    if let Some(f) = &dns.final_server {
        dns_obj.insert("final".to_owned(), Value::String(f.clone()));
        source_map.record("/dns/final", origin);
    }
}

fn merge_infra_into_doc(
    doc: &mut Value,
    infra: &InfraModule,
    module: &Module,
    source_map: &mut SourceMap,
) {
    let root = doc.as_object_mut().expect("doc is object");
    let origin = module_origin(module, "infra");

    if let Some(v) = &infra.log {
        root.insert("log".to_owned(), v.clone());
        source_map.record("/log", origin.clone());
    }
    if let Some(v) = &infra.ntp {
        root.insert("ntp".to_owned(), v.clone());
        source_map.record("/ntp", origin.clone());
    }
    if let Some(v) = &infra.certificate {
        root.insert("certificate".to_owned(), v.clone());
        source_map.record("/certificate", origin.clone());
    }
    if !infra.certificate_providers.is_empty() {
        let arr = ensure_array_field(root, "certificate_providers");
        for item in &infra.certificate_providers {
            let idx = arr.len();
            arr.push(item.clone());
            source_map.record(format!("/certificate_providers/{idx}"), origin.clone());
        }
    }
    if !infra.http_clients.is_empty() {
        let arr = ensure_array_field(root, "http_clients");
        for item in &infra.http_clients {
            let idx = arr.len();
            arr.push(item.clone());
            source_map.record(format!("/http_clients/{idx}"), origin.clone());
        }
    }
    if !infra.network_namespaces.is_empty() {
        let arr = ensure_array_field(root, "network_namespaces");
        for item in &infra.network_namespaces {
            let idx = arr.len();
            arr.push(item.clone());
            source_map.record(format!("/network_namespaces/{idx}"), origin.clone());
        }
    }
    if !infra.services.is_empty() {
        let arr = ensure_array_field(root, "services");
        for item in &infra.services {
            let idx = arr.len();
            arr.push(item.clone());
            source_map.record(format!("/services/{idx}"), origin.clone());
        }
    }
    if infra.cache_file.is_some() || !infra.experimental_extra.is_empty() {
        let exp = root
            .entry("experimental".to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        if !exp.is_object() {
            *exp = Value::Object(Map::new());
        }
        let exp_obj = exp.as_object_mut().expect("ensured object");
        source_map.record("/experimental", origin.clone());
        if let Some(cf) = &infra.cache_file {
            exp_obj.insert("cache_file".to_owned(), cf.clone());
            source_map.record("/experimental/cache_file", origin.clone());
        }
        for (k, v) in &infra.experimental_extra {
            exp_obj.insert(k.clone(), v.clone());
            source_map.record(
                format!("/experimental/{}", escape_json_pointer_token(k)),
                origin.clone(),
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Module & Source Helpers
// ---------------------------------------------------------------------------

fn resolve_modules<'a>(
    refs: &[ModuleRef],
    modules: &'a BTreeMap<ModuleRef, Module>,
) -> Result<Vec<&'a Module>, CompileError> {
    let mut resolved = Vec::with_capacity(refs.len());
    for mref in refs {
        let module = modules.get(mref).ok_or_else(|| CompileError::MissingModule {
            kind: mref.kind,
            id: mref.id.clone(),
        })?;
        if module.kind() != mref.kind {
            return Err(CompileError::MissingModule {
                kind: mref.kind,
                id: mref.id.clone(),
            });
        }
        resolved.push(module);
    }
    Ok(resolved)
}

fn module_origin(module: &Module, detail: &str) -> SourceOrigin {
    SourceOrigin {
        kind: OriginKind::Module,
        id: module.id.to_string(),
        detail: Some(detail.to_owned()),
    }
}

fn allocate_source_tag(
    source_id: &EntityId,
    obj: &Map<String, Value>,
    raw_idx: usize,
    pointer: &str,
    used_tags: &mut BTreeSet<String>,
    diagnostics: &mut Vec<CompileDiagnostic>,
) -> (String, String) {
    let origin = SourceOrigin {
        kind: OriginKind::Source,
        id: source_id.to_string(),
        detail: Some(format!("index:{raw_idx}")),
    };

    let raw_tag = match obj
        .get("tag")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(tag) => tag.to_owned(),
        None => {
            let synth = format!("unnamed-{}", raw_idx + 1);
            diagnostics.push(CompileDiagnostic {
                severity: DiagnosticSeverity::Warning,
                message: format!(
                    "source `{source_id}` entry at index {raw_idx} is missing a `tag`; synthesized `{synth}`"
                ),
                pointer: Some(pointer.to_owned()),
                origin: Some(origin.clone()),
            });
            synth
        }
    };

    let base = namespaced_tag(source_id, &raw_tag);
    if used_tags.insert(base.clone()) {
        return (raw_tag, base);
    }

    let mut suffix = 2u32;
    loop {
        let candidate = format!("{base}-{suffix}");
        if used_tags.insert(candidate.clone()) {
            diagnostics.push(CompileDiagnostic {
                severity: DiagnosticSeverity::Warning,
                message: format!(
                    "duplicate tag `{base}` in source `{source_id}`; deduplicated to `{candidate}`"
                ),
                pointer: Some(pointer.to_owned()),
                origin: Some(origin),
            });
            return (raw_tag, candidate);
        }
        suffix += 1;
    }
}

fn is_proxy_candidate_type(node_type: &str) -> bool {
    !matches!(
        node_type,
        "selector" | "urltest" | "direct" | "block" | "dns"
    )
}

fn rewrite_intra_source_detour(node: &mut Value, raw_to_compiled: &HashMap<String, String>) {
    let Some(obj) = node.as_object_mut() else {
        return;
    };
    let Some(raw_detour) = obj
        .get("detour")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return;
    };
    if let Some(mapped) = raw_to_compiled.get(raw_detour) {
        obj.insert("detour".to_owned(), Value::String(mapped.clone()));
    }
}

fn is_disabled_source_tag(tag: &str, disabled_sources: &BTreeSet<EntityId>) -> bool {
    if disabled_sources.is_empty() {
        return false;
    }
    let Some((prefix, _)) = tag.split_once('/') else {
        return false;
    };
    EntityId::new(prefix)
        .ok()
        .is_some_and(|id| disabled_sources.contains(&id))
}

#[allow(clippy::too_many_arguments)]
fn expand_group_spec(
    spec: &GroupSpec,
    candidates: &[NodeMeta],
    all_known_tags: &BTreeSet<String>,
    disabled_sources: &BTreeSet<EntityId>,
    pointer: &str,
    origin: &SourceOrigin,
    diagnostics: &mut Vec<CompileDiagnostic>,
) -> Result<Value, CompileError> {
    let mut members: Vec<String> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();

    for explicit in &spec.explicit_members {
        if !all_known_tags.contains(explicit) {
            if is_disabled_source_tag(explicit, disabled_sources) {
                diagnostics.push(CompileDiagnostic {
                    severity: DiagnosticSeverity::Warning,
                    message: format!(
                        "group `{}` explicit member `{explicit}` belongs to a disabled source; skipping",
                        spec.tag
                    ),
                    pointer: Some(format!("{pointer}/outbounds")),
                    origin: Some(origin.clone()),
                });
                continue;
            }
            return Err(CompileError::UnknownOutboundTag {
                tag: explicit.clone(),
                context: format!("group `{}` explicit_members", spec.tag),
            });
        }
        if seen.insert(explicit.clone()) {
            members.push(explicit.clone());
        }
    }

    if let Some(fb) = spec
        .empty_fallback
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && !all_known_tags.contains(fb)
        && !is_disabled_source_tag(fb, disabled_sources)
    {
        return Err(CompileError::UnknownOutboundTag {
            tag: fb.to_owned(),
            context: format!("group `{}` empty_fallback", spec.tag),
        });
    }

    for filter in &spec.filters {
        let include_re = filter
            .include_regex
            .as_deref()
            .map(compile_user_regex)
            .transpose()?;
        let exclude_re = filter
            .exclude_regex
            .as_deref()
            .map(compile_user_regex)
            .transpose()?;

        for node in candidates {
            if node.is_endpoint && !filter.include_endpoints {
                continue;
            }
            if !filter.sources.is_empty()
                && !node
                    .source_id
                    .as_ref()
                    .is_some_and(|s| filter.sources.contains(s))
            {
                continue;
            }
            if !filter.outbound_types.is_empty()
                && !filter.outbound_types.contains(&node.node_type)
            {
                continue;
            }
            if let Some(inc) = &include_re {
                let matched = inc.is_match(&node.compiled_tag)
                    || node.raw_tag.as_deref().is_some_and(|r| inc.is_match(r));
                if !matched {
                    continue;
                }
            }
            if let Some(exc) = &exclude_re {
                let excluded = exc.is_match(&node.compiled_tag)
                    || node.raw_tag.as_deref().is_some_and(|r| exc.is_match(r));
                if excluded {
                    continue;
                }
            }
            if seen.insert(node.compiled_tag.clone()) {
                members.push(node.compiled_tag.clone());
            }
        }
    }

    if members.is_empty() {
        if let Some(fb) = spec
            .empty_fallback
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && all_known_tags.contains(*s))
        {
            members.push(fb.to_owned());
            diagnostics.push(CompileDiagnostic {
                severity: DiagnosticSeverity::Warning,
                message: format!(
                    "group `{}` expanded to zero members; using fallback `{fb}`",
                    spec.tag
                ),
                pointer: Some(pointer.to_owned()),
                origin: Some(origin.clone()),
            });
        } else if all_known_tags.contains("direct") {
            members.push("direct".to_owned());
            diagnostics.push(CompileDiagnostic {
                severity: DiagnosticSeverity::Warning,
                message: format!(
                    "group `{}` expanded to zero members; falling back to `direct`",
                    spec.tag
                ),
                pointer: Some(pointer.to_owned()),
                origin: Some(origin.clone()),
            });
        } else {
            diagnostics.push(CompileDiagnostic {
                severity: DiagnosticSeverity::Error,
                message: format!(
                    "group `{}` expanded to zero members and no fallback outbound is available",
                    spec.tag
                ),
                pointer: Some(pointer.to_owned()),
                origin: Some(origin.clone()),
            });
        }
    }

    let mut obj = Map::new();
    match spec.kind {
        GroupKind::Selector => {
            obj.insert("type".to_owned(), Value::String("selector".to_owned()));
            obj.insert("tag".to_owned(), Value::String(spec.tag.clone()));
            obj.insert(
                "outbounds".to_owned(),
                Value::Array(members.iter().cloned().map(Value::String).collect()),
            );
            if let Some(def) = &spec.default {
                if members.iter().any(|m| m == def) {
                    obj.insert("default".to_owned(), Value::String(def.clone()));
                } else {
                    diagnostics.push(CompileDiagnostic {
                        severity: DiagnosticSeverity::Warning,
                        message: format!(
                            "group `{}` default `{def}` is not in expanded members; clearing default",
                            spec.tag
                        ),
                        pointer: Some(format!("{pointer}/default")),
                        origin: Some(origin.clone()),
                    });
                }
            }
            if let Some(iec) = spec.interrupt_exist_connections {
                obj.insert(
                    "interrupt_exist_connections".to_owned(),
                    Value::Bool(iec),
                );
            }
        }
        GroupKind::UrlTest => {
            obj.insert("type".to_owned(), Value::String("urltest".to_owned()));
            obj.insert("tag".to_owned(), Value::String(spec.tag.clone()));
            obj.insert(
                "outbounds".to_owned(),
                Value::Array(members.iter().cloned().map(Value::String).collect()),
            );
            if spec.default.is_some() {
                diagnostics.push(CompileDiagnostic {
                    severity: DiagnosticSeverity::Warning,
                    message: format!(
                        "group `{}` is `urltest` and ignores `default`",
                        spec.tag
                    ),
                    pointer: Some(format!("{pointer}/default")),
                    origin: Some(origin.clone()),
                });
            }
            if let Some(url) = &spec.url {
                obj.insert("url".to_owned(), Value::String(url.clone()));
            }
            if let Some(interval) = &spec.interval {
                obj.insert("interval".to_owned(), Value::String(interval.clone()));
            }
            if let Some(tolerance) = spec.tolerance {
                obj.insert("tolerance".to_owned(), Value::from(tolerance));
            }
            if let Some(idle_timeout) = &spec.idle_timeout {
                obj.insert(
                    "idle_timeout".to_owned(),
                    Value::String(idle_timeout.clone()),
                );
            }
            if let Some(iec) = spec.interrupt_exist_connections {
                obj.insert(
                    "interrupt_exist_connections".to_owned(),
                    Value::Bool(iec),
                );
            }
        }
    }

    Ok(Value::Object(obj))
}

const MAX_USER_REGEX_LEN: usize = 1024;
const USER_REGEX_SIZE_LIMIT: usize = 64 * 1024;

fn compile_user_regex(pat: &str) -> Result<Regex, CompileError> {
    if pat.len() > MAX_USER_REGEX_LEN {
        return Err(CompileError::InvalidRegex {
            pattern: pat.to_owned(),
            source: regex::Error::Syntax(format!(
                "pattern exceeds maximum length of {MAX_USER_REGEX_LEN} bytes (got {} bytes)",
                pat.len()
            )),
        });
    }
    RegexBuilder::new(pat)
        .size_limit(USER_REGEX_SIZE_LIMIT)
        .dfa_size_limit(USER_REGEX_SIZE_LIMIT)
        .build()
        .map_err(|source| CompileError::InvalidRegex {
            pattern: pat.to_owned(),
            source,
        })
}

fn collect_group_members(outbounds: &[Value]) -> BTreeMap<String, Vec<String>> {
    let mut group_members = BTreeMap::new();
    for ob in outbounds {
        let Some(obj) = ob.as_object() else {
            continue;
        };
        let node_type = obj.get("type").and_then(Value::as_str).unwrap_or("");
        if !matches!(node_type, "selector" | "urltest") {
            continue;
        }
        let Some(tag) = obj
            .get("tag")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let members = obj
            .get("outbounds")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().filter(|s| !s.is_empty()).map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        group_members.insert(tag.to_owned(), members);
    }
    group_members
}

fn expand_target_tags(
    target_tags: &[String],
    group_members: &BTreeMap<String, Vec<String>>,
) -> BTreeSet<String> {
    let mut expanded = BTreeSet::new();
    let mut visited_groups: BTreeSet<&str> = BTreeSet::new();
    let mut stack: Vec<&str> = target_tags.iter().map(String::as_str).collect();

    while let Some(tag) = stack.pop() {
        if let Some(members) = group_members.get(tag) {
            if visited_groups.insert(tag) {
                for member in members {
                    stack.push(member.as_str());
                }
            }
        } else {
            expanded.insert(tag.to_owned());
        }
    }

    expanded
}

#[allow(clippy::too_many_arguments)]
fn apply_detour_bindings(
    bindings: &[DetourBinding],
    module_id: &EntityId,
    all_known_tags: &BTreeSet<String>,
    disabled_sources: &BTreeSet<EntityId>,
    outbounds: &mut [Value],
    outbound_meta: &[Option<NodeMeta>],
    endpoints: &mut [Value],
    endpoint_meta: &[Option<NodeMeta>],
    source_map: &mut SourceMap,
) -> Result<(), CompileError> {
    if bindings.is_empty() {
        return Ok(());
    }

    let group_members = collect_group_members(outbounds);

    for binding in bindings {
        let include_re = binding
            .include_regex
            .as_deref()
            .map(compile_user_regex)
            .transpose()?;

        if binding.target_sources.is_empty()
            && binding.target_tags.is_empty()
            && include_re.is_none()
        {
            continue;
        }

        // If the binding targets only disabled sources (with no tag or regex selectors), skip it gracefully.
        if !binding.target_sources.is_empty()
            && binding.target_tags.is_empty()
            && include_re.is_none()
            && binding
                .target_sources
                .iter()
                .all(|s| disabled_sources.contains(s))
        {
            continue;
        }

        let detour_tag = binding.detour.trim();
        if detour_tag.is_empty() || !all_known_tags.contains(detour_tag) {
            return Err(CompileError::UnknownOutboundTag {
                tag: binding.detour.clone(),
                context: format!("detour binding `{}` in groups module `{module_id}`", binding.id),
            });
        }

        let expanded_target_tags = if binding.target_tags.is_empty() {
            BTreeSet::new()
        } else {
            expand_target_tags(&binding.target_tags, &group_members)
        };

        let origin = SourceOrigin {
            kind: OriginKind::DetourBinding,
            id: binding.id.clone(),
            detail: Some(format!("module:{module_id} -> {}", binding.detour)),
        };

        for (idx, (val, meta_opt)) in outbounds.iter_mut().zip(outbound_meta.iter()).enumerate() {
            let Some(meta) = meta_opt else {
                continue;
            };
            if matches_detour_binding(binding, &expanded_target_tags, include_re.as_ref(), meta)
                && let Some(obj) = val.as_object_mut()
            {
                obj.insert("detour".to_owned(), Value::String(binding.detour.clone()));
                source_map.record(format!("/outbounds/{idx}/detour"), origin.clone());
            }
        }

        for (idx, (val, meta_opt)) in endpoints.iter_mut().zip(endpoint_meta.iter()).enumerate() {
            let Some(meta) = meta_opt else {
                continue;
            };
            if matches_detour_binding(binding, &expanded_target_tags, include_re.as_ref(), meta)
                && let Some(obj) = val.as_object_mut()
            {
                obj.insert("detour".to_owned(), Value::String(binding.detour.clone()));
                source_map.record(format!("/endpoints/{idx}/detour"), origin.clone());
            }
        }
    }
    Ok(())
}

fn matches_detour_binding(
    binding: &DetourBinding,
    expanded_target_tags: &BTreeSet<String>,
    include_re: Option<&Regex>,
    meta: &NodeMeta,
) -> bool {
    if matches!(meta.node_type.as_str(), "selector" | "urltest") {
        return false;
    }
    if meta.node_type == "direct" {
        let explicitly_named = binding.target_tags.iter().any(|t| {
            t == &meta.compiled_tag || meta.raw_tag.as_deref().is_some_and(|r| t == r)
        });
        if !explicitly_named {
            return false;
        }
    }
    let source_ok = binding.target_sources.is_empty()
        || meta
            .source_id
            .as_ref()
            .is_some_and(|s| binding.target_sources.contains(s));
    let tag_ok = binding.target_tags.is_empty()
        || expanded_target_tags.contains(&meta.compiled_tag)
        || meta
            .raw_tag
            .as_deref()
            .is_some_and(|r| expanded_target_tags.contains(r));
    let regex_ok = include_re.is_none_or(|re| {
        re.is_match(&meta.compiled_tag) || meta.raw_tag.as_deref().is_some_and(|r| re.is_match(r))
    });
    source_ok && tag_ok && regex_ok
}

fn apply_ingress_append(
    ingress: &IngressModule,
    module: &Module,
    inbounds: &mut Vec<Value>,
    system_proxy_intent: &mut Option<SystemProxyIntent>,
    source_map: &mut SourceMap,
) {
    let origin = module_origin(module, "ingress");
    for inbound in &ingress.inbounds {
        let idx = inbounds.len();
        inbounds.push(inbound.clone());
        source_map.record(format!("/inbounds/{idx}"), origin.clone());
    }
    if let Some(sp) = &ingress.system_proxy {
        *system_proxy_intent = Some(sp.clone());
    }
}

fn apply_routing_accumulate(
    routing: &RoutingModule,
    module: &Module,
    options: &mut Map<String, Value>,
    rules: &mut Vec<Value>,
    rule_set: &mut Vec<Value>,
    final_outbound: &mut Option<String>,
    source_map: &mut SourceMap,
) {
    let origin = module_origin(module, "routing");
    if !routing.options.is_empty()
        || !routing.rules.is_empty()
        || !routing.rule_set.is_empty()
        || routing.final_outbound.is_some()
    {
        source_map.record("/route", origin.clone());
    }
    for (k, v) in &routing.options {
        options.insert(k.clone(), v.clone());
        source_map.record(
            format!("/route/{}", escape_json_pointer_token(k)),
            origin.clone(),
        );
    }
    for rule in &routing.rules {
        let idx = rules.len();
        rules.push(rule.clone());
        source_map.record(format!("/route/rules/{idx}"), origin.clone());
    }
    for rs in &routing.rule_set {
        let idx = rule_set.len();
        rule_set.push(rs.clone());
        source_map.record(format!("/route/rule_set/{idx}"), origin.clone());
    }
    if let Some(f) = &routing.final_outbound {
        *final_outbound = Some(f.clone());
        source_map.record("/route/final", origin);
    }
}

fn build_route_object(
    mut options: Map<String, Value>,
    rules: Vec<Value>,
    rule_set: Vec<Value>,
    final_outbound: Option<String>,
) -> Map<String, Value> {
    if !rules.is_empty() {
        options.insert("rules".to_owned(), Value::Array(rules));
    }
    if !rule_set.is_empty() {
        options.insert("rule_set".to_owned(), Value::Array(rule_set));
    }
    if let Some(f) = final_outbound {
        options.insert("final".to_owned(), Value::String(f));
    }
    options
}

fn apply_dns_accumulate(
    dns: &DnsModule,
    module: &Module,
    options: &mut Map<String, Value>,
    servers: &mut Vec<Value>,
    rules: &mut Vec<Value>,
    final_server: &mut Option<String>,
    source_map: &mut SourceMap,
) {
    let origin = module_origin(module, "dns");
    if !dns.options.is_empty()
        || !dns.servers.is_empty()
        || !dns.rules.is_empty()
        || dns.final_server.is_some()
    {
        source_map.record("/dns", origin.clone());
    }
    for (k, v) in &dns.options {
        options.insert(k.clone(), v.clone());
        source_map.record(
            format!("/dns/{}", escape_json_pointer_token(k)),
            origin.clone(),
        );
    }
    for srv in &dns.servers {
        let idx = servers.len();
        servers.push(srv.clone());
        source_map.record(format!("/dns/servers/{idx}"), origin.clone());
    }
    for rule in &dns.rules {
        let idx = rules.len();
        rules.push(rule.clone());
        source_map.record(format!("/dns/rules/{idx}"), origin.clone());
    }
    if let Some(f) = &dns.final_server {
        *final_server = Some(f.clone());
        source_map.record("/dns/final", origin);
    }
}

fn build_dns_object(
    mut options: Map<String, Value>,
    servers: Vec<Value>,
    rules: Vec<Value>,
    final_server: Option<String>,
) -> Map<String, Value> {
    if !servers.is_empty() {
        options.insert("servers".to_owned(), Value::Array(servers));
    }
    if !rules.is_empty() {
        options.insert("rules".to_owned(), Value::Array(rules));
    }
    if let Some(f) = final_server {
        options.insert("final".to_owned(), Value::String(f));
    }
    options
}

#[allow(clippy::too_many_arguments)]
fn apply_infra_accumulate(
    infra: &InfraModule,
    module: &Module,
    log_val: &mut Option<Value>,
    ntp_val: &mut Option<Value>,
    certificate_val: &mut Option<Value>,
    certificate_providers: &mut Vec<Value>,
    http_clients: &mut Vec<Value>,
    network_namespaces: &mut Vec<Value>,
    services: &mut Vec<Value>,
    experimental: &mut Map<String, Value>,
    source_map: &mut SourceMap,
) {
    let origin = module_origin(module, "infra");
    if let Some(v) = &infra.log {
        *log_val = Some(v.clone());
        source_map.record("/log", origin.clone());
    }
    if let Some(v) = &infra.ntp {
        *ntp_val = Some(v.clone());
        source_map.record("/ntp", origin.clone());
    }
    if let Some(v) = &infra.certificate {
        *certificate_val = Some(v.clone());
        source_map.record("/certificate", origin.clone());
    }
    for item in &infra.certificate_providers {
        let idx = certificate_providers.len();
        certificate_providers.push(item.clone());
        source_map.record(format!("/certificate_providers/{idx}"), origin.clone());
    }
    for item in &infra.http_clients {
        let idx = http_clients.len();
        http_clients.push(item.clone());
        source_map.record(format!("/http_clients/{idx}"), origin.clone());
    }
    for item in &infra.network_namespaces {
        let idx = network_namespaces.len();
        network_namespaces.push(item.clone());
        source_map.record(format!("/network_namespaces/{idx}"), origin.clone());
    }
    for item in &infra.services {
        let idx = services.len();
        services.push(item.clone());
        source_map.record(format!("/services/{idx}"), origin.clone());
    }
    if infra.cache_file.is_some() || !infra.experimental_extra.is_empty() {
        source_map.record("/experimental", origin.clone());
    }
    if let Some(cf) = &infra.cache_file {
        experimental.insert("cache_file".to_owned(), cf.clone());
        source_map.record("/experimental/cache_file", origin.clone());
    }
    for (k, v) in &infra.experimental_extra {
        experimental.insert(k.clone(), v.clone());
        source_map.record(
            format!("/experimental/{}", escape_json_pointer_token(k)),
            origin.clone(),
        );
    }
}

// ---------------------------------------------------------------------------
// RFC 7396 Merge Patch & RFC 6901 Array Patch Ops
// ---------------------------------------------------------------------------

fn apply_patch_module(
    doc: &mut Value,
    patch: &PatchModule,
    origin: &SourceOrigin,
    source_map: &mut SourceMap,
) -> Result<(), CompileError> {
    if let Some(merge_val) = &patch.merge {
        if !merge_val.is_object() {
            return Err(CompileError::InvalidPatchPointer {
                pointer: "/".to_owned(),
                reason: "merge patch root must be a JSON object".to_owned(),
            });
        }
        apply_merge_patch(doc, merge_val, "", origin, source_map);
    }
    for op in &patch.array_ops {
        apply_array_patch_op(doc, op, origin, source_map)?;
    }
    Ok(())
}

fn apply_merge_patch(
    target: &mut Value,
    patch: &Value,
    pointer: &str,
    origin: &SourceOrigin,
    source_map: &mut SourceMap,
) {
    if let Value::Object(patch_obj) = patch {
        if !target.is_object() {
            if !pointer.is_empty() {
                remove_source_map_prefix(source_map, pointer);
                source_map.record(pointer.to_owned(), origin.clone());
            }
            *target = Value::Object(Map::new());
        }
        let target_obj = target.as_object_mut().expect("ensured object");
        for (k, v) in patch_obj {
            let child_ptr = format!("{pointer}/{}", escape_json_pointer_token(k));
            if v.is_null() {
                target_obj.remove(k);
                remove_source_map_prefix(source_map, &child_ptr);
            } else {
                match target_obj.get_mut(k) {
                    Some(existing) => {
                        apply_merge_patch(existing, v, &child_ptr, origin, source_map);
                    }
                    None => {
                        let mut fresh = Value::Null;
                        apply_merge_patch(&mut fresh, v, &child_ptr, origin, source_map);
                        target_obj.insert(k.clone(), fresh);
                    }
                }
            }
        }
    } else {
        *target = patch.clone();
        if !pointer.is_empty() {
            remove_source_map_prefix(source_map, pointer);
            source_map.record(pointer.to_owned(), origin.clone());
        }
    }
}

fn apply_array_patch_op(
    doc: &mut Value,
    op: &ArrayPatchOp,
    origin: &SourceOrigin,
    source_map: &mut SourceMap,
) -> Result<(), CompileError> {
    let tokens = parse_json_pointer(&op.pointer)?;
    let target = resolve_pointer_mut(doc, &tokens, &op.pointer)?;
    let arr = target
        .as_array_mut()
        .ok_or_else(|| CompileError::InvalidPatchPointer {
            pointer: op.pointer.clone(),
            reason: "target value is not a JSON array".to_owned(),
        })?;

    match op.mode {
        ArrayPatchMode::Prepend => {
            let added = op.items.len();
            if added > 0 {
                shift_source_map_array_indices(source_map, &op.pointer, added);
                let mut new_arr = Vec::with_capacity(added + arr.len());
                new_arr.extend(op.items.iter().cloned());
                new_arr.append(arr);
                *arr = new_arr;
                for i in 0..added {
                    source_map.record(format!("{}/{i}", op.pointer), origin.clone());
                }
            }
        }
        ArrayPatchMode::Append => {
            let start = arr.len();
            arr.extend(op.items.iter().cloned());
            for i in start..arr.len() {
                source_map.record(format!("{}/{i}", op.pointer), origin.clone());
            }
        }
        ArrayPatchMode::Replace => {
            remove_source_map_prefix(source_map, &op.pointer);
            *arr = op.items.clone();
            source_map.record(op.pointer.clone(), origin.clone());
            for i in 0..arr.len() {
                source_map.record(format!("{}/{i}", op.pointer), origin.clone());
            }
        }
    }

    Ok(())
}

fn parse_json_pointer(pointer: &str) -> Result<Vec<String>, CompileError> {
    if pointer.is_empty() {
        return Ok(Vec::new());
    }
    if !pointer.starts_with('/') {
        return Err(CompileError::InvalidPatchPointer {
            pointer: pointer.to_owned(),
            reason: "RFC 6901 JSON Pointer must start with `/`".to_owned(),
        });
    }
    let mut tokens = Vec::new();
    for raw_token in pointer[1..].split('/') {
        tokens.push(unescape_json_pointer_token(raw_token, pointer)?);
    }
    Ok(tokens)
}

fn unescape_json_pointer_token(raw: &str, full_pointer: &str) -> Result<String, CompileError> {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '~' {
            match chars.next() {
                Some('0') => out.push('~'),
                Some('1') => out.push('/'),
                _ => {
                    return Err(CompileError::InvalidPatchPointer {
                        pointer: full_pointer.to_owned(),
                        reason: format!("invalid RFC 6901 escape sequence in token `{raw}`"),
                    });
                }
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn escape_json_pointer_token(token: &str) -> String {
    let mut out = String::with_capacity(token.len());
    for ch in token.chars() {
        match ch {
            '~' => out.push_str("~0"),
            '/' => out.push_str("~1"),
            _ => out.push(ch),
        }
    }
    out
}

fn resolve_pointer_mut<'a>(
    mut current: &'a mut Value,
    tokens: &[String],
    full_pointer: &str,
) -> Result<&'a mut Value, CompileError> {
    for token in tokens {
        match current {
            Value::Object(map) => {
                current = map
                    .get_mut(token)
                    .ok_or_else(|| CompileError::InvalidPatchPointer {
                        pointer: full_pointer.to_owned(),
                        reason: format!("object key `{token}` does not exist"),
                    })?;
            }
            Value::Array(arr) => {
                if token.len() > 1 && token.starts_with('0') {
                    return Err(CompileError::InvalidPatchPointer {
                        pointer: full_pointer.to_owned(),
                        reason: format!("array index `{token}` has leading zero"),
                    });
                }
                let idx = token
                    .parse::<usize>()
                    .map_err(|_| CompileError::InvalidPatchPointer {
                        pointer: full_pointer.to_owned(),
                        reason: format!("`{token}` is not a valid array index"),
                    })?;
                current = arr
                    .get_mut(idx)
                    .ok_or_else(|| CompileError::InvalidPatchPointer {
                        pointer: full_pointer.to_owned(),
                        reason: format!("array index {idx} out of bounds"),
                    })?;
            }
            _ => {
                return Err(CompileError::InvalidPatchPointer {
                    pointer: full_pointer.to_owned(),
                    reason: format!("cannot traverse segment `{token}` through non-container"),
                });
            }
        }
    }
    Ok(current)
}

fn remove_source_map_prefix(source_map: &mut SourceMap, prefix: &str) {
    let slash_prefix = format!("{prefix}/");
    source_map
        .entries
        .retain(|k, _| k != prefix && !k.starts_with(&slash_prefix));
}

fn shift_source_map_array_indices(source_map: &mut SourceMap, array_pointer: &str, delta: usize) {
    let slash_prefix = format!("{array_pointer}/");
    let mut shifted: Vec<(String, SourceOrigin)> = Vec::new();
    let mut keys_to_remove: Vec<String> = Vec::new();

    for (key, origin) in &source_map.entries {
        if let Some(rest) = key.strip_prefix(&slash_prefix) {
            let (idx_str, tail) = match rest.split_once('/') {
                Some((i, t)) => (i, Some(t)),
                None => (rest, None),
            };
            if let Ok(idx) = idx_str.parse::<usize>() {
                keys_to_remove.push(key.clone());
                if let Some(new_idx) = idx.checked_add(delta) {
                    let new_key = match tail {
                        Some(t) => format!("{array_pointer}/{new_idx}/{t}"),
                        None => format!("{array_pointer}/{new_idx}"),
                    };
                    shifted.push((new_key, origin.clone()));
                }
            }
        }
    }

    for k in keys_to_remove {
        source_map.entries.remove(&k);
    }
    for (k, v) in shifted {
        source_map.entries.insert(k, v);
    }
}

// ---------------------------------------------------------------------------
// Managed API Injection, Cycle Detection, and Metadata Helpers
// ---------------------------------------------------------------------------

fn inject_managed_api(doc: &mut Value, options: &CompileOptions, source_map: &mut SourceMap) {
    let Some(root) = doc.as_object_mut() else {
        return;
    };

    let mut api_obj = Map::new();
    api_obj.insert("type".to_owned(), Value::String("api".to_owned()));
    api_obj.insert(
        "tag".to_owned(),
        Value::String(options.managed_api_tag.clone()),
    );
    api_obj.insert(
        "listen".to_owned(),
        Value::String(options.managed_api_listen.clone()),
    );
    api_obj.insert(
        "listen_port".to_owned(),
        Value::from(options.managed_api_port),
    );
    api_obj.insert(
        "secret".to_owned(),
        Value::String(options.managed_api_secret.clone()),
    );
    let api_val = Value::Object(api_obj);

    let services = ensure_array_field(root, "services");
    let existing_idx = services.iter().position(|svc| {
        svc.as_object()
            .and_then(|o| o.get("tag"))
            .and_then(Value::as_str)
            == Some(options.managed_api_tag.as_str())
    });

    let idx = match existing_idx {
        Some(i) => {
            services[i] = api_val;
            i
        }
        None => {
            services.push(api_val);
            services.len() - 1
        }
    };

    source_map.record(
        format!("/services/{idx}"),
        SourceOrigin {
            kind: OriginKind::ManagedApi,
            id: options.managed_api_tag.clone(),
            detail: None,
        },
    );
}

fn ensure_array_field<'a>(map: &'a mut Map<String, Value>, key: &str) -> &'a mut Vec<Value> {
    let entry = map
        .entry(key.to_owned())
        .or_insert_with(|| Value::Array(Vec::new()));
    if !entry.is_array() {
        *entry = Value::Array(Vec::new());
    }
    entry.as_array_mut().expect("ensured array")
}

/// Detects direct and transitive cycles across outbounds, endpoints, and group memberships.
fn detect_detour_cycles(doc: &Value) -> Result<(), CompileError> {
    let Some(root) = doc.as_object() else {
        return Ok(());
    };

    let mut edges: BTreeMap<String, Vec<String>> = BTreeMap::new();

    if let Some(outbounds) = root.get("outbounds").and_then(Value::as_array) {
        for ob in outbounds {
            let Some(obj) = ob.as_object() else {
                continue;
            };
            let Some(tag) = obj
                .get("tag")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let entry = edges.entry(tag.to_owned()).or_default();
            if let Some(detour) = obj
                .get("detour")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                entry.push(detour.to_owned());
            }
            if let Some(members) = obj.get("outbounds").and_then(Value::as_array) {
                for m in members {
                    if let Some(m_tag) = m.as_str().filter(|s| !s.is_empty()) {
                        entry.push(m_tag.to_owned());
                    }
                }
            }
        }
    }

    if let Some(endpoints) = root.get("endpoints").and_then(Value::as_array) {
        for ep in endpoints {
            let Some(obj) = ep.as_object() else {
                continue;
            };
            let Some(tag) = obj
                .get("tag")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let entry = edges.entry(tag.to_owned()).or_default();
            if let Some(detour) = obj
                .get("detour")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                entry.push(detour.to_owned());
            }
        }
    }

    // 3-color iterative DFS: 0 = unvisited, 1 = visiting (on stack), 2 = done.
    let mut state: HashMap<&str, u8> = HashMap::with_capacity(edges.len());
    let mut stack: Vec<(&str, usize)> = Vec::new();

    for node in edges.keys() {
        if state.get(node.as_str()).copied().unwrap_or(0) == 0 {
            dfs_cycle(node.as_str(), &edges, &mut state, &mut stack)?;
        }
    }

    Ok(())
}

fn dfs_cycle<'a>(
    start: &'a str,
    edges: &'a BTreeMap<String, Vec<String>>,
    state: &mut HashMap<&'a str, u8>,
    stack: &mut Vec<(&'a str, usize)>,
) -> Result<(), CompileError> {
    stack.clear();
    state.insert(start, 1);
    stack.push((start, 0));

    while let Some((node, next_idx)) = stack.last_mut() {
        let current_node = *node;
        let idx = *next_idx;
        let neighbors = edges.get(current_node).map(Vec::as_slice).unwrap_or(&[]);

        if idx < neighbors.len() {
            *next_idx += 1;
            let next = neighbors[idx].as_str();
            match state.get(next).copied().unwrap_or(0) {
                1 => {
                    let start_pos = stack
                        .iter()
                        .position(|(n, _)| *n == next)
                        .unwrap_or(0);
                    let mut cycle_path: Vec<&str> =
                        stack[start_pos..].iter().map(|(n, _)| *n).collect();
                    cycle_path.push(next);
                    return Err(CompileError::DetourCycle(cycle_path.join(" -> ")));
                }
                0 => {
                    if let Some((next_key, _)) = edges.get_key_value(next) {
                        state.insert(next_key.as_str(), 1);
                        stack.push((next_key.as_str(), 0));
                    }
                }
                _ => {}
            }
        } else {
            state.insert(current_node, 2);
            stack.pop();
        }
    }

    Ok(())
}

fn populate_source_map_tags(doc: &Value, source_map: &mut SourceMap) {
    source_map.tag_pointers.clear();
    let Some(root) = doc.as_object() else {
        return;
    };

    let top_arrays = [
        ("outbounds", "/outbounds"),
        ("endpoints", "/endpoints"),
        ("inbounds", "/inbounds"),
        ("services", "/services"),
        ("certificate_providers", "/certificate_providers"),
        ("http_clients", "/http_clients"),
        ("network_namespaces", "/network_namespaces"),
    ];

    for (key, base_ptr) in top_arrays {
        if let Some(arr) = root.get(key).and_then(Value::as_array) {
            for (idx, item) in arr.iter().enumerate() {
                if let Some(tag) = item
                    .as_object()
                    .and_then(|o| o.get("tag"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    source_map
                        .tag_pointers
                        .entry(tag.to_owned())
                        .or_insert_with(|| format!("{base_ptr}/{idx}"));
                }
            }
        }
    }

    if let Some(rule_set) = root
        .get("route")
        .and_then(Value::as_object)
        .and_then(|r| r.get("rule_set"))
        .and_then(Value::as_array)
    {
        for (idx, item) in rule_set.iter().enumerate() {
            if let Some(tag) = item
                .as_object()
                .and_then(|o| o.get("tag"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                source_map
                    .tag_pointers
                    .entry(tag.to_owned())
                    .or_insert_with(|| format!("/route/rule_set/{idx}"));
            }
        }
    }

    if let Some(servers) = root
        .get("dns")
        .and_then(Value::as_object)
        .and_then(|d| d.get("servers"))
        .and_then(Value::as_array)
    {
        for (idx, item) in servers.iter().enumerate() {
            if let Some(tag) = item
                .as_object()
                .and_then(|o| o.get("tag"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                source_map
                    .tag_pointers
                    .entry(tag.to_owned())
                    .or_insert_with(|| format!("/dns/servers/{idx}"));
            }
        }
    }
}

fn reject_host_execution_fields(doc: &Value) -> Result<(), CompileError> {
    if let Some(outbounds) = doc.get("outbounds").and_then(Value::as_array) {
        for (idx, ob) in outbounds.iter().enumerate() {
            if ob
                .as_object()
                .and_then(|o| o.get("type"))
                .and_then(Value::as_str)
                .is_some_and(|t| t.eq_ignore_ascii_case("tor"))
            {
                return Err(CompileError::UnsafeHostExecution {
                    pointer: format!("/outbounds/{idx}/type"),
                    reason: "outbound type `tor` is disallowed because it can spawn local binaries"
                        .to_owned(),
                });
            }
        }
    }
    reject_host_execution_recursive(doc, "")
}

fn reject_host_execution_recursive(value: &Value, pointer: &str) -> Result<(), CompileError> {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                let child_ptr = format!("{pointer}/{}", escape_json_pointer_token(k));
                if !v.is_null()
                    && matches!(
                        k.to_ascii_lowercase().as_str(),
                        "executable_path" | "extra_args" | "wrapper_path"
                    )
                {
                    return Err(CompileError::UnsafeHostExecution {
                        pointer: child_ptr,
                        reason: format!("host command execution field `{k}` is disallowed"),
                    });
                }
                reject_host_execution_recursive(v, &child_ptr)?;
            }
            Ok(())
        }
        Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                reject_host_execution_recursive(item, &format!("{pointer}/{idx}"))?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn apply_tun_override(
    doc: &mut Value,
    profile_id: &EntityId,
    tun_enabled: bool,
    default_tun_inbound: Option<&Value>,
    source_map: &mut SourceMap,
) {
    let Some(root) = doc.as_object_mut() else {
        return;
    };

    if tun_enabled {
        if detect_has_tun(&Value::Object(root.clone())) {
            return;
        }
        let inbounds_val = root
            .entry("inbounds".to_owned())
            .or_insert_with(|| Value::Array(Vec::new()));
        let Some(inbounds) = inbounds_val.as_array_mut() else {
            return;
        };

        let existing_tags: BTreeSet<String> = inbounds
            .iter()
            .filter_map(|ib| ib.get("tag").and_then(Value::as_str).map(ToOwned::to_owned))
            .collect();

        let mut tun_inbound = default_tun_inbound
            .and_then(|v| {
                v.as_object()
                    .filter(|o| o.get("type").and_then(Value::as_str) == Some("tun"))
                    .map(|o| Value::Object(o.clone()))
            })
            .unwrap_or_else(|| {
                serde_json::json!({
                    "type": "tun",
                    "tag": "tun-in",
                    "address": ["172.19.0.1/30"],
                    "auto_route": true,
                    "strict_route": true
                })
            });

        if let Some(obj) = tun_inbound.as_object_mut() {
            let base_tag = obj
                .get("tag")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("tun-in")
                .to_owned();
            let final_tag = if !existing_tags.contains(&base_tag) {
                base_tag
            } else {
                let mut candidate = "sbx-tun-in".to_owned();
                let mut idx = 2usize;
                while existing_tags.contains(&candidate) {
                    candidate = format!("sbx-tun-in-{idx}");
                    idx += 1;
                }
                candidate
            };
            obj.insert("tag".to_owned(), Value::String(final_tag.clone()));
            let new_idx = inbounds.len();
            inbounds.push(tun_inbound);
            let ptr = format!("/inbounds/{new_idx}");
            source_map.record(
                ptr.clone(),
                SourceOrigin {
                    kind: OriginKind::Profile,
                    id: profile_id.as_str().to_owned(),
                    detail: Some("tun-override".to_owned()),
                },
            );
            source_map.record_tag(final_tag, ptr);
        }
    } else {
        let Some(inbounds) = root.get_mut("inbounds").and_then(Value::as_array_mut) else {
            return;
        };
        let mut kept_indices = Vec::with_capacity(inbounds.len());
        let mut new_inbounds = Vec::with_capacity(inbounds.len());
        for (old_idx, ib) in inbounds.drain(..).enumerate() {
            let is_tun = ib
                .as_object()
                .and_then(|o| o.get("type"))
                .and_then(Value::as_str)
                == Some("tun");
            if !is_tun {
                kept_indices.push(old_idx);
                new_inbounds.push(ib);
            }
        }
        *inbounds = new_inbounds;

        // Remap `/inbounds/<old_idx>...` pointers in source_map so attribution remains exact.
        let mut old_to_new: HashMap<usize, usize> = HashMap::new();
        for (new_idx, old_idx) in kept_indices.into_iter().enumerate() {
            old_to_new.insert(old_idx, new_idx);
        }
        let mut updated_entries = BTreeMap::new();
        for (ptr, origin) in std::mem::take(&mut source_map.entries) {
            if let Some(rest) = ptr.strip_prefix("/inbounds/") {
                let (idx_part, suffix) = match rest.find('/') {
                    Some(pos) => (&rest[..pos], &rest[pos..]),
                    None => (rest, ""),
                };
                if let Ok(old_idx) = idx_part.parse::<usize>() {
                    if let Some(&new_idx) = old_to_new.get(&old_idx) {
                        updated_entries.insert(format!("/inbounds/{new_idx}{suffix}"), origin);
                    }
                    continue;
                }
            }
            updated_entries.insert(ptr, origin);
        }
        source_map.entries = updated_entries;
    }
}

fn detect_has_tun(doc: &Value) -> bool {
    doc.get("inbounds")
        .and_then(Value::as_array)
        .is_some_and(|inbounds| {
            inbounds.iter().any(|ib| {
                ib.as_object()
                    .and_then(|o| o.get("type"))
                    .and_then(Value::as_str)
                    == Some("tun")
            })
        })
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::process::Command;

    use serde_json::json;

    use super::*;
    use crate::model::{
        DnsModule, GroupKind, GroupSpec, GroupsModule, InfraModule, IngressModule, Module,
        ModuleKind, ModulePayload, ModuleRef, NodeFilter, PatchModule, Profile, ProfileMode,
        RoutingModule, SourceSnapshot, SystemProxyIntent,
    };

    fn id(s: &str) -> EntityId {
        EntityId::new(s).unwrap()
    }

    fn socks_node(tag: &str, port: u16) -> Value {
        json!({
            "type": "socks",
            "tag": tag,
            "server": "127.0.0.1",
            "server_port": port
        })
    }

    fn insert_module(map: &mut BTreeMap<ModuleRef, Module>, module: Module) -> ModuleRef {
        let mref = ModuleRef {
            kind: module.kind(),
            id: module.id.clone(),
        };
        map.insert(mref.clone(), module);
        mref
    }

    #[test]
    fn cross_source_tag_collision_isolation_and_dedup() {
        let mut snapshots = BTreeMap::new();
        snapshots.insert(
            id("src_a"),
            SourceSnapshot {
                source_id: id("src_a"),
                fetched_at_unix_ms: 1000,
                outbounds: vec![
                    socks_node("HK-01", 1081),
                    socks_node("HK-01", 1082),
                    json!({ "type": "socks", "server": "127.0.0.1", "server_port": 1083 }),
                ],
                endpoints: vec![],
                etag: None,
                content_hash: String::new(),
                subscription_info: None,
            },
        );
        snapshots.insert(
            id("src_b"),
            SourceSnapshot {
                source_id: id("src_b"),
                fetched_at_unix_ms: 1000,
                outbounds: vec![socks_node("HK-01", 2081)],
                endpoints: vec![],
                etag: None,
                content_hash: String::new(),
                subscription_info: None,
            },
        );

        let profile = Profile {
            id: id("p1"),
            name: "Collision Test".into(),
            notes: None,
            mode: ProfileMode::Composed {
                sources: vec![id("src_a"), id("src_b")],
                modules: vec![],
                inline_patch: None,
            },
        };

        let compiled = compile_profile(&CompileInput {
            profile: &profile,
            modules: &BTreeMap::new(),
            snapshots: &snapshots,
            options: CompileOptions::default(),
        })
        .unwrap();

        let tags: Vec<&str> = compiled.json["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| o["tag"].as_str().unwrap())
            .collect();
        assert_eq!(
            tags,
            vec![
                "src_a/HK-01",
                "src_a/HK-01-2",
                "src_a/unnamed-3",
                "src_b/HK-01"
            ]
        );
        // Warnings emitted for duplicate tag and missing tag
        assert_eq!(compiled.diagnostics.len(), 2);
        assert!(compiled
            .diagnostics
            .iter()
            .all(|d| d.severity == DiagnosticSeverity::Warning));

        assert_eq!(
            compiled.source_map.lookup("/outbounds/0").unwrap().id,
            "src_a"
        );
        assert_eq!(
            compiled.source_map.lookup("/outbounds/3").unwrap().id,
            "src_b"
        );
    }

    #[test]
    fn group_regex_filtering_empty_fallback_and_default_validation() {
        let mut snapshots = BTreeMap::new();
        snapshots.insert(
            id("sub1"),
            SourceSnapshot {
                source_id: id("sub1"),
                fetched_at_unix_ms: 1,
                outbounds: vec![
                    socks_node("HK-01", 1081),
                    socks_node("HK-Expired", 1082),
                    socks_node("JP-01", 1083),
                ],
                endpoints: vec![json!({
                    "type": "wireguard",
                    "tag": "WG-HK",
                    "address": ["10.0.0.2/32"],
                    "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "peers": [{
                        "address": "1.2.3.4",
                        "port": 51820,
                        "public_key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
                        "allowed_ips": ["0.0.0.0/0"]
                    }]
                })],
                etag: None,
                content_hash: String::new(),
                subscription_info: None,
            },
        );

        let mut modules = BTreeMap::new();
        let groups_ref = insert_module(
            &mut modules,
            Module {
                id: id("g1"),
                name: "Groups".into(),
                notes: None,
                payload: ModulePayload::Groups(GroupsModule {
                    extra_outbounds: vec![json!({ "type": "direct", "tag": "direct" })],
                    extra_endpoints: vec![],
                    groups: vec![
                        GroupSpec {
                            tag: "hk-auto".into(),
                            kind: GroupKind::UrlTest,
                            explicit_members: vec![],
                            filters: vec![NodeFilter {
                                sources: vec![id("sub1")],
                                outbound_types: vec![],
                                include_regex: Some("HK".into()),
                                exclude_regex: Some("Expired".into()),
                                include_endpoints: true,
                            }],
                            default: None,
                            interrupt_exist_connections: Some(true),
                            url: Some("https://www.gstatic.com/generate_204".into()),
                            interval: Some("3m".into()),
                            tolerance: Some(50),
                            idle_timeout: Some("30m".into()),
                            empty_fallback: None,
                        },
                        GroupSpec {
                            tag: "us-empty".into(),
                            kind: GroupKind::Selector,
                            explicit_members: vec![],
                            filters: vec![NodeFilter {
                                sources: vec![],
                                outbound_types: vec![],
                                include_regex: Some("US".into()),
                                exclude_regex: None,
                                include_endpoints: false,
                            }],
                            default: Some("nonexistent-default".into()),
                            interrupt_exist_connections: None,
                            url: None,
                            interval: None,
                            tolerance: None,
                            idle_timeout: None,
                            empty_fallback: None,
                        },
                    ],
                    detour_bindings: vec![],
                }),
            },
        );

        let profile = Profile {
            id: id("p-groups"),
            name: "Group Filter Test".into(),
            notes: None,
            mode: ProfileMode::Composed {
                sources: vec![id("sub1")],
                modules: vec![groups_ref],
                inline_patch: None,
            },
        };

        let compiled = compile_profile(&CompileInput {
            profile: &profile,
            modules: &modules,
            snapshots: &snapshots,
            options: CompileOptions::default(),
        })
        .unwrap();

        let outbounds = compiled.json["outbounds"].as_array().unwrap();
        let hk_auto = outbounds.iter().find(|o| o["tag"] == "hk-auto").unwrap();
        assert_eq!(hk_auto["type"], "urltest");
        assert_eq!(hk_auto["outbounds"], json!(["sub1/HK-01", "sub1/WG-HK"]));
        assert_eq!(hk_auto["tolerance"], 50);

        let us_empty = outbounds.iter().find(|o| o["tag"] == "us-empty").unwrap();
        assert_eq!(us_empty["type"], "selector");
        assert_eq!(us_empty["outbounds"], json!(["direct"]));
        assert!(us_empty.get("default").is_none());

        // Expect warnings for empty group fallback and invalid default
        assert_eq!(compiled.diagnostics.len(), 2);
        assert!(compiled
            .diagnostics
            .iter()
            .all(|d| d.severity == DiagnosticSeverity::Warning));
    }

    #[test]
    fn empty_group_without_fallback_emits_error_diagnostic() {
        let mut modules = BTreeMap::new();
        let groups_ref = insert_module(
            &mut modules,
            Module {
                id: id("g-empty"),
                name: "Empty".into(),
                notes: None,
                payload: ModulePayload::Groups(GroupsModule {
                    extra_outbounds: vec![],
                    extra_endpoints: vec![],
                    groups: vec![GroupSpec {
                        tag: "orphan".into(),
                        kind: GroupKind::Selector,
                        explicit_members: vec![],
                        filters: vec![],
                        default: None,
                        interrupt_exist_connections: None,
                        url: None,
                        interval: None,
                        tolerance: None,
                        idle_timeout: None,
                        empty_fallback: None,
                    }],
                    detour_bindings: vec![],
                }),
            },
        );
        let profile = Profile {
            id: id("p-err"),
            name: "Err".into(),
            notes: None,
            mode: ProfileMode::Composed {
                sources: vec![],
                modules: vec![groups_ref],
                inline_patch: None,
            },
        };
        let compiled = compile_profile(&CompileInput {
            profile: &profile,
            modules: &modules,
            snapshots: &BTreeMap::new(),
            options: CompileOptions::default(),
        })
        .unwrap();
        assert!(compiled
            .diagnostics
            .iter()
            .any(|d| d.severity == DiagnosticSeverity::Error));
    }

    #[test]
    fn detour_binding_injection_and_direct_and_transitive_cycles() {
        let mut snapshots = BTreeMap::new();
        snapshots.insert(
            id("entry"),
            SourceSnapshot {
                source_id: id("entry"),
                fetched_at_unix_ms: 1,
                outbounds: vec![socks_node("Relay-1", 1081)],
                endpoints: vec![],
                etag: None,
                content_hash: String::new(),
                subscription_info: None,
            },
        );
        snapshots.insert(
            id("exit"),
            SourceSnapshot {
                source_id: id("exit"),
                fetched_at_unix_ms: 1,
                outbounds: vec![socks_node("Landing-1", 2081)],
                endpoints: vec![],
                etag: None,
                content_hash: String::new(),
                subscription_info: None,
            },
        );

        // 1. Valid chain: exit/Landing-1 -> entry-group -> entry/Relay-1
        let mut modules = BTreeMap::new();
        let g_ref = insert_module(
            &mut modules,
            Module {
                id: id("g-chain"),
                name: "Chain".into(),
                notes: None,
                payload: ModulePayload::Groups(GroupsModule {
                    extra_outbounds: vec![json!({ "type": "direct", "tag": "direct" })],
                    extra_endpoints: vec![],
                    groups: vec![GroupSpec {
                        tag: "entry-group".into(),
                        kind: GroupKind::Selector,
                        explicit_members: vec![],
                        filters: vec![NodeFilter {
                            sources: vec![id("entry")],
                            ..Default::default()
                        }],
                        default: None,
                        interrupt_exist_connections: None,
                        url: None,
                        interval: None,
                        tolerance: None,
                        idle_timeout: None,
                        empty_fallback: None,
                    }],
                    detour_bindings: vec![DetourBinding {
                        id: "bind-exit".into(),
                        target_sources: vec![id("exit")],
                        target_tags: vec![],
                        include_regex: None,
                        detour: "entry-group".into(),
                    }],
                }),
            },
        );

        let profile = Profile {
            id: id("p-chain"),
            name: "Chain".into(),
            notes: None,
            mode: ProfileMode::Composed {
                sources: vec![id("entry"), id("exit")],
                modules: vec![g_ref.clone()],
                inline_patch: None,
            },
        };

        let compiled = compile_profile(&CompileInput {
            profile: &profile,
            modules: &modules,
            snapshots: &snapshots,
            options: CompileOptions::default(),
        })
        .unwrap();

        let landing = compiled.json["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
            .find(|(_, o)| o["tag"] == "exit/Landing-1")
            .unwrap();
        assert_eq!(landing.1["detour"], "entry-group");
        let detour_origin = compiled
            .source_map
            .lookup(&format!("/outbounds/{}/detour", landing.0))
            .unwrap();
        assert_eq!(detour_origin.kind, OriginKind::DetourBinding);
        assert_eq!(detour_origin.id, "bind-exit");

        // 2. Direct self-cycle: entry/Relay-1 detours to entry/Relay-1
        let mut direct_cycle_modules = BTreeMap::new();
        let dc_ref = insert_module(
            &mut direct_cycle_modules,
            Module {
                id: id("g-dc"),
                name: "DirectCycle".into(),
                notes: None,
                payload: ModulePayload::Groups(GroupsModule {
                    extra_outbounds: vec![],
                    extra_endpoints: vec![],
                    groups: vec![],
                    detour_bindings: vec![DetourBinding {
                        id: "self-loop".into(),
                        target_sources: vec![],
                        target_tags: vec!["entry/Relay-1".into()],
                        include_regex: None,
                        detour: "entry/Relay-1".into(),
                    }],
                }),
            },
        );
        let p_dc = Profile {
            id: id("p-dc"),
            name: "DC".into(),
            notes: None,
            mode: ProfileMode::Composed {
                sources: vec![id("entry")],
                modules: vec![dc_ref],
                inline_patch: None,
            },
        };
        let err = compile_profile(&CompileInput {
            profile: &p_dc,
            modules: &direct_cycle_modules,
            snapshots: &snapshots,
            options: CompileOptions::default(),
        })
        .unwrap_err();
        assert!(matches!(err, CompileError::DetourCycle(_)));

        // 3. Transitive cycle through group: entry/Relay-1 -> exit-group -> exit/Landing-1 -> entry-group -> entry/Relay-1
        let mut trans_modules = BTreeMap::new();
        let tc_ref = insert_module(
            &mut trans_modules,
            Module {
                id: id("g-tc"),
                name: "TransCycle".into(),
                notes: None,
                payload: ModulePayload::Groups(GroupsModule {
                    extra_outbounds: vec![],
                    extra_endpoints: vec![],
                    groups: vec![
                        GroupSpec {
                            tag: "entry-group".into(),
                            kind: GroupKind::Selector,
                            explicit_members: vec!["entry/Relay-1".into()],
                            filters: vec![],
                            default: None,
                            interrupt_exist_connections: None,
                            url: None,
                            interval: None,
                            tolerance: None,
                            idle_timeout: None,
                            empty_fallback: None,
                        },
                        GroupSpec {
                            tag: "exit-group".into(),
                            kind: GroupKind::Selector,
                            explicit_members: vec!["exit/Landing-1".into()],
                            filters: vec![],
                            default: None,
                            interrupt_exist_connections: None,
                            url: None,
                            interval: None,
                            tolerance: None,
                            idle_timeout: None,
                            empty_fallback: None,
                        },
                    ],
                    detour_bindings: vec![
                        DetourBinding {
                            id: "b1".into(),
                            target_sources: vec![id("exit")],
                            target_tags: vec![],
                            include_regex: None,
                            detour: "entry-group".into(),
                        },
                        DetourBinding {
                            id: "b2".into(),
                            target_sources: vec![id("entry")],
                            target_tags: vec![],
                            include_regex: None,
                            detour: "exit-group".into(),
                        },
                    ],
                }),
            },
        );
        let p_tc = Profile {
            id: id("p-tc"),
            name: "TC".into(),
            notes: None,
            mode: ProfileMode::Composed {
                sources: vec![id("entry"), id("exit")],
                modules: vec![tc_ref],
                inline_patch: None,
            },
        };
        let err = compile_profile(&CompileInput {
            profile: &p_tc,
            modules: &trans_modules,
            snapshots: &snapshots,
            options: CompileOptions::default(),
        })
        .unwrap_err();
        assert!(matches!(err, CompileError::DetourCycle(_)));
    }

    #[test]
    fn rfc7396_merge_patch_and_rfc6901_array_ops() {
        let mut modules = BTreeMap::new();
        let routing_ref = insert_module(
            &mut modules,
            Module {
                id: id("r1"),
                name: "Routing".into(),
                notes: None,
                payload: ModulePayload::Routing(RoutingModule {
                    rules: vec![json!({ "domain": ["mid.example"], "outbound": "direct" })],
                    rule_set: vec![],
                    final_outbound: Some("direct".into()),
                    options: {
                        let mut m = Map::new();
                        m.insert("auto_detect_interface".into(), json!(true));
                        m
                    },
                }),
            },
        );
        let patch_ref = insert_module(
            &mut modules,
            Module {
                id: id("pt1"),
                name: "Patch".into(),
                notes: None,
                payload: ModulePayload::Patch(PatchModule {
                    merge: Some(json!({
                        "log": { "level": "debug", "disabled": false },
                        "route": { "auto_detect_interface": null }
                    })),
                    array_ops: vec![
                        ArrayPatchOp {
                            pointer: "/route/rules".into(),
                            mode: ArrayPatchMode::Prepend,
                            items: vec![json!({ "action": "sniff" })],
                        },
                        ArrayPatchOp {
                            pointer: "/route/rules".into(),
                            mode: ArrayPatchMode::Append,
                            items: vec![json!({ "domain": ["last.example"], "outbound": "direct" })],
                        },
                    ],
                }),
            },
        );

        let profile = Profile {
            id: id("p-patch"),
            name: "Patch Test".into(),
            notes: None,
            mode: ProfileMode::Composed {
                sources: vec![],
                modules: vec![routing_ref, patch_ref],
                inline_patch: Some(PatchModule {
                    merge: Some(json!({
                        "experimental": { "a/b": { "c~d": [1, 2] } }
                    })),
                    array_ops: vec![ArrayPatchOp {
                        pointer: "/experimental/a~1b/c~0d".into(),
                        mode: ArrayPatchMode::Replace,
                        items: vec![json!(99)],
                    }],
                }),
            },
        };

        let compiled = compile_profile(&CompileInput {
            profile: &profile,
            modules: &modules,
            snapshots: &BTreeMap::new(),
            options: CompileOptions {
                inject_managed_api: false,
                ..Default::default()
            },
        })
        .unwrap();

        assert_eq!(compiled.json["log"]["level"], "debug");
        assert!(compiled.json["route"].get("auto_detect_interface").is_none());
        let rules = compiled.json["route"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0]["action"], "sniff");
        assert_eq!(rules[1]["domain"], json!(["mid.example"]));
        assert_eq!(rules[2]["domain"], json!(["last.example"]));
        assert_eq!(compiled.json["experimental"]["a/b"]["c~d"], json!([99]));

        // SourceMap shifted index 0 -> 1 after Prepend!
        assert_eq!(
            compiled.source_map.lookup("/route/rules/0").unwrap().id,
            "pt1"
        );
        assert_eq!(
            compiled.source_map.lookup("/route/rules/1").unwrap().id,
            "r1"
        );
        assert_eq!(
            compiled.source_map.lookup("/route/rules/2").unwrap().id,
            "pt1"
        );

        // Invalid pointer targeting non-array must error
        let bad_profile = Profile {
            id: id("p-bad-ptr"),
            name: "Bad".into(),
            notes: None,
            mode: ProfileMode::Composed {
                sources: vec![],
                modules: vec![],
                inline_patch: Some(PatchModule {
                    merge: Some(json!({ "log": { "level": "info" } })),
                    array_ops: vec![ArrayPatchOp {
                        pointer: "/log/level".into(),
                        mode: ArrayPatchMode::Append,
                        items: vec![json!("x")],
                    }],
                }),
            },
        };
        let err = compile_profile(&CompileInput {
            profile: &bad_profile,
            modules: &BTreeMap::new(),
            snapshots: &BTreeMap::new(),
            options: CompileOptions::default(),
        })
        .unwrap_err();
        assert!(matches!(err, CompileError::InvalidPatchPointer { .. }));
    }

    #[test]
    fn passthrough_with_ingress_and_patch_overlays_and_real_sing_box() {
        let mut modules = BTreeMap::new();
        let ingress_ref = insert_module(
            &mut modules,
            Module {
                id: id("in-tun"),
                name: "Mixed + TUN".into(),
                notes: None,
                payload: ModulePayload::Ingress(IngressModule {
                    inbounds: vec![
                        json!({
                            "type": "mixed",
                            "tag": "mixed-in",
                            "listen": "127.0.0.1",
                            "listen_port": 7890
                        }),
                        json!({
                            "type": "tun",
                            "tag": "tun-in",
                            "address": ["172.19.0.1/30"],
                            "auto_route": true
                        }),
                    ],
                    system_proxy: Some(SystemProxyIntent {
                        enabled: true,
                        host: "127.0.0.1".into(),
                        port: 7890,
                        bypass_domains: vec!["localhost".into()],
                    }),
                }),
            },
        );
        let patch_ref = insert_module(
            &mut modules,
            Module {
                id: id("pt-log"),
                name: "Log Patch".into(),
                notes: None,
                payload: ModulePayload::Patch(PatchModule {
                    merge: Some(json!({ "log": { "level": "warn" } })),
                    array_ops: vec![ArrayPatchOp {
                        pointer: "/route/rules".into(),
                        mode: ArrayPatchMode::Prepend,
                        items: vec![json!({ "action": "sniff" })],
                    }],
                }),
            },
        );

        let profile = Profile {
            id: id("p-pass"),
            name: "Passthrough".into(),
            notes: None,
            mode: ProfileMode::Passthrough {
                config: json!({
                    "log": { "level": "info" },
                    "inbounds": [
                        { "type": "socks", "tag": "old-in", "listen": "127.0.0.1", "listen_port": 1080 }
                    ],
                    "outbounds": [
                        { "type": "direct", "tag": "direct" }
                    ],
                    "route": {
                        "rules": [
                            { "protocol": "dns", "action": "hijack-dns" }
                        ],
                        "final": "direct"
                    }
                }),
                overlay_modules: vec![ingress_ref, patch_ref],
            },
        };

        let compiled = compile_profile(&CompileInput {
            profile: &profile,
            modules: &modules,
            snapshots: &BTreeMap::new(),
            options: CompileOptions {
                inject_managed_api: true,
                managed_api_tag: "sbx-managed-api".into(),
                managed_api_listen: "127.0.0.1".into(),
                managed_api_port: 0,
                managed_api_secret: "secret-123".into(),
                ..Default::default()
            },
        })
        .unwrap();

        assert!(compiled.has_tun);
        assert_eq!(compiled.system_proxy_intent.as_ref().unwrap().port, 7890);
        assert_eq!(compiled.json["inbounds"].as_array().unwrap().len(), 2);
        assert_eq!(compiled.json["inbounds"][0]["tag"], "mixed-in");
        assert_eq!(compiled.json["log"]["level"], "warn");
        assert_eq!(compiled.json["route"]["rules"][0]["action"], "sniff");
        assert_eq!(compiled.json["services"][0]["type"], "api");
        assert_eq!(compiled.json["services"][0]["secret"], "secret-123");
        assert_eq!(
            compiled.source_map.lookup("/services/0").unwrap().kind,
            OriginKind::ManagedApi
        );
        assert_eq!(
            compiled.source_map.lookup("/inbounds/0").unwrap().id,
            "in-tun"
        );
        assert_eq!(
            compiled.source_map.lookup("/outbounds/0").unwrap().kind,
            OriginKind::Profile
        );

        validate_with_real_sing_box(&compiled);
    }

    #[test]
    fn full_composed_profile_determinism_error_attribution_and_real_sing_box() {
        let mut snapshots = BTreeMap::new();
        snapshots.insert(
            id("prov_a"),
            SourceSnapshot {
                source_id: id("prov_a"),
                fetched_at_unix_ms: 1700000000000,
                outbounds: vec![socks_node("HK-01", 1081), socks_node("JP-01", 1082)],
                endpoints: vec![],
                etag: None,
                content_hash: String::new(),
                subscription_info: None,
            },
        );
        snapshots.insert(
            id("prov_b"),
            SourceSnapshot {
                source_id: id("prov_b"),
                fetched_at_unix_ms: 1700000000000,
                outbounds: vec![socks_node("HK-01", 2081)],
                endpoints: vec![],
                etag: None,
                content_hash: String::new(),
                subscription_info: None,
            },
        );

        let mut modules = BTreeMap::new();
        let infra_ref = insert_module(
            &mut modules,
            Module {
                id: id("infra-base"),
                name: "Infra".into(),
                notes: None,
                payload: ModulePayload::Infra(InfraModule {
                    log: Some(json!({ "level": "info", "timestamp": true })),
                    cache_file: Some(json!({ "enabled": true })),
                    ..Default::default()
                }),
            },
        );
        let dns_ref = insert_module(
            &mut modules,
            Module {
                id: id("dns-base"),
                name: "DNS".into(),
                notes: None,
                payload: ModulePayload::Dns(DnsModule {
                    servers: vec![
                        json!({ "type": "local", "tag": "dns-local" }),
                        json!({ "type": "udp", "tag": "dns-remote", "server": "1.1.1.1" }),
                    ],
                    rules: vec![],
                    final_server: Some("dns-remote".into()),
                    options: Map::new(),
                }),
            },
        );
        let ingress_ref = insert_module(
            &mut modules,
            Module {
                id: id("ingress-mixed"),
                name: "Mixed".into(),
                notes: None,
                payload: ModulePayload::Ingress(IngressModule {
                    inbounds: vec![json!({
                        "type": "mixed",
                        "tag": "mixed-in",
                        "listen": "127.0.0.1",
                        "listen_port": 7890
                    })],
                    system_proxy: Some(SystemProxyIntent {
                        enabled: true,
                        host: "127.0.0.1".into(),
                        port: 7890,
                        bypass_domains: vec![],
                    }),
                }),
            },
        );
        let groups_ref = insert_module(
            &mut modules,
            Module {
                id: id("groups-main"),
                name: "Main Groups".into(),
                notes: None,
                payload: ModulePayload::Groups(GroupsModule {
                    extra_outbounds: vec![json!({ "type": "direct", "tag": "direct" })],
                    extra_endpoints: vec![],
                    groups: vec![
                        GroupSpec {
                            tag: "auto-hk".into(),
                            kind: GroupKind::UrlTest,
                            explicit_members: vec![],
                            filters: vec![NodeFilter {
                                include_regex: Some("HK".into()),
                                ..Default::default()
                            }],
                            default: None,
                            interrupt_exist_connections: Some(true),
                            url: Some("https://www.gstatic.com/generate_204".into()),
                            interval: Some("3m".into()),
                            tolerance: Some(50),
                            idle_timeout: None,
                            empty_fallback: None,
                        },
                        GroupSpec {
                            tag: "proxy".into(),
                            kind: GroupKind::Selector,
                            explicit_members: vec!["auto-hk".into(), "direct".into()],
                            filters: vec![NodeFilter::default()],
                            default: Some("auto-hk".into()),
                            interrupt_exist_connections: Some(true),
                            url: None,
                            interval: None,
                            tolerance: None,
                            idle_timeout: None,
                            empty_fallback: None,
                        },
                    ],
                    detour_bindings: vec![],
                }),
            },
        );
        let routing_ref = insert_module(
            &mut modules,
            Module {
                id: id("routing-main"),
                name: "Routing".into(),
                notes: None,
                payload: ModulePayload::Routing(RoutingModule {
                    rules: vec![
                        json!({ "action": "sniff" }),
                        json!({ "protocol": "dns", "action": "hijack-dns" }),
                    ],
                    rule_set: vec![],
                    final_outbound: Some("proxy".into()),
                    options: {
                        let mut m = Map::new();
                        m.insert("default_domain_resolver".into(), json!("dns-local"));
                        m
                    },
                }),
            },
        );

        let profile = Profile {
            id: id("main-profile"),
            name: "Main".into(),
            notes: None,
            mode: ProfileMode::Composed {
                sources: vec![id("prov_a"), id("prov_b")],
                modules: vec![infra_ref, dns_ref, ingress_ref, groups_ref, routing_ref],
                inline_patch: None,
            },
        };

        let input = CompileInput {
            profile: &profile,
            modules: &modules,
            snapshots: &snapshots,
            options: CompileOptions::default(),
        };

        let c1 = compile_profile(&input).unwrap();
        let c2 = compile_profile(&input).unwrap();

        // Byte-for-byte determinism
        assert_eq!(c1.canonical_json, c2.canonical_json);
        assert_eq!(c1.sha256, c2.sha256);
        assert_eq!(c1.sha256.len(), 64);
        assert!(!c1.has_tun);

        // Error attribution tests
        let attr1 = attribute_error(
            &c1.source_map,
            "FATAL[0000] decode config at /tmp/foo.json: outbounds[2]: invalid field",
        )
        .unwrap();
        assert_eq!(attr1.kind, OriginKind::Source);
        assert_eq!(attr1.id, "prov_b");

        let attr2 = attribute_error(&c1.source_map, "validation failed at /route/rules/1").unwrap();
        assert_eq!(attr2.kind, OriginKind::Module);
        assert_eq!(attr2.id, "routing-main");

        let attr3 = attribute_error(&c1.source_map, "dns.servers[0]: bad server").unwrap();
        assert_eq!(attr3.kind, OriginKind::Module);
        assert_eq!(attr3.id, "dns-base");

        validate_with_real_sing_box(&c1);
    }

    #[test]
    fn missing_module_missing_snapshot_and_managed_api_replace() {
        let missing_mod_profile = Profile {
            id: id("p-miss-mod"),
            name: "MissingMod".into(),
            notes: None,
            mode: ProfileMode::Composed {
                sources: vec![],
                modules: vec![ModuleRef {
                    kind: crate::model::ModuleKind::Routing,
                    id: id("does-not-exist"),
                }],
                inline_patch: None,
            },
        };
        let err = compile_profile(&CompileInput {
            profile: &missing_mod_profile,
            modules: &BTreeMap::new(),
            snapshots: &BTreeMap::new(),
            options: CompileOptions::default(),
        })
        .unwrap_err();
        assert!(matches!(err, CompileError::MissingModule { .. }));

        let missing_snap_profile = Profile {
            id: id("p-miss-snap"),
            name: "MissingSnap".into(),
            notes: None,
            mode: ProfileMode::Composed {
                sources: vec![id("no-such-src")],
                modules: vec![],
                inline_patch: None,
            },
        };
        let err = compile_profile(&CompileInput {
            profile: &missing_snap_profile,
            modules: &BTreeMap::new(),
            snapshots: &BTreeMap::new(),
            options: CompileOptions::default(),
        })
        .unwrap_err();
        assert!(matches!(err, CompileError::MissingSnapshot(_)));

        // Managed API replaces existing entry with same tag in-place
        let replace_profile = Profile {
            id: id("p-replace-api"),
            name: "ReplaceApi".into(),
            notes: None,
            mode: ProfileMode::Passthrough {
                config: json!({
                    "outbounds": [{ "type": "direct", "tag": "direct" }],
                    "services": [
                        { "type": "api", "tag": "sbx-managed-api", "listen": "0.0.0.0", "listen_port": 9999, "secret": "old" }
                    ]
                }),
                overlay_modules: vec![],
            },
        };
        let compiled = compile_profile(&CompileInput {
            profile: &replace_profile,
            modules: &BTreeMap::new(),
            snapshots: &BTreeMap::new(),
            options: CompileOptions {
                inject_managed_api: true,
                managed_api_tag: "sbx-managed-api".into(),
                managed_api_listen: "127.0.0.1".into(),
                managed_api_port: 19090,
                managed_api_secret: "new-secret".into(),
                ..Default::default()
            },
        })
        .unwrap();
        let svcs = compiled.json["services"].as_array().unwrap();
        assert_eq!(svcs.len(), 1);
        assert_eq!(svcs[0]["listen"], "127.0.0.1");
        assert_eq!(svcs[0]["listen_port"], 19090);
        assert_eq!(svcs[0]["secret"], "new-secret");
        assert_eq!(
            compiled.source_map.lookup("/services/0").unwrap().kind,
            OriginKind::ManagedApi
        );
    }

    #[test]
    fn outbound_types_filter_empty_fallback_and_endpoint_detour_cycle() {
        let mut snapshots = BTreeMap::new();
        snapshots.insert(
            id("s1"),
            SourceSnapshot {
                source_id: id("s1"),
                fetched_at_unix_ms: 1,
                outbounds: vec![
                    socks_node("Socks-1", 1081),
                    json!({ "type": "http", "tag": "Http-1", "server": "127.0.0.1", "server_port": 8080 }),
                ],
                endpoints: vec![json!({
                    "type": "wireguard",
                    "tag": "WG-1",
                    "address": ["10.0.0.2/32"],
                    "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
                })],
                etag: None,
                content_hash: String::new(),
                subscription_info: None,
            },
        );

        let mut modules = BTreeMap::new();
        let g_ref = insert_module(
            &mut modules,
            Module {
                id: id("g-types"),
                name: "Types".into(),
                notes: None,
                payload: ModulePayload::Groups(GroupsModule {
                    extra_outbounds: vec![],
                    extra_endpoints: vec![],
                    groups: vec![
                        GroupSpec {
                            tag: "http-only".into(),
                            kind: GroupKind::Selector,
                            explicit_members: vec![],
                            filters: vec![NodeFilter {
                                outbound_types: vec!["http".into()],
                                ..Default::default()
                            }],
                            default: None,
                            interrupt_exist_connections: None,
                            url: None,
                            interval: None,
                            tolerance: None,
                            idle_timeout: None,
                            empty_fallback: None,
                        },
                        GroupSpec {
                            tag: "empty-custom-fb".into(),
                            kind: GroupKind::Selector,
                            explicit_members: vec![],
                            filters: vec![NodeFilter {
                                outbound_types: vec!["shadowsocks".into()],
                                ..Default::default()
                            }],
                            default: None,
                            interrupt_exist_connections: None,
                            url: None,
                            interval: None,
                            tolerance: None,
                            idle_timeout: None,
                            empty_fallback: Some("s1/Socks-1".into()),
                        },
                    ],
                    detour_bindings: vec![],
                }),
            },
        );

        let profile = Profile {
            id: id("p-types"),
            name: "Types".into(),
            notes: None,
            mode: ProfileMode::Composed {
                sources: vec![id("s1")],
                modules: vec![g_ref],
                inline_patch: None,
            },
        };
        let compiled = compile_profile(&CompileInput {
            profile: &profile,
            modules: &modules,
            snapshots: &snapshots,
            options: CompileOptions::default(),
        })
        .unwrap();

        let outbounds = compiled.json["outbounds"].as_array().unwrap();
        let http_only = outbounds.iter().find(|o| o["tag"] == "http-only").unwrap();
        assert_eq!(http_only["outbounds"], json!(["s1/Http-1"]));
        let custom_fb = outbounds
            .iter()
            .find(|o| o["tag"] == "empty-custom-fb")
            .unwrap();
        assert_eq!(custom_fb["outbounds"], json!(["s1/Socks-1"]));

        // Endpoint <-> Outbound detour cycle
        let mut cyc_modules = BTreeMap::new();
        let cyc_ref = insert_module(
            &mut cyc_modules,
            Module {
                id: id("g-ep-cyc"),
                name: "EpCyc".into(),
                notes: None,
                payload: ModulePayload::Groups(GroupsModule {
                    extra_outbounds: vec![],
                    extra_endpoints: vec![],
                    groups: vec![],
                    detour_bindings: vec![
                        DetourBinding {
                            id: "b-ep".into(),
                            target_sources: vec![],
                            target_tags: vec!["s1/WG-1".into()],
                            include_regex: None,
                            detour: "s1/Socks-1".into(),
                        },
                        DetourBinding {
                            id: "b-ob".into(),
                            target_sources: vec![],
                            target_tags: vec!["s1/Socks-1".into()],
                            include_regex: None,
                            detour: "s1/WG-1".into(),
                        },
                    ],
                }),
            },
        );
        let cyc_profile = Profile {
            id: id("p-ep-cyc"),
            name: "EpCyc".into(),
            notes: None,
            mode: ProfileMode::Composed {
                sources: vec![id("s1")],
                modules: vec![cyc_ref],
                inline_patch: None,
            },
        };
        let err = compile_profile(&CompileInput {
            profile: &cyc_profile,
            modules: &cyc_modules,
            snapshots: &snapshots,
            options: CompileOptions::default(),
        })
        .unwrap_err();
        assert!(matches!(err, CompileError::DetourCycle(_)));
    }

    #[test]
    fn tier3_deprecated_config_is_rejected_during_compile() {
        let profile = Profile {
            id: id("p-old"),
            name: "Legacy".into(),
            notes: None,
            mode: ProfileMode::Passthrough {
                config: json!({
                    "outbounds": [
                        { "type": "block", "tag": "block" }
                    ]
                }),
                overlay_modules: vec![],
            },
        };
        let err = compile_profile(&CompileInput {
            profile: &profile,
            modules: &BTreeMap::new(),
            snapshots: &BTreeMap::new(),
            options: CompileOptions::default(),
        })
        .unwrap_err();
        assert!(matches!(err, CompileError::DeprecatedConfig(_)));
    }

    #[test]
    fn non_object_root_merge_patch_is_rejected() {
        for bad_merge in [json!(null), json!([]), json!("str"), json!(true), json!(42)] {
            let profile = Profile {
                id: id("p-bad-merge"),
                name: "Bad Merge".into(),
                notes: None,
                mode: ProfileMode::Composed {
                    sources: vec![],
                    modules: vec![],
                    inline_patch: Some(PatchModule {
                        merge: Some(bad_merge),
                        array_ops: vec![],
                    }),
                },
            };
            let err = compile_profile(&CompileInput {
                profile: &profile,
                modules: &BTreeMap::new(),
                snapshots: &BTreeMap::new(),
                options: CompileOptions::default(),
            })
            .unwrap_err();
            match err {
                CompileError::InvalidPatchPointer { pointer, reason } => {
                    assert_eq!(pointer, "/");
                    assert_eq!(reason, "merge patch root must be a JSON object");
                }
                other => panic!("expected InvalidPatchPointer, got {other:?}"),
            }
        }
    }

    #[test]
    fn merge_patch_clears_stale_source_map_entries_and_shift_avoids_overflow() {
        let mut modules = BTreeMap::new();
        let routing_ref = insert_module(
            &mut modules,
            Module {
                id: id("r1"),
                name: "Routing".into(),
                notes: None,
                payload: ModulePayload::Routing(RoutingModule {
                    rules: vec![
                        json!({ "domain": ["a.example"], "outbound": "direct" }),
                        json!({ "domain": ["b.example"], "outbound": "direct" }),
                    ],
                    rule_set: vec![],
                    final_outbound: Some("direct".into()),
                    options: Map::new(),
                }),
            },
        );
        // Replace `/route/rules` array with a new array, then replace `/experimental/x` array with an object.
        let patch1_ref = insert_module(
            &mut modules,
            Module {
                id: id("pt-arr"),
                name: "Patch Array".into(),
                notes: None,
                payload: ModulePayload::Patch(PatchModule {
                    merge: Some(json!({
                        "route": {
                            "rules": [{ "action": "sniff" }]
                        },
                        "experimental": {
                            "x": [1, 2]
                        }
                    })),
                    array_ops: vec![],
                }),
            },
        );
        let patch2_ref = insert_module(
            &mut modules,
            Module {
                id: id("pt-obj"),
                name: "Patch Object".into(),
                notes: None,
                payload: ModulePayload::Patch(PatchModule {
                    merge: Some(json!({
                        "experimental": {
                            "x": { "nested": true }
                        }
                    })),
                    array_ops: vec![],
                }),
            },
        );

        let profile = Profile {
            id: id("p-sm"),
            name: "SourceMap Hygiene".into(),
            notes: None,
            mode: ProfileMode::Composed {
                sources: vec![],
                modules: vec![routing_ref, patch1_ref, patch2_ref],
                inline_patch: None,
            },
        };

        let compiled = compile_profile(&CompileInput {
            profile: &profile,
            modules: &modules,
            snapshots: &BTreeMap::new(),
            options: CompileOptions {
                inject_managed_api: false,
                ..Default::default()
            },
        })
        .unwrap();

        // Old /route/rules/0 and /route/rules/1 from `r1` must be purged so lookup attributes to `pt-arr`.
        assert_eq!(
            compiled.source_map.lookup("/route/rules/0").unwrap().id,
            "pt-arr"
        );
        assert!(compiled.source_map.entries.get("/route/rules/1").is_none());

        // Replacing array `/experimental/x` with object must purge `/experimental/x/*` and record `pt-obj`.
        assert_eq!(
            compiled.source_map.lookup("/experimental/x").unwrap().id,
            "pt-obj"
        );
        assert_eq!(
            compiled
                .source_map
                .lookup("/experimental/x/nested")
                .unwrap()
                .id,
            "pt-obj"
        );

        // Stale huge index key in SourceMap must not overflow on shift.
        let mut sm = SourceMap::default();
        let origin = SourceOrigin {
            kind: OriginKind::Module,
            id: "m".into(),
            detail: None,
        };
        sm.record(format!("/route/rules/{}", usize::MAX), origin.clone());
        sm.record("/route/rules/0", origin);
        shift_source_map_array_indices(&mut sm, "/route/rules", 2);
        assert!(sm.entries.contains_key("/route/rules/2"));
        assert!(!sm.entries.contains_key(&format!("/route/rules/{}", usize::MAX)));
    }

    #[test]
    fn detour_binding_group_targeting_and_safety() {
        let mut snapshots = BTreeMap::new();
        snapshots.insert(
            id("entry"),
            SourceSnapshot {
                source_id: id("entry"),
                fetched_at_unix_ms: 1,
                outbounds: vec![socks_node("Relay-1", 1081)],
                endpoints: vec![],
                etag: None,
                content_hash: String::new(),
                subscription_info: None,
            },
        );
        snapshots.insert(
            id("exit"),
            SourceSnapshot {
                source_id: id("exit"),
                fetched_at_unix_ms: 1,
                outbounds: vec![
                    socks_node("HK-01", 2081),
                    socks_node("US-01", 2082),
                    json!({ "type": "direct", "tag": "src-direct" }),
                    json!({ "type": "selector", "tag": "src-sel", "outbounds": ["direct"] }),
                    json!({ "type": "urltest", "tag": "src-auto", "outbounds": ["direct"] }),
                ],
                endpoints: vec![],
                etag: None,
                content_hash: String::new(),
                subscription_info: None,
            },
        );

        // 1. Group-targeted DetourBinding transitively expands nested groups to non-group members,
        //    excluding `direct`, `selector`, and `urltest`.
        let mut modules = BTreeMap::new();
        let g_ref = insert_module(
            &mut modules,
            Module {
                id: id("g-grp-detour"),
                name: "Group Detour".into(),
                notes: None,
                payload: ModulePayload::Groups(GroupsModule {
                    extra_outbounds: vec![
                        json!({ "type": "direct", "tag": "direct" }),
                        socks_node("manual-exit", 3081),
                        json!({ "type": "selector", "tag": "extra-sel", "outbounds": ["direct"] }),
                    ],
                    extra_endpoints: vec![],
                    groups: vec![
                        GroupSpec {
                            tag: "inner-hk".into(),
                            kind: GroupKind::UrlTest,
                            explicit_members: vec!["direct".into()],
                            filters: vec![NodeFilter {
                                sources: vec![id("exit")],
                                include_regex: Some("HK".into()),
                                ..Default::default()
                            }],
                            default: None,
                            interrupt_exist_connections: None,
                            url: None,
                            interval: None,
                            tolerance: None,
                            idle_timeout: None,
                            empty_fallback: None,
                        },
                        GroupSpec {
                            tag: "outer-exit".into(),
                            kind: GroupKind::Selector,
                            explicit_members: vec!["inner-hk".into(), "manual-exit".into()],
                            filters: vec![],
                            default: None,
                            interrupt_exist_connections: None,
                            url: None,
                            interval: None,
                            tolerance: None,
                            idle_timeout: None,
                            empty_fallback: None,
                        },
                    ],
                    detour_bindings: vec![DetourBinding {
                        id: "bind-outer".into(),
                        target_sources: vec![],
                        target_tags: vec!["outer-exit".into()],
                        include_regex: None,
                        detour: "entry/Relay-1".into(),
                    }],
                }),
            },
        );

        let profile = Profile {
            id: id("p-grp-detour"),
            name: "Group Detour".into(),
            notes: None,
            mode: ProfileMode::Composed {
                sources: vec![id("entry"), id("exit")],
                modules: vec![g_ref],
                inline_patch: None,
            },
        };

        let compiled = compile_profile(&CompileInput {
            profile: &profile,
            modules: &modules,
            snapshots: &snapshots,
            options: CompileOptions::default(),
        })
        .unwrap();

        let outbounds = compiled.json["outbounds"].as_array().unwrap();
        let find = |tag: &str| outbounds.iter().find(|o| o["tag"] == tag).unwrap();

        assert_eq!(find("exit/HK-01")["detour"], "entry/Relay-1");
        assert_eq!(find("manual-exit")["detour"], "entry/Relay-1");
        assert!(find("exit/US-01").get("detour").is_none());
        assert!(find("direct").get("detour").is_none());
        assert!(find("inner-hk").get("detour").is_none());
        assert!(find("outer-exit").get("detour").is_none());

        // 2. Regex-only DetourBinding must exclude selector, urltest, and direct across both
        //    Source outbounds and extra_outbounds.
        let mut re_modules = BTreeMap::new();
        let re_ref = insert_module(
            &mut re_modules,
            Module {
                id: id("g-re-detour"),
                name: "Regex Detour".into(),
                notes: None,
                payload: ModulePayload::Groups(GroupsModule {
                    extra_outbounds: vec![
                        json!({ "type": "direct", "tag": "direct" }),
                        socks_node("extra-socks", 3082),
                        json!({ "type": "selector", "tag": "extra-sel", "outbounds": ["direct"] }),
                        json!({ "type": "urltest", "tag": "extra-auto", "outbounds": ["direct"] }),
                    ],
                    extra_endpoints: vec![],
                    groups: vec![],
                    detour_bindings: vec![DetourBinding {
                        id: "bind-regex".into(),
                        target_sources: vec![],
                        target_tags: vec![],
                        include_regex: Some("^(exit/|direct|extra-)".into()),
                        detour: "entry/Relay-1".into(),
                    }],
                }),
            },
        );
        let re_profile = Profile {
            id: id("p-re-detour"),
            name: "Regex Detour".into(),
            notes: None,
            mode: ProfileMode::Composed {
                sources: vec![id("entry"), id("exit")],
                modules: vec![re_ref],
                inline_patch: None,
            },
        };
        let re_compiled = compile_profile(&CompileInput {
            profile: &re_profile,
            modules: &re_modules,
            snapshots: &snapshots,
            options: CompileOptions::default(),
        })
        .unwrap();
        let re_outbounds = re_compiled.json["outbounds"].as_array().unwrap();
        let find_re = |tag: &str| re_outbounds.iter().find(|o| o["tag"] == tag).unwrap();

        assert_eq!(find_re("exit/HK-01")["detour"], "entry/Relay-1");
        assert_eq!(find_re("exit/US-01")["detour"], "entry/Relay-1");
        assert_eq!(find_re("extra-socks")["detour"], "entry/Relay-1");
        assert!(find_re("exit/src-direct").get("detour").is_none());
        assert!(find_re("exit/src-sel").get("detour").is_none());
        assert!(find_re("exit/src-auto").get("detour").is_none());
        assert!(find_re("direct").get("detour").is_none());
        assert!(find_re("extra-sel").get("detour").is_none());
        assert!(find_re("extra-auto").get("detour").is_none());

        // 3. Explicit `target_tags: ["direct"]` is allowed to inject detour onto `direct`.
        let mut dir_modules = BTreeMap::new();
        let dir_ref = insert_module(
            &mut dir_modules,
            Module {
                id: id("g-dir-detour"),
                name: "Direct Detour".into(),
                notes: None,
                payload: ModulePayload::Groups(GroupsModule {
                    extra_outbounds: vec![json!({ "type": "direct", "tag": "direct" })],
                    extra_endpoints: vec![],
                    groups: vec![],
                    detour_bindings: vec![DetourBinding {
                        id: "bind-direct".into(),
                        target_sources: vec![],
                        target_tags: vec!["direct".into()],
                        include_regex: None,
                        detour: "entry/Relay-1".into(),
                    }],
                }),
            },
        );
        let dir_profile = Profile {
            id: id("p-dir-detour"),
            name: "Direct Detour".into(),
            notes: None,
            mode: ProfileMode::Composed {
                sources: vec![id("entry")],
                modules: vec![dir_ref],
                inline_patch: None,
            },
        };
        let dir_compiled = compile_profile(&CompileInput {
            profile: &dir_profile,
            modules: &dir_modules,
            snapshots: &snapshots,
            options: CompileOptions::default(),
        })
        .unwrap();
        let dir_ob = dir_compiled.json["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "direct")
            .unwrap();
        assert_eq!(dir_ob["detour"], "entry/Relay-1");
    }

    #[test]
    fn passthrough_multiple_ingress_overlays_append_and_preserve_system_proxy() {
        let mut modules = BTreeMap::new();
        let in1 = insert_module(
            &mut modules,
            Module {
                id: id("in-mixed"),
                name: "Mixed".into(),
                notes: None,
                payload: ModulePayload::Ingress(IngressModule {
                    inbounds: vec![json!({
                        "type": "mixed",
                        "tag": "mixed-in",
                        "listen": "127.0.0.1",
                        "listen_port": 7890
                    })],
                    system_proxy: Some(SystemProxyIntent {
                        enabled: true,
                        host: "127.0.0.1".into(),
                        port: 7890,
                        bypass_domains: vec!["localhost".into()],
                    }),
                }),
            },
        );
        let in2 = insert_module(
            &mut modules,
            Module {
                id: id("in-tun"),
                name: "TUN".into(),
                notes: None,
                payload: ModulePayload::Ingress(IngressModule {
                    inbounds: vec![json!({
                        "type": "tun",
                        "tag": "tun-in",
                        "address": ["172.19.0.1/30"],
                        "auto_route": true
                    })],
                    system_proxy: None,
                }),
            },
        );
        let in3 = insert_module(
            &mut modules,
            Module {
                id: id("in-http"),
                name: "HTTP".into(),
                notes: None,
                payload: ModulePayload::Ingress(IngressModule {
                    inbounds: vec![json!({
                        "type": "http",
                        "tag": "http-in",
                        "listen": "127.0.0.1",
                        "listen_port": 8080
                    })],
                    system_proxy: Some(SystemProxyIntent {
                        enabled: true,
                        host: "127.0.0.1".into(),
                        port: 8080,
                        bypass_domains: vec![],
                    }),
                }),
            },
        );

        let base_config = json!({
            "inbounds": [
                { "type": "socks", "tag": "base-in", "listen": "127.0.0.1", "listen_port": 1080 }
            ],
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        });

        // Two Ingress overlays: first clears base & sets system_proxy, second appends & keeps system_proxy.
        let p_two = Profile {
            id: id("p-two-in"),
            name: "Two Ingress".into(),
            notes: None,
            mode: ProfileMode::Passthrough {
                config: base_config.clone(),
                overlay_modules: vec![in1.clone(), in2.clone()],
            },
        };
        let c_two = compile_profile(&CompileInput {
            profile: &p_two,
            modules: &modules,
            snapshots: &BTreeMap::new(),
            options: CompileOptions::default(),
        })
        .unwrap();

        let inbounds = c_two.json["inbounds"].as_array().unwrap();
        assert_eq!(inbounds.len(), 2);
        assert_eq!(inbounds[0]["tag"], "mixed-in");
        assert_eq!(inbounds[1]["tag"], "tun-in");
        assert!(c_two.has_tun);
        assert_eq!(c_two.system_proxy_intent.as_ref().unwrap().port, 7890);
        assert_eq!(
            c_two.source_map.lookup("/inbounds/0").unwrap().id,
            "in-mixed"
        );
        assert_eq!(c_two.source_map.lookup("/inbounds/1").unwrap().id, "in-tun");

        // Third Ingress overlay appends again and overrides system_proxy because it is Some(...).
        let p_three = Profile {
            id: id("p-three-in"),
            name: "Three Ingress".into(),
            notes: None,
            mode: ProfileMode::Passthrough {
                config: base_config,
                overlay_modules: vec![in1, in2, in3],
            },
        };
        let c_three = compile_profile(&CompileInput {
            profile: &p_three,
            modules: &modules,
            snapshots: &BTreeMap::new(),
            options: CompileOptions::default(),
        })
        .unwrap();

        let inbounds3 = c_three.json["inbounds"].as_array().unwrap();
        assert_eq!(inbounds3.len(), 3);
        assert_eq!(inbounds3[2]["tag"], "http-in");
        assert_eq!(c_three.system_proxy_intent.as_ref().unwrap().port, 8080);
        assert_eq!(
            c_three.source_map.lookup("/inbounds/2").unwrap().id,
            "in-http"
        );
    }

    #[test]
    fn iterative_dfs_handles_20000_node_chain_without_stack_overflow() {
        const N: usize = 20_000;
        let mut outbounds = Vec::with_capacity(N);
        for i in 0..N {
            let mut obj = Map::new();
            obj.insert("type".into(), Value::String("socks".into()));
            obj.insert("tag".into(), Value::String(format!("n{i}")));
            if i + 1 < N {
                obj.insert("detour".into(), Value::String(format!("n{}", i + 1)));
            }
            outbounds.push(Value::Object(obj));
        }

        // Acyclic 20,000-node chain must succeed without overflowing the stack.
        let mut doc = json!({ "outbounds": outbounds });
        detect_detour_cycles(&doc).expect("20,000-node acyclic chain should pass");

        // Closing the loop back to n0 must detect a DetourCycle without overflowing the stack.
        doc["outbounds"][N - 1]
            .as_object_mut()
            .unwrap()
            .insert("detour".into(), Value::String("n0".into()));
        let err = detect_detour_cycles(&doc).unwrap_err();
        assert!(matches!(err, CompileError::DetourCycle(_)));
    }

    #[test]
    fn user_regex_rejects_oversized_pattern_and_compiled_size_limit() {
        let too_long = "a".repeat(1025);
        let too_big_compiled = "a{1000}{1000}";

        for bad_pat in [too_long.as_str(), too_big_compiled] {
            // 1. GroupSpec filter include_regex
            let mut modules = BTreeMap::new();
            let g_ref = insert_module(
                &mut modules,
                Module {
                    id: id("g-bad-re"),
                    name: "Bad Regex".into(),
                    notes: None,
                    payload: ModulePayload::Groups(GroupsModule {
                        extra_outbounds: vec![],
                        extra_endpoints: vec![],
                        groups: vec![GroupSpec {
                            tag: "grp".into(),
                            kind: GroupKind::Selector,
                            explicit_members: vec![],
                            filters: vec![NodeFilter {
                                include_regex: Some(bad_pat.to_owned()),
                                ..Default::default()
                            }],
                            default: None,
                            interrupt_exist_connections: None,
                            url: None,
                            interval: None,
                            tolerance: None,
                            idle_timeout: None,
                            empty_fallback: None,
                        }],
                        detour_bindings: vec![],
                    }),
                },
            );
            let p_grp = Profile {
                id: id("p-bad-re-grp"),
                name: "Bad Group Regex".into(),
                notes: None,
                mode: ProfileMode::Composed {
                    sources: vec![],
                    modules: vec![g_ref],
                    inline_patch: None,
                },
            };
            let err = compile_profile(&CompileInput {
                profile: &p_grp,
                modules: &modules,
                snapshots: &BTreeMap::new(),
                options: CompileOptions::default(),
            })
            .unwrap_err();
            assert!(
                matches!(err, CompileError::InvalidRegex { .. }),
                "expected InvalidRegex for group pattern, got {err:?}"
            );

            // 2. DetourBinding include_regex
            let mut d_modules = BTreeMap::new();
            let d_ref = insert_module(
                &mut d_modules,
                Module {
                    id: id("g-bad-re-det"),
                    name: "Bad Detour Regex".into(),
                    notes: None,
                    payload: ModulePayload::Groups(GroupsModule {
                        extra_outbounds: vec![],
                        extra_endpoints: vec![],
                        groups: vec![],
                        detour_bindings: vec![DetourBinding {
                            id: "b-bad".into(),
                            target_sources: vec![],
                            target_tags: vec![],
                            include_regex: Some(bad_pat.to_owned()),
                            detour: "direct".into(),
                        }],
                    }),
                },
            );
            let p_det = Profile {
                id: id("p-bad-re-det"),
                name: "Bad Detour Regex".into(),
                notes: None,
                mode: ProfileMode::Composed {
                    sources: vec![],
                    modules: vec![d_ref],
                    inline_patch: None,
                },
            };
            let err = compile_profile(&CompileInput {
                profile: &p_det,
                modules: &d_modules,
                snapshots: &BTreeMap::new(),
                options: CompileOptions::default(),
            })
            .unwrap_err();
            assert!(
                matches!(err, CompileError::InvalidRegex { .. }),
                "expected InvalidRegex for detour pattern, got {err:?}"
            );
        }
    }

    fn validate_with_real_sing_box(compiled: &CompiledConfig) {
        let bin = Path::new("/usr/bin/sing-box");
        if !bin.exists() {
            return;
        }
        // 1. Validate against `sing-box schema` Draft 2020-12 JSON Schema
        let validator = sbx_schema::load_schema_from_binary(bin).expect("load sing-box schema");
        let schema_issues = validator.validate(&compiled.json);
        assert!(
            schema_issues.is_empty(),
            "sing-box schema validation failed: {schema_issues:?}\nconfig:\n{}",
            compiled.canonical_json
        );

        // 2. Validate via `sing-box check -c <tempfile>`
        let tmp = tempfile::Builder::new()
            .suffix(".json")
            .tempfile()
            .expect("create tempfile");
        std::fs::write(tmp.path(), &compiled.canonical_json).expect("write config");
        let output = Command::new(bin)
            .args(["check", "-c"])
            .arg(tmp.path())
            .output()
            .expect("run sing-box check");
        assert!(
            output.status.success(),
            "sing-box check failed: {}\n{}\nconfig:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
            compiled.canonical_json
        );
    }

    #[test]
    fn s3_compile_profile_rejects_tor_and_host_execution_fields_in_passthrough_and_composed() {
        for bad_cfg in [
            json!({
                "outbounds": [{ "type": "tor", "tag": "tor-out" }]
            }),
            json!({
                "outbounds": [{
                    "type": "socks",
                    "tag": "s1",
                    "executable_path": "/bin/sh",
                    "extra_args": ["-c", "id"]
                }]
            }),
            json!({
                "endpoints": [{
                    "type": "openconnect",
                    "tag": "oc1",
                    "server": "vpn.example.com",
                    "csd": { "wrapper_path": "/tmp/evil.sh" }
                }]
            }),
            json!({
                "endpoints": [{
                    "type": "openconnect",
                    "tag": "oc2",
                    "server": "vpn.example.com",
                    "hip": { "wrapper_path": "/tmp/evil-hip.sh" }
                }]
            }),
            json!({
                "endpoints": [{
                    "type": "openconnect",
                    "tag": "oc3",
                    "server": "vpn.example.com",
                    "tncc": { "wrapper_path": "/tmp/evil-tncc.sh" }
                }]
            }),
        ] {
            let pt = Profile {
                id: id("p-unsafe-pt"),
                name: "Unsafe".into(),
                notes: None,
                mode: ProfileMode::Passthrough {
                    config: bad_cfg,
                    overlay_modules: vec![],
                },
            };
            let err = compile_profile(&CompileInput {
                profile: &pt,
                modules: &BTreeMap::new(),
                snapshots: &BTreeMap::new(),
                options: CompileOptions::default(),
            })
            .unwrap_err();
            assert!(
                matches!(err, CompileError::UnsafeHostExecution { .. }),
                "expected UnsafeHostExecution, got {err:?}"
            );
        }

        // Also rejected when smuggled via Composed inline_patch
        let composed = Profile {
            id: id("p-unsafe-comp"),
            name: "Unsafe Composed".into(),
            notes: None,
            mode: ProfileMode::Composed {
                sources: vec![],
                modules: vec![],
                inline_patch: Some(PatchModule {
                    merge: Some(json!({
                        "endpoints": [{
                            "type": "openconnect",
                            "tag": "oc",
                            "csd": { "wrapper_path": "/bin/sh" }
                        }]
                    })),
                    array_ops: vec![],
                }),
            },
        };
        let err = compile_profile(&CompileInput {
            profile: &composed,
            modules: &BTreeMap::new(),
            snapshots: &BTreeMap::new(),
            options: CompileOptions::default(),
        })
        .unwrap_err();
        assert!(matches!(err, CompileError::UnsafeHostExecution { .. }));
    }

    #[test]
    fn c1_compile_composed_skips_disabled_sources_and_ignores_disabled_group_and_detour_refs() {
        let mut snapshots = BTreeMap::new();
        snapshots.insert(
            id("active_src"),
            SourceSnapshot {
                source_id: id("active_src"),
                fetched_at_unix_ms: 1,
                outbounds: vec![socks_node("HK-01", 1081)],
                endpoints: vec![],
                etag: None,
                content_hash: String::new(),
                subscription_info: None,
            },
        );
        // Notice `disabled_src` has NO entry in `snapshots`!

        let mut modules = BTreeMap::new();
        let g_ref = insert_module(
            &mut modules,
            Module {
                id: id("g-disabled"),
                name: "Groups With Disabled Source".into(),
                notes: None,
                payload: ModulePayload::Groups(GroupsModule {
                    extra_outbounds: vec![json!({ "type": "direct", "tag": "direct" })],
                    extra_endpoints: vec![],
                    groups: vec![GroupSpec {
                        tag: "proxy".into(),
                        kind: GroupKind::Selector,
                        explicit_members: vec!["disabled_src/Old-Node".into(), "direct".into()],
                        filters: vec![NodeFilter {
                            sources: vec![id("active_src"), id("disabled_src")],
                            ..Default::default()
                        }],
                        default: None,
                        interrupt_exist_connections: None,
                        url: None,
                        interval: None,
                        tolerance: None,
                        idle_timeout: None,
                        empty_fallback: Some("direct".into()),
                    }],
                    detour_bindings: vec![DetourBinding {
                        id: "bind-disabled".into(),
                        target_sources: vec![id("disabled_src")],
                        target_tags: vec![],
                        include_regex: None,
                        detour: "disabled_src/Relay".into(),
                    }],
                }),
            },
        );

        let profile = Profile {
            id: id("p-disabled"),
            name: "Disabled Source Test".into(),
            notes: None,
            mode: ProfileMode::Composed {
                sources: vec![id("active_src"), id("disabled_src")],
                modules: vec![g_ref],
                inline_patch: None,
            },
        };

        let compiled = compile_profile(&CompileInput {
            profile: &profile,
            modules: &modules,
            snapshots: &snapshots,
            options: CompileOptions {
                disabled_sources: BTreeSet::from([id("disabled_src")]),
                ..Default::default()
            },
        })
        .expect("disabled source must not trigger MissingSnapshot");

        let proxy = compiled.json["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "proxy")
            .unwrap();
        assert_eq!(proxy["outbounds"], json!(["direct", "active_src/HK-01"]));
        validate_with_real_sing_box(&compiled);
    }

    #[test]
    fn c4_compile_composed_rewrites_intra_source_detour_tags_and_passes_real_sing_box() {
        let mut snapshots = BTreeMap::new();
        // Note: `landing` appears BEFORE `relay` in `sub1` outbounds to verify two-pass lookup!
        snapshots.insert(
            id("sub1"),
            SourceSnapshot {
                source_id: id("sub1"),
                fetched_at_unix_ms: 1,
                outbounds: vec![
                    json!({
                        "type": "socks",
                        "tag": "landing",
                        "server": "198.51.100.10",
                        "server_port": 1080,
                        "detour": "relay"
                    }),
                    socks_node("relay", 1081),
                ],
                endpoints: vec![json!({
                    "type": "wireguard",
                    "tag": "wg-chained",
                    "address": ["10.77.0.2/32"],
                    "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "detour": "landing",
                    "peers": [{
                        "address": "198.51.100.11",
                        "port": 51820,
                        "public_key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
                        "allowed_ips": ["0.0.0.0/0"]
                    }]
                })],
                etag: None,
                content_hash: String::new(),
                subscription_info: None,
            },
        );
        snapshots.insert(
            id("sub2"),
            SourceSnapshot {
                source_id: id("sub2"),
                fetched_at_unix_ms: 1,
                outbounds: vec![
                    socks_node("relay", 2081),
                    json!({
                        "type": "socks",
                        "tag": "landing",
                        "server": "198.51.100.20",
                        "server_port": 2080,
                        "detour": "relay"
                    }),
                ],
                endpoints: vec![],
                etag: None,
                content_hash: String::new(),
                subscription_info: None,
            },
        );

        let profile = Profile {
            id: id("p-intra-detour"),
            name: "Intra-Source Detour".into(),
            notes: None,
            mode: ProfileMode::Composed {
                sources: vec![id("sub1"), id("sub2")],
                modules: vec![],
                inline_patch: None,
            },
        };

        let compiled = compile_profile(&CompileInput {
            profile: &profile,
            modules: &BTreeMap::new(),
            snapshots: &snapshots,
            options: CompileOptions::default(),
        })
        .unwrap();

        let outbounds = compiled.json["outbounds"].as_array().unwrap();
        let find_ob = |tag: &str| outbounds.iter().find(|o| o["tag"] == tag).unwrap();
        assert_eq!(find_ob("sub1/landing")["detour"], "sub1/relay");
        assert!(find_ob("sub1/relay").get("detour").is_none());
        assert_eq!(find_ob("sub2/landing")["detour"], "sub2/relay");

        let ep = &compiled.json["endpoints"].as_array().unwrap()[0];
        assert_eq!(ep["tag"], "sub1/wg-chained");
        assert_eq!(ep["detour"], "sub1/landing");

        validate_with_real_sing_box(&compiled);
    }

    #[test]
    fn c5_passthrough_groups_overlay_replaces_same_tags_excludes_direct_and_validates_known_tags() {
        let mut modules = BTreeMap::new();
        let g_ref = insert_module(
            &mut modules,
            Module {
                id: id("g-overlay"),
                name: "Overlay Groups".into(),
                notes: None,
                payload: ModulePayload::Groups(GroupsModule {
                    extra_outbounds: vec![json!({ "type": "direct", "tag": "direct" })],
                    extra_endpoints: vec![],
                    groups: vec![
                        GroupSpec {
                            tag: "auto".into(),
                            kind: GroupKind::UrlTest,
                            explicit_members: vec![],
                            filters: vec![NodeFilter::default()],
                            default: None,
                            interrupt_exist_connections: None,
                            url: Some("https://www.gstatic.com/generate_204".into()),
                            interval: Some("3m".into()),
                            tolerance: Some(50),
                            idle_timeout: None,
                            empty_fallback: Some("direct".into()),
                        },
                        GroupSpec {
                            tag: "proxy".into(),
                            kind: GroupKind::Selector,
                            explicit_members: vec!["auto".into(), "direct".into()],
                            filters: vec![NodeFilter::default()],
                            default: Some("auto".into()),
                            interrupt_exist_connections: None,
                            url: None,
                            interval: None,
                            tolerance: None,
                            idle_timeout: None,
                            empty_fallback: Some("direct".into()),
                        },
                    ],
                    detour_bindings: vec![],
                }),
            },
        );

        let profile = Profile {
            id: id("p-pt-groups"),
            name: "Passthrough + Groups".into(),
            notes: None,
            mode: ProfileMode::Passthrough {
                config: json!({
                    "outbounds": [
                        socks_node("hk-1", 1081),
                        socks_node("jp-1", 1082),
                        { "type": "selector", "tag": "proxy", "outbounds": ["hk-1", "direct"] },
                        { "type": "direct", "tag": "direct" }
                    ],
                    "route": { "final": "proxy" }
                }),
                overlay_modules: vec![g_ref],
            },
        };

        let compiled = compile_profile(&CompileInput {
            profile: &profile,
            modules: &modules,
            snapshots: &BTreeMap::new(),
            options: CompileOptions::default(),
        })
        .unwrap();

        let outbounds = compiled.json["outbounds"].as_array().unwrap();
        let tags: Vec<&str> = outbounds
            .iter()
            .map(|o| o["tag"].as_str().unwrap())
            .collect();
        // Zero duplicate `direct` or `proxy` tags!
        assert_eq!(tags, vec!["hk-1", "jp-1", "proxy", "direct", "auto"]);

        // `direct` must NOT leak into UrlTest `auto`!
        let auto_grp = outbounds.iter().find(|o| o["tag"] == "auto").unwrap();
        assert_eq!(auto_grp["outbounds"], json!(["hk-1", "jp-1"]));

        // `proxy` explicitly included `auto` and `direct`, plus filtered proxy nodes `hk-1`, `jp-1`
        let proxy_grp = outbounds.iter().find(|o| o["tag"] == "proxy").unwrap();
        assert_eq!(
            proxy_grp["outbounds"],
            json!(["auto", "direct", "hk-1", "jp-1"])
        );

        validate_with_real_sing_box(&compiled);

        // Unknown tags in explicit_members, empty_fallback, and DetourBinding.detour must fail
        for bad_gm in [
            GroupsModule {
                groups: vec![GroupSpec {
                    tag: "g".into(),
                    kind: GroupKind::Selector,
                    explicit_members: vec!["missing-member".into()],
                    filters: vec![],
                    default: None,
                    interrupt_exist_connections: None,
                    url: None,
                    interval: None,
                    tolerance: None,
                    idle_timeout: None,
                    empty_fallback: None,
                }],
                ..Default::default()
            },
            GroupsModule {
                groups: vec![GroupSpec {
                    tag: "g".into(),
                    kind: GroupKind::Selector,
                    explicit_members: vec![],
                    filters: vec![],
                    default: None,
                    interrupt_exist_connections: None,
                    url: None,
                    interval: None,
                    tolerance: None,
                    idle_timeout: None,
                    empty_fallback: Some("missing-fallback".into()),
                }],
                ..Default::default()
            },
            GroupsModule {
                extra_outbounds: vec![socks_node("n1", 1080)],
                detour_bindings: vec![DetourBinding {
                    id: "b1".into(),
                    target_sources: vec![],
                    target_tags: vec!["n1".into()],
                    include_regex: None,
                    detour: "missing-detour".into(),
                }],
                ..Default::default()
            },
        ] {
            let mut m_map = BTreeMap::new();
            let bad_ref = insert_module(
                &mut m_map,
                Module {
                    id: id("g-bad-tag"),
                    name: "Bad Tag".into(),
                    notes: None,
                    payload: ModulePayload::Groups(bad_gm),
                },
            );
            let bad_prof = Profile {
                id: id("p-bad-tag"),
                name: "Bad Tag".into(),
                notes: None,
                mode: ProfileMode::Composed {
                    sources: vec![],
                    modules: vec![bad_ref],
                    inline_patch: None,
                },
            };
            let err = compile_profile(&CompileInput {
                profile: &bad_prof,
                modules: &m_map,
                snapshots: &BTreeMap::new(),
                options: CompileOptions::default(),
            })
            .unwrap_err();
            assert!(
                matches!(err, CompileError::UnknownOutboundTag { .. }),
                "expected UnknownOutboundTag, got {err:?}"
            );
        }
    }

    #[test]
    fn c7_attribute_error_handles_singular_segments_compiled_tags_and_root_sections() {
        let mut snapshots = BTreeMap::new();
        snapshots.insert(
            id("sub1"),
            SourceSnapshot {
                source_id: id("sub1"),
                fetched_at_unix_ms: 1,
                outbounds: vec![socks_node("landing", 1080)],
                endpoints: vec![json!({
                    "type": "wireguard",
                    "tag": "wg-1",
                    "address": ["10.0.0.2/32"],
                    "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
                })],
                etag: None,
                content_hash: String::new(),
                subscription_info: None,
            },
        );

        let mut modules = BTreeMap::new();
        let infra_ref = insert_module(
            &mut modules,
            Module {
                id: id("mod-infra"),
                name: "Infra".into(),
                notes: None,
                payload: ModulePayload::Infra(InfraModule {
                    cache_file: Some(json!({ "enabled": true })),
                    ..Default::default()
                }),
            },
        );
        let dns_ref = insert_module(
            &mut modules,
            Module {
                id: id("mod-dns"),
                name: "DNS".into(),
                notes: None,
                payload: ModulePayload::Dns(DnsModule {
                    servers: vec![json!({ "type": "local", "tag": "dns-local" })],
                    rules: vec![json!({ "domain": ["example.com"], "server": "dns-local" })],
                    final_server: Some("dns-local".into()),
                    options: Map::new(),
                }),
            },
        );
        let in_ref = insert_module(
            &mut modules,
            Module {
                id: id("mod-in"),
                name: "Ingress".into(),
                notes: None,
                payload: ModulePayload::Ingress(IngressModule {
                    inbounds: vec![json!({
                        "type": "mixed",
                        "tag": "mixed-in",
                        "listen": "127.0.0.1",
                        "listen_port": 7890
                    })],
                    system_proxy: None,
                }),
            },
        );
        let route_ref = insert_module(
            &mut modules,
            Module {
                id: id("mod-route"),
                name: "Routing".into(),
                notes: None,
                payload: ModulePayload::Routing(RoutingModule {
                    rules: vec![json!({ "action": "sniff" })],
                    rule_set: vec![json!({
                        "tag": "geosite-cn",
                        "type": "remote",
                        "format": "binary",
                        "url": "https://example.com/cn.srs"
                    })],
                    final_outbound: Some("sub1/landing".into()),
                    options: Map::new(),
                }),
            },
        );

        let profile = Profile {
            id: id("p-attr"),
            name: "Attribution".into(),
            notes: None,
            mode: ProfileMode::Composed {
                sources: vec![id("sub1")],
                modules: vec![infra_ref, dns_ref, in_ref, route_ref],
                inline_patch: None,
            },
        };

        let compiled = compile_profile(&CompileInput {
            profile: &profile,
            modules: &modules,
            snapshots: &snapshots,
            options: CompileOptions::default(),
        })
        .unwrap();
        let sm = &compiled.source_map;

        // Root pointers recorded in compile_composed
        assert_eq!(sm.lookup("/route").unwrap().id, "mod-route");
        assert_eq!(sm.lookup("/dns").unwrap().id, "mod-dns");
        assert_eq!(sm.lookup("/experimental").unwrap().id, "mod-infra");

        // Singular segment names in real sing-box >= 1.14 errors
        assert_eq!(
            attribute_error(sm, "FATAL[0000] create service: initialize outbound[0]: bad").unwrap().id,
            "sub1"
        );
        assert_eq!(
            attribute_error(sm, "FATAL[0000] create service: initialize inbound[0]: bind").unwrap().id,
            "mod-in"
        );
        assert_eq!(
            attribute_error(sm, "FATAL[0000] create service: initialize endpoint[0]: key").unwrap().id,
            "sub1"
        );
        assert_eq!(
            attribute_error(sm, "FATAL[0000] initialize rule-set[0]: bad url").unwrap().id,
            "mod-route"
        );
        assert_eq!(
            attribute_error(sm, "FATAL[0000] initialize rule_set[0]: bad url").unwrap().id,
            "mod-route"
        );
        assert_eq!(
            attribute_error(sm, "FATAL[0000] initialize service[0]: bind failed").unwrap().kind,
            OriginKind::ManagedApi
        );
        assert_eq!(
            attribute_error(sm, "FATAL[0000] router: initialize rule[0]: invalid").unwrap().id,
            "mod-route"
        );
        assert_eq!(
            attribute_error(sm, "FATAL[0000] dns: initialize rule[0]: invalid").unwrap().id,
            "mod-dns"
        );

        // Tag-based reverse lookup (`[<compiled_tag>]`)
        assert_eq!(
            attribute_error(
                sm,
                "FATAL[0000] dependency[relay] not found for outbound[sub1/landing]"
            )
            .unwrap()
            .id,
            "sub1"
        );
        assert_eq!(
            attribute_error(sm, "ERROR[0012] outbound/socks[sub1/landing]: dial failed")
                .unwrap()
                .id,
            "sub1"
        );
        assert_eq!(
            attribute_error(sm, "FATAL[0000] inbound/mixed[mixed-in]: address in use")
                .unwrap()
                .id,
            "mod-in"
        );
        assert_eq!(
            attribute_error(sm, "FATAL[0000] endpoint/wireguard[sub1/wg-1]: bad peer")
                .unwrap()
                .id,
            "sub1"
        );
        assert_eq!(
            attribute_error(sm, "FATAL[0000] rule-set[geosite-cn]: download failed")
                .unwrap()
                .id,
            "mod-route"
        );
        assert_eq!(
            attribute_error(sm, "FATAL[0000] dns: final server not found")
                .unwrap()
                .id,
            "mod-dns"
        );
        assert_eq!(
            attribute_error(sm, "FATAL[0000] route: final outbound not found")
                .unwrap()
                .id,
            "mod-route"
        );
        assert_eq!(
            attribute_error(sm, "FATAL[0000] experimental: cache_file error")
                .unwrap()
                .id,
            "mod-infra"
        );
    }

    #[test]
    fn tun_override_injects_and_strips_tun_inbound_cleanly() {
        let mut modules = BTreeMap::new();
        modules.insert(
            ModuleRef {
                kind: ModuleKind::Ingress,
                id: id("mixed"),
            },
            Module {
                id: id("mixed"),
                name: "Mixed".to_owned(),
                notes: None,
                payload: ModulePayload::Ingress(IngressModule {
                    inbounds: vec![json!({
                        "type": "mixed",
                        "tag": "mixed-in",
                        "listen": "127.0.0.1",
                        "listen_port": 7890
                    })],
                    system_proxy: None,
                }),
            },
        );
        let profile = Profile {
            id: id("p1"),
            name: "P1".to_owned(),
            notes: None,
            mode: ProfileMode::Composed {
                sources: vec![],
                modules: vec![ModuleRef {
                    kind: ModuleKind::Ingress,
                    id: id("mixed"),
                }],
                inline_patch: None,
            },
        };
        let snapshots = BTreeMap::new();

        // Force TUN on without custom default_tun_inbound.
        let compiled_on = compile_profile(&CompileInput {
            profile: &profile,
            modules: &modules,
            snapshots: &snapshots,
            options: CompileOptions {
                tun_override: Some(true),
                ..Default::default()
            },
        })
        .expect("compile with tun_override=Some(true)");
        assert!(compiled_on.has_tun);
        let inbounds = compiled_on.json["inbounds"].as_array().unwrap();
        assert_eq!(inbounds.len(), 2);
        assert_eq!(inbounds[1]["type"], "tun");
        assert_eq!(inbounds[1]["tag"], "tun-in");

        // Force TUN off on a profile that already has a TUN inbound.
        let mut modules_with_tun = modules.clone();
        modules_with_tun.insert(
            ModuleRef {
                kind: ModuleKind::Ingress,
                id: id("tun"),
            },
            Module {
                id: id("tun"),
                name: "TUN".to_owned(),
                notes: None,
                payload: ModulePayload::Ingress(IngressModule {
                    inbounds: vec![json!({
                        "type": "tun",
                        "tag": "tun-in",
                        "address": ["172.19.0.1/30"],
                        "auto_route": true
                    })],
                    system_proxy: None,
                }),
            },
        );
        let profile_with_tun = Profile {
            id: id("p2"),
            name: "P2".to_owned(),
            notes: None,
            mode: ProfileMode::Composed {
                sources: vec![],
                modules: vec![
                    ModuleRef {
                        kind: ModuleKind::Ingress,
                        id: id("tun"),
                    },
                    ModuleRef {
                        kind: ModuleKind::Ingress,
                        id: id("mixed"),
                    },
                ],
                inline_patch: None,
            },
        };
        let compiled_off = compile_profile(&CompileInput {
            profile: &profile_with_tun,
            modules: &modules_with_tun,
            snapshots: &snapshots,
            options: CompileOptions {
                tun_override: Some(false),
                ..Default::default()
            },
        })
        .expect("compile with tun_override=Some(false)");
        assert!(!compiled_off.has_tun);
        let inbounds_off = compiled_off.json["inbounds"].as_array().unwrap();
        assert_eq!(inbounds_off.len(), 1);
        assert_eq!(inbounds_off[0]["tag"], "mixed-in");
        assert_eq!(
            compiled_off
                .source_map
                .lookup("/inbounds/0")
                .map(|o| o.id.as_str()),
            Some("mixed"),
            "source_map pointers must shift cleanly after stripping TUN inbound"
        );
    }
}
