use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum IdError {
    #[error("entity id `{0}` must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{{0,63}}$")]
    Invalid(String),
}

/// Safe, path-traversal-proof identifier shared across Sources, Modules, Profiles, and Targets.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct EntityId(String);

impl EntityId {
    pub fn new(raw: impl Into<String>) -> Result<Self, IdError> {
        let s = raw.into();
        if !Self::is_valid(&s) {
            return Err(IdError::Invalid(s));
        }
        Ok(Self(s))
    }

    pub fn is_valid(s: &str) -> bool {
        let bytes = s.as_bytes();
        if bytes.is_empty() || bytes.len() > 64 {
            return false;
        }
        if !bytes[0].is_ascii_alphanumeric() || bytes[bytes.len() - 1] == b'.' {
            return false;
        }
        if s.contains("..") {
            return false;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return false;
        }
        if bytes.len() >= 5 && bytes[bytes.len() - 5..].eq_ignore_ascii_case(b".meta") {
            return false;
        }
        let stem = s.split('.').next().unwrap_or(s);
        !is_windows_reserved_device_name(stem)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for EntityId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        EntityId::new(raw).map_err(serde::de::Error::custom)
    }
}

impl fmt::Display for EntityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for EntityId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Format of the compiled namespace tag for Source-originated outbounds/endpoints.
pub fn namespaced_tag(source_id: &EntityId, raw_tag: &str) -> String {
    format!("{}/{}", source_id.as_str(), raw_tag)
}

// ---------------------------------------------------------------------------
// Source & Snapshot
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SourceKind {
    RemoteJson {
        url: String,
        #[serde(default)]
        http_client: Option<String>,
        #[serde(default)]
        update_interval_secs: Option<u64>,
        #[serde(default)]
        use_proxy: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        user_agent: Option<String>,
    },
    RemoteUriList {
        url: String,
        #[serde(default)]
        update_interval_secs: Option<u64>,
        #[serde(default)]
        use_proxy: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        user_agent: Option<String>,
    },
    RemoteClashYaml {
        url: String,
        #[serde(default)]
        update_interval_secs: Option<u64>,
        #[serde(default)]
        use_proxy: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        user_agent: Option<String>,
    },
    Manual,
}

impl SourceKind {
    pub fn is_remote(&self) -> bool {
        !matches!(self, SourceKind::Manual)
    }

    pub fn url(&self) -> Option<&str> {
        match self {
            SourceKind::RemoteJson { url, .. }
            | SourceKind::RemoteUriList { url, .. }
            | SourceKind::RemoteClashYaml { url, .. } => Some(url.as_str()),
            SourceKind::Manual => None,
        }
    }

    pub fn update_interval_secs(&self) -> Option<u64> {
        match self {
            SourceKind::RemoteJson {
                update_interval_secs,
                ..
            }
            | SourceKind::RemoteUriList {
                update_interval_secs,
                ..
            }
            | SourceKind::RemoteClashYaml {
                update_interval_secs,
                ..
            } => *update_interval_secs,
            SourceKind::Manual => None,
        }
    }

    pub fn use_proxy(&self) -> bool {
        match self {
            SourceKind::RemoteJson { use_proxy, .. }
            | SourceKind::RemoteUriList { use_proxy, .. }
            | SourceKind::RemoteClashYaml { use_proxy, .. } => *use_proxy,
            SourceKind::Manual => false,
        }
    }

    pub fn user_agent(&self) -> Option<&str> {
        match self {
            SourceKind::RemoteJson { user_agent, .. }
            | SourceKind::RemoteUriList { user_agent, .. }
            | SourceKind::RemoteClashYaml { user_agent, .. } => user_agent.as_deref(),
            SourceKind::Manual => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Source {
    pub id: EntityId,
    pub name: String,
    #[serde(flatten)]
    pub kind: SourceKind,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub notes: Option<String>,
}

/// Optional traffic quota and expiration metadata parsed from `Subscription-Userinfo`
/// and `Profile-Update-Interval` / `Profile-Web-Page-Url` HTTP headers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionUserInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expire_unix_secs: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_update_interval_hours: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_web_page_url: Option<String>,
}

impl SubscriptionUserInfo {
    pub fn is_empty(&self) -> bool {
        self.upload_bytes.is_none()
            && self.download_bytes.is_none()
            && self.total_bytes.is_none()
            && self.expire_unix_secs.is_none()
            && self.profile_update_interval_hours.is_none()
            && self.profile_web_page_url.is_none()
    }
}

/// Cached, independently refreshable outbounds and endpoints emitted by a Source.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SourceSnapshot {
    pub source_id: EntityId,
    pub fetched_at_unix_ms: i64,
    #[serde(default)]
    pub outbounds: Vec<Value>,
    #[serde(default)]
    pub endpoints: Vec<Value>,
    #[serde(default)]
    pub etag: Option<String>,
    #[serde(default)]
    pub content_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription_info: Option<SubscriptionUserInfo>,
}

// ---------------------------------------------------------------------------
// Modules (6 orthogonal kinds)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleKind {
    Ingress,
    Groups,
    Routing,
    Dns,
    Infra,
    Patch,
}

impl ModuleKind {
    pub fn dir_name(self) -> &'static str {
        match self {
            ModuleKind::Ingress => "ingress",
            ModuleKind::Groups => "groups",
            ModuleKind::Routing => "routing",
            ModuleKind::Dns => "dns",
            ModuleKind::Infra => "infra",
            ModuleKind::Patch => "patch",
        }
    }

    pub const ALL: [ModuleKind; 6] = [
        ModuleKind::Ingress,
        ModuleKind::Groups,
        ModuleKind::Routing,
        ModuleKind::Dns,
        ModuleKind::Infra,
        ModuleKind::Patch,
    ];
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ModuleRef {
    pub kind: ModuleKind,
    pub id: EntityId,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Module {
    pub id: EntityId,
    pub name: String,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(flatten)]
    pub payload: ModulePayload,
}

impl Module {
    pub fn kind(&self) -> ModuleKind {
        self.payload.kind()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum ModulePayload {
    Ingress(IngressModule),
    Groups(GroupsModule),
    Routing(RoutingModule),
    Dns(DnsModule),
    Infra(InfraModule),
    Patch(PatchModule),
}

impl ModulePayload {
    pub fn kind(&self) -> ModuleKind {
        match self {
            ModulePayload::Ingress(_) => ModuleKind::Ingress,
            ModulePayload::Groups(_) => ModuleKind::Groups,
            ModulePayload::Routing(_) => ModuleKind::Routing,
            ModulePayload::Dns(_) => ModuleKind::Dns,
            ModulePayload::Infra(_) => ModuleKind::Infra,
            ModulePayload::Patch(_) => ModuleKind::Patch,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemProxyIntent {
    pub enabled: bool,
    #[serde(default = "default_loopback")]
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub bypass_domains: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct IngressModule {
    #[serde(default)]
    pub inbounds: Vec<Value>,
    #[serde(default)]
    pub system_proxy: Option<SystemProxyIntent>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupKind {
    Selector,
    UrlTest,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeFilter {
    /// Empty means match all attached Sources.
    #[serde(default)]
    pub sources: Vec<EntityId>,
    /// Empty means match all outbound/endpoint types.
    #[serde(default)]
    pub outbound_types: Vec<String>,
    #[serde(default)]
    pub include_regex: Option<String>,
    #[serde(default)]
    pub exclude_regex: Option<String>,
    #[serde(default)]
    pub include_endpoints: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupSpec {
    pub tag: String,
    pub kind: GroupKind,
    /// Explicit outbound/group/endpoint tags (e.g. `direct`, another group tag, or `<source>/<tag>`).
    #[serde(default)]
    pub explicit_members: Vec<String>,
    /// Declarative filters expanded deterministically at compile time.
    #[serde(default)]
    pub filters: Vec<NodeFilter>,
    #[serde(default)]
    pub default: Option<String>,
    #[serde(default)]
    pub interrupt_exist_connections: Option<bool>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub interval: Option<String>,
    #[serde(default)]
    pub tolerance: Option<u32>,
    #[serde(default)]
    pub idle_timeout: Option<String>,
    /// Fallback outbound tag when expansion yields zero members (defaults to `direct` if present).
    #[serde(default)]
    pub empty_fallback: Option<String>,
}

/// Declarative chain-dial policy inside a `Groups` Module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetourBinding {
    pub id: String,
    #[serde(default)]
    pub target_sources: Vec<EntityId>,
    #[serde(default)]
    pub target_tags: Vec<String>,
    #[serde(default)]
    pub include_regex: Option<String>,
    /// Upstream outbound or group tag injected as `detour` on matched outbounds/endpoints.
    pub detour: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GroupsModule {
    #[serde(default)]
    pub groups: Vec<GroupSpec>,
    #[serde(default)]
    pub detour_bindings: Vec<DetourBinding>,
    /// Optional manually authored native outbounds (e.g. `direct`, custom proxy nodes).
    #[serde(default)]
    pub extra_outbounds: Vec<Value>,
    /// Optional manually authored native endpoints (e.g. `wireguard`, `tailscale`).
    #[serde(default)]
    pub extra_endpoints: Vec<Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RoutingModule {
    #[serde(default)]
    pub rules: Vec<Value>,
    #[serde(default)]
    pub rule_set: Vec<Value>,
    #[serde(default)]
    pub final_outbound: Option<String>,
    /// Any additional native sing-box `route.*` top-level fields (lossless passthrough).
    #[serde(default)]
    pub options: Map<String, Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DnsModule {
    #[serde(default)]
    pub servers: Vec<Value>,
    #[serde(default)]
    pub rules: Vec<Value>,
    #[serde(default)]
    pub final_server: Option<String>,
    /// Any additional native sing-box `dns.*` top-level fields (lossless passthrough).
    #[serde(default)]
    pub options: Map<String, Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct InfraModule {
    #[serde(default)]
    pub log: Option<Value>,
    #[serde(default)]
    pub ntp: Option<Value>,
    #[serde(default)]
    pub certificate: Option<Value>,
    #[serde(default)]
    pub certificate_providers: Vec<Value>,
    #[serde(default)]
    pub http_clients: Vec<Value>,
    #[serde(default)]
    pub network_namespaces: Vec<Value>,
    #[serde(default)]
    pub cache_file: Option<Value>,
    #[serde(default)]
    pub services: Vec<Value>,
    #[serde(default)]
    pub experimental_extra: Map<String, Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArrayPatchMode {
    Prepend,
    Append,
    Replace,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArrayPatchOp {
    /// RFC 6901 JSON Pointer targeting an array (e.g. `/route/rules`, `/dns/servers`).
    pub pointer: String,
    pub mode: ArrayPatchMode,
    pub items: Vec<Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PatchModule {
    /// RFC 7396 JSON Merge Patch applied over the compiled document.
    #[serde(default)]
    pub merge: Option<Value>,
    /// Explicit array operations applied after `merge`.
    #[serde(default)]
    pub array_ops: Vec<ArrayPatchOp>,
}

// ---------------------------------------------------------------------------
// Profile
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ProfileMode {
    Composed {
        #[serde(default)]
        sources: Vec<EntityId>,
        #[serde(default)]
        modules: Vec<ModuleRef>,
        #[serde(default)]
        inline_patch: Option<PatchModule>,
    },
    Passthrough {
        config: Value,
        #[serde(default)]
        overlay_modules: Vec<ModuleRef>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Profile {
    pub id: EntityId,
    pub name: String,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(flatten)]
    pub mode: ProfileMode,
}

// ---------------------------------------------------------------------------
// Compiled Config, Source Map & Diagnostics
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OriginKind {
    Source,
    Module,
    Profile,
    DetourBinding,
    ManagedApi,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceOrigin {
    pub kind: OriginKind,
    pub id: String,
    #[serde(default)]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceMap {
    /// Maps RFC 6901 JSON Pointer -> originating Source/Module/Profile.
    #[serde(default)]
    pub entries: BTreeMap<String, SourceOrigin>,
    /// Maps compiled object `tag` -> RFC 6901 JSON Pointer for `[<tag>]` error attribution.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tag_pointers: BTreeMap<String, String>,
}

impl SourceMap {
    pub fn record(&mut self, pointer: impl Into<String>, origin: SourceOrigin) {
        self.entries.insert(pointer.into(), origin);
    }

    pub fn record_tag(&mut self, tag: impl Into<String>, pointer: impl Into<String>) {
        self.tag_pointers.insert(tag.into(), pointer.into());
    }

    /// Resolves a compiled object `tag` to its RFC 6901 JSON Pointer, if recorded.
    pub fn pointer_for_tag(&self, tag: &str) -> Option<&str> {
        if let Some(ptr) = self.tag_pointers.get(tag) {
            return Some(ptr.as_str());
        }
        for (ptr, origin) in &self.entries {
            if origin.detail.as_deref() == Some(tag)
                || origin
                    .detail
                    .as_deref()
                    .and_then(|d| d.strip_prefix("groups:"))
                    == Some(tag)
                || (origin.kind == OriginKind::ManagedApi && origin.id == tag)
            {
                return Some(ptr.as_str());
            }
        }
        None
     }

    /// Resolves a compiled object `tag` directly to its originating `SourceOrigin`.
    pub fn lookup_tag(&self, tag: &str) -> Option<&SourceOrigin> {
        let ptr = self.pointer_for_tag(tag)?;
        self.lookup(ptr)
    }

    /// Finds the most specific origin matching `pointer` (exact match or longest ancestor prefix).
    pub fn lookup(&self, pointer: &str) -> Option<&SourceOrigin> {
        if let Some(exact) = self.entries.get(pointer) {
            return Some(exact);
        }
        let mut current = pointer;
        while let Some((parent, _)) = current.rsplit_once('/') {
            if let Some(found) = self.entries.get(parent) {
                return Some(found);
            }
            current = parent;
        }
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSeverity {
    Error,
    Warning,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompileDiagnostic {
    pub severity: DiagnosticSeverity,
    pub message: String,
    #[serde(default)]
    pub pointer: Option<String>,
    #[serde(default)]
    pub origin: Option<SourceOrigin>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompiledConfig {
    pub profile_id: EntityId,
    pub json: Value,
    pub canonical_json: String,
    pub sha256: String,
    pub source_map: SourceMap,
    pub diagnostics: Vec<CompileDiagnostic>,
    pub system_proxy_intent: Option<SystemProxyIntent>,
    pub has_tun: bool,
}

// ---------------------------------------------------------------------------
// Target & Workspace Settings
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TargetConfig {
    Local {
        id: EntityId,
        name: String,
        #[serde(default)]
        socket_path: Option<String>,
    },
    Remote {
        id: EntityId,
        name: String,
        url: String,
        #[serde(default)]
        secret: String,
    },
}

impl TargetConfig {
    pub fn id(&self) -> &EntityId {
        match self {
            TargetConfig::Local { id, .. } | TargetConfig::Remote { id, .. } => id,
        }
    }

    pub fn name(&self) -> &str {
        match self {
            TargetConfig::Local { name, .. } | TargetConfig::Remote { name, .. } => name,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSettings {
    #[serde(default)]
    pub active_target_id: Option<EntityId>,
    #[serde(default)]
    pub active_profile_id: Option<EntityId>,
    #[serde(default)]
    pub targets: Vec<TargetConfig>,
    #[serde(default)]
    pub sing_box_binary_path: Option<String>,
    #[serde(default)]
    pub daemon_autostart: bool,
    #[serde(default)]
    pub gui_autostart: bool,
    #[serde(default = "default_true")]
    pub close_to_tray: bool,
    /// Optional runtime TUN override (`None` = follow profile Ingress, `Some(true)` = force TUN
    /// inbound present, `Some(false)` = strip TUN inbounds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tun_override: Option<bool>,
    /// Automatically recompile and reload the running local Instance when a background Source
    /// refresh detects updated content.
    #[serde(default = "default_true")]
    pub auto_reload_on_source_update: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        let local_id = EntityId::new("local").expect("valid constant id");
        Self {
            active_target_id: Some(local_id.clone()),
            active_profile_id: None,
            targets: vec![TargetConfig::Local {
                id: local_id,
                name: "Local Daemon".to_owned(),
                socket_path: None,
            }],
            sing_box_binary_path: None,
            daemon_autostart: false,
            gui_autostart: false,
            close_to_tray: true,
            tun_override: None,
            auto_reload_on_source_update: true,
        }
    }
}

fn default_true() -> bool {
    true
}

fn is_windows_reserved_device_name(stem: &str) -> bool {
    let b = stem.as_bytes();
    match b.len() {
        3 => {
            b.eq_ignore_ascii_case(b"CON")
                || b.eq_ignore_ascii_case(b"PRN")
                || b.eq_ignore_ascii_case(b"AUX")
                || b.eq_ignore_ascii_case(b"NUL")
        }
        4 => {
            (b[..3].eq_ignore_ascii_case(b"COM") || b[..3].eq_ignore_ascii_case(b"LPT"))
                && matches!(b[3], b'1'..=b'9')
        }
        _ => false,
    }
}

fn default_loopback() -> String {
    "127.0.0.1".to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entity_id_accepts_valid_identifiers() {
        let max_len = "a".repeat(64);
        for valid in [
            "local",
            "sub_1",
            "prod-v2.1",
            "console",
            "null",
            "COM0",
            "LPT0",
            "COM10",
            "LPT10",
            "meta",
            "foo.metadata",
            "foo.meta.bak",
            max_len.as_str(),
        ] {
            assert!(
                EntityId::is_valid(valid),
                "expected `{valid}` to be a valid EntityId"
            );
            assert!(EntityId::new(valid).is_ok());
        }
    }

    #[test]
    fn entity_id_rejects_trailing_dot_meta_suffix_and_windows_reserved_names() {
        let too_long = "a".repeat(65);
        let invalid_cases = [
            "",
            ".",
            "..",
            "a..b",
            "-leading",
            ".hidden",
            "a/b",
            too_long.as_str(),
            // Trailing dot
            "foo.",
            "a.b.",
            // .meta suffix (case-insensitive)
            "foo.meta",
            "foo.META",
            "a.b.Meta",
            "x.mEtA",
            // Windows reserved DOS device names (bare & with extensions, case-insensitive)
            "CON",
            "con",
            "Con.json",
            "PRN",
            "prn.txt",
            "AUX",
            "aux.1",
            "NUL",
            "nul.a.b",
            "COM1",
            "com1",
            "Com5.yaml",
            "COM9",
            "LPT1",
            "lpt1",
            "Lpt9.json",
        ];

        for bad in invalid_cases {
            assert!(
                !EntityId::is_valid(bad),
                "expected `{bad}` to be rejected as EntityId"
            );
            assert!(EntityId::new(bad).is_err());
            let json_val = serde_json::Value::String(bad.to_owned());
            assert!(serde_json::from_value::<EntityId>(json_val).is_err());
        }
    }
}
