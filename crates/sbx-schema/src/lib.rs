//! sing-box >= 1.14 schema validation, version floor checks, and deprecated (Tier 3) guardrails.

use std::path::Path;
use std::process::Command;

use semver::Version;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Minimum supported sing-box version baseline (ADR-0001).
pub const MIN_SING_BOX_VERSION: (u64, u64, u64) = (1, 14, 0);

/// Minimum sing-box version required for `tls.certificate_sha256`.
pub const MIN_CERT_SHA256_VERSION: (u64, u64, u64) = (1, 15, 0);

#[derive(Debug, Error)]
pub enum SchemaError {
    #[error("invalid JSON schema: {0}")]
    InvalidSchema(String),
    #[error("failed to parse sing-box version `{0}`")]
    InvalidVersion(String),
    #[error("failed to run sing-box schema: {0}")]
    Command(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaIssue {
    pub pointer: String,
    pub message: String,
    pub deprecated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedSingBoxVersion {
    pub raw: String,
    pub semver: String,
    pub supported: bool,
    pub tags: Vec<String>,
}

/// Parses `sing-box version` stdout and checks whether version >= 1.14.0.
pub fn parse_sing_box_version(output: &str) -> Result<ParsedSingBoxVersion, SchemaError> {
    let first = output
        .lines()
        .find(|l| l.trim_start().starts_with("sing-box version"))
        .ok_or_else(|| SchemaError::InvalidVersion(output.trim().to_owned()))?;
    let raw = first
        .trim()
        .strip_prefix("sing-box version")
        .unwrap_or("")
        .trim()
        .to_owned();
    let parsed = Version::parse(&raw).map_err(|_| SchemaError::InvalidVersion(raw.clone()))?;
    let min = Version::new(
        MIN_SING_BOX_VERSION.0,
        MIN_SING_BOX_VERSION.1,
        MIN_SING_BOX_VERSION.2,
    );
    // Treat pre-releases of >= 1.14 (like 1.15.0-alpha.9) as supported; pre-releases of 1.14.0-alpha are below 1.14.0.
    let supported = (parsed.major, parsed.minor, parsed.patch) > (min.major, min.minor, min.patch)
        || parsed >= min;

    let tags = output
        .lines()
        .find_map(|l| l.trim().strip_prefix("Tags:"))
        .map(|s| {
            s.split(',')
                .map(|t| t.trim().to_owned())
                .filter(|t| !t.is_empty())
                .collect()
        })
        .unwrap_or_default();

    Ok(ParsedSingBoxVersion {
        raw,
        semver: parsed.to_string(),
        supported,
        tags,
    })
}

/// Wrapper around a compiled Draft 2020-12 JSON Schema emitted by `sing-box schema`.
pub struct SingBoxSchemaValidator {
    validator: jsonschema::Validator,
    target_version: Option<Version>,
}

impl SingBoxSchemaValidator {
    pub fn from_schema_value(schema: &Value) -> Result<Self, SchemaError> {
        let validator = jsonschema::validator_for(schema)
            .map_err(|e| SchemaError::InvalidSchema(e.to_string()))?;
        Ok(Self {
            validator,
            target_version: None,
        })
    }

    pub fn with_target_version(mut self, target_version: Version) -> Self {
        self.target_version = Some(target_version);
        self
    }

    pub fn validate(&self, instance: &Value) -> Vec<SchemaIssue> {
        let mut issues: Vec<SchemaIssue> = self
            .validator
            .iter_errors(instance)
            .map(|e| SchemaIssue {
                pointer: e.instance_path.to_string(),
                message: e.to_string(),
                deprecated: false,
            })
            .collect();
        if let Some(ver) = &self.target_version {
            for compat_issue in check_version_compatibility(instance, ver) {
                if !issues.iter().any(|existing| existing.pointer == compat_issue.pointer) {
                    issues.push(compat_issue);
                }
            }
        }
        issues
    }

    pub fn validate_for_version(&self, instance: &Value, target_version: &Version) -> Vec<SchemaIssue> {
        let mut issues: Vec<SchemaIssue> = self
            .validator
            .iter_errors(instance)
            .map(|e| SchemaIssue {
                pointer: e.instance_path.to_string(),
                message: e.to_string(),
                deprecated: false,
            })
            .collect();
        for compat_issue in check_version_compatibility(instance, target_version) {
            if !issues.iter().any(|existing| existing.pointer == compat_issue.pointer) {
                issues.push(compat_issue);
            }
        }
        issues
    }
}

/// Probes a local `sing-box` binary by running `<binary> version` and parsing its output.
pub fn probe_sing_box_binary(binary_path: &Path) -> Result<ParsedSingBoxVersion, SchemaError> {
    let output = Command::new(binary_path)
        .arg("version")
        .output()
        .map_err(|e| {
            SchemaError::Command(format!(
                "failed to execute `{}` version: {e}",
                binary_path.display()
            ))
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(SchemaError::Command(format!(
            "`{}` version exited with {}: {}",
            binary_path.display(),
            output.status,
            stderr.trim()
        )));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_sing_box_version(&stdout)
}

/// Runs `<binary> schema` and compiles the emitted Draft 2020-12 JSON Schema validator.
pub fn load_schema_from_binary(binary_path: &Path) -> Result<SingBoxSchemaValidator, SchemaError> {
    let output = Command::new(binary_path)
        .arg("schema")
        .output()
        .map_err(|e| {
            SchemaError::Command(format!(
                "failed to execute `{}` schema: {e}",
                binary_path.display()
            ))
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(SchemaError::Command(format!(
            "`{}` schema exited with {}: {}",
            binary_path.display(),
            output.status,
            stderr.trim()
        )));
    }
    let schema: Value = serde_json::from_slice(&output.stdout)
        .map_err(|e| SchemaError::InvalidSchema(format!("failed to parse schema JSON: {e}")))?;
    let mut validator = SingBoxSchemaValidator::from_schema_value(&schema)?;
    if let Ok(probed) = probe_sing_box_binary(binary_path)
        && let Ok(ver) = Version::parse(&probed.semver)
    {
        validator = validator.with_target_version(ver);
    }
    Ok(validator)
}

/// Checks version-gated sing-box configuration fields against a target `sing-box` version.
///
/// Specifically, `tls.certificate_sha256` was introduced in `sing-box >= 1.15.0` and is
/// rejected by `sing-box 1.14.x` with `unknown field "certificate_sha256"`.
pub fn check_version_compatibility(config: &Value, target_version: &Version) -> Vec<SchemaIssue> {
    let mut issues = Vec::new();
    let supports_cert_sha256 = (target_version.major, target_version.minor)
        >= (MIN_CERT_SHA256_VERSION.0, MIN_CERT_SHA256_VERSION.1);
    if !supports_cert_sha256 {
        collect_tls_certificate_sha256_issues(config, "", &mut issues);
    }
    issues
}

/// Convenience wrapper parsing `target_semver` (e.g. `"1.14.2"` or `"sing-box version 1.14.2"`)
/// before running [`check_version_compatibility`].
pub fn check_version_compatibility_str(
    config: &Value,
    target_version_str: &str,
) -> Result<Vec<SchemaIssue>, SchemaError> {
    let trimmed = target_version_str.trim();
    let version = if trimmed.starts_with("sing-box version") {
        let parsed = parse_sing_box_version(trimmed)?;
        Version::parse(&parsed.semver)
            .map_err(|_| SchemaError::InvalidVersion(parsed.semver))?
    } else {
        Version::parse(trimmed)
            .map_err(|_| SchemaError::InvalidVersion(trimmed.to_owned()))?
    };
    Ok(check_version_compatibility(config, &version))
}

fn collect_tls_certificate_sha256_issues(
    value: &Value,
    pointer: &str,
    issues: &mut Vec<SchemaIssue>,
) {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                let child_ptr = format!("{pointer}/{}", escape_json_pointer_token(k));
                if k == "tls"
                    && let Some(tls_obj) = v.as_object()
                    && has_non_null(tls_obj, "certificate_sha256")
                {
                    issues.push(SchemaIssue {
                        pointer: format!("{child_ptr}/certificate_sha256"),
                        message: "tls.certificate_sha256 requires sing-box >= 1.15.0".to_owned(),
                        deprecated: false,
                    });
                }
                collect_tls_certificate_sha256_issues(v, &child_ptr, issues);
            }
        }
        Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                let child_ptr = format!("{pointer}/{idx}");
                collect_tls_certificate_sha256_issues(item, &child_ptr, issues);
            }
        }
        _ => {}
    }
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

/// Rejects Tier 3 pre-1.14 deprecated sing-box fields/types (ADR-0001).
pub fn check_tier3_deprecated(config: &Value) -> Vec<SchemaIssue> {
    let mut issues = Vec::new();
    let Some(root) = config.as_object() else {
        return issues;
    };

    // 1. route.* deprecated fields
    if let Some(route) = root.get("route").and_then(Value::as_object) {
        if has_non_null(route, "geoip") {
            push_deprecated(
                &mut issues,
                "/route/geoip",
                "route.geoip is deprecated in sing-box >= 1.14; use route.rule_set instead",
            );
        }
        if has_non_null(route, "geosite") {
            push_deprecated(
                &mut issues,
                "/route/geosite",
                "route.geosite is deprecated in sing-box >= 1.14; use route.rule_set instead",
            );
        }
        if let Some(rules) = route.get("rules").and_then(Value::as_array) {
            check_deprecated_rules(rules, "/route/rules", false, &mut issues);
        }
        if let Some(rule_sets) = route.get("rule_set").and_then(Value::as_array) {
            for (idx, rs) in rule_sets.iter().enumerate() {
                if let Some(rs_obj) = rs.as_object()
                    && has_non_null(rs_obj, "download_detour")
                {
                    push_deprecated(
                        &mut issues,
                        format!("/route/rule_set/{idx}/download_detour"),
                        "route.rule_set[].download_detour is deprecated in sing-box >= 1.14; use http_client instead",
                    );
                }
            }
        }
    }

    // 2. dns.* deprecated fields
    if let Some(dns) = root.get("dns").and_then(Value::as_object) {
        if has_non_null(dns, "fakeip") {
            push_deprecated(
                &mut issues,
                "/dns/fakeip",
                "top-level dns.fakeip is deprecated in sing-box >= 1.14; use a fakeip DNS server with type \"fakeip\"",
            );
        }
        if has_non_null(dns, "independent_cache") {
            push_deprecated(
                &mut issues,
                "/dns/independent_cache",
                "dns.independent_cache is deprecated in sing-box >= 1.14",
            );
        }
        if let Some(servers) = dns.get("servers").and_then(Value::as_array) {
            for (idx, srv) in servers.iter().enumerate() {
                if srv.is_string() {
                    push_deprecated(
                        &mut issues,
                        format!("/dns/servers/{idx}"),
                        "legacy string DNS server format is deprecated in sing-box >= 1.14; use typed DNS server objects instead",
                    );
                } else if let Some(srv_obj) = srv.as_object() {
                    let has_type = srv_obj
                        .get("type")
                        .and_then(Value::as_str)
                        .is_some_and(|t| !t.is_empty());
                    if !has_type {
                        push_deprecated(
                            &mut issues,
                            format!("/dns/servers/{idx}"),
                            "legacy DNS server format without `type` is deprecated in sing-box >= 1.14",
                        );
                    }
                }
            }
        }
        if let Some(rules) = dns.get("rules").and_then(Value::as_array) {
            check_deprecated_rules(rules, "/dns/rules", true, &mut issues);
        }
    }

    // 3. inbounds[*] deprecated fields & inline tls.acme
    if let Some(inbounds) = root.get("inbounds").and_then(Value::as_array) {
        const LEGACY_INBOUND_FIELDS: [&str; 5] = [
            "sniff",
            "sniff_override_destination",
            "sniff_timeout",
            "domain_strategy",
            "udp_disable_domain_unmapping",
        ];
        const LEGACY_TUN_INBOUND_FIELDS: [&str; 6] = [
            "inet4_address",
            "inet6_address",
            "inet4_route_address",
            "inet6_route_address",
            "inet4_route_exclude_address",
            "inet6_route_exclude_address",
        ];
        for (idx, inbound) in inbounds.iter().enumerate() {
            let Some(obj) = inbound.as_object() else {
                continue;
            };
            for field in LEGACY_INBOUND_FIELDS {
                if has_non_null(obj, field) {
                    push_deprecated(
                        &mut issues,
                        format!("/inbounds/{idx}/{field}"),
                        format!(
                            "inbounds[].{field} is deprecated in sing-box >= 1.14; use route rule actions instead"
                        ),
                    );
                }
            }
            if obj.get("type").and_then(Value::as_str) == Some("tun") {
                for field in LEGACY_TUN_INBOUND_FIELDS {
                    if has_non_null(obj, field) {
                        push_deprecated(
                            &mut issues,
                            format!("/inbounds/{idx}/{field}"),
                            format!(
                                "tun inbound field `{field}` is deprecated in sing-box >= 1.14; use unified address/route_address/route_exclude_address arrays instead"
                            ),
                        );
                    }
                }
            }
            if let Some(tls) = obj.get("tls").and_then(Value::as_object)
                && tls.get("acme").is_some_and(Value::is_object)
            {
                push_deprecated(
                    &mut issues,
                    format!("/inbounds/{idx}/tls/acme"),
                    "inline inbounds[].tls.acme is deprecated in sing-box >= 1.14; use certificate_providers instead",
                );
            }
        }
    }

    // 4. outbounds[*] deprecated types & fields, plus endpoints[*] deprecated fields
    if let Some(outbounds) = root.get("outbounds").and_then(Value::as_array) {
        for (idx, outbound) in outbounds.iter().enumerate() {
            let Some(obj) = outbound.as_object() else {
                continue;
            };
            if let Some(ty) = obj.get("type").and_then(Value::as_str)
                && matches!(ty, "block" | "dns" | "wireguard")
            {
                push_deprecated(
                    &mut issues,
                    format!("/outbounds/{idx}/type"),
                    format!(
                        "outbound type `{ty}` is deprecated in sing-box >= 1.14 (use route actions or endpoints instead)"
                    ),
                );
            }
            if has_non_null(obj, "domain_strategy") {
                push_deprecated(
                    &mut issues,
                    format!("/outbounds/{idx}/domain_strategy"),
                    "outbounds[].domain_strategy is deprecated in sing-box >= 1.14; use domain_resolver instead",
                );
            }
        }
    }

    if let Some(endpoints) = root.get("endpoints").and_then(Value::as_array) {
        for (idx, endpoint) in endpoints.iter().enumerate() {
            let Some(obj) = endpoint.as_object() else {
                continue;
            };
            if has_non_null(obj, "domain_strategy") {
                push_deprecated(
                    &mut issues,
                    format!("/endpoints/{idx}/domain_strategy"),
                    "endpoints[].domain_strategy is deprecated in sing-box >= 1.14; use domain_resolver instead",
                );
            }
        }
    }

    // 5. experimental.* deprecated fields
    if let Some(experimental) = root.get("experimental").and_then(Value::as_object) {
        if let Some(cache_file) = experimental.get("cache_file").and_then(Value::as_object) {
            if has_non_null(cache_file, "store_rdrc") {
                push_deprecated(
                    &mut issues,
                    "/experimental/cache_file/store_rdrc",
                    "experimental.cache_file.store_rdrc is deprecated in sing-box >= 1.14",
                );
            }
            if has_non_null(cache_file, "rdrc_timeout") {
                push_deprecated(
                    &mut issues,
                    "/experimental/cache_file/rdrc_timeout",
                    "experimental.cache_file.rdrc_timeout is deprecated in sing-box >= 1.14",
                );
            }
        }
        if let Some(clash_api) = experimental.get("clash_api").and_then(Value::as_object)
            && has_non_null(clash_api, "external_ui_download_detour")
        {
            push_deprecated(
                &mut issues,
                "/experimental/clash_api/external_ui_download_detour",
                "experimental.clash_api.external_ui_download_detour is deprecated in sing-box >= 1.14; use http_client instead",
            );
        }
    }

    // 6. services[*] deprecated types & inline tls.acme
    if let Some(services) = root.get("services").and_then(Value::as_array) {
        for (idx, service) in services.iter().enumerate() {
            let Some(obj) = service.as_object() else {
                continue;
            };
            if let Some(ty) = obj.get("type").and_then(Value::as_str)
                && matches!(ty, "ccm" | "ocm")
            {
                push_deprecated(
                    &mut issues,
                    format!("/services/{idx}/type"),
                    format!("service type `{ty}` is deprecated in sing-box >= 1.14"),
                );
            }
            if let Some(tls) = obj.get("tls").and_then(Value::as_object)
                && tls.get("acme").is_some_and(Value::is_object)
            {
                push_deprecated(
                    &mut issues,
                    format!("/services/{idx}/tls/acme"),
                    "inline services[].tls.acme is deprecated in sing-box >= 1.14; use certificate_providers instead",
                );
            }
        }
    }

    issues
}

fn has_non_null(map: &serde_json::Map<String, Value>, key: &str) -> bool {
    map.get(key).is_some_and(|v| !v.is_null())
}

fn push_deprecated(issues: &mut Vec<SchemaIssue>, pointer: impl Into<String>, message: impl Into<String>) {
    issues.push(SchemaIssue {
        pointer: pointer.into(),
        message: message.into(),
        deprecated: true,
    });
}

fn check_deprecated_rules(
    rules: &[Value],
    base_pointer: &str,
    is_dns: bool,
    issues: &mut Vec<SchemaIssue>,
) {
    const LEGACY_RULE_FIELDS: [&str; 3] = ["geoip", "geosite", "source_geoip"];

    for (idx, rule) in rules.iter().enumerate() {
        let Some(obj) = rule.as_object() else {
            continue;
        };
        let rule_ptr = format!("{base_pointer}/{idx}");
        for field in LEGACY_RULE_FIELDS {
            if has_non_null(obj, field) {
                push_deprecated(
                    issues,
                    format!("{rule_ptr}/{field}"),
                    format!(
                        "rule field `{field}` is deprecated in sing-box >= 1.14; use `rule_set` instead"
                    ),
                );
            }
        }
        if is_dns && has_non_null(obj, "outbound") {
            push_deprecated(
                issues,
                format!("{rule_ptr}/outbound"),
                "dns rule field `outbound` is deprecated in sing-box >= 1.14",
            );
        }
        if let Some(nested) = obj.get("rules").and_then(Value::as_array) {
            check_deprecated_rules(nested, &format!("{rule_ptr}/rules"), is_dns, issues);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_supported_and_unsupported_versions() {
        let v15 = parse_sing_box_version(
            "sing-box version 1.15.0-alpha.9\n\nEnvironment: go1.26.8 linux/amd64\nTags: with_gvisor,with_quic\n",
        )
        .unwrap();
        assert!(v15.supported);
        assert_eq!(v15.raw, "1.15.0-alpha.9");
        assert_eq!(v15.tags, vec!["with_gvisor", "with_quic"]);

        let v14 = parse_sing_box_version("sing-box version 1.14.0\n").unwrap();
        assert!(v14.supported);

        let v14_alpha = parse_sing_box_version("sing-box version 1.14.0-alpha.1\n").unwrap();
        assert!(!v14_alpha.supported);

        let v13 = parse_sing_box_version("sing-box version 1.13.9\n").unwrap();
        assert!(!v13.supported);
    }

    #[test]
    fn tier3_clean_v114_config_passes() {
        let cfg = json!({
            "log": { "level": "info" },
            "dns": {
                "servers": [
                    { "type": "local", "tag": "dns-local" },
                    { "type": "https", "tag": "dns-remote", "server": "1.1.1.1" }
                ],
                "rules": [
                    { "rule_set": ["geosite-cn"], "server": "dns-local" }
                ],
                "final": "dns-remote"
            },
            "inbounds": [
                { "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 7890 }
            ],
            "outbounds": [
                { "type": "direct", "tag": "direct" },
                { "type": "selector", "tag": "proxy", "outbounds": ["direct"] }
            ],
            "route": {
                "rules": [
                    { "action": "sniff" },
                    { "protocol": "dns", "action": "hijack-dns" }
                ],
                "rule_set": [
                    { "tag": "geosite-cn", "type": "remote", "format": "binary", "url": "https://example.com/cn.srs" }
                ],
                "final": "proxy"
            },
            "services": [
                { "type": "api", "tag": "sbx-managed-api", "listen": "127.0.0.1", "listen_port": 0, "secret": "" }
            ],
            "experimental": {
                "cache_file": { "enabled": true }
            }
        });
        assert!(check_tier3_deprecated(&cfg).is_empty());
    }

    #[test]
    fn tier3_rejects_route_geo_and_nested_logical_rules() {
        let cfg = json!({
            "route": {
                "geoip": { "path": "geoip.db" },
                "geosite": { "path": "geosite.db" },
                "rules": [
                    { "geoip": ["cn"], "outbound": "direct" },
                    { "geosite": ["google"], "outbound": "proxy" },
                    { "source_geoip": ["private"], "outbound": "direct" },
                    {
                        "type": "logical",
                        "mode": "and",
                        "rules": [
                            { "domain_suffix": [".com"] },
                            {
                                "type": "logical",
                                "mode": "or",
                                "rules": [
                                    { "geosite": ["cn"] },
                                    { "geoip": ["cn"] },
                                    { "source_geoip": ["cn"] }
                                ]
                            }
                        ],
                        "outbound": "direct"
                    }
                ],
                "rule_set": [
                    { "tag": "rs1", "type": "remote", "url": "https://example.com/a.srs", "download_detour": "proxy" }
                ]
            }
        });
        let issues = check_tier3_deprecated(&cfg);
        let pointers: Vec<&str> = issues.iter().map(|i| i.pointer.as_str()).collect();
        assert!(issues.iter().all(|i| i.deprecated));
        assert!(pointers.contains(&"/route/geoip"));
        assert!(pointers.contains(&"/route/geosite"));
        assert!(pointers.contains(&"/route/rules/0/geoip"));
        assert!(pointers.contains(&"/route/rules/1/geosite"));
        assert!(pointers.contains(&"/route/rules/2/source_geoip"));
        assert!(pointers.contains(&"/route/rules/3/rules/1/rules/0/geosite"));
        assert!(pointers.contains(&"/route/rules/3/rules/1/rules/1/geoip"));
        assert!(pointers.contains(&"/route/rules/3/rules/1/rules/2/source_geoip"));
        assert!(pointers.contains(&"/route/rule_set/0/download_detour"));
    }

    #[test]
    fn tier3_rejects_dns_legacy_fields() {
        let cfg = json!({
            "dns": {
                "servers": [
                    { "tag": "legacy", "address": "https://1.1.1.1/dns-query" },
                    { "type": "local", "tag": "ok" }
                ],
                "fakeip": { "enabled": true, "inet4_range": "198.18.0.0/15" },
                "independent_cache": true
            }
        });
        let issues = check_tier3_deprecated(&cfg);
        let pointers: Vec<&str> = issues.iter().map(|i| i.pointer.as_str()).collect();
        assert!(pointers.contains(&"/dns/servers/0"));
        assert!(!pointers.contains(&"/dns/servers/1"));
        assert!(pointers.contains(&"/dns/fakeip"));
        assert!(pointers.contains(&"/dns/independent_cache"));
    }

    #[test]
    fn tier3_rejects_legacy_inbounds_outbounds_cache_and_services() {
        let cfg = json!({
            "inbounds": [
                {
                    "type": "mixed",
                    "tag": "in-0",
                    "sniff": true,
                    "sniff_override_destination": true,
                    "sniff_timeout": "300ms",
                    "domain_strategy": "prefer_ipv4",
                    "udp_disable_domain_unmapping": true,
                    "tls": {
                        "enabled": true,
                        "acme": { "domain": ["example.com"] }
                    }
                }
            ],
            "outbounds": [
                { "type": "block", "tag": "b" },
                { "type": "dns", "tag": "d" },
                { "type": "wireguard", "tag": "w" },
                { "type": "direct", "tag": "direct" }
            ],
            "experimental": {
                "cache_file": {
                    "enabled": true,
                    "store_rdrc": true,
                    "rdrc_timeout": "7d"
                }
            },
            "services": [
                { "type": "ccm", "tag": "ccm-svc" },
                { "type": "ocm", "tag": "ocm-svc" },
                { "type": "api", "tag": "api-svc" }
            ]
        });
        let issues = check_tier3_deprecated(&cfg);
        let pointers: Vec<&str> = issues.iter().map(|i| i.pointer.as_str()).collect();
        for expected in [
            "/inbounds/0/sniff",
            "/inbounds/0/sniff_override_destination",
            "/inbounds/0/sniff_timeout",
            "/inbounds/0/domain_strategy",
            "/inbounds/0/udp_disable_domain_unmapping",
            "/inbounds/0/tls/acme",
            "/outbounds/0/type",
            "/outbounds/1/type",
            "/outbounds/2/type",
            "/experimental/cache_file/store_rdrc",
            "/experimental/cache_file/rdrc_timeout",
            "/services/0/type",
            "/services/1/type",
        ] {
            assert!(
                pointers.contains(&expected),
                "expected deprecated pointer `{expected}` in {pointers:?}"
            );
        }
        assert_eq!(issues.len(), 13);
    }

    #[test]
    fn tier3_rejects_dns_outbound_service_acme_clash_ui_detour_and_legacy_tun_fields() {
        let cfg = json!({
            "dns": {
                "rules": [
                    { "outbound": "any", "server": "dns-local" },
                    {
                        "type": "logical",
                        "mode": "and",
                        "rules": [
                            { "domain": ["example.com"] },
                            {
                                "type": "logical",
                                "mode": "or",
                                "rules": [
                                    { "outbound": ["direct"] }
                                ]
                            }
                        ],
                        "server": "dns-local"
                    }
                ]
            },
            "route": {
                "rules": [
                    { "domain": ["example.com"], "outbound": "direct" }
                ]
            },
            "services": [
                {
                    "type": "api",
                    "tag": "api-with-acme",
                    "tls": {
                        "enabled": true,
                        "acme": { "domain": ["example.com"] }
                    }
                },
                {
                    "type": "api",
                    "tag": "api-clean",
                    "tls": { "enabled": false }
                }
            ],
            "experimental": {
                "clash_api": {
                    "external_controller": "127.0.0.1:9090",
                    "external_ui_download_detour": "proxy"
                }
            },
            "inbounds": [
                {
                    "type": "tun",
                    "tag": "tun-legacy",
                    "inet4_address": "172.19.0.1/30",
                    "inet6_address": "fdfe:dcba:9876::1/126",
                    "inet4_route_address": ["0.0.0.0/1"],
                    "inet6_route_address": ["::/1"],
                    "inet4_route_exclude_address": ["192.168.0.0/16"],
                    "inet6_route_exclude_address": ["fc00::/7"]
                },
                {
                    "type": "tun",
                    "tag": "tun-modern",
                    "address": ["172.19.0.1/30"],
                    "route_address": ["0.0.0.0/1"],
                    "route_exclude_address": ["192.168.0.0/16"]
                },
                {
                    "type": "mixed",
                    "tag": "mixed-non-tun",
                    "inet4_address": "127.0.0.1"
                }
            ]
        });

        let issues = check_tier3_deprecated(&cfg);
        let pointers: Vec<&str> = issues.iter().map(|i| i.pointer.as_str()).collect();
        assert!(issues.iter().all(|i| i.deprecated));
        for expected in [
            "/dns/rules/0/outbound",
            "/dns/rules/1/rules/1/rules/0/outbound",
            "/services/0/tls/acme",
            "/experimental/clash_api/external_ui_download_detour",
            "/inbounds/0/inet4_address",
            "/inbounds/0/inet6_address",
            "/inbounds/0/inet4_route_address",
            "/inbounds/0/inet6_route_address",
            "/inbounds/0/inet4_route_exclude_address",
            "/inbounds/0/inet6_route_exclude_address",
        ] {
            assert!(
                pointers.contains(&expected),
                "expected deprecated pointer `{expected}` in {pointers:?}"
            );
        }
        assert!(!pointers.contains(&"/route/rules/0/outbound"));
        assert!(!pointers.contains(&"/inbounds/2/inet4_address"));
        assert_eq!(issues.len(), 10);
    }

    #[test]
    fn real_sing_box_probe_and_schema_validation() {
        let bin = Path::new("/usr/bin/sing-box");
        if !bin.exists() {
            return;
        }
        let ver = probe_sing_box_binary(bin).expect("probe /usr/bin/sing-box");
        assert!(ver.supported, "expected >= 1.14, got {:?}", ver);

        let validator = load_schema_from_binary(bin).expect("load schema from /usr/bin/sing-box");
        let valid_cfg = json!({
            "outbounds": [
                { "type": "direct", "tag": "direct" }
            ],
            "services": [
                {
                    "type": "api",
                    "tag": "sbx-managed-api",
                    "listen": "127.0.0.1",
                    "listen_port": 0,
                    "secret": ""
                }
            ]
        });
        let issues = validator.validate(&valid_cfg);
        assert!(issues.is_empty(), "expected valid config, got {issues:?}");

        let invalid_cfg = json!({
            "outbounds": [
                { "type": "not-a-real-outbound-type", "tag": "bad" }
            ]
        });
        assert!(!validator.validate(&invalid_cfg).is_empty());
    }

    #[test]
    fn tier3_rejects_outbound_and_endpoint_domain_strategy_and_string_dns_servers() {
        let cfg = json!({
            "dns": {
                "servers": [
                    "https://1.1.1.1/dns-query",
                    "local",
                    { "type": "local", "tag": "dns-local" }
                ]
            },
            "outbounds": [
                {
                    "type": "vless",
                    "tag": "v1",
                    "server": "example.com",
                    "server_port": 443,
                    "uuid": "11111111-1111-1111-1111-111111111111",
                    "domain_strategy": "prefer_ipv4"
                },
                {
                    "type": "direct",
                    "tag": "direct"
                }
            ],
            "endpoints": [
                {
                    "type": "wireguard",
                    "tag": "wg-0",
                    "domain_strategy": "ipv4_only"
                }
            ]
        });

        let issues = check_tier3_deprecated(&cfg);
        let pointers: Vec<&str> = issues.iter().map(|i| i.pointer.as_str()).collect();
        assert!(issues.iter().all(|i| i.deprecated));
        assert!(pointers.contains(&"/dns/servers/0"));
        assert!(pointers.contains(&"/dns/servers/1"));
        assert!(!pointers.contains(&"/dns/servers/2"));
        assert!(pointers.contains(&"/outbounds/0/domain_strategy"));
        assert!(pointers.contains(&"/endpoints/0/domain_strategy"));
        assert_eq!(issues.len(), 4);
    }

    #[test]
    fn version_gated_certificate_sha256_rejected_below_1_15_and_allowed_on_1_15() {
        let cfg = json!({
            "inbounds": [
                {
                    "type": "mixed",
                    "tag": "in-0",
                    "tls": {
                        "enabled": true,
                        "certificate_sha256": ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="]
                    }
                }
            ],
            "outbounds": [
                {
                    "type": "hysteria2",
                    "tag": "hy2-0",
                    "server": "example.com",
                    "server_port": 443,
                    "password": "pw",
                    "tls": {
                        "enabled": true,
                        "certificate_sha256": ["BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="]
                    }
                }
            ]
        });

        let v114 = Version::new(1, 14, 3);
        let issues_114 = check_version_compatibility(&cfg, &v114);
        assert_eq!(issues_114.len(), 2);
        assert!(issues_114.iter().all(|i| !i.deprecated));
        assert!(
            issues_114
                .iter()
                .all(|i| i.message.contains("tls.certificate_sha256 requires sing-box >= 1.15.0"))
        );
        let ptrs: Vec<&str> = issues_114.iter().map(|i| i.pointer.as_str()).collect();
        assert!(ptrs.contains(&"/inbounds/0/tls/certificate_sha256"));
        assert!(ptrs.contains(&"/outbounds/0/tls/certificate_sha256"));

        let via_str = check_version_compatibility_str(&cfg, "1.14.0").unwrap();
        assert_eq!(via_str, issues_114);

        // 1.15.0-alpha.9 and 1.15.0 both support tls.certificate_sha256
        assert!(
            check_version_compatibility(&cfg, &Version::parse("1.15.0-alpha.9").unwrap())
                .is_empty()
        );
        assert!(check_version_compatibility(&cfg, &Version::new(1, 15, 0)).is_empty());

        // SingBoxSchemaValidator with target_version < 1.15.0 also emits the issue
        let permissive_schema = json!({ "type": "object" });
        let validator_114 = SingBoxSchemaValidator::from_schema_value(&permissive_schema)
            .unwrap()
            .with_target_version(Version::new(1, 14, 0));
        let val_issues = validator_114.validate(&cfg);
        assert_eq!(val_issues.len(), 2);
    }
}
