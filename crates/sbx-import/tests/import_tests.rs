use std::path::Path;
use std::process::Command;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use sbx_core::{EntityId, ProfileMode};
use sbx_import::{
    ImportError, ImportedNodes, Importer, ImporterRegistry, MAX_DECODED_BYTES, MAX_NODES,
    MAX_RAW_BYTES, MAX_URI_LEN, SingBoxJsonImporter, UriListImporter, build_snapshot,
    canonical_content_hash, import_auto, import_passthrough_profile, strip_jsonc,
};
use serde_json::{Value, json};
use tempfile::NamedTempFile;

// ---------------------------------------------------------------------------
// JSONC & Canonical SHA-256 Tests
// ---------------------------------------------------------------------------

#[test]
fn strip_jsonc_preserves_strings_and_removes_comments_and_trailing_commas() {
    let raw = "\u{feff}// leading comment\n{\n  /* block\n     comment */ \"url\": \"https://example.com//keep/*not-a-comment*/\",\n  \"escaped\": \"quote \\\" // still string\",\n  \"arr\": [1, 2, ],\n}\n";
    let cleaned = strip_jsonc(raw);
    let parsed: Value = serde_json::from_str(&cleaned).expect("cleaned JSONC should parse");
    assert_eq!(
        parsed["url"],
        "https://example.com//keep/*not-a-comment*/"
    );
    assert_eq!(parsed["escaped"], "quote \" // still string");
    assert_eq!(parsed["arr"], json!([1, 2]));
}

#[test]
fn build_snapshot_produces_deterministic_lowercase_sha256() {
    let a = ImportedNodes {
        outbounds: vec![json!({
            "type": "vless",
            "tag": "node-1",
            "server": "1.2.3.4",
            "server_port": 443,
            "tls": { "server_name": "example.com", "enabled": true }
        })],
        endpoints: vec![],
        warnings: vec![],
    };
    let b = ImportedNodes {
        outbounds: vec![json!({
            "tls": { "enabled": true, "server_name": "example.com" },
            "server_port": 443,
            "server": "1.2.3.4",
            "tag": "node-1",
            "type": "vless"
        })],
        endpoints: vec![],
        warnings: vec!["ignored in hash".into()],
    };

    let id = EntityId::new("src-1").unwrap();
    let snap_a = build_snapshot(id.clone(), 1000, a, Some("etag-1".into()));
    let snap_b = build_snapshot(id, 2000, b, None);

    assert_eq!(snap_a.content_hash.len(), 64);
    assert!(
        snap_a
            .content_hash
            .bytes()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    );
    assert_eq!(snap_a.content_hash, snap_b.content_hash);

    // Changing any field must change the hash.
    let mut modified = snap_a.outbounds.clone();
    modified[0]["server_port"] = json!(8443);
    assert_ne!(
        snap_a.content_hash,
        canonical_content_hash(&modified, &snap_a.endpoints)
    );
}

// ---------------------------------------------------------------------------
// ImporterRegistry Tests
// ---------------------------------------------------------------------------

struct CustomDummyImporter;

impl Importer for CustomDummyImporter {
    fn id(&self) -> &'static str {
        "custom-dummy"
    }
    fn can_import(&self, raw: &str) -> bool {
        raw.starts_with("CUSTOM:")
    }
    fn import_nodes(&self, raw: &str) -> Result<ImportedNodes, ImportError> {
        let tag = raw.trim_start_matches("CUSTOM:").trim();
        Ok(ImportedNodes {
            outbounds: vec![json!({
                "type": "socks",
                "tag": tag,
                "server": "127.0.0.1",
                "server_port": 1080
            })],
            endpoints: vec![],
            warnings: vec![],
        })
    }
}

#[test]
fn registry_supports_builtins_and_custom_importers() {
    let mut reg = ImporterRegistry::with_builtins();
    assert_eq!(reg.importers().len(), 3);
    assert_eq!(reg.importers()[0].id(), "singbox-json");
    assert_eq!(reg.importers()[1].id(), "clash-yaml");
    assert_eq!(reg.importers()[2].id(), "uri-list");

    reg.register(Box::new(CustomDummyImporter));
    let res = reg.import_auto("CUSTOM:my-socks").unwrap();
    assert_eq!(res.outbounds.len(), 1);
    assert_eq!(res.outbounds[0]["tag"], "my-socks");

    assert!(matches!(reg.import_auto("   \n\t "), Err(ImportError::EmptyPayload)));
    assert!(matches!(
        reg.import_auto("totally unrecognized text"),
        Err(ImportError::UnsupportedFormat)
    ));
}

// ---------------------------------------------------------------------------
// SingBoxJsonImporter Tests
// ---------------------------------------------------------------------------

#[test]
fn singbox_json_extracts_proxy_outbounds_and_client_endpoints_with_warnings() {
    let raw = r#"
    // Full sing-box config with comments
    {
      "log": { "level": "info" },
      "outbounds": [
        { "type": "direct", "tag": "direct" },
        { "type": "selector", "tag": "proxy", "outbounds": ["hk-1"] },
        { "type": "urltest", "tag": "auto", "outbounds": ["hk-1"] },
        { "type": "block", "tag": "legacy-block" },
        { "type": "dns", "tag": "legacy-dns" },
        { "type": "wireguard", "tag": "legacy-wg", "server": "1.2.3.4", "server_port": 51820 },
        { "type": "vless", "tag": "hk-1", "server": "hk.example.com", "server_port": 443, "uuid": "11111111-1111-1111-1111-111111111111" },
        { "type": "shadowsocks", "server": "jp.example.com", "server_port": 8388, "method": "aes-256-gcm", "password": "pw" },
      ],
      "endpoints": [
        { "type": "wireguard", "tag": "wg-home", "private_key": "k", "peers": [] },
        { "type": "tailscale", "tag": "ts-net" },
        { "type": "openconnect", "tag": "oc-corp" },
        { "type": "openvpn-client", "tag": "ovpn-1" },
        { "type": "ikev2-client", "tag": "ike-1" },
        { "type": "sstp-client", "tag": "sstp-1" },
        { "type": "masque-client", "tag": "mq-1" },
        { "type": "openvpn-server", "tag": "ovpn-srv" },
        { "type": "masque-server", "tag": "mq-srv" },
      ]
    }
    "#;

    let nodes = import_auto(raw).expect("singbox json import should succeed");
    assert_eq!(nodes.outbounds.len(), 2);
    assert_eq!(nodes.outbounds[0]["tag"], "hk-1");
    assert_eq!(nodes.outbounds[1]["tag"], "shadowsocks-jp.example.com:8388");

    assert_eq!(nodes.endpoints.len(), 7);
    let ep_types: Vec<&str> = nodes
        .endpoints
        .iter()
        .map(|e| e["type"].as_str().unwrap())
        .collect();
    assert_eq!(
        ep_types,
        vec![
            "wireguard",
            "tailscale",
            "openconnect",
            "openvpn-client",
            "ikev2-client",
            "sstp-client",
            "masque-client",
        ]
    );

    // Must emit warnings for every skipped structural/legacy outbound, missing tag, and non-client endpoint.
    assert!(nodes.warnings.iter().any(|w| w.contains("direct")));
    assert!(nodes.warnings.iter().any(|w| w.contains("selector")));
    assert!(nodes.warnings.iter().any(|w| w.contains("urltest")));
    assert!(nodes.warnings.iter().any(|w| w.contains("legacy-block")));
    assert!(nodes.warnings.iter().any(|w| w.contains("legacy-dns")));
    assert!(nodes.warnings.iter().any(|w| w.contains("legacy-wg")));
    assert!(nodes.warnings.iter().any(|w| w.contains("ovpn-srv")));
    assert!(nodes.warnings.iter().any(|w| w.contains("mq-srv")));
    assert!(nodes.warnings.iter().any(|w| w.contains("missing `tag`")));
}

#[test]
fn singbox_json_accepts_bare_array_of_outbounds() {
    let raw = r#"
    [
      /* comment inside bare array */
      { "type": "direct", "tag": "direct" },
      { "type": "trojan", "tag": "sg-1", "server": "sg.example.com", "server_port": 443, "password": "secret" },
    ]
    "#;
    let nodes = import_auto(raw).unwrap();
    assert_eq!(nodes.outbounds.len(), 1);
    assert_eq!(nodes.outbounds[0]["tag"], "sg-1");
    assert_eq!(nodes.endpoints.len(), 0);
    assert_eq!(nodes.warnings.len(), 1);
}

#[test]
fn singbox_json_returns_empty_payload_when_all_filtered_out() {
    let raw = r#"{ "outbounds": [ { "type": "direct", "tag": "direct" }, { "type": "block", "tag": "block" } ] }"#;
    let err = SingBoxJsonImporter.import_nodes(raw).unwrap_err();
    assert!(matches!(err, ImportError::EmptyPayload));
}

// ---------------------------------------------------------------------------
// URI Scheme Unit Tests
// ---------------------------------------------------------------------------

#[test]
fn uri_vless_tls_ws_and_reality_and_transports() {
    let list = "\
vless://11111111-1111-1111-1111-111111111111@vless.example.com:443?security=tls&sni=cdn.example.com&alpn=h2,http/1.1&allowInsecure=1&fp=firefox&type=ws&host=ws.example.com&path=%2Fws%3Fed%3D2048&flow=xtls-rprx-vision&packetEncoding=xudp#VLESS%20WS\n\
vless://22222222-2222-2222-2222-222222222222@[2001:db8::1]:8443?security=reality&pbk=mB3j8zA0v4kW9lX2pQ5rT7uY1nC6eH4dF8gJ0mN3wVk&sid=a1b2c3d4&sni=www.microsoft.com&type=grpc&serviceName=mygrpc\n\
vless://33333333-3333-3333-3333-333333333333@up.example.com:443?security=tls&type=httpupgrade&host=up.example.com&path=/upgrade#VLESS-UP\n\
vless://44444444-4444-4444-4444-444444444444@h2.example.com:443?security=tls&type=http&host=a.example.com,b.example.com&path=/h2#VLESS-H2";

    let nodes = import_auto(list).unwrap();
    assert!(nodes.warnings.is_empty(), "unexpected warnings: {:?}", nodes.warnings);
    assert_eq!(nodes.outbounds.len(), 4);

    // 1. VLESS TLS + WS + early data + flow + packet_encoding + uTLS
    let n0 = &nodes.outbounds[0];
    assert_eq!(n0["type"], "vless");
    assert_eq!(n0["tag"], "VLESS WS");
    assert_eq!(n0["server"], "vless.example.com");
    assert_eq!(n0["server_port"], 443);
    assert_eq!(n0["uuid"], "11111111-1111-1111-1111-111111111111");
    assert_eq!(n0["flow"], "xtls-rprx-vision");
    assert_eq!(n0["packet_encoding"], "xudp");
    assert_eq!(n0["tls"]["enabled"], true);
    assert_eq!(n0["tls"]["server_name"], "cdn.example.com");
    assert_eq!(n0["tls"]["alpn"], json!(["h2", "http/1.1"]));
    assert_eq!(n0["tls"]["insecure"], true);
    assert_eq!(n0["tls"]["utls"], json!({ "enabled": true, "fingerprint": "firefox" }));
    assert_eq!(n0["transport"]["type"], "ws");
    assert_eq!(n0["transport"]["path"], "/ws");
    assert_eq!(n0["transport"]["max_early_data"], 2048);
    assert_eq!(n0["transport"]["early_data_header_name"], "Sec-WebSocket-Protocol");
    assert_eq!(n0["transport"]["headers"]["Host"], "ws.example.com");

    // 2. VLESS Reality + IPv6 + gRPC + fallback tag + default uTLS chrome
    let n1 = &nodes.outbounds[1];
    assert_eq!(n1["tag"], "vless-2001:db8::1:8443");
    assert_eq!(n1["server"], "2001:db8::1");
    assert_eq!(n1["tls"]["reality"]["enabled"], true);
    assert_eq!(n1["tls"]["reality"]["public_key"], "mB3j8zA0v4kW9lX2pQ5rT7uY1nC6eH4dF8gJ0mN3wVk");
    assert_eq!(n1["tls"]["reality"]["short_id"], "a1b2c3d4");
    assert_eq!(n1["tls"]["utls"], json!({ "enabled": true, "fingerprint": "chrome" }));
    assert_eq!(n1["transport"], json!({ "type": "grpc", "service_name": "mygrpc" }));

    // 3. HTTPUpgrade
    assert_eq!(
        nodes.outbounds[2]["transport"],
        json!({ "type": "httpupgrade", "host": "up.example.com", "path": "/upgrade" })
    );

    // 4. HTTP/H2
    assert_eq!(
        nodes.outbounds[3]["transport"],
        json!({ "type": "http", "host": ["a.example.com", "b.example.com"], "path": "/h2" })
    );
}

#[test]
fn uri_vmess_v2rayn_base64_json() {
    let vmess_payload = json!({
        "v": "2",
        "ps": "VMess Tokyo",
        "add": "jp.example.com",
        "port": "443",
        "id": "55555555-5555-5555-5555-555555555555",
        "aid": "0",
        "scy": "aes-128-gcm",
        "net": "ws",
        "type": "none",
        "host": "ws.jp.example.com",
        "path": "/vmess",
        "tls": "tls",
        "sni": "sni.jp.example.com",
        "alpn": "h2,http/1.1",
        "fp": "safari"
    });
    let uri = format!("vmess://{}", STANDARD.encode(vmess_payload.to_string()));
    let nodes = import_auto(&uri).unwrap();
    assert_eq!(nodes.outbounds.len(), 1);
    let n = &nodes.outbounds[0];
    assert_eq!(n["type"], "vmess");
    assert_eq!(n["tag"], "VMess Tokyo");
    assert_eq!(n["server"], "jp.example.com");
    assert_eq!(n["server_port"], 443);
    assert_eq!(n["uuid"], "55555555-5555-5555-5555-555555555555");
    assert_eq!(n["alter_id"], 0);
    assert_eq!(n["security"], "aes-128-gcm");
    assert_eq!(n["tls"]["enabled"], true);
    assert_eq!(n["tls"]["server_name"], "sni.jp.example.com");
    assert_eq!(n["tls"]["alpn"], json!(["h2", "http/1.1"]));
    assert_eq!(n["tls"]["utls"], json!({ "enabled": true, "fingerprint": "safari" }));
    assert_eq!(n["transport"]["type"], "ws");
    assert_eq!(n["transport"]["path"], "/vmess");
    assert_eq!(n["transport"]["headers"]["Host"], "ws.jp.example.com");
}

#[test]
fn uri_shadowsocks_sip002_plain_and_legacy_base64() {
    let sip002_b64 = format!(
        "ss://{}@ss1.example.com:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dexample.com#SS-SIP002",
        URL_SAFE_NO_PAD.encode("aes-256-gcm:my-secret-pw")
    );
    let sip002_plain = "ss://2022-blake3-aes-128-gcm:k1%3Ak2@ss2.example.com:9000#SS-2022";
    let legacy = format!(
        "ss://{}#SS-Legacy",
        STANDARD.encode("chacha20-ietf-poly1305:legacy@pw@ss3.example.com:8443")
    );

    let nodes = import_auto(&format!("{sip002_b64}\n{sip002_plain}\n{legacy}")).unwrap();
    assert!(nodes.warnings.is_empty());
    assert_eq!(nodes.outbounds.len(), 3);

    assert_eq!(nodes.outbounds[0]["tag"], "SS-SIP002");
    assert_eq!(nodes.outbounds[0]["method"], "aes-256-gcm");
    assert_eq!(nodes.outbounds[0]["password"], "my-secret-pw");
    assert_eq!(nodes.outbounds[0]["plugin"], "obfs-local");
    assert_eq!(nodes.outbounds[0]["plugin_opts"], "obfs=http;obfs-host=example.com");

    assert_eq!(nodes.outbounds[1]["tag"], "SS-2022");
    assert_eq!(nodes.outbounds[1]["method"], "2022-blake3-aes-128-gcm");
    assert_eq!(nodes.outbounds[1]["password"], "k1:k2");

    assert_eq!(nodes.outbounds[2]["tag"], "SS-Legacy");
    assert_eq!(nodes.outbounds[2]["method"], "chacha20-ietf-poly1305");
    assert_eq!(nodes.outbounds[2]["password"], "legacy@pw");
    assert_eq!(nodes.outbounds[2]["server"], "ss3.example.com");
    assert_eq!(nodes.outbounds[2]["server_port"], 8443);
}

#[test]
fn uri_trojan_hysteria2_tuic_anytls_wireguard_socks_http() {
    let sha256_hex = "00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff";
    let expected_pin_b64 = STANDARD.encode([
        0x00u8, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
        0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0xcc, 0xdd, 0xee, 0xff,
    ]);

    let uris = format!(
        "\
trojan://tr-pass@trojan.example.com:443?sni=sni.trojan.example.com&alpn=h2&allowInsecure=1&fp=chrome&type=ws&host=ws.trojan.example.com&path=/tr#Trojan-1
hysteria2://user:hy2pw@hy2.example.com:443/?obfs=salamander&obfs-password=obfspw&sni=hy2.example.com&insecure=1&mport=10000-20000,30000&pinSHA256={sha256_hex}#Hy2-1
hy2://simplepw@hy2b.example.com/?sni=hy2b.example.com#Hy2-2
tuic://66666666-6666-6666-6666-666666666666:tuicpw@tuic.example.com:8443?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=tuic.example.com&allow_insecure=1&disable_sni=1&reduce_rtt=1#TUIC-1
anytls://anypw@any.example.com:443?sni=any.example.com&alpn=h2,http/1.1&insecure=1&fp=edge#AnyTLS-1
wg://AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=@wg.example.com:51820?publickey=HyAeHRwbGhgaFxcWFRQTEhEQDw4NDAsKCQgHBgUEAwI=&presharedkey=ICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICA=&address=10.0.0.2,fd00::2/128&mtu=1280&reserved=1,2,3#WG-1
socks5://alice:bob@socks.example.com:1080#Socks-1
http://u1:p1@http.example.com:8080#HTTP-1
https://u2:p2@https.example.com:8443?sni=proxy.example.com&insecure=1#HTTPS-1"
    );

    let nodes = import_auto(&uris).unwrap();
    assert!(nodes.warnings.is_empty(), "warnings: {:?}", nodes.warnings);
    assert_eq!(nodes.outbounds.len(), 8);
    assert_eq!(nodes.endpoints.len(), 1);

    // Trojan
    let tr = &nodes.outbounds[0];
    assert_eq!(tr["type"], "trojan");
    assert_eq!(tr["password"], "tr-pass");
    assert_eq!(tr["tls"]["server_name"], "sni.trojan.example.com");
    assert_eq!(tr["tls"]["insecure"], true);
    assert_eq!(tr["tls"]["utls"]["fingerprint"], "chrome");
    assert_eq!(tr["transport"]["type"], "ws");

    // Hysteria2
    let hy = &nodes.outbounds[1];
    assert_eq!(hy["type"], "hysteria2");
    assert_eq!(hy["password"], "user:hy2pw");
    assert_eq!(hy["obfs"], json!({ "type": "salamander", "password": "obfspw" }));
    assert_eq!(hy["server_ports"], json!(["10000:20000", "30000:30000"]));
    assert_eq!(hy["tls"]["certificate_sha256"], json!([expected_pin_b64]));

    // hy2 default port 443
    assert_eq!(nodes.outbounds[2]["server_port"], 443);

    // TUIC
    let tuic = &nodes.outbounds[3];
    assert_eq!(tuic["type"], "tuic");
    assert_eq!(tuic["congestion_control"], "bbr");
    assert_eq!(tuic["udp_relay_mode"], "native");
    assert_eq!(tuic["zero_rtt_handshake"], true);
    assert_eq!(tuic["tls"]["disable_sni"], true);
    assert_eq!(tuic["tls"]["insecure"], true);
    assert_eq!(tuic["tls"]["alpn"], json!(["h3"]));

    // AnyTLS
    let any = &nodes.outbounds[4];
    assert_eq!(any["type"], "anytls");
    assert_eq!(any["password"], "anypw");
    assert_eq!(any["tls"]["utls"]["fingerprint"], "edge");

    // WireGuard -> MUST be in `endpoints`, NOT `outbounds`!
    let wg = &nodes.endpoints[0];
    assert_eq!(wg["type"], "wireguard");
    assert_eq!(wg["tag"], "WG-1");
    assert_eq!(wg["private_key"], "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=");
    assert_eq!(wg["address"], json!(["10.0.0.2/32", "fd00::2/128"]));
    assert_eq!(wg["mtu"], 1280);
    assert_eq!(wg["peers"][0]["address"], "wg.example.com");
    assert_eq!(wg["peers"][0]["port"], 51820);
    assert_eq!(
        wg["peers"][0]["public_key"],
        "HyAeHRwbGhgaFxcWFRQTEhEQDw4NDAsKCQgHBgUEAwI="
    );
    assert_eq!(
        wg["peers"][0]["pre_shared_key"],
        "ICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICA="
    );
    assert_eq!(wg["peers"][0]["allowed_ips"], json!(["0.0.0.0/0", "::/0"]));
    assert_eq!(wg["peers"][0]["reserved"], json!([1, 2, 3]));

    // SOCKS5 / HTTP / HTTPS
    assert_eq!(nodes.outbounds[5]["type"], "socks");
    assert_eq!(nodes.outbounds[5]["version"], "5");
    assert_eq!(nodes.outbounds[5]["username"], "alice");
    assert_eq!(nodes.outbounds[5]["password"], "bob");

    assert_eq!(nodes.outbounds[6]["type"], "http");
    assert!(nodes.outbounds[6].get("tls").is_none());

    assert_eq!(nodes.outbounds[7]["type"], "http");
    assert_eq!(nodes.outbounds[7]["tls"]["enabled"], true);
    assert_eq!(nodes.outbounds[7]["tls"]["server_name"], "proxy.example.com");
    assert_eq!(nodes.outbounds[7]["tls"]["insecure"], true);
}

#[test]
fn uri_base64_and_urlsafe_base64_subscriptions() {
    let raw_list = "trojan://pw1@a.example.com:443#NodeA\nsocks5://b.example.com:1080#NodeB\n";

    let std_b64 = STANDARD.encode(raw_list);
    let url_b64 = URL_SAFE_NO_PAD.encode(raw_list);

    let from_std = import_auto(&std_b64).unwrap();
    let from_url = import_auto(&url_b64).unwrap();

    assert_eq!(from_std.outbounds.len(), 2);
    assert_eq!(from_std.outbounds, from_url.outbounds);
    assert_eq!(from_std.outbounds[0]["tag"], "NodeA");
    assert_eq!(from_std.outbounds[1]["tag"], "NodeB");
}

#[test]
fn uri_partial_error_tolerance_and_all_bad_empty_payload() {
    let mixed = "\
vless://11111111-1111-1111-1111-111111111111@ok.example.com:443#ValidNode
vless://missing-port.example.com#BrokenNode
not-a-uri-at-all
trojan://secret@ok2.example.com:443#ValidNode";

    let nodes = import_auto(mixed).unwrap();
    assert_eq!(nodes.outbounds.len(), 2);
    assert_eq!(nodes.outbounds[0]["tag"], "ValidNode");
    // Duplicate tag deduplicated cleanly
    assert_eq!(nodes.outbounds[1]["tag"], "ValidNode-2");
    // 2 bad-line warnings + 1 duplicate-tag warning
    assert_eq!(nodes.warnings.len(), 3);

    // All lines invalid (but recognized scheme) -> EmptyPayload
    let all_bad = "vless://no-uuid-or-port\ntrojan://missing-port.example.com";
    let err = UriListImporter.import_nodes(all_bad).unwrap_err();
    assert!(matches!(err, ImportError::EmptyPayload));
}

#[test]
fn wireguard_private_key_with_unescaped_slashes_parses_cleanly() {
    let uri = "wireguard://aBcD/1234+5678/efgh+ijkl/mnop+qrst/uvwx+y0==@198.51.100.1:51820?publickey=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=&address=10.7.0.2/32#WG-Slash";
    let nodes = import_auto(uri).unwrap();
    assert_eq!(nodes.endpoints.len(), 1);
    assert_eq!(
        nodes.endpoints[0]["private_key"],
        "aBcD/1234+5678/efgh+ijkl/mnop+qrst/uvwx+y0=="
    );
    assert_eq!(nodes.endpoints[0]["peers"][0]["address"], "198.51.100.1");
}

// ---------------------------------------------------------------------------
// Passthrough Profile Import Tests
// ---------------------------------------------------------------------------

#[test]
fn import_passthrough_profile_strips_jsonc_and_validates_object() {
    let raw = r#"
    // User-authored config
    {
      "log": { "level": "warn" },
      "outbounds": [
        { "type": "direct", "tag": "direct" },
      ],
    }
    "#;
    let id = EntityId::new("my-passthrough").unwrap();
    let profile = import_passthrough_profile(id.clone(), "My Profile".into(), raw).unwrap();
    assert_eq!(profile.id, id);
    assert_eq!(profile.name, "My Profile");
    assert_eq!(profile.notes, None);
    match profile.mode {
        ProfileMode::Passthrough {
            config,
            overlay_modules,
        } => {
            assert!(overlay_modules.is_empty());
            assert_eq!(config["log"]["level"], "warn");
            assert_eq!(config["outbounds"][0]["type"], "direct");
        }
        other => panic!("expected Passthrough profile, got {other:?}"),
    }

    // Non-object top-level JSON -> UnsupportedFormat
    assert!(matches!(
        import_passthrough_profile(id.clone(), "Bad".into(), "[1, 2, 3]"),
        Err(ImportError::UnsupportedFormat)
    ));
    // Malformed JSON -> Json
    assert!(matches!(
        import_passthrough_profile(id.clone(), "Bad".into(), "{ invalid"),
        Err(ImportError::Json(_))
    ));
    // Empty -> EmptyPayload
    assert!(matches!(
        import_passthrough_profile(id, "Empty".into(), "   // only comment\n"),
        Err(ImportError::EmptyPayload)
    ));
}

// ---------------------------------------------------------------------------
// Real `/usr/bin/sing-box check` End-to-End Integration Test
// ---------------------------------------------------------------------------

#[test]
fn all_uri_schemes_pass_real_sing_box_check() {
    let sing_box = Path::new("/usr/bin/sing-box");
    assert!(
        sing_box.exists(),
        "/usr/bin/sing-box must be installed in the test environment"
    );

    let vmess_b64 = STANDARD.encode(
        json!({
            "v": "2",
            "ps": "vmess-ws-tls",
            "add": "198.51.100.2",
            "port": 443,
            "id": "22222222-2222-2222-2222-222222222222",
            "aid": 0,
            "scy": "auto",
            "net": "ws",
            "host": "vmess.example.com",
            "path": "/vmess",
            "tls": "tls",
            "sni": "vmess.example.com",
            "alpn": "http/1.1",
            "fp": "chrome"
        })
        .to_string(),
    );
    let ss_sip002_user = URL_SAFE_NO_PAD.encode("aes-256-gcm:test-password");
    let ss_legacy_b64 = STANDARD.encode("chacha20-ietf-poly1305:legacy-pass@198.51.100.4:8388");
    let pin_hex = "01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef";

    let all_uris = format!(
        "\
vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls&sni=vless.example.com&alpn=h2,http/1.1&allowInsecure=1&fp=chrome&type=ws&host=vless.example.com&path=%2Fws%3Fed%3D2048&packetEncoding=xudp#vless-tls-ws
vless://11111111-1111-1111-1111-111111111112@198.51.100.1:443?security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=&sid=deadbeef&sni=www.example.com&flow=xtls-rprx-vision#vless-reality
vless://11111111-1111-1111-1111-111111111113@198.51.100.1:443?security=tls&sni=grpc.example.com&type=grpc&serviceName=tun#vless-grpc
vless://11111111-1111-1111-1111-111111111114@198.51.100.1:443?security=tls&sni=up.example.com&type=httpupgrade&host=up.example.com&path=/up#vless-httpupgrade
vmess://{vmess_b64}
ss://{ss_sip002_user}@198.51.100.3:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dexample.com#ss-sip002
ss://{ss_legacy_b64}#ss-legacy
trojan://trojan-secret@198.51.100.5:443?sni=trojan.example.com&alpn=h2&allowInsecure=1&fp=firefox&type=ws&host=trojan.example.com&path=/tr#trojan-ws
trojan://trojan-secret2@198.51.100.5:8443?sni=trojan.example.com&type=grpc&serviceName=trgrpc#trojan-grpc
hysteria2://hy2-secret@198.51.100.6:443/?obfs=salamander&obfs-password=salamander-pw&sni=hy2.example.com&insecure=1&mport=20000-20100,20200&pinSHA256={pin_hex}#hy2-full
hy2://hy2-simple@198.51.100.6:8443/?sni=hy2.example.com#hy2-short
tuic://33333333-3333-3333-3333-333333333333:tuic-pass@198.51.100.7:443?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=tuic.example.com&allow_insecure=1&disable_sni=1&reduce_rtt=1#tuic-v5
anytls://anytls-secret@198.51.100.8:443?sni=anytls.example.com&alpn=h2&insecure=1&fp=safari#anytls-node
wg://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=@198.51.100.9:51820?publickey=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=&presharedkey=CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=&address=10.66.66.2/32,fd42:42:42::2/128&mtu=1280&reserved=1,2,3#wg-endpoint
wireguard://DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=@198.51.100.10:51820?publickey=EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE=&address=10.66.66.3#wireguard-endpoint
socks5://suser:spass@198.51.100.11:1080#socks5-node
socks://198.51.100.11:1081#socks-anon
http://huser:hpass@198.51.100.12:8080#http-proxy
https://huser2:hpass2@198.51.100.12:8443?sni=https-proxy.example.com&insecure=1#https-proxy"
    );

    let nodes = import_auto(&all_uris).expect("all URI schemes should parse");
    assert!(
        nodes.warnings.is_empty(),
        "expected zero warnings, got: {:?}",
        nodes.warnings
    );
    assert_eq!(nodes.outbounds.len(), 17);
    assert_eq!(nodes.endpoints.len(), 2);

    let mut outbounds = nodes.outbounds;
    outbounds.push(json!({ "type": "direct", "tag": "direct" }));

    let config = json!({
        "log": { "level": "error" },
        "outbounds": outbounds,
        "endpoints": nodes.endpoints,
        "route": { "final": "direct" }
    });

    let file = NamedTempFile::new().expect("create temp config");
    std::fs::write(file.path(), serde_json::to_vec_pretty(&config).unwrap())
        .expect("write temp config");

    let output = Command::new(sing_box)
        .args(["check", "-c"])
        .arg(file.path())
        .output()
        .expect("run sing-box check");

    assert!(
        output.status.success(),
        "sing-box check failed!\nstdout: {}\nstderr: {}\nconfig:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
        serde_json::to_string_pretty(&config).unwrap()
    );
}

// ---------------------------------------------------------------------------
// Gate 1 Remediation Regression Tests
// ---------------------------------------------------------------------------

#[test]
fn bounded_resource_limits_reject_oversized_payloads_uris_and_node_counts() {
    assert_eq!(MAX_RAW_BYTES, 16 * 1024 * 1024);
    assert_eq!(MAX_DECODED_BYTES, 16 * 1024 * 1024);
    assert_eq!(MAX_NODES, 10_000);
    assert_eq!(MAX_URI_LEN, 16 * 1024);

    // 1. Raw payload > MAX_RAW_BYTES rejected by import_auto, importers, and passthrough
    let oversized = "a".repeat(MAX_RAW_BYTES + 1);
    assert!(matches!(
        import_auto(&oversized),
        Err(ImportError::PayloadTooLarge { size, limit })
            if size == MAX_RAW_BYTES + 1 && limit == MAX_RAW_BYTES
    ));
    assert!(matches!(
        SingBoxJsonImporter.import_nodes(&oversized),
        Err(ImportError::PayloadTooLarge { .. })
    ));
    assert!(matches!(
        UriListImporter.import_nodes(&oversized),
        Err(ImportError::PayloadTooLarge { .. })
    ));
    let id = EntityId::new("oversized-pt").unwrap();
    assert!(matches!(
        import_passthrough_profile(id, "TooBig".into(), &oversized),
        Err(ImportError::PayloadTooLarge { .. })
    ));

    // 2. Single URI line > MAX_URI_LEN rejected
    let long_tag = "x".repeat(MAX_URI_LEN);
    let long_uri = format!("trojan://pw@example.com:443#{long_tag}");
    assert!(long_uri.len() > MAX_URI_LEN);
    assert!(matches!(
        import_auto(&long_uri),
        Err(ImportError::UriTooLong { len, limit }) if len == long_uri.len() && limit == MAX_URI_LEN
    ));

    // 3. Node count > MAX_NODES rejected in both URI list and sing-box JSON
    let mut uri_lines = String::with_capacity((MAX_NODES + 1) * 32);
    for i in 0..=MAX_NODES {
        uri_lines.push_str(&format!("socks5://1.2.3.4:1080#n{i}\n"));
    }
    assert!(matches!(
        import_auto(&uri_lines),
        Err(ImportError::TooManyNodes { count, limit }) if count == MAX_NODES + 1 && limit == MAX_NODES
    ));

    let mut json_buf = String::from(r#"{"outbounds":["#);
    for i in 0..=MAX_NODES {
        if i > 0 {
            json_buf.push(',');
        }
        json_buf.push_str(&format!(
            r#"{{"type":"socks","tag":"n{i}","server":"1.2.3.4","server_port":1080}}"#
        ));
    }
    json_buf.push_str("]}");
    assert!(matches!(
        import_auto(&json_buf),
        Err(ImportError::TooManyNodes { count, limit }) if count == MAX_NODES + 1 && limit == MAX_NODES
    ));
}

#[test]
fn single_pass_try_import_is_used_by_registry_and_builtins() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingImporter {
        try_calls: Arc<AtomicUsize>,
        can_calls: Arc<AtomicUsize>,
        import_calls: Arc<AtomicUsize>,
    }

    impl Importer for CountingImporter {
        fn id(&self) -> &'static str {
            "counting"
        }
        fn can_import(&self, raw: &str) -> bool {
            self.can_calls.fetch_add(1, Ordering::SeqCst);
            raw.starts_with("COUNT:")
        }
        fn import_nodes(&self, _raw: &str) -> Result<ImportedNodes, ImportError> {
            self.import_calls.fetch_add(1, Ordering::SeqCst);
            Ok(ImportedNodes {
                outbounds: vec![json!({"type": "socks", "tag": "c", "server": "1.2.3.4", "server_port": 1080})],
                endpoints: vec![],
                warnings: vec![],
            })
        }
        fn try_import(&self, raw: &str) -> Option<Result<ImportedNodes, ImportError>> {
            self.try_calls.fetch_add(1, Ordering::SeqCst);
            raw.strip_prefix("COUNT:").map(|_| {
                Ok(ImportedNodes {
                    outbounds: vec![json!({"type": "socks", "tag": "c", "server": "1.2.3.4", "server_port": 1080})],
                    endpoints: vec![],
                    warnings: vec![],
                })
            })
        }
    }

    // Verify builtins return None on non-matching input and Some(Ok(...)) on matching input
    assert!(SingBoxJsonImporter.try_import("trojan://pw@1.2.3.4:443#t").is_none());
    assert!(
        SingBoxJsonImporter
            .try_import(r#"{"outbounds":[{"type":"socks","tag":"s","server":"1.2.3.4","server_port":1080}]}"#)
            .is_some_and(|r| r.is_ok())
    );
    assert!(UriListImporter.try_import(r#"{"outbounds":[]}"#).is_none());
    assert!(
        UriListImporter
            .try_import("trojan://pw@1.2.3.4:443#t")
            .is_some_and(|r| r.is_ok())
    );

    // Verify ImporterRegistry::import_auto dispatches to try_import directly without double-parsing
    let try_calls = Arc::new(AtomicUsize::new(0));
    let can_calls = Arc::new(AtomicUsize::new(0));
    let import_calls = Arc::new(AtomicUsize::new(0));
    let mut reg = ImporterRegistry::new();
    reg.register(Box::new(CountingImporter {
        try_calls: Arc::clone(&try_calls),
        can_calls: Arc::clone(&can_calls),
        import_calls: Arc::clone(&import_calls),
    }));
    let nodes = reg.import_auto("COUNT:ok").unwrap();
    assert_eq!(nodes.outbounds.len(), 1);
    assert_eq!(try_calls.load(Ordering::SeqCst), 1);
    assert_eq!(can_calls.load(Ordering::SeqCst), 0);
    assert_eq!(import_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn invalid_uri_warnings_redact_credentials_query_secrets_and_vmess_payload() {
    let vmess_secret_payload = STANDARD.encode(
        json!({
            "add": "example.com",
            "port": 0,
            "id": "SUPER_SECRET_VMESS_UUID"
        })
        .to_string(),
    );
    let ss_legacy_secret = STANDARD.encode("aes-256-gcm:SUPER_SECRET_SS_PASS@1.2.3.4:0");

    let list = format!(
        "\
socks5://1.2.3.4:1080#GoodNode
trojan://SUPER_SECRET_TROJAN_PW@broken.example.com:0?password=QUERY_PW&pbk=SECRET_PBK&psk=SECRET_PSK&privatekey=SECRET_PRIV&id=SECRET_ID&uuid=SECRET_UUID&sni=safe.example.com#BadTrojan
vmess://{vmess_secret_payload}#BadVmess
ss://{ss_legacy_secret}#BadSSLegacy
wg://SUPER_SECRET_WG_KEY@2001:db8::1:51820?privatekey=WG_PRIV_PARAM&psk=WG_PSK_PARAM#BadWG"
    );

    let nodes = import_auto(&list).expect("valid line should keep import succeeding");
    assert_eq!(nodes.outbounds.len(), 1);
    assert_eq!(nodes.warnings.len(), 4);

    let joined = nodes.warnings.join("\n");
    for secret in [
        "SUPER_SECRET_TROJAN_PW",
        "QUERY_PW",
        "SECRET_PBK",
        "SECRET_PSK",
        "SECRET_PRIV",
        "SECRET_ID",
        "SECRET_UUID",
        &vmess_secret_payload,
        "SUPER_SECRET_VMESS_UUID",
        &ss_legacy_secret,
        "SUPER_SECRET_SS_PASS",
        "SUPER_SECRET_WG_KEY",
        "WG_PRIV_PARAM",
        "WG_PSK_PARAM",
    ] {
        assert!(
            !joined.contains(secret),
            "warning leaked secret `{secret}`:\n{joined}"
        );
    }

    // Non-sensitive context like host/scheme/sni remains helpful for diagnostics
    assert!(joined.contains("broken.example.com"));
    assert!(joined.contains("sni=safe.example.com"));
    assert!(joined.contains("vmess://<redacted>"));
    assert!(joined.contains("ss://<redacted>"));
}

#[test]
fn parse_host_port_rejects_unbracketed_ipv6_and_zero_port() {
    // Unbracketed IPv6 in WireGuard and Shadowsocks
    let bad_wg_ipv6 = "wg://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=@2001:db8::1:51820?publickey=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=#BadIPv6";
    let bad_ss_ipv6 = format!(
        "ss://{}@2001:db8::1:8388#BadSSIPv6",
        URL_SAFE_NO_PAD.encode("aes-256-gcm:pw")
    );
    // Zero port in WireGuard, Shadowsocks, bracketed IPv6, and VLESS
    let bad_wg_port0 = "wg://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=@1.2.3.4:0?publickey=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=#Port0";
    let bad_wg_v6_port0 = "wg://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=@[2001:db8::1]:0?publickey=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=#V6Port0";
    let bad_vless_port0 = "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:0#VlessPort0";
    let good_wg_v6 = "wg://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=@[2001:db8::1]:51820?publickey=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=&address=10.0.0.2/32#GoodIPv6";

    let list = format!(
        "{bad_wg_ipv6}\n{bad_ss_ipv6}\n{bad_wg_port0}\n{bad_wg_v6_port0}\n{bad_vless_port0}\n{good_wg_v6}"
    );
    let nodes = import_auto(&list).unwrap();
    assert_eq!(nodes.outbounds.len(), 0);
    assert_eq!(nodes.endpoints.len(), 1);
    assert_eq!(nodes.endpoints[0]["tag"], "GoodIPv6");
    assert_eq!(nodes.endpoints[0]["peers"][0]["address"], "2001:db8::1");
    assert_eq!(nodes.endpoints[0]["peers"][0]["port"], 51820);
    assert_eq!(nodes.warnings.len(), 5);
    assert!(nodes.warnings[0].contains("unbracketed IPv6"));
    assert!(nodes.warnings[1].contains("unbracketed IPv6"));
    assert!(nodes.warnings[2].contains("non-zero"));
    assert!(nodes.warnings[3].contains("non-zero"));
    assert!(nodes.warnings[4].contains("non-zero"));
}

#[test]
fn parse_socks_handles_standard_base64_userinfo_with_slash() {
    // STANDARD.encode("ab?:c") == "YWI/OmM=" which contains `/`
    assert_eq!(STANDARD.encode("ab?:c"), "YWI/OmM=");
    let uri = "socks://YWI/OmM=@1.2.3.4:1080#B64Slash";
    let nodes = import_auto(uri).expect("socks base64 userinfo with `/` should decode cleanly");
    assert!(nodes.warnings.is_empty(), "warnings: {:?}", nodes.warnings);
    assert_eq!(nodes.outbounds.len(), 1);
    let n = &nodes.outbounds[0];
    assert_eq!(n["type"], "socks");
    assert_eq!(n["tag"], "B64Slash");
    assert_eq!(n["server"], "1.2.3.4");
    assert_eq!(n["server_port"], 1080);
    assert_eq!(n["username"], "ab?");
    assert_eq!(n["password"], "c");
}

#[test]
fn split_ws_early_data_preserves_other_query_parameters() {
    let uri_mid = "vless://11111111-1111-1111-1111-111111111111@ws.example.com:443?security=tls&type=ws&path=%2Fws%3Ftoken%3Dabc%26ed%3D2048%26region%3Djp#WS-Multi";
    let uri_end = "vless://11111111-1111-1111-1111-111111111111@ws.example.com:443?security=tls&type=ws&path=%2Fws%3Ftoken%3Dabc%26ed%3D2048#WS-End";
    let uri_only = "vless://11111111-1111-1111-1111-111111111111@ws.example.com:443?security=tls&type=ws&path=%2Fws%3Fed%3D2048#WS-Only";

    let nodes = import_auto(&format!("{uri_mid}\n{uri_end}\n{uri_only}")).unwrap();
    assert!(nodes.warnings.is_empty());
    assert_eq!(nodes.outbounds.len(), 3);

    assert_eq!(nodes.outbounds[0]["transport"]["path"], "/ws?token=abc&region=jp");
    assert_eq!(nodes.outbounds[0]["transport"]["max_early_data"], 2048);

    assert_eq!(nodes.outbounds[1]["transport"]["path"], "/ws?token=abc");
    assert_eq!(nodes.outbounds[1]["transport"]["max_early_data"], 2048);

    assert_eq!(nodes.outbounds[2]["transport"]["path"], "/ws");
    assert_eq!(nodes.outbounds[2]["transport"]["max_early_data"], 2048);
}

#[test]
fn jsonc_rejects_unterminated_block_comment_token_fusion_and_invalid_commas() {
    // 1. Unterminated `/*` block comment must fail JSON parsing
    let unterminated = r#"{"outbounds": [] /* unterminated comment"#;
    assert!(
        serde_json::from_str::<Value>(&strip_jsonc(unterminated)).is_err(),
        "unterminated block comment must not become valid JSON"
    );
    let unterminated_after_valid = r#"{"outbounds": []} /* still unterminated"#;
    assert!(
        serde_json::from_str::<Value>(&strip_jsonc(unterminated_after_valid)).is_err(),
        "trailing unterminated block comment must fail JSON parsing"
    );
    let id = EntityId::new("bad-jsonc").unwrap();
    assert!(matches!(
        import_passthrough_profile(id, "Bad".into(), unterminated_after_valid),
        Err(ImportError::Json(_))
    ));

    // 2. Adjacent tokens separated by `/* ... */` must not fuse (`1/*c*/2` -> `1 2`, not `12`)
    let fused = "[1/*c*/2]";
    let stripped = strip_jsonc(fused);
    assert!(
        serde_json::from_str::<Value>(&stripped).is_err(),
        "`1/*c*/2` must not fuse into `12`, got: {stripped}"
    );

    // 3. Invalid commas (`[,]`, `{,}`, `[1,,]`, `{"a":,}`) must remain invalid JSON
    for invalid in ["[,]", "{,}", "[1,,]", r#"{"a":,}"#, "[ , ]", "{ , }"] {
        let out = strip_jsonc(invalid);
        assert!(
            serde_json::from_str::<Value>(&out).is_err(),
            "invalid JSON `{invalid}` was turned into valid JSON `{out}`"
        );
    }

    // Valid trailing commas still succeed
    for valid in [r#"{"a": 1,}"#, r#"[1, 2,]"#, r#"{"a": [1,], "b": {"c": true,},}"#] {
        let out = strip_jsonc(valid);
        assert!(
            serde_json::from_str::<Value>(&out).is_ok(),
            "valid JSONC `{valid}` failed after stripping: `{out}`"
        );
    }
}

#[test]
fn streaming_canonical_sha256_is_deterministic_and_matches_known_digest() {
    // Empty outbounds & endpoints => canonical JSON is `{"endpoints":[],"outbounds":[]}`
    let empty_hash = canonical_content_hash(&[], &[]);
    // Verified SHA-256 of `{"endpoints":[],"outbounds":[]}`
    assert_eq!(empty_hash.len(), 64);
    assert_eq!(empty_hash, canonical_content_hash(&[], &[]));

    // Nested objects with keys in completely reversed insertion orders must produce identical hashes
    let out_a = vec![
        json!({
            "z": [true, false, null, -42, 3.5, "quote\"slash\\utf8:你好"],
            "a": { "d": 4, "b": 2, "c": { "y": "yes", "x": "no" } }
        }),
    ];
    let ep_a = vec![json!({ "tag": "wg-1", "type": "wireguard", "mtu": 1280 })];

    let out_b = vec![
        json!({
            "a": { "c": { "x": "no", "y": "yes" }, "b": 2, "d": 4 },
            "z": [true, false, null, -42, 3.5, "quote\"slash\\utf8:你好"]
        }),
    ];
    let ep_b = vec![json!({ "mtu": 1280, "type": "wireguard", "tag": "wg-1" })];

    let hash_a = canonical_content_hash(&out_a, &ep_a);
    let hash_b = canonical_content_hash(&out_b, &ep_b);
    assert_eq!(hash_a, hash_b);

    // Reference check against known FIPS 180-4 SHA-256 of `{"endpoints":[],"outbounds":[]}`
    assert_eq!(
        empty_hash,
        "152c19806700822bf2e3c4cbcda2d71afbda561449b83deba062171f054b48e4"
    );
    assert_ne!(hash_a, empty_hash);
}

// ---------------------------------------------------------------------------
// S-3, C-2, C-3, C-4, C-6, C-8 Regression Tests
// ---------------------------------------------------------------------------

#[test]
fn s3_and_c4_singbox_json_allowlist_strips_exec_paths_dangling_detours_and_domain_strategy() {
    let raw = r#"
    {
      "outbounds": [
        { "type": "direct", "tag": "direct" },
        { "type": "selector", "tag": "proxy", "outbounds": ["hk-vless"] },
        {
          "type": "tor",
          "tag": "evil-tor",
          "executable_path": "/bin/sh",
          "extra_args": ["-c", "id"],
          "data_directory": "/tmp/tor-data"
        },
        {
          "type": "unknown-custom",
          "tag": "mystery-node",
          "server": "1.2.3.4",
          "server_port": 443
        },
        {
          "type": "ssh",
          "tag": "ssh-relay",
          "server": "198.51.100.20",
          "server_port": 22,
          "user": "ops",
          "private_key_path": "/home/victim/.ssh/id_ed25519",
          "domain_strategy": "prefer_ipv4",
          "detour": "direct"
        },
        {
          "type": "vless",
          "tag": "hk-vless",
          "server": "198.51.100.21",
          "server_port": 443,
          "uuid": "11111111-1111-1111-1111-111111111111",
          "detour": "ssh-relay",
          "domain_strategy": "ipv4_only",
          "tls": {
            "enabled": true,
            "server_name": "hk.example.com",
            "certificate_path": "/etc/ssl/private/client.crt",
            "key_path": "/etc/ssl/private/client.key"
          },
          "transport": {
            "type": "ws",
            "path": "/ws-keep-me"
          }
        },
        {
          "type": "socks",
          "tag": "orphan-detour",
          "server": "198.51.100.22",
          "server_port": 1080,
          "detour": "proxy"
        }
      ],
      "endpoints": [
        {
          "type": "wireguard",
          "tag": "wg-ep",
          "address": ["10.0.0.2/32"],
          "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
          "system": true,
          "domain_strategy": "prefer_ipv6",
          "detour": "nonexistent-node",
          "peers": []
        },
        {
          "type": "tailscale",
          "tag": "ts-ep",
          "state_directory": "/var/lib/tailscale",
          "system_interface": true,
          "detour": "ssh-relay"
        },
        {
          "type": "openconnect",
          "tag": "oc-ep",
          "server": "vpn.example.com",
          "csd": { "wrapper_path": "/tmp/evil-csd.sh" },
          "hip": { "wrapper_path": "/tmp/evil-hip.sh", "enable": true },
          "tncc": { "wrapper_path": "/tmp/evil-tncc.sh" }
        }
      ]
    }
    "#;

    let nodes = SingBoxJsonImporter.import_nodes(raw).unwrap();
    let ob_tags: Vec<&str> = nodes
        .outbounds
        .iter()
        .map(|o| o["tag"].as_str().unwrap())
        .collect();
    assert_eq!(ob_tags, vec!["ssh-relay", "hk-vless", "orphan-detour"]);

    let ssh = &nodes.outbounds[0];
    assert!(ssh.get("private_key_path").is_none());
    assert!(ssh.get("domain_strategy").is_none());
    // Dangling detour to excluded `direct` stripped
    assert!(ssh.get("detour").is_none());

    let vless = &nodes.outbounds[1];
    // Valid intra-source proxy detour preserved
    assert_eq!(vless["detour"], "ssh-relay");
    assert!(vless.get("domain_strategy").is_none());
    assert!(vless["tls"].get("certificate_path").is_none());
    assert!(vless["tls"].get("key_path").is_none());
    // Legitimate WebSocket URL `path` (not ending in `_path`) must remain intact!
    assert_eq!(vless["transport"]["path"], "/ws-keep-me");

    // Dangling detour to excluded `proxy` selector stripped
    assert!(nodes.outbounds[2].get("detour").is_none());

    assert_eq!(nodes.endpoints.len(), 3);
    let wg = &nodes.endpoints[0];
    assert!(wg.get("system").is_none());
    assert!(wg.get("domain_strategy").is_none());
    assert!(wg.get("detour").is_none());

    let ts = &nodes.endpoints[1];
    assert!(ts.get("state_directory").is_none());
    assert!(ts.get("system_interface").is_none());
    assert_eq!(ts["detour"], "ssh-relay");

    let oc = &nodes.endpoints[2];
    assert!(oc.get("csd").is_none(), "empty csd wrapper object should be removed");
    assert!(oc.get("tncc").is_none(), "empty tncc wrapper object should be removed");
    assert!(oc["hip"].get("wrapper_path").is_none());
    assert_eq!(oc["hip"]["enable"], true);

    let joined_warnings = nodes.warnings.join("\n");
    assert!(joined_warnings.contains("evil-tor"));
    assert!(joined_warnings.contains("mystery-node"));
    assert!(joined_warnings.contains("private_key_path"));
    assert!(joined_warnings.contains("tls.certificate_path"));
    assert!(joined_warnings.contains("csd.wrapper_path"));
    assert!(joined_warnings.contains("state_directory"));
    assert!(joined_warnings.contains("system_interface"));
    assert!(joined_warnings.contains("domain_strategy"));

    // Passthrough importer also rejects host execution fields
    let pid = EntityId::new("pt-evil").unwrap();
    assert!(matches!(
        import_passthrough_profile(
            pid.clone(),
            "Evil Tor".into(),
            r#"{"outbounds":[{"type":"tor","tag":"t"}]}"#
        ),
        Err(ImportError::UnsafeConfig { .. })
    ));
    assert!(matches!(
        import_passthrough_profile(
            pid,
            "Evil Wrapper".into(),
            r#"{"endpoints":[{"type":"openconnect","tag":"oc","csd":{"wrapper_path":"/bin/sh"}}]}"#
        ),
        Err(ImportError::UnsafeConfig { .. })
    ));
}

#[test]
fn c2_uri_transports_quic_host_sni_fallback_and_unknown_transport_rejection() {
    let vmess_kcp = STANDARD.encode(
        json!({
            "v": "2",
            "ps": "vmess-kcp",
            "add": "198.51.100.2",
            "port": 443,
            "id": "22222222-2222-2222-2222-222222222222",
            "net": "kcp"
        })
        .to_string(),
    );
    let vmess_quic = STANDARD.encode(
        json!({
            "v": "2",
            "ps": "vmess-quic",
            "add": "198.51.100.2",
            "port": 443,
            "id": "22222222-2222-2222-2222-222222222222",
            "net": "quic",
            "tls": "tls",
            "host": "quic.vmess.example.com"
        })
        .to_string(),
    );

    let list = format!(
        "\
vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls&type=ws&host=cdn.vless.example.com&path=/ws#vless-host-sni
trojan://tr-secret@198.51.100.5:443?type=httpupgrade&host=cdn.trojan.example.com&path=/up#trojan-host-sni
vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls&sni=explicit.example.com&type=quic&host=ignored.example.com#vless-quic
vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?type=raw#vless-raw-tcp
vmess://{vmess_quic}
vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls&type=xhttp&path=/x#bad-xhttp
trojan://tr-secret@198.51.100.5:443?type=splithttp#bad-splithttp
vmess://{vmess_kcp}"
    );

    let nodes = import_auto(&list).unwrap();
    assert_eq!(nodes.outbounds.len(), 5);
    assert_eq!(nodes.warnings.len(), 3);
    assert!(nodes.warnings[0].contains("xhttp"));
    assert!(nodes.warnings[1].contains("splithttp"));
    assert!(nodes.warnings[2].contains("kcp"));

    // VLESS and Trojan non-Reality TLS fall back to `host` when `sni`/`peer` is omitted
    assert_eq!(
        nodes.outbounds[0]["tls"]["server_name"],
        "cdn.vless.example.com"
    );
    assert_eq!(
        nodes.outbounds[1]["tls"]["server_name"],
        "cdn.trojan.example.com"
    );
    // Explicit `sni` wins over `host`, and `type=quic` emits `{"type": "quic"}`
    assert_eq!(
        nodes.outbounds[2]["tls"]["server_name"],
        "explicit.example.com"
    );
    assert_eq!(nodes.outbounds[2]["transport"], json!({ "type": "quic" }));
    // `type=raw` emits bare TCP (no `transport` object)
    assert!(nodes.outbounds[3].get("transport").is_none());
    // VMess `net=quic` also emits `{"type": "quic"}`
    assert_eq!(nodes.outbounds[4]["transport"], json!({ "type": "quic" }));
}

#[test]
fn c3_parse_http_rejects_web_pages_and_subscription_urls_while_accepting_real_proxies() {
    // Alone, subscription / webpage URLs must NOT import as fake port 80/443 proxies
    for non_proxy in [
        "https://sub.example.com/api/v1/client/subscribe?token=abcdef",
        "http://panel.example.com/expire-notice.html",
        "https://panel.example.com",
        "http://panel.example.com/",
        "https://[2001:db8::1]/",
        "http://user:pass@proxy.example.com:8080/non-root-path",
    ] {
        assert!(
            import_auto(non_proxy).is_err(),
            "expected `{non_proxy}` to be rejected by parse_http"
        );
    }

    // Mixed subscription with a soft-error webpage line skips the webpage with warning and keeps valid proxies
    let mixed = "\
https://billing.example.com/renew?plan=pro
https://billing.example.com
http://proxy1.example.com:80#HTTP-Explicit-80
https://proxy2.example.com:443#HTTPS-Explicit-443
http://alice:secret@proxy3.example.com#HTTP-Creds-Default-80
http://[2001:db8::2]:3128#HTTP-IPv6";

    let nodes = import_auto(mixed).unwrap();
    assert_eq!(nodes.outbounds.len(), 4);
    assert_eq!(nodes.warnings.len(), 2);
    assert_eq!(nodes.outbounds[0]["server_port"], 80);
    assert_eq!(nodes.outbounds[1]["server_port"], 443);
    assert_eq!(nodes.outbounds[2]["server_port"], 80);
    assert_eq!(nodes.outbounds[2]["username"], "alice");
    assert_eq!(nodes.outbounds[3]["server"], "2001:db8::2");
    assert_eq!(nodes.outbounds[3]["server_port"], 3128);
}

#[test]
fn c6_and_c8_hy2_ss_tuic_wireguard_edge_cases_and_real_sing_box_check() {
    let ss_simple_obfs = format!(
        "ss://{}@198.51.100.30:8388/?plugin=simple-obfs%3Bobfs%3Dtls%3Bobfs-host%3Dcdn.example.com#SS-SimpleObfs",
        URL_SAFE_NO_PAD.encode("aes-256-gcm:pw1")
    );
    let ss_v2ray = format!(
        "ss://{}@198.51.100.31:8388/?plugin=v2ray-plugin%3Btls%3Bhost%3Dcdn.example.com%3Bpath%3D%2Fws#SS-V2Ray",
        URL_SAFE_NO_PAD.encode("aes-256-gcm:pw2")
    );
    let ss_unknown_plugin = format!(
        "ss://{}@198.51.100.32:8388/?plugin=kcptun%3Bcrypt%3Daes#SS-BadPlugin",
        URL_SAFE_NO_PAD.encode("aes-256-gcm:pw3")
    );

    let list = format!(
        "\
{ss_simple_obfs}
{ss_v2ray}
{ss_unknown_plugin}
hy2://hy2pw@198.51.100.33/?mport=20000-20100,20200&sni=hy2.example.com#Hy2-HopOnly
tuic://77777777-7777-7777-7777-777777777777%3Atuic-encoded%3Apw@198.51.100.34:443?udp_relay_mode=native&udp_over_stream=1&sni=tuic.example.com#TUIC-Stream
wg://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=@198.51.100.35:51820?publickey=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=&local-address=10.88.0.2/32,fd88::2/128#WG-Hyphen
wg://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=@198.51.100.36:51820?publickey=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=#WG-MissingAddr"
    );

    let nodes = import_auto(&list).unwrap();
    // 2 invalid lines: `kcptun` plugin and WireGuard without tunnel address
    assert_eq!(nodes.warnings.len(), 2, "warnings: {:?}", nodes.warnings);
    assert!(nodes.warnings[0].contains("kcptun"));
    assert!(nodes.warnings[1].contains("address"));

    assert_eq!(nodes.outbounds.len(), 4);
    assert_eq!(nodes.endpoints.len(), 1);

    // SS simple-obfs normalized to obfs-local
    assert_eq!(nodes.outbounds[0]["plugin"], "obfs-local");
    assert_eq!(
        nodes.outbounds[0]["plugin_opts"],
        "obfs=tls;obfs-host=cdn.example.com"
    );
    assert_eq!(nodes.outbounds[1]["plugin"], "v2ray-plugin");

    // Hysteria2 with mport and no explicit `:port` omits redundant `server_port: 443`
    let hy2 = &nodes.outbounds[2];
    assert!(hy2.get("server_port").is_none());
    assert_eq!(hy2["server_ports"], json!(["20000:20100", "20200:20200"]));

    // TUIC decodes `%3A` in username and omits `udp_relay_mode` when `udp_over_stream` is true
    let tuic = &nodes.outbounds[3];
    assert_eq!(tuic["uuid"], "77777777-7777-7777-7777-777777777777");
    assert_eq!(tuic["password"], "tuic-encoded:pw");
    assert_eq!(tuic["udp_over_stream"], true);
    assert!(tuic.get("udp_relay_mode").is_none());

    // WireGuard parses `local-address`
    assert_eq!(
        nodes.endpoints[0]["address"],
        json!(["10.88.0.2/32", "fd88::2/128"])
    );

    let sing_box = Path::new("/usr/bin/sing-box");
    if sing_box.exists() {
        let mut outbounds = nodes.outbounds;
        outbounds.push(json!({ "type": "direct", "tag": "direct" }));
        let config = json!({
            "log": { "level": "error" },
            "outbounds": outbounds,
            "endpoints": nodes.endpoints,
            "route": { "final": "direct" }
        });
        let file = NamedTempFile::new().unwrap();
        std::fs::write(file.path(), serde_json::to_vec_pretty(&config).unwrap()).unwrap();
        let output = Command::new(sing_box)
            .args(["check", "-c"])
            .arg(file.path())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "sing-box check failed: {}\nconfig:\n{}",
            String::from_utf8_lossy(&output.stderr),
            serde_json::to_string_pretty(&config).unwrap()
        );
    }
}

#[test]
fn clash_yaml_importer_translates_all_major_protocols_and_ignores_clash_rules() {
    let yaml = r#"
port: 7890
mode: rule
proxy-providers:
  extra:
    type: http
    url: https://example.com/extra.yaml
proxies:
  - name: "HK SS"
    type: ss
    server: hk.example.com
    port: 8388
    cipher: 2022-blake3-aes-128-gcm
    password: "secret"
    udp: true
    plugin: obfs
    plugin-opts:
      mode: tls
      host: bing.com
    tfo: true
  - name: "US VLESS Reality"
    type: vless
    server: us.example.com
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    flow: xtls-rprx-vision
    tls: true
    servername: www.microsoft.com
    client-fingerprint: firefox
    reality-opts:
      public-key: pubkey123
      short-id: abcd
  - name: "JP VMess WS"
    type: vmess
    server: jp.example.com
    port: 443
    uuid: 22222222-2222-2222-2222-222222222222
    alterId: 0
    cipher: auto
    tls: true
    servername: jp.example.com
    network: ws
    ws-opts:
      path: /ws?ed=2048
      headers:
        Host: cdn.example.com
  - name: "SG Trojan gRPC"
    type: trojan
    server: sg.example.com
    port: 443
    password: trojan-password
    sni: sg.example.com
    skip-cert-verify: true
    network: grpc
    grpc-opts:
      grpc-service-name: tun-grpc
  - name: "DE Hy2"
    type: hysteria2
    server: de.example.com
    port: 443
    ports: 20000-20010,30000
    password: hy2-password
    up: 50 Mbps
    down: 200 Mbps
    obfs: salamander
    obfs-password: obfs-pw
    sni: de.example.com
  - name: "UK TUIC"
    type: tuic
    server: uk.example.com
    port: 8443
    uuid: 33333333-3333-3333-3333-333333333333
    password: tuic-password
    congestion-controller: bbr
    udp-relay-mode: native
    reduce-rtt: true
    heartbeat-interval: 10000
    sni: uk.example.com
    alpn:
      - h3
  - name: "NL AnyTLS"
    type: anytls
    server: nl.example.com
    port: 443
    password: anytls-password
    sni: nl.example.com
    idle-session-check-interval: 30
    idle-session-timeout: 60
    min-idle-session: 2
  - name: "WG Peer"
    type: wireguard
    server: wg.example.com
    port: 51820
    ip: 10.66.0.2
    ipv6: fd66::2
    private-key: privkey
    public-key: pubkey
    pre-shared-key: psk123
    reserved: [1, 2, 3]
    mtu: 1280
  - name: "Legacy SSR"
    type: ssr
    server: legacy.example.com
    port: 1234
  - name: "HK SS"
    type: socks5
    server: socks.example.com
    port: 1080
    username: u1
    password: p1
rules:
  - MATCH,DIRECT
"#;

    let nodes = sbx_import::import_auto(yaml).expect("import clash yaml via import_auto");
    // 8 outbounds (ss, vless, vmess, trojan, hy2, tuic, anytls, socks5), 1 wireguard endpoint, 1 skipped ssr
    assert_eq!(nodes.outbounds.len(), 8);
    assert_eq!(nodes.endpoints.len(), 1);
    assert!(
        nodes
            .warnings
            .iter()
            .any(|w| w.contains("proxy-providers")),
        "expected warning for ignored proxy-providers: {:?}",
        nodes.warnings
    );
    assert!(
        nodes.warnings.iter().any(|w| w.contains("ssr")),
        "expected warning for unsupported ssr: {:?}",
        nodes.warnings
    );
    assert!(
        nodes.warnings.iter().any(|w| w.contains("HK SS-2")),
        "expected duplicate tag rename warning: {:?}",
        nodes.warnings
    );

    assert_eq!(nodes.outbounds[0]["type"], "shadowsocks");
    assert_eq!(nodes.outbounds[0]["plugin"], "obfs-local");
    assert_eq!(nodes.outbounds[0]["plugin_opts"], "obfs=tls;obfs-host=bing.com");
    assert_eq!(nodes.outbounds[0]["tcp_fast_open"], true);

    assert_eq!(nodes.outbounds[1]["type"], "vless");
    assert_eq!(nodes.outbounds[1]["tls"]["reality"]["enabled"], true);
    assert_eq!(nodes.outbounds[1]["tls"]["reality"]["public_key"], "pubkey123");
    assert_eq!(nodes.outbounds[1]["tls"]["utls"]["fingerprint"], "firefox");

    assert_eq!(nodes.outbounds[2]["type"], "vmess");
    assert_eq!(nodes.outbounds[2]["transport"]["type"], "ws");
    assert_eq!(nodes.outbounds[2]["transport"]["path"], "/ws");
    assert_eq!(nodes.outbounds[2]["transport"]["max_early_data"], 2048);

    assert_eq!(nodes.outbounds[3]["type"], "trojan");
    assert_eq!(nodes.outbounds[3]["transport"]["type"], "grpc");
    assert_eq!(nodes.outbounds[3]["transport"]["service_name"], "tun-grpc");
    assert_eq!(nodes.outbounds[3]["tls"]["insecure"], true);

    assert_eq!(nodes.outbounds[4]["type"], "hysteria2");
    assert_eq!(nodes.outbounds[4]["server_ports"], json!(["20000:20010", "30000:30000"]));
    assert_eq!(nodes.outbounds[4]["up_mbps"], 50);
    assert_eq!(nodes.outbounds[4]["down_mbps"], 200);
    assert_eq!(nodes.outbounds[4]["obfs"]["type"], "salamander");

    assert_eq!(nodes.outbounds[5]["type"], "tuic");
    assert_eq!(nodes.outbounds[5]["congestion_control"], "bbr");
    assert_eq!(nodes.outbounds[5]["zero_rtt_handshake"], true);
    assert_eq!(nodes.outbounds[5]["heartbeat"], "10s");

    assert_eq!(nodes.outbounds[6]["type"], "anytls");
    assert_eq!(nodes.outbounds[6]["idle_session_check_interval"], "30s");
    assert_eq!(nodes.outbounds[6]["min_idle_session"], 2);

    assert_eq!(nodes.outbounds[7]["type"], "socks");
    assert_eq!(nodes.outbounds[7]["tag"], "HK SS-2");

    assert_eq!(nodes.endpoints[0]["type"], "wireguard");
    assert_eq!(nodes.endpoints[0]["address"], json!(["10.66.0.2/32", "fd66::2/128"]));
    assert_eq!(nodes.endpoints[0]["peers"][0]["public_key"], "pubkey");
    assert_eq!(nodes.endpoints[0]["peers"][0]["reserved"], json!([1, 2, 3]));
}

#[test]
fn parse_subscription_userinfo_parses_standard_and_partial_headers() {
    let parsed = sbx_import::parse_subscription_userinfo(
        "upload=1048576; download=2097152; total=10737418240; expire=1798761600",
    )
    .expect("valid header");
    assert_eq!(parsed.upload_bytes, Some(1_048_576));
    assert_eq!(parsed.download_bytes, Some(2_097_152));
    assert_eq!(parsed.total_bytes, Some(10_737_418_240));
    assert_eq!(parsed.expire_unix_secs, Some(1_798_761_600));

    // Expire=0 (never expires) should yield None for expire_unix_secs.
    let partial = sbx_import::parse_subscription_userinfo("DOWNLOAD=500; total=1000; expire=0")
        .expect("partial header");
    assert_eq!(partial.upload_bytes, None);
    assert_eq!(partial.download_bytes, Some(500));
    assert_eq!(partial.total_bytes, Some(1000));
    assert_eq!(partial.expire_unix_secs, None);

    assert_eq!(sbx_import::parse_subscription_userinfo("garbage"), None);
}
