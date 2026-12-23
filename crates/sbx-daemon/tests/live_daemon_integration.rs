#![cfg(unix)]

use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use futures_util::StreamExt;
use sbx_core::{EntityId, TargetConfig};
use sbx_daemon::{DaemonConfig, DaemonLaunchOptions, spawn_daemon};
use sbx_proto::sbxd::{InstanceStatus, StartInstanceRequest};
use sbx_rpc::{DaemonClient, InstanceClient, TargetClient, connect_target};

fn free_loopback_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local_addr").port()
}

fn minimal_mixed_config(mixed_port: u16) -> String {
    serde_json::json!({
        "log": { "level": "warn" },
        "inbounds": [
            {
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": mixed_port
            }
        ],
        "outbounds": [
            {
                "type": "selector",
                "tag": "proxy",
                "outbounds": ["direct"]
            },
            {
                "type": "direct",
                "tag": "direct"
            }
        ],
        "route": {
            "final": "proxy"
        }
    })
    .to_string()
}

#[tokio::test]
async fn live_daemon_lifecycle_check_reload_and_atomic_rollback() {
    let sing_box = Path::new("/usr/bin/sing-box");
    assert!(
        sing_box.exists(),
        "live integration test requires /usr/bin/sing-box"
    );

    let dir = tempfile::tempdir().expect("tempdir");
    let socket_path = dir.path().join("sbxd.sock");
    let state_dir = dir.path().join("state");
    let managed_bins_dir = dir.path().join("bins");

    let (shutdown_tx, daemon_handle) = spawn_daemon(DaemonLaunchOptions {
        config: DaemonConfig {
            socket_path: socket_path.clone(),
            state_dir: state_dir.clone(),
            managed_bins_dir,
            privileged: false,
            extra_allowlisted_bins: vec![PathBuf::from(sing_box)],
        },
        owner_uid: None,
        initial_sing_box: Some(PathBuf::from(sing_box)),
    })
    .await
    .expect("spawn daemon");

    // 1. Connect via DaemonClient::connect_socket
    let mut client = DaemonClient::connect_socket(&socket_path)
        .await
        .expect("connect_socket");

    let info = client.get_daemon_info().await.expect("get_daemon_info");
    assert!(info.active_binary.is_some());
    assert!(info.active_binary.as_ref().unwrap().version_supported);

    // Subscribe to instance state stream early to observe transitions.
    let mut state_stream = client
        .subscribe_instance_state()
        .await
        .expect("subscribe_instance_state");
    let first_state = tokio::time::timeout(Duration::from_secs(2), state_stream.next())
        .await
        .expect("initial state timeout")
        .expect("stream ended")
        .expect("initial state ok");
    assert_eq!(first_state.status, InstanceStatus::Stopped as i32);

    // 2. CheckConfig: valid & invalid
    let mixed_port = free_loopback_port();
    let valid_cfg = minimal_mixed_config(mixed_port);
    let check_ok = client.check_config(&valid_cfg).await.expect("check valid");
    assert!(check_ok.ok, "valid config failed check: {}", check_ok.stderr);

    let invalid_cfg = r#"{ "inbounds": [ { "type": "nonexistent-inbound-type" } ] }"#;
    let check_bad = client
        .check_config(invalid_cfg)
        .await
        .expect("check invalid");
    assert!(!check_bad.ok);
    assert!(!check_bad.error_summary.is_empty());

    // 3. StartInstance with loopback mixed inbound
    let start_resp = client
        .start_instance(StartInstanceRequest {
            profile_id: "profile-a".to_owned(),
            compiled_json: valid_cfg.clone(),
            compiled_hash: String::new(),
            enable_system_proxy: false,
            system_proxy_host: String::new(),
            system_proxy_port: 0,
            bypass_domains: Vec::new(),
        })
        .await
        .expect("start_instance");
    assert!(start_resp.ok, "start_instance failed: {}", start_resp.message);
    let started_state = start_resp.state.expect("started state");
    assert_eq!(started_state.status, InstanceStatus::Running as i32);
    assert_eq!(started_state.profile_id, "profile-a");
    assert!(started_state.pid > 0);
    assert!(!started_state.rolled_back);

    // Verify active.json permissions are 0o600
    let active_json = state_dir.join("runtime").join("active.json");
    let active_mode = std::fs::metadata(&active_json)
        .expect("active.json metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(active_mode, 0o600);

    // 4. Fetch GetApiEndpoint & connect InstanceClient + verify connect_target
    let ep = client.get_api_endpoint().await.expect("get_api_endpoint");
    assert!(ep.available);
    assert!(ep.url.starts_with("http://127.0.0.1:"));
    assert_eq!(ep.secret.len(), 64);

    let mut inst = InstanceClient::connect(&ep.url, &ep.secret)
        .await
        .expect("InstanceClient::connect");
    let version = inst.get_version().await.expect("get_version");
    assert!(
        !version.version.is_empty(),
        "expected non-empty sing-box version"
    );

    // Verify wrong bearer secret is rejected by sing-box StartedService.
    let mut bad_inst = InstanceClient::connect(&ep.url, "wrong-secret")
        .await
        .expect("connect with wrong secret");
    assert!(
        bad_inst.get_version().await.is_err(),
        "sing-box API must reject wrong bearer secret"
    );

    let mut groups_stream = inst
        .subscribe_groups()
        .await
        .expect("subscribe_groups");
    let groups_msg = tokio::time::timeout(Duration::from_secs(3), groups_stream.next())
        .await
        .expect("groups stream timeout")
        .expect("groups stream item")
        .expect("groups message ok");
    assert!(
        groups_msg.group.iter().any(|g| g.tag == "proxy"),
        "expected selector group `proxy` in {:?}",
        groups_msg.group
    );
    drop(groups_stream);

    // Verify connect_target(TargetConfig::Local) attaches both DaemonClient and InstanceClient.
    let target = TargetConfig::Local {
        id: EntityId::new("local-test").unwrap(),
        name: "Local Test".to_owned(),
        socket_path: Some(socket_path.to_string_lossy().into_owned()),
    };
    let target_client = connect_target(&target).await.expect("connect_target local");
    match target_client {
        TargetClient::Local {
            instance: Some(mut attached_inst),
            ..
        } => {
            let v = attached_inst.get_version().await.expect("target inst version");
            assert_eq!(v.version, version.version);
        }
        _ => panic!("expected Local target with attached InstanceClient"),
    }

    // 5. ReloadInstance with INVALID config (fails `sing-box check`): live instance MUST stay untouched!
    let bad_reload = client
        .reload_instance(StartInstanceRequest {
            profile_id: "profile-invalid".to_owned(),
            compiled_json: invalid_cfg.to_owned(),
            compiled_hash: String::new(),
            enable_system_proxy: false,
            system_proxy_host: String::new(),
            system_proxy_port: 0,
            bypass_domains: Vec::new(),
        })
        .await
        .expect("reload invalid");
    assert!(!bad_reload.ok);
    let untouched_state = client.get_instance_state().await.expect("state after invalid reload");
    assert_eq!(untouched_state.status, InstanceStatus::Running as i32);
    assert_eq!(
        untouched_state.pid, started_state.pid,
        "live PID must remain identical after failed pre-flight check"
    );
    assert_eq!(untouched_state.profile_id, "profile-a");
    assert!(!untouched_state.rolled_back);

    // Confirm existing InstanceClient connection still answers get_version().
    let ver_still = inst
        .get_version()
        .await
        .expect("live instance should still be untouched");
    assert_eq!(ver_still.version, version.version);

    // 6. ReloadInstance with config that PASSES `check` but FAILS at runtime (occupied port) -> ATOMIC ROLLBACK!
    let blocker = TcpListener::bind("127.0.0.1:0").expect("bind blocker port");
    let occupied_port = blocker.local_addr().expect("blocker addr").port();
    let conflict_cfg = minimal_mixed_config(occupied_port);

    // Confirm this config genuinely passes `sing-box check`.
    let precheck = client
        .check_config(&conflict_cfg)
        .await
        .expect("check conflict cfg");
    assert!(precheck.ok, "conflict config must pass static check");

    let rollback_resp = client
        .reload_instance(StartInstanceRequest {
            profile_id: "profile-conflict".to_owned(),
            compiled_json: conflict_cfg,
            compiled_hash: String::new(),
            enable_system_proxy: false,
            system_proxy_host: String::new(),
            system_proxy_port: 0,
            bypass_domains: Vec::new(),
        })
        .await
        .expect("reload conflict");
    assert!(
        !rollback_resp.ok,
        "conflicting reload must return ok=false after rollback"
    );
    let rb_state = rollback_resp.state.expect("rollback state");
    assert_eq!(
        rb_state.status,
        InstanceStatus::Running as i32,
        "rolled-back instance must be RUNNING: {rb_state:?}"
    );
    assert!(
        rb_state.rolled_back,
        "expected rolled_back=true after runtime reload failure"
    );
    assert_eq!(
        rb_state.profile_id, "profile-a",
        "rolled-back profile_id must be previous good profile"
    );
    assert!(rb_state.pid > 0);
    assert!(!rb_state.last_error.is_empty());

    // Verify rolled-back instance is actually alive and serving StartedService gRPC!
    let rb_ep = client
        .get_api_endpoint()
        .await
        .expect("get_api_endpoint after rollback");
    assert!(rb_ep.available);
    let mut rb_inst = InstanceClient::connect(&rb_ep.url, &rb_ep.secret)
        .await
        .expect("connect rolled-back instance API");
    let rb_ver = rb_inst
        .get_version()
        .await
        .expect("rolled-back instance get_version");
    assert_eq!(rb_ver.version, version.version);

    drop(blocker);

    // 7. StopInstance
    let stop_resp = client.stop_instance().await.expect("stop_instance");
    assert!(stop_resp.ok);
    let stopped_state = stop_resp.state.expect("stopped state");
    assert_eq!(stopped_state.status, InstanceStatus::Stopped as i32);
    assert_eq!(stopped_state.pid, 0);

    let ep_after_stop = client
        .get_api_endpoint()
        .await
        .expect("get_api_endpoint after stop");
    assert!(!ep_after_stop.available);

    // 8. Clean daemon shutdown removes socket file.
    let _ = shutdown_tx.send(());
    daemon_handle
        .await
        .expect("daemon join")
        .expect("daemon clean exit");
    assert!(
        !socket_path.exists(),
        "socket path should be cleaned up on daemon shutdown"
    );
}
