//! Generated gRPC / Protobuf bindings for:
//! - `sbxd`: local privileged/unprivileged `sbx` daemon IPC.
//! - `singbox`: `sing-box` >= 1.14 native `services[type=api]` (`daemon.StartedService`).

pub mod sbxd {
    tonic::include_proto!("sbxd");
}

pub mod singbox {
    tonic::include_proto!("daemon");
}
