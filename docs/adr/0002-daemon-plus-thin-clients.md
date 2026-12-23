---
status: accepted
---

# Privileged Rust daemon with native gRPC control plane

`sbx` splits runtime supervision into a Rust `Daemon` (`sbxd`) communicating with thin GUI and TUI clients via gRPC (`tonic`/`prost`) over peer-authenticated Unix Domain Sockets / Windows Named Pipes, while observing and controlling live `sing-box` instances through sing-box ≥ 1.14's native gRPC `services[type=api]` rather than Clash API or embedded `libbox`. The Daemon runs unprivileged in user mode by default and supports optional system service elevation (Linux systemd + polkit, Windows SCM, macOS LaunchDaemon + `utun`) for TUN mode, while clients attach uniformly to a `Target` (`Local` Daemon or `Remote` `services[type=api]` endpoint).

## Considered Options

- **Frontend-owned `sing-box` subprocess**: Simplest packaging, but prevents GUI and TUI from attaching to the same live instance and ties proxy lifetime to the UI process.
- **Reusing official `sing-box-daemon` (`boxdd`)**: Covers Linux and Windows, but lacks macOS parity (official Apple clients rely on NetworkExtension + Swift XPC helper).
- **Embedding `libbox` via CGo FFI**: Eliminates the external `sing-box` binary, but introduces a heavy cross-OS Go+Rust CGo build matrix and locks core updates to app releases.
- **Clash API (`experimental.clash_api`)**: Wider legacy support, but lacks reload/stop and Tailscale/VPN control flows, and introduces a second HTTP/WebSocket protocol stack alongside gRPC.

## Consequences

- Privilege boundary: when elevated, the Daemon must verify OS peer identity (`SO_PEERCRED` on Linux, `LOCAL_PEERCRED` on macOS, owner/Admin ACL on Windows Named Pipes) and restrict executed `sing-box` binaries to protected/allowlisted paths so unprivileged local clients cannot escalate privileges via arbitrary binary execution.
- `sing-box` binaries are discovered from `PATH`/user configuration or managed via a built-in release version manager rather than bundled as a rigid sidecar.
- macOS TUN uses LaunchDaemon + `utun` for cross-platform architectural uniformity and zero Apple Developer NetworkExtension signing overhead, trading away Mac App Store sandbox compatibility.
