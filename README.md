# sbx (`sing-box-client`)

A cross-platform (Linux / macOS / Windows) GUI & TUI configuration and management client for `sing-box >= 1.14`, built with Rust and [Native Shell (NSH)](https://nsh.dev/) v0.11.

## Architecture

`sbx` separates configuration authoring, compilation/validation, process supervision, and UI into clear layers (see [`CONTEXT.md`](./CONTEXT.md) and [`docs/adr/`](./docs/adr/)):

- **Modular Fragment Composition ([ADR-0001](./docs/adr/0001-modular-fragment-composition.md))**: Configurations are authored as orthogonal, Git-friendly JSON/JSONC fragments (`Sources`, `Modules` across 6 kinds — `ingress`, `groups`, `routing`, `dns`, `infra`, `patch` — and `Profiles`) and deterministically compiled into a standard `sing-box` config with a reverse RFC 6901 `SourceMap` for error attribution. `Passthrough` profiles are also supported for existing raw `sing-box` configs.
- **Daemon + Thin Clients ([ADR-0002](./docs/adr/0002-daemon-plus-thin-clients.md))**: A local supervisor daemon (`sbxd`) manages the `sing-box` lifecycle, pre-flight `sing-box check`, automatic rollback on failure, system proxy toggles, privileged service integration, and binary management over OS-authenticated local IPC (Unix Domain Socket / Windows Named Pipe). Runtime telemetry and control talk directly to `sing-box`'s native gRPC `StartedService` (`services[type=api]`), supporting both local and remote `Target`s.
- **Single-Codebase GUI & TUI Parity ([ADR-0003](./docs/adr/0003-nsh-mixed-tsx-rust-parity.md))**: The UI is a single NSH mixed TSX + Rust app (`app/`) that shares 100% of screens and capabilities between native desktop GUI and ratatui TUI (`--target tui`).

## Repository Layout

```text
.
├── CONTEXT.md                 # Ubiquitous domain glossary
├── docs/adr/                  # Architecture Decision Records (0001..0003)
├── crates/
│   ├── sbx-schema/            # sing-box >= 1.14 version gate, dynamic JSON Schema & deprecation checks
│   ├── sbx-core/              # Deterministic Profile compiler, Detour Binding DFS, SourceMap & attribution
│   ├── sbx-import/            # Native JSON/JSONC & URI/Base64 subscription importers
│   ├── sbx-store/             # Git-friendly config tree & separated state/cache/secrets storage
│   ├── sbx-proto/             # Protobuf/Tonic definitions (sbxd IPC + sing-box StartedService)
│   ├── sbx-rpc/               # Unified Local/Remote Target gRPC client
│   └── sbx-daemon/            # `sbxd` supervisor daemon, OS peer auth, release installer, OS integrations
└── app/
    ├── nsh.json               # NSH v0.11 mixed app manifest (`sing-box://` scheme, singleInstance)
    ├── ext/sbx-native/        # Thin Rust NSH native module bridging workspace, sbxd & gRPC streams
    └── src/                   # Shared GUI + TUI TSX screens & state
        ├── components/        # Shell, DesktopIntegration (tray/autostart/deeplink), primitives
        └── screens/           # Dashboard, Groups, Connections, Logs, Tools, Profiles, Sources, Modules
```

## Requirements

- **Rust**: `1.88+` (edition 2024)
- **protoc**: Protocol Buffers compiler (for `sbx-proto`)
- **NSH CLI**: `>= 0.11.0` (for running/checking/testing `app/`)
- **sing-box**: `>= 1.14.0` (for runtime execution, `sing-box check`, and dynamic schema validation; can also be installed via `sbxd`)

## Running

```bash
# Desktop GUI (auto-starts a user-mode sbxd if no external daemon is running)
nsh run app

# Terminal TUI (full feature parity with GUI, sharing the same workspace and daemon)
nsh run app --target tui

# Optional: run sbxd as a standalone daemon (e.g., persistent or privileged TUN mode)
cargo run -p sbx-daemon --bin sbxd -- run
```

Useful `sbxd run` flags:

- `--socket <path>` — override Unix Domain Socket / Named Pipe path
- `--state-dir <dir>` — override daemon state directory
- `--managed-bins-dir <dir>` — override managed `sing-box` binaries directory
- `--sing-box <path>` — explicit `sing-box` binary path at startup
- `--privileged --owner-uid <uid>` — privileged system-service mode with strict binary allowlist and root/owner peer authentication

## Development & Verification

```bash
# Run all Rust workspace unit, integration, and live sing-box E2E tests
RUSTFLAGS="-D warnings" cargo test --workspace

# Type-check NSH app (Rust native module + TypeScript)
nsh check app

# Run NSH tests (native module tests + headless desktop UI tests)
nsh test app

# Run NSH tests against the ratatui TUI backend
nsh test app --target tui
```

## Platform Status

- **Linux**: Tested end-to-end (Rust workspace, live `sing-box`, desktop headless, ratatui TUI PTY).
- **macOS / Windows**: Platform backends (Windows Named Pipe SDDL / WinINet, macOS `networksetup` / `LaunchDaemon`) are implemented behind target-conditional compilation and have not yet been verified on native macOS/Windows hosts.

## License

MIT
