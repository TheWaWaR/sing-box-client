---
status: accepted
---

# NSH mixed TSX + Rust architecture with GUI/TUI parity

`sbx` uses Native Shell (`nsh`, v0.11+) in mixed mode (TSX UI + Rust `nshm` extension) so one shared UI codebase targets macOS, Windows, Linux desktop GUI, and ratatui TUI with 100% feature parity, while keeping all domain logic—configuration compiler, schema validation, importers, file store, and gRPC clients—in shared Rust crates. Complex route and DNS rules use a pipeline editor with dynamic condition rows plus bidirectional raw JSON and `$EDITOR` views so desktop windows and terminal grids stay equally capable without hiding sing-box features.

## Considered Options

- **TSX-only NSH**: Fast iteration and prebuilt runners, but lacks Unix Domain Socket / Named Pipe IPC, runs under restricted process sandboxing, and has inconsistent HTTP/system-proxy stacks across OSes.
- **Pure Rust NSH**: Eliminates the QuickJS VM and TS/Rust bridge, but sacrifices TSX hot reload during heavy form and layout iteration.
- **Separate GUI and TUI frameworks**: Allows platform-bespoke TUI ergonomics, but duplicates UI state machines, editors, and validation flows across two codebases.

## Consequences

- Packaging produces per-OS desktop bundles and per-OS/arch TUI executables from the same repository; desktop and TUI share screens and branch on `platform.idiom === "terminal"` to adapt layout density and omit desktop-only tray/window APIs.
- v1 desktop integration stays conservative (tray status/quick-switch menu, minimize-to-tray, single instance, independent Daemon/GUI launch-at-login, clipboard/`sing-box://` import) to avoid pre-1.0 NSH platform gaps such as Linux portal global shortcuts and unbundled macOS notifications.
- Because NSH is pre-1.0 and moves rapidly, all non-UI logic remains strictly decoupled in pure Rust crates independent of NSH APIs.
