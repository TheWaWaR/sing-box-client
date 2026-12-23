# sbx

A cross-platform client for composing, validating, and operating sing-box proxy configurations across graphical and terminal interfaces.

## Language

### Configuration

**Source**:
An external or manually curated origin of proxy outbounds and endpoints that refreshes independently without altering routing, DNS, or ingress configuration.
_Avoid_: Subscription, Provider, Feed

**Importer**:
A format boundary that translates an external source format into native sing-box outbounds and endpoints for a Source.
_Avoid_: Parser, Converter, Adapter

**Module**:
A named, reusable slice of native sing-box configuration dedicated to a single orthogonal concern: `Ingress`, `Groups`, `Routing`, `Dns`, `Infra`, or `Patch`.
_Avoid_: Layer, Fragment, Snippet, Preset

**Detour Binding**:
A declarative policy in a `Groups` Module that routes outbounds from a selected Source or group through a designated upstream outbound or group.
_Avoid_: Chain, Relay, Proxy Chain

**Profile**:
A runnable configuration unit—either `Composed` from selected Sources and Modules, or `Passthrough` wrapping an externally authored sing-box configuration with optional overlays.
_Avoid_: Config, Workspace

**Compiled Config**:
The deterministic, validated native sing-box configuration generated from a Profile for execution by an Instance.
_Avoid_: Output, Runtime Config, Generated File

### Runtime

**Daemon**:
The local background supervisor responsible for Instance lifecycle, privileged tunnel networking, system proxy state, and authorized local client connections.
_Avoid_: Service, Agent, Backend

**Target**:
The operational destination a client is attached to, either `Local` (the local Daemon) or `Remote` (an external sing-box API endpoint).
_Avoid_: Server, Endpoint, Host

**Instance**:
A live running sing-box engine managed by the local Daemon or observed through a Remote Target.
_Avoid_: Core, Process, Service
