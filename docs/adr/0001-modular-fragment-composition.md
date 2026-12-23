---
status: accepted
---

# Modular native fragment composition over sing-box >= 1.14

`sbx` models proxy configurations as orthogonal native sing-box `Module`s (`Ingress`, `Groups`, `Routing`, `Dns`, `Infra`, `Patch`) plus independently refreshable `Source`s compiled into native sing-box ≥ 1.14 JSON, rather than inventing an opaque custom DSL or editing monolithic JSON files directly. `Profile`s support both `Composed` and `Passthrough` modes, `Source` outbounds are deterministically namespaced (`<source_id>/<tag>`), `Groups` support declarative member filters and `Detour Binding`s, and `Patch` supports RFC 7396 merge-patch plus explicit array `prepend`/`append`/`replace` with Source Map diagnostics and atomic check-before-reload rollback. sing-box capabilities are tiered: Tier 1 gets structured UI, Tier 2 passes through losslessly via `Patch` and `sing-box schema`, and Tier 3 (pre-1.14 deprecated features) is dropped.

## Considered Options

- **Opaque high-level client DSL**: Simplifies simple setups, but falls behind sing-box's rapid schema evolution (1.11→1.15) and forces constant re-modeling of new fields.
- **Direct 1:1 monolithic JSON editor**: Stays 100% native, but couples subscription updates with personal routing, DNS, and TUN settings so every refresh risks clobbering user preferences.

## Consequences

- User configuration is stored as a Git-friendly plain JSON/JSONC file tree strictly separated from runtime cache, compiled artifacts, and downloaded binaries.
- Every `Source` outbound carries a stable compiled namespace prefix to prevent cross-source tag collisions and selector state drift; UI renders friendly names alongside source badges.
- Configurations targeting sing-box < 1.14 deprecated syntax (`geoip`/`geosite`, legacy URL DNS servers, `block`/`dns`/`wireguard` outbounds, `download_detour`, inline `tls.acme`) are intentionally unsupported.
