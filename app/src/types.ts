// Canonical TypeScript domain types for sbx UI (matching crates/sbx-core/src/model.rs & sbx-proto).
// Terminology strictly follows CONTEXT.md.

export type ModuleKind = "ingress" | "groups" | "routing" | "dns" | "infra" | "patch";

export const MODULE_KINDS: readonly ModuleKind[] = [
  "ingress",
  "groups",
  "routing",
  "dns",
  "infra",
  "patch",
] as const;

export interface ModuleRef {
  kind: ModuleKind;
  id: string;
}

export interface SystemProxyIntent {
  enabled: boolean;
  host: string;
  port: number;
  bypass_domains: string[];
}

export interface IngressModuleData {
  inbounds: Record<string, unknown>[];
  system_proxy?: SystemProxyIntent | null;
}

export type GroupKind = "selector" | "url_test";

export interface NodeFilter {
  sources: string[];
  outbound_types: string[];
  include_regex?: string | null;
  exclude_regex?: string | null;
  include_endpoints: boolean;
}

export interface GroupSpec {
  tag: string;
  kind: GroupKind;
  explicit_members: string[];
  filters: NodeFilter[];
  default?: string | null;
  interrupt_exist_connections?: boolean | null;
  url?: string | null;
  interval?: string | null;
  tolerance?: number | null;
  idle_timeout?: string | null;
  empty_fallback?: string | null;
}

export interface DetourBinding {
  id: string;
  target_sources: string[];
  target_tags: string[];
  include_regex?: string | null;
  detour: string;
}

export interface GroupsModuleData {
  groups: GroupSpec[];
  detour_bindings: DetourBinding[];
  extra_outbounds: Record<string, unknown>[];
  extra_endpoints: Record<string, unknown>[];
}

export interface RoutingModuleData {
  rules: Record<string, unknown>[];
  rule_set: Record<string, unknown>[];
  final_outbound?: string | null;
  options: Record<string, unknown>;
}

export interface DnsModuleData {
  servers: Record<string, unknown>[];
  rules: Record<string, unknown>[];
  final_server?: string | null;
  options: Record<string, unknown>;
}

export interface InfraModuleData {
  log?: Record<string, unknown> | null;
  ntp?: Record<string, unknown> | null;
  certificate?: Record<string, unknown> | null;
  certificate_providers: Record<string, unknown>[];
  http_clients: Record<string, unknown>[];
  network_namespaces: Record<string, unknown>[];
  cache_file?: Record<string, unknown> | null;
  services: Record<string, unknown>[];
  experimental_extra: Record<string, unknown>;
}

export type ArrayPatchMode = "prepend" | "append" | "replace";

export interface ArrayPatchOp {
  pointer: string;
  mode: ArrayPatchMode;
  items: unknown[];
}

export interface PatchModuleData {
  merge?: Record<string, unknown> | null;
  array_ops: ArrayPatchOp[];
}

export type ModulePayload =
  | { kind: "ingress"; data: IngressModuleData }
  | { kind: "groups"; data: GroupsModuleData }
  | { kind: "routing"; data: RoutingModuleData }
  | { kind: "dns"; data: DnsModuleData }
  | { kind: "infra"; data: InfraModuleData }
  | { kind: "patch"; data: PatchModuleData };

export type ModuleRecord = {
  id: string;
  name: string;
  notes?: string | null;
} & ModulePayload;

export type SourceKindPayload =
  | {
      kind: "remote_json";
      url: string;
      http_client?: string | null;
      update_interval_secs?: number | null;
      use_proxy?: boolean;
      user_agent?: string | null;
    }
  | {
      kind: "remote_uri_list";
      url: string;
      update_interval_secs?: number | null;
      use_proxy?: boolean;
      user_agent?: string | null;
    }
  | {
      kind: "remote_clash_yaml";
      url: string;
      update_interval_secs?: number | null;
      use_proxy?: boolean;
      user_agent?: string | null;
    }
  | {
      kind: "manual";
    };

export type SourceRecord = {
  id: string;
  name: string;
  enabled: boolean;
  notes?: string | null;
} & SourceKindPayload;

export interface SubscriptionUserInfo {
  upload_bytes?: number | null;
  download_bytes?: number | null;
  total_bytes?: number | null;
  expire_unix_secs?: number | null;
  profile_update_interval_hours?: number | null;
  profile_web_page_url?: string | null;
}

export interface SnapshotSummary {
  fetchedAtUnixMs: number;
  outboundsCount: number;
  endpointsCount: number;
  etag?: string | null;
  contentHash: string;
  subscriptionInfo?: SubscriptionUserInfo | null;
}

export interface PendingImport {
  origin: "deeplink" | "clipboard";
  kind: "remote_source" | "passthrough_profile" | "nodes";
  action: string;
  suggestedName: string;
  displayTarget: string;
  remoteUrl?: string;
  remoteFormat?: "json" | "uri_list" | "clash_yaml";
  rawPayload?: string;
  insecureHttp?: boolean;
}

export interface SourceWithSummary {
  source: SourceRecord;
  snapshotSummary: SnapshotSummary | null;
}

export interface SourceSnapshot {
  source_id: string;
  fetched_at_unix_ms: number;
  outbounds: Record<string, unknown>[];
  endpoints: Record<string, unknown>[];
  etag?: string | null;
  content_hash: string;
  subscription_info?: SubscriptionUserInfo | null;
}

export type ProfileModePayload =
  | {
      mode: "composed";
      sources: string[];
      modules: ModuleRef[];
      inline_patch?: PatchModuleData | null;
    }
  | {
      mode: "passthrough";
      config: Record<string, unknown>;
      overlay_modules: ModuleRef[];
    };

export type ProfileRecord = {
  id: string;
  name: string;
  notes?: string | null;
} & ProfileModePayload;

export type TargetConfig =
  | {
      kind: "local";
      id: string;
      name: string;
      socket_path?: string | null;
    }
  | {
      kind: "remote";
      id: string;
      name: string;
      url: string;
      secret: string;
    };

export interface AppSettings {
  active_target_id?: string | null;
  active_profile_id?: string | null;
  targets: TargetConfig[];
  sing_box_binary_path?: string | null;
  daemon_autostart: boolean;
  gui_autostart: boolean;
  close_to_tray: boolean;
  tun_override?: boolean | null;
  auto_reload_on_source_update?: boolean;
}

export interface SourceOrigin {
  kind: "source" | "module" | "profile" | "detour_binding" | "managed_api";
  id: string;
  detail?: string | null;
}

export interface CompileDiagnostic {
  severity: "error" | "warning";
  message: string;
  pointer?: string | null;
  origin?: SourceOrigin | null;
}

export interface DaemonBinaryInfo {
  path: string;
  version: string;
  tags: string[];
  allowlisted: boolean;
  managed: boolean;
  active: boolean;
  versionSupported: boolean;
}

export interface DaemonInfo {
  daemonVersion: string;
  privilegeMode: "user" | "system" | "unspecified";
  os: string;
  arch: string;
  socketPath: string;
  activeBinary?: DaemonBinaryInfo | null;
}

export type InstanceStatusKind =
  | "stopped"
  | "starting"
  | "running"
  | "reloading"
  | "failed"
  | "unspecified";

export interface InstanceState {
  status: InstanceStatusKind;
  profileId: string;
  compiledHash: string;
  pid: number;
  startedAtUnixMs: number;
  tunActive: boolean;
  systemProxyEnabled: boolean;
  lastError: string;
  rolledBack: boolean;
}

export interface SystemProxyState {
  supported: boolean;
  enabled: boolean;
  host: string;
  port: number;
  bypassDomains: string[];
  backend: string;
}

export interface ServiceInstallStatus {
  supported: boolean;
  installed: boolean;
  running: boolean;
  backend: string;
  detail: string;
}

export interface LiveStatusMetrics {
  memory: number;
  goroutines: number;
  connectionsIn: number;
  connectionsOut: number;
  trafficAvailable: boolean;
  uplink: number;
  downlink: number;
  uplinkTotal: number;
  downlinkTotal: number;
}

export interface LiveGroupItem {
  tag: string;
  type: string;
  urlTestTime: number;
  urlTestDelay: number;
}

export interface LiveGroup {
  tag: string;
  type: string;
  selectable: boolean;
  selected: string;
  isExpand: boolean;
  items: LiveGroupItem[];
}

export interface LiveConnection {
  id: string;
  inbound: string;
  inboundType: string;
  ipVersion: number;
  network: string;
  source: string;
  destination: string;
  domain: string;
  protocol: string;
  user: string;
  createdAt: number;
  closedAt: number;
  uplink: number;
  downlink: number;
  uplinkTotal: number;
  downlinkTotal: number;
  rule: string;
  outbound: string;
  outboundType: string;
  chainList: string[];
  processPath?: string;
}

export interface LiveLogEntry {
  level: "panic" | "fatal" | "error" | "warn" | "info" | "debug" | "trace";
  message: string;
}

export interface ClashModeStatus {
  modeList: string[];
  currentMode: string;
}

export interface TailscalePeerInfo {
  hostName: string;
  dnsName: string;
  os: string;
  tailscaleIps: string[];
  online: boolean;
  exitNode: boolean;
  exitNodeOption: boolean;
  active: boolean;
  stableId: string;
}

export interface TailscaleEndpointInfo {
  endpointTag: string;
  backendState: string;
  stateText: string;
  authUrl: string;
  networkName: string;
  magicDnsSuffix: string;
  peers: TailscalePeerInfo[];
  exitNodeStableId?: string;
}

export interface VpnEndpointInfo {
  endpointTag: string;
  endpointType: string;
  protocolName: string;
  state: string;
  stateText: string;
  error: string;
  lastError?: string;
  challengeId?: string;
  challengeKind?: "form" | "browser" | "openUrl";
  challengeBanner?: string;
  challengeMessage?: string;
  challengeError?: string;
  challengeUrl?: string;
  challengeFields?: Array<{
    submissionKey: string;
    label: string;
    kind: string;
    value: string;
  }>;
}

export type ScreenId =
  | "dashboard"
  | "groups"
  | "connections"
  | "logs"
  | "profiles"
  | "sources"
  | "modules"
  | "tools";

export const NAV_ITEMS: ReadonlyArray<{
  id: ScreenId;
  label: string;
  shortLabel: string;
  section: "runtime" | "authoring";
}> = [
  { id: "dashboard", label: "Dashboard", shortLabel: "Dash", section: "runtime" },
  { id: "groups", label: "Groups", shortLabel: "Grps", section: "runtime" },
  { id: "connections", label: "Connections", shortLabel: "Conn", section: "runtime" },
  { id: "logs", label: "Logs", shortLabel: "Logs", section: "runtime" },
  { id: "profiles", label: "Profiles", shortLabel: "Prof", section: "authoring" },
  { id: "sources", label: "Sources", shortLabel: "Src", section: "authoring" },
  { id: "modules", label: "Modules", shortLabel: "Mod", section: "authoring" },
  { id: "tools", label: "Tools & System", shortLabel: "Tool", section: "runtime" },
] as const;

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let val = bytes;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val >= 100 || idx === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`;
}

export function formatSpeed(bytesPerSec: number): string {
  return `${formatBytes(bytesPerSec)}/s`;
}

export function splitNamespacedTag(tag: string): { source: string | null; label: string } {
  const slash = tag.indexOf("/");
  if (slash > 0 && slash < tag.length - 1) {
    return { source: tag.slice(0, slash), label: tag.slice(slash + 1) };
  }
  return { source: null, label: tag };
}
