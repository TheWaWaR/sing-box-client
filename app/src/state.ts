// Central reactive state store for sbx GUI & TUI screens.
// All business logic lives in `sbx-native` (Rust); this module only holds UI signals
// and bridges user actions / live gRPC event streams.

import { signal, type Signal } from "nsh";
import {
  SbxClient,
  type ActionResultJs,
  type CheckResultJs,
  type CompileResultJs,
  type ImportResultJs,
  type TargetStatusJs,
  type WorkspacePathsJs,
} from "sbx-native";
import type {
  AppSettings,
  ClashModeStatus,
  DaemonBinaryInfo,
  DaemonInfo,
  InstanceState,
  LiveConnection,
  LiveGroup,
  LiveLogEntry,
  LiveStatusMetrics,
  ModuleKind,
  ModuleRecord,
  PendingImport,
  ProfileRecord,
  ScreenId,
  ServiceInstallStatus,
  SourceRecord,
  SourceSnapshot,
  SourceWithSummary,
  SystemProxyState,
  TailscaleEndpointInfo,
  TailscalePeerInfo,
  VpnEndpointInfo,
} from "./types";

const MAX_LOG_ENTRIES = 500;

function parseJson<T>(raw: string, fallback: T): T {
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function slugifyId(input: string): string {
  const cleaned = input
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 32);
  return cleaned || "imported";
}

function uniqueId(baseId: string, existingIds: ReadonlySet<string>): string {
  const normalized = slugifyId(baseId);
  if (!existingIds.has(normalized)) return normalized;
  let suffix = 2;
  while (existingIds.has(`${normalized}-${suffix}`)) {
    suffix += 1;
  }
  return `${normalized}-${suffix}`;
}

export interface AppStore {
  readonly client: SbxClient;
  readonly paths: WorkspacePathsJs;

  // Navigation & feedback
  readonly screen: Signal<ScreenId>;
  readonly notice: Signal<string | null>;
  readonly errorBanner: Signal<string | null>;
  readonly busy: Signal<boolean>;
  readonly pendingImport: Signal<PendingImport | null>;

  // Workspace config state
  readonly settings: Signal<AppSettings>;
  readonly profiles: Signal<ProfileRecord[]>;
  readonly sources: Signal<SourceWithSummary[]>;
  readonly modules: Signal<ModuleRecord[]>;

  // Daemon & Target state
  readonly targetStatus: Signal<TargetStatusJs | null>;
  readonly daemonInfo: Signal<DaemonInfo | null>;
  readonly instanceState: Signal<InstanceState>;
  readonly systemProxy: Signal<SystemProxyState | null>;
  readonly serviceStatus: Signal<ServiceInstallStatus | null>;
  readonly binaries: Signal<DaemonBinaryInfo[]>;

  // Live StartedService stream state
  readonly instanceVersion: Signal<string>;
  readonly liveMetrics: Signal<LiveStatusMetrics>;
  readonly groups: Signal<LiveGroup[]>;
  readonly connections: Signal<LiveConnection[]>;
  readonly logs: Signal<LiveLogEntry[]>;
  readonly logsPaused: Signal<boolean>;
  readonly clashMode: Signal<ClashModeStatus>;
  readonly tailscaleEndpoints: Signal<TailscaleEndpointInfo[]>;
  readonly vpnEndpoints: Signal<VpnEndpointInfo[]>;

  // Actions
  refreshWorkspace(): void;
  bootstrapRuntime(): Promise<void>;
  switchTarget(targetId: string): Promise<void>;
  refreshDaemonMetadata(): Promise<void>;
  startActiveProfile(profileId?: string): Promise<ActionResultJs | null>;
  reloadActiveProfile(profileId?: string): Promise<ActionResultJs | null>;
  stopActiveInstance(): Promise<ActionResultJs | null>;
  toggleSystemProxy(enabled: boolean): Promise<void>;
  setClashMode(mode: string): Promise<void>;
  selectOutbound(groupTag: string, outboundTag: string): Promise<void>;
  urlTest(outboundTag: string): Promise<void>;
  closeConnection(id: string): Promise<void>;
  closeAllConnections(): Promise<void>;
  clearLogs(): Promise<void>;
  saveSettings(next: AppSettings): void;
  saveProfile(profile: ProfileRecord): void;
  deleteProfile(id: string): void;
  compileProfile(id: string): CompileResultJs;
  checkConfig(compiledJson: string): Promise<CheckResultJs>;
  saveSource(source: SourceRecord): void;
  deleteSource(id: string): void;
  getSnapshot(sourceId: string): SourceSnapshot | null;
  importNodesToSource(sourceId: string, raw: string): ImportResultJs;
  fetchRemoteSource(sourceId: string): Promise<ImportResultJs>;
  importPassthroughProfile(id: string, name: string, rawJson: string): ProfileRecord;
  saveModule(mod: ModuleRecord): void;
  deleteModule(kind: ModuleKind, id: string): void;
  readModuleRaw(kind: ModuleKind, id: string): string;
  writeModuleRaw(kind: ModuleKind, id: string, rawJsonc: string): ModuleRecord;
  openModuleInEditor(kind: ModuleKind, id: string): Promise<ModuleRecord>;
  selectBinary(path: string): Promise<void>;
  installBinary(version: string, onProgress: (rawJson: string) => void): Promise<void>;
  queuePendingImport(item: PendingImport): void;
  confirmPendingImport(): Promise<void>;
  dismissPendingImport(): void;
  showNotice(msg: string): void;
  showError(msg: string): void;
  clearMessages(): void;
  dispose(): void;
}

const DEFAULT_INSTANCE_STATE: InstanceState = {
  status: "stopped",
  profileId: "",
  compiledHash: "",
  pid: 0,
  startedAtUnixMs: 0,
  tunActive: false,
  systemProxyEnabled: false,
  lastError: "",
  rolledBack: false,
};

const DEFAULT_METRICS: LiveStatusMetrics = {
  memory: 0,
  goroutines: 0,
  connectionsIn: 0,
  connectionsOut: 0,
  trafficAvailable: false,
  uplink: 0,
  downlink: 0,
  uplinkTotal: 0,
  downlinkTotal: 0,
};

export function createAppStore(configDir?: string | null, stateDir?: string | null): AppStore {
  const client = new SbxClient(configDir ?? null, stateDir ?? null);
  const paths = client.getWorkspacePaths();

  const screen = signal<ScreenId>("dashboard");
  const notice = signal<string | null>(null);
  const errorBanner = signal<string | null>(null);
  const busy = signal(false);
  const pendingImport = signal<PendingImport | null>(null);

  const settings = signal<AppSettings>(
    parseJson<AppSettings>(client.loadSettings(), {
      targets: [],
      daemon_autostart: false,
      gui_autostart: false,
      close_to_tray: true,
    }),
  );
  const profiles = signal<ProfileRecord[]>(parseJson<ProfileRecord[]>(client.listProfiles(), []));
  const sources = signal<SourceWithSummary[]>(
    parseJson<SourceWithSummary[]>(client.listSources(), []),
  );
  const modules = signal<ModuleRecord[]>(parseJson<ModuleRecord[]>(client.listModules(null), []));

  const targetStatus = signal<TargetStatusJs | null>(null);
  const daemonInfo = signal<DaemonInfo | null>(null);
  const instanceState = signal<InstanceState>({ ...DEFAULT_INSTANCE_STATE });
  const systemProxy = signal<SystemProxyState | null>(null);
  const serviceStatus = signal<ServiceInstallStatus | null>(null);
  const binaries = signal<DaemonBinaryInfo[]>([]);

  const instanceVersion = signal("");
  const liveMetrics = signal<LiveStatusMetrics>({ ...DEFAULT_METRICS });
  const groups = signal<LiveGroup[]>([]);
  const connections = signal<LiveConnection[]>([]);
  const logs = signal<LiveLogEntry[]>([]);
  const logsPaused = signal(false);
  const clashMode = signal<ClashModeStatus>({ modeList: [], currentMode: "" });
  const tailscaleEndpoints = signal<TailscaleEndpointInfo[]>([]);
  const vpnEndpoints = signal<VpnEndpointInfo[]>([]);

  const stops: Array<() => void> = [];
  const connMap = new Map<string, LiveConnection>();

  function clearSubscriptions() {
    while (stops.length > 0) {
      const stop = stops.pop();
      try {
        stop?.();
      } catch {
        // ignore teardown errors
      }
    }
  }

  function startSubscriptions() {
    clearSubscriptions();

    stops.push(
      client.on("state", (raw) => {
        const next = parseJson<InstanceState | null>(raw, null);
        if (next) {
          instanceState.set(next);
          const curProxy = systemProxy();
          if (curProxy && curProxy.enabled !== next.systemProxyEnabled) {
            systemProxy.set({ ...curProxy, enabled: next.systemProxyEnabled });
          }
          if (next.status === "stopped" || next.status === "failed") {
            connMap.clear();
            connections.set([]);
            groups.set([]);
            liveMetrics.set({ ...DEFAULT_METRICS });
            tailscaleEndpoints.set([]);
            vpnEndpoints.set([]);
            instanceVersion.set("");
          }
          if (next.lastError) {
            errorBanner.set(next.rolledBack ? `Rolled back: ${next.lastError}` : next.lastError);
          }
        }
      }),
    );

    stops.push(
      client.on("status", (raw) => {
        const next = parseJson<LiveStatusMetrics | null>(raw, null);
        if (next) liveMetrics.set(next);
      }),
    );

    stops.push(
      client.on("groups", (raw) => {
        const parsed = parseJson<{ groups?: LiveGroup[] }>(raw, {});
        if (Array.isArray(parsed.groups)) {
          groups.set(parsed.groups);
        }
      }),
    );

    stops.push(
      client.on("clash_mode", (raw) => {
        const parsed = parseJson<{ mode?: string }>(raw, {});
        if (typeof parsed.mode === "string") {
          const cur = clashMode();
          clashMode.set({ ...cur, currentMode: parsed.mode });
        }
      }),
    );

    stops.push(
      client.on("logs", (raw) => {
        if (logsPaused()) return;
        const parsed = parseJson<{ reset?: boolean; messages?: LiveLogEntry[] }>(raw, {});
        const incoming = Array.isArray(parsed.messages) ? parsed.messages : [];
        if (parsed.reset) {
          logs.set(incoming.slice(-MAX_LOG_ENTRIES));
        } else if (incoming.length > 0) {
          const merged = [...logs(), ...incoming];
          logs.set(merged.length > MAX_LOG_ENTRIES ? merged.slice(-MAX_LOG_ENTRIES) : merged);
        }
      }),
    );

    stops.push(
      client.on("connections", (raw) => {
        const parsed = parseJson<{
          reset?: boolean;
          events?: Array<{
            type: "new" | "update" | "closed";
            id: string;
            connection?: LiveConnection & { processInfo?: { processPath?: string } };
            uplinkDelta?: number;
            downlinkDelta?: number;
            closedAt?: number;
          }>;
        }>(raw, {});
        if (parsed.reset) {
          connMap.clear();
        }
        for (const ev of parsed.events ?? []) {
          if (ev.type === "new" && ev.connection) {
            connMap.set(ev.id, {
              ...ev.connection,
              processPath: ev.connection.processInfo?.processPath,
            });
          } else if (ev.type === "update") {
            const existing = connMap.get(ev.id);
            if (existing) {
              connMap.set(ev.id, {
                ...existing,
                uplink: ev.uplinkDelta ?? existing.uplink,
                downlink: ev.downlinkDelta ?? existing.downlink,
                uplinkTotal: existing.uplinkTotal + (ev.uplinkDelta ?? 0),
                downlinkTotal: existing.downlinkTotal + (ev.downlinkDelta ?? 0),
              });
            }
          } else if (ev.type === "closed") {
            connMap.delete(ev.id);
          }
        }
        connections.set(Array.from(connMap.values()));
      }),
    );

    stops.push(
      client.on("tailscale", (raw) => {
        const parsed = parseJson<{
          endpoints?: Array<{
            endpointTag: string;
            backendState: string;
            stateText: string;
            authUrl: string;
            networkName: string;
            magicDnsSuffix: string;
            exitNode?: { stableId?: string } | null;
            userGroups?: Array<{ peers?: TailscalePeerInfo[] }>;
          }>;
        }>(raw, {});
        const mapped: TailscaleEndpointInfo[] = (parsed.endpoints ?? []).map((ep) => ({
          endpointTag: ep.endpointTag,
          backendState: ep.backendState,
          stateText: ep.stateText,
          authUrl: ep.authUrl,
          networkName: ep.networkName,
          magicDnsSuffix: ep.magicDnsSuffix,
          exitNodeStableId: ep.exitNode?.stableId,
          peers: (ep.userGroups ?? []).flatMap((g) => g.peers ?? []),
        }));
        tailscaleEndpoints.set(mapped);
      }),
    );

    stops.push(
      client.on("vpn", (raw) => {
        const parsed = parseJson<{
          endpoints?: Array<{
            endpointTag: string;
            endpointType: string;
            protocolName: string;
            state: string;
            stateText: string;
            error: string;
            authChallenge?: {
              id?: string;
              message?: string;
              challenge?: {
                kind?: string;
                form?: {
                  fields?: Array<{
                    submissionKey: string;
                    label: string;
                    kind: string;
                    value: string;
                  }>;
                };
              };
            } | null;
          }>;
        }>(raw, {});
        const mapped: VpnEndpointInfo[] = (parsed.endpoints ?? []).map((ep) => ({
          endpointTag: ep.endpointTag,
          endpointType: ep.endpointType,
          protocolName: ep.protocolName,
          state: ep.state,
          stateText: ep.stateText,
          error: ep.error,
          challengeId: ep.authChallenge?.id,
          challengeMessage: ep.authChallenge?.message,
          challengeFields: ep.authChallenge?.challenge?.form?.fields,
        }));
        vpnEndpoints.set(mapped);
      }),
    );
  }

  function showNotice(msg: string) {
    errorBanner.set(null);
    notice.set(msg);
  }

  function showError(msg: string) {
    errorBanner.set(msg);
  }

  function clearMessages() {
    notice.set(null);
    errorBanner.set(null);
  }

  function refreshWorkspace() {
    settings.set(
      parseJson<AppSettings>(client.loadSettings(), {
        targets: [],
        daemon_autostart: false,
        gui_autostart: false,
        close_to_tray: true,
      }),
    );
    profiles.set(parseJson<ProfileRecord[]>(client.listProfiles(), []));
    sources.set(parseJson<SourceWithSummary[]>(client.listSources(), []));
    modules.set(parseJson<ModuleRecord[]>(client.listModules(null), []));
  }

  async function refreshDaemonMetadata() {
    const status = targetStatus();
    if (status?.daemonAvailable) {
      try {
        daemonInfo.set(parseJson<DaemonInfo | null>(await client.getDaemonInfo(), null));
      } catch {
        // ignore transient errors
      }
      try {
        instanceState.set(
          parseJson<InstanceState>(await client.getInstanceState(), { ...DEFAULT_INSTANCE_STATE }),
        );
      } catch {
        // ignore
      }
      try {
        systemProxy.set(parseJson<SystemProxyState | null>(await client.getSystemProxy(), null));
      } catch {
        // ignore
      }
      try {
        serviceStatus.set(
          parseJson<ServiceInstallStatus | null>(await client.getServiceInstallStatus(), null),
        );
      } catch {
        // ignore
      }
      try {
        binaries.set(parseJson<DaemonBinaryInfo[]>(await client.listBinaries(), []));
      } catch {
        // ignore
      }
    }
    try {
      const ver = parseJson<{ version?: string }>(await client.getInstanceVersion(), {});
      if (ver.version) instanceVersion.set(ver.version);
    } catch {
      instanceVersion.set("");
    }
    try {
      clashMode.set(
        parseJson<ClashModeStatus>(await client.getClashModeStatus(), {
          modeList: [],
          currentMode: "",
        }),
      );
    } catch {
      // instance may be stopped
    }
  }

  async function bootstrapRuntime() {
    busy.set(true);
    try {
      const s = settings();
      const activeId = s.active_target_id ?? s.targets[0]?.id ?? "local";
      const activeTarget = s.targets.find((t) => t.id === activeId);
      let status: TargetStatusJs;
      if (!activeTarget || activeTarget.kind === "local") {
        status = await client.ensureLocalDaemon();
      } else {
        status = await client.connectTarget(activeTarget.id);
      }
      targetStatus.set(status);
      await refreshDaemonMetadata();
      startSubscriptions();
    } catch (e) {
      showError(String(e));
    } finally {
      busy.set(false);
    }
  }

  function resolveValidActiveProfileId(requestedId?: string): string | undefined {
    if (requestedId) return requestedId;
    const list = profiles();
    const configured = settings().active_profile_id;
    if (configured && list.some((p) => p.id === configured)) {
      return configured;
    }
    return list[0]?.id;
  }

  async function switchTarget(targetId: string) {
    busy.set(true);
    try {
      const curSettings = settings();
      const target = curSettings.targets.find((t) => t.id === targetId);
      const status =
        target?.kind === "local"
          ? await client.ensureLocalDaemon()
          : await client.connectTarget(targetId);

      clearSubscriptions();
      daemonInfo.set(null);
      instanceState.set({ ...DEFAULT_INSTANCE_STATE });
      systemProxy.set(null);
      serviceStatus.set(null);
      binaries.set([]);
      instanceVersion.set("");
      clashMode.set({ modeList: [], currentMode: "" });
      tailscaleEndpoints.set([]);
      vpnEndpoints.set([]);
      connMap.clear();
      connections.set([]);
      groups.set([]);
      logs.set([]);
      liveMetrics.set({ ...DEFAULT_METRICS });
      targetStatus.set(status);

      const nextSettings: AppSettings = { ...curSettings, active_target_id: targetId };
      client.saveSettings(JSON.stringify(nextSettings));
      settings.set(nextSettings);

      await refreshDaemonMetadata();
      startSubscriptions();
      showNotice(`Switched target to ${status.targetName}`);
    } catch (e) {
      showError(String(e));
    } finally {
      busy.set(false);
    }
  }

  async function startActiveProfile(profileId?: string): Promise<ActionResultJs | null> {
    const id = resolveValidActiveProfileId(profileId);
    if (!id) {
      showError("No Profile selected.");
      return null;
    }
    busy.set(true);
    try {
      const enableProxy = systemProxy()?.enabled ?? false;
      const res = await client.startProfile(id, enableProxy);
      if (res.stateJson) {
        instanceState.set(parseJson<InstanceState>(res.stateJson, instanceState()));
      }
      if (res.ok) {
        const nextSettings: AppSettings = { ...settings(), active_profile_id: id };
        client.saveSettings(JSON.stringify(nextSettings));
        settings.set(nextSettings);
        await refreshDaemonMetadata();
        startSubscriptions();
        showNotice(`Started profile "${id}"`);
      } else {
        showError(res.message || "Failed to start profile");
      }
      return res;
    } catch (e) {
      showError(String(e));
      return null;
    } finally {
      busy.set(false);
    }
  }

  async function reloadActiveProfile(profileId?: string): Promise<ActionResultJs | null> {
    const id = resolveValidActiveProfileId(profileId);
    if (!id) {
      showError("No Profile selected.");
      return null;
    }
    busy.set(true);
    try {
      const enableProxy = systemProxy()?.enabled ?? false;
      const res = await client.reloadProfile(id, enableProxy);
      const parsedState = res.stateJson
        ? parseJson<InstanceState | null>(res.stateJson, null)
        : null;
      if (parsedState) {
        instanceState.set(parsedState);
      }
      if (res.ok) {
        const nextSettings: AppSettings = { ...settings(), active_profile_id: id };
        client.saveSettings(JSON.stringify(nextSettings));
        settings.set(nextSettings);
      }
      if (res.ok || parsedState?.rolledBack) {
        await refreshDaemonMetadata();
        startSubscriptions();
      }
      if (res.ok) {
        showNotice(`Reloaded profile "${id}"`);
      } else {
        showError(res.message || "Reload failed");
      }
      return res;
    } catch (e) {
      showError(String(e));
      return null;
    } finally {
      busy.set(false);
    }
  }

  async function stopActiveInstance(): Promise<ActionResultJs | null> {
    busy.set(true);
    try {
      const res = await client.stopInstance();
      if (res.stateJson) {
        instanceState.set(parseJson<InstanceState>(res.stateJson, { ...DEFAULT_INSTANCE_STATE }));
      }
      connMap.clear();
      connections.set([]);
      groups.set([]);
      liveMetrics.set({ ...DEFAULT_METRICS });
      instanceVersion.set("");
      tailscaleEndpoints.set([]);
      vpnEndpoints.set([]);
      clashMode.set({ modeList: [], currentMode: "" });
      if (res.ok) {
        showNotice("Instance stopped");
      } else {
        showError(res.message);
      }
      await refreshDaemonMetadata();
      return res;
    } catch (e) {
      showError(String(e));
      return null;
    } finally {
      busy.set(false);
    }
  }

  async function toggleSystemProxy(enabled: boolean) {
    try {
      const cur = systemProxy();
      const host = cur?.host || "127.0.0.1";
      const port = cur?.port && cur.port > 0 ? cur.port : 7890;
      const bypass = cur?.bypassDomains ?? ["localhost", "127.0.0.1", "::1"];
      const updated = parseJson<SystemProxyState>(
        await client.setSystemProxy(enabled, host, port, bypass),
        {
          supported: true,
          enabled,
          host,
          port,
          bypassDomains: bypass,
          backend: cur?.backend ?? "",
        },
      );
      systemProxy.set(updated);
      showNotice(enabled ? `System proxy enabled (${host}:${port})` : "System proxy disabled");
    } catch (e) {
      showError(String(e));
    }
  }

  return {
    client,
    paths,
    screen,
    notice,
    errorBanner,
    busy,
    pendingImport,
    settings,
    profiles,
    sources,
    modules,
    targetStatus,
    daemonInfo,
    instanceState,
    systemProxy,
    serviceStatus,
    binaries,
    instanceVersion,
    liveMetrics,
    groups,
    connections,
    logs,
    logsPaused,
    clashMode,
    tailscaleEndpoints,
    vpnEndpoints,
    refreshWorkspace,
    bootstrapRuntime,
    switchTarget,
    refreshDaemonMetadata,
    startActiveProfile,
    reloadActiveProfile,
    stopActiveInstance,
    toggleSystemProxy,
    async setClashMode(mode: string) {
      try {
        await client.setClashMode(mode);
        clashMode.set({ ...clashMode(), currentMode: mode });
        showNotice(`Clash mode set to ${mode}`);
      } catch (e) {
        showError(String(e));
      }
    },
    async selectOutbound(groupTag: string, outboundTag: string) {
      try {
        await client.selectOutbound(groupTag, outboundTag);
        groups.set(
          groups().map((g) => (g.tag === groupTag ? { ...g, selected: outboundTag } : g)),
        );
      } catch (e) {
        showError(String(e));
      }
    },
    async urlTest(outboundTag: string) {
      try {
        await client.urlTest(outboundTag);
        showNotice(`Triggered latency test for ${outboundTag}`);
      } catch (e) {
        showError(String(e));
      }
    },
    async closeConnection(id: string) {
      try {
        await client.closeConnection(id);
        connMap.delete(id);
        connections.set(Array.from(connMap.values()));
      } catch (e) {
        showError(String(e));
      }
    },
    async closeAllConnections() {
      try {
        await client.closeAllConnections();
        connMap.clear();
        connections.set([]);
        showNotice("Closed all active connections");
      } catch (e) {
        showError(String(e));
      }
    },
    async clearLogs() {
      try {
        await client.clearLogs();
        logs.set([]);
      } catch (e) {
        logs.set([]);
        showError(String(e));
      }
    },
    saveSettings(next: AppSettings) {
      client.saveSettings(JSON.stringify(next));
      settings.set(next);
      showNotice("Settings saved");
    },
    saveProfile(profile: ProfileRecord) {
      client.saveProfile(JSON.stringify(profile));
      refreshWorkspace();
      showNotice(`Saved profile "${profile.id}"`);
    },
    deleteProfile(id: string) {
      client.deleteProfile(id);
      refreshWorkspace();
      const curSettings = settings();
      if (curSettings.active_profile_id === id) {
        const nextActiveId = profiles()[0]?.id ?? null;
        const updatedSettings: AppSettings = {
          ...curSettings,
          active_profile_id: nextActiveId,
        };
        client.saveSettings(JSON.stringify(updatedSettings));
        settings.set(updatedSettings);
      }
      showNotice(`Deleted profile "${id}"`);
    },
    compileProfile(id: string): CompileResultJs {
      return client.compileProfile(id);
    },
    async checkConfig(compiledJson: string): Promise<CheckResultJs> {
      return client.checkConfig(compiledJson);
    },
    saveSource(source: SourceRecord) {
      client.saveSource(JSON.stringify(source));
      refreshWorkspace();
      showNotice(`Saved source "${source.id}"`);
    },
    deleteSource(id: string) {
      client.deleteSource(id);
      refreshWorkspace();
      showNotice(`Deleted source "${id}"`);
    },
    getSnapshot(sourceId: string): SourceSnapshot | null {
      const raw = client.getSnapshot(sourceId);
      return raw ? parseJson<SourceSnapshot | null>(raw, null) : null;
    },
    importNodesToSource(sourceId: string, raw: string): ImportResultJs {
      const res = client.importNodesToSource(sourceId, raw);
      refreshWorkspace();
      showNotice(
        `Imported ${res.outboundsCount} outbounds, ${res.endpointsCount} endpoints into "${sourceId}"`,
      );
      return res;
    },
    async fetchRemoteSource(sourceId: string): Promise<ImportResultJs> {
      busy.set(true);
      try {
        const res = await client.fetchRemoteSource(sourceId);
        refreshWorkspace();
        showNotice(
          `Refreshed "${sourceId}": ${res.outboundsCount} outbounds, ${res.endpointsCount} endpoints`,
        );
        return res;
      } finally {
        busy.set(false);
      }
    },
    importPassthroughProfile(id: string, name: string, rawJson: string): ProfileRecord {
      const saved = parseJson<ProfileRecord>(
        client.importPassthroughProfile(id, name, rawJson),
        { id, name, mode: "passthrough", config: {}, overlay_modules: [] },
      );
      refreshWorkspace();
      showNotice(`Imported passthrough profile "${id}"`);
      return saved;
    },
    saveModule(mod: ModuleRecord) {
      client.saveModule(JSON.stringify(mod));
      refreshWorkspace();
      showNotice(`Saved ${mod.kind} module "${mod.id}"`);
    },
    deleteModule(kind: ModuleKind, id: string) {
      client.deleteModule(kind, id);
      refreshWorkspace();
      showNotice(`Deleted ${kind} module "${id}"`);
    },
    readModuleRaw(kind: ModuleKind, id: string): string {
      return client.readModuleRaw(kind, id);
    },
    writeModuleRaw(kind: ModuleKind, id: string, rawJsonc: string): ModuleRecord {
      const parsed = JSON.parse(client.writeModuleRaw(kind, id, rawJsonc)) as ModuleRecord;
      refreshWorkspace();
      showNotice(`Saved raw JSONC for ${kind}/${id}`);
      return parsed;
    },
    async openModuleInEditor(kind: ModuleKind, id: string): Promise<ModuleRecord> {
      const parsed = JSON.parse(await client.openModuleInEditor(kind, id)) as ModuleRecord;
      refreshWorkspace();
      showNotice(`Updated ${kind}/${id} from external editor`);
      return parsed;
    },
    async selectBinary(path: string) {
      await client.selectBinary(path);
      await refreshDaemonMetadata();
      showNotice(`Selected sing-box binary: ${path}`);
    },
    async installBinary(version: string, onProgress: (rawJson: string) => void) {
      await client.installBinary(version, onProgress);
      await refreshDaemonMetadata();
      showNotice(`Installed sing-box ${version}`);
    },
    queuePendingImport(item: PendingImport) {
      errorBanner.set(null);
      pendingImport.set(item);
    },
    dismissPendingImport() {
      pendingImport.set(null);
    },
    async confirmPendingImport() {
      const item = pendingImport();
      if (!item) return;
      pendingImport.set(null);

      try {
        if (item.kind === "remote_source") {
          const remoteUrl = item.remoteUrl?.trim() ?? "";
          if (!remoteUrl || !/^https?:\/\//i.test(remoteUrl)) {
            showError("Pending remote Source is missing a valid http:// or https:// URL.");
            return;
          }
          const existingIds = new Set(sources().map((s) => s.source.id));
          const prefix = item.origin === "deeplink" ? "remote" : "clipboard";
          const sourceId = uniqueId(`${prefix}-${slugifyId(item.suggestedName)}`, existingIds);
          const looksJson =
            item.remoteFormat === "json" || /\.json(\?|$)/i.test(remoteUrl);
          const source: SourceRecord = looksJson
            ? {
                id: sourceId,
                name: item.suggestedName || sourceId,
                enabled: true,
                kind: "remote_json",
                url: remoteUrl,
                update_interval_secs: 3600,
              }
            : {
                id: sourceId,
                name: item.suggestedName || sourceId,
                enabled: true,
                kind: "remote_uri_list",
                url: remoteUrl,
                update_interval_secs: 3600,
              };
          client.saveSource(JSON.stringify(source));
          refreshWorkspace();
          screen.set("sources");
          showNotice(`Importing remote Source "${source.name}"...`);
          busy.set(true);
          try {
            const res = await client.fetchRemoteSource(sourceId);
            refreshWorkspace();
            showNotice(
              `Refreshed "${sourceId}": ${res.outboundsCount} outbounds, ${res.endpointsCount} endpoints`,
            );
          } finally {
            busy.set(false);
          }
          return;
        }

        if (item.kind === "passthrough_profile") {
          const raw = item.rawPayload?.trim() ?? "";
          if (!raw) {
            showError("Pending passthrough Profile has no configuration payload.");
            return;
          }
          const existingIds = new Set(profiles().map((p) => p.id));
          const prefix = item.origin === "deeplink" ? "link" : "clipboard";
          const profileId = uniqueId(`${prefix}-${slugifyId(item.suggestedName)}`, existingIds);
          client.importPassthroughProfile(profileId, item.suggestedName || profileId, raw);
          refreshWorkspace();
          screen.set("profiles");
          showNotice(`Imported passthrough profile "${profileId}"`);
          return;
        }

        if (item.kind === "nodes") {
          const raw = item.rawPayload?.trim() ?? "";
          if (!raw) {
            showError("Pending node import has no payload.");
            return;
          }
          const existingIds = new Set(sources().map((s) => s.source.id));
          const prefix = item.origin === "deeplink" ? "link" : "clipboard";
          const sourceId = uniqueId(`${prefix}-${slugifyId(item.suggestedName)}`, existingIds);
          const source: SourceRecord = {
            id: sourceId,
            name: item.suggestedName || sourceId,
            enabled: true,
            kind: "manual",
          };
          client.saveSource(JSON.stringify(source));
          try {
            const res = client.importNodesToSource(sourceId, raw);
            refreshWorkspace();
            screen.set("sources");
            showNotice(
              `Imported ${res.outboundsCount} outbounds, ${res.endpointsCount} endpoints into "${sourceId}"`,
            );
          } catch (importErr) {
            try {
              client.deleteSource(sourceId);
            } catch {
              // ignore rollback cleanup failure
            }
            refreshWorkspace();
            throw importErr;
          }
        }
      } catch (e) {
        showError(`Import failed: ${String(e)}`);
      }
    },
    showNotice,
    showError,
    clearMessages,
    dispose() {
      clearSubscriptions();
      client.dispose();
    },
  };
}
