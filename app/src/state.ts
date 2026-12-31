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
  SystemProxyIntent,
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
  readonly testingGroups: Signal<Record<string, boolean>>;
  readonly testedGroupsAt: Signal<Record<string, number>>;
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
  toggleTun(enabled: boolean): Promise<void>;
  installElevatedService(): Promise<void>;
  uninstallElevatedService(): Promise<void>;
  setClashMode(mode: string): Promise<void>;
  selectOutbound(groupTag: string, outboundTag: string): Promise<void>;
  urlTest(outboundTag: string): Promise<void>;
  urlTestAll(): Promise<void>;
  setGroupExpand(groupTag: string, isExpand: boolean): Promise<void>;
  closeConnection(id: string): Promise<void>;
  closeAllConnections(): Promise<void>;
  clearLogs(): Promise<void>;
  saveSettings(next: AppSettings): void;
  saveProfile(profile: ProfileRecord): void;
  deleteProfile(id: string): void;
  compileProfile(id: string): CompileResultJs;
  compileProfileDraft(profileJson: string): CompileResultJs;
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
  const testingGroups = signal<Record<string, boolean>>({});
  const testedGroupsAt = signal<Record<string, number>>({});
  const connections = signal<LiveConnection[]>([]);
  const logs = signal<LiveLogEntry[]>([]);
  const logsPaused = signal(false);
  const clashMode = signal<ClashModeStatus>({ modeList: [], currentMode: "" });
  const tailscaleEndpoints = signal<TailscaleEndpointInfo[]>([]);
  const vpnEndpoints = signal<VpnEndpointInfo[]>([]);

  const stops: Array<() => void> = [];
  const connMap = new Map<string, LiveConnection>();
  let busyDepth = 0;
  let targetSwitchGen = 0;
  let groupTestSessionGen = 0;

  function resetGroupTestState() {
    groupTestSessionGen += 1;
    testingGroups.set({});
    testedGroupsAt.set({});
  }

  function beginBusy() {
    busyDepth += 1;
    if (busyDepth === 1) {
      busy.set(true);
    }
  }

  function endBusy() {
    busyDepth = Math.max(0, busyDepth - 1);
    if (busyDepth === 0) {
      busy.set(false);
    }
  }

  function resolveLocalProxyEndpointFromCompiled(
    compiled: CompileResultJs,
  ): { host: string; port: number; bypassDomains: string[] } | null {
    if (compiled.systemProxyIntentJson) {
      const intent = parseJson<SystemProxyIntent | null>(
        compiled.systemProxyIntentJson,
        null,
      );
      if (intent && intent.port > 0) {
        return {
          host: intent.host?.trim() || "127.0.0.1",
          port: intent.port,
          bypassDomains:
            Array.isArray(intent.bypass_domains) && intent.bypass_domains.length > 0
              ? intent.bypass_domains
              : ["localhost", "127.0.0.1", "::1"],
        };
      }
    }

    const doc = parseJson<{ inbounds?: Array<Record<string, unknown>> }>(
      compiled.canonicalJson,
      {},
    );
    const inbounds = Array.isArray(doc.inbounds) ? doc.inbounds : [];
    for (const wantedType of ["mixed", "http", "socks"]) {
      for (const ib of inbounds) {
        if (ib.type !== wantedType) continue;
        const rawPort = ib.listen_port;
        if (
          typeof rawPort !== "number" ||
          !Number.isInteger(rawPort) ||
          rawPort <= 0 ||
          rawPort > 65535
        ) {
          continue;
        }
        const rawListen =
          typeof ib.listen === "string"
            ? ib.listen.trim().replace(/^\[|\]$/g, "")
            : "127.0.0.1";
        let host: string | null = null;
        if (rawListen === "" || rawListen === "0.0.0.0" || rawListen === "::") {
          host = "127.0.0.1";
        } else if (rawListen === "::1") {
          host = "::1";
        } else if (rawListen.toLowerCase() === "localhost") {
          host = "localhost";
        } else if (rawListen === "127.0.0.1" || /^127\.\d+\.\d+\.\d+$/.test(rawListen)) {
          host = rawListen;
        }
        if (host) {
          return {
            host,
            port: rawPort,
            bypassDomains: ["localhost", "127.0.0.1", "::1"],
          };
        }
      }
    }
    return null;
  }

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
          const prev = instanceState();
          instanceState.set(next);

          const curTarget = targetStatus();
          if (curTarget?.targetKind === "remote") {
            const remoteActive =
              next.status === "running" ||
              next.status === "starting" ||
              next.status === "reloading";
            if (
              curTarget.connected !== remoteActive ||
              curTarget.instanceAvailable !== remoteActive
            ) {
              targetStatus.set({
                ...curTarget,
                connected: remoteActive,
                instanceAvailable: remoteActive,
              });
            }
          } else {
            const curProxy = systemProxy();
            const wasActive =
              prev.status === "running" ||
              prev.status === "starting" ||
              prev.status === "reloading";
            const isStoppedOrFailed =
              next.status === "stopped" || next.status === "failed";

            if (isStoppedOrFailed && !next.systemProxyEnabled) {
              // R-5: Do NOT overwrite a real `enabled: true` OS systemProxy state when stopped so
              // residual OS proxies stay visible and turn-off-able. If a running instance just
              // transitioned to stopped/failed, re-query actual OS proxy state from the daemon.
              if (wasActive && curTarget?.daemonAvailable) {
                void client
                  .getSystemProxy()
                  .then((proxyRaw) => {
                    const actual = parseJson<SystemProxyState | null>(proxyRaw, null);
                    if (actual) systemProxy.set(actual);
                  })
                  .catch(() => {});
              }
            } else if (curProxy && curProxy.enabled !== next.systemProxyEnabled) {
              systemProxy.set({ ...curProxy, enabled: next.systemProxyEnabled });
              if (curTarget?.daemonAvailable) {
                void client
                  .getSystemProxy()
                  .then((proxyRaw) => {
                    const actual = parseJson<SystemProxyState | null>(proxyRaw, null);
                    if (actual) systemProxy.set(actual);
                  })
                  .catch(() => {});
              }
            }
          }

          if (next.status === "stopped" || next.status === "failed") {
            connMap.clear();
            connections.set([]);
            groups.set([]);
            resetGroupTestState();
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
        if (next) {
          liveMetrics.set(next);
          if (
            targetStatus()?.targetKind === "remote" &&
            instanceState().status !== "running"
          ) {
            instanceState.set({
              ...instanceState(),
              status: "running",
              lastError: "",
            });
          }
        }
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
            // F-7: Filter historical already-closed connections from initial SubscribeConnections snapshots.
            if ((ev.connection.closedAt ?? 0) > 0 || (ev.closedAt ?? 0) > 0) {
              connMap.delete(ev.id);
              continue;
            }
            connMap.set(ev.id, {
              ...ev.connection,
              processPath: ev.connection.processInfo?.processPath,
            });
          } else if (ev.type === "update") {
            if ((ev.closedAt ?? 0) > 0 || (ev.connection?.closedAt ?? 0) > 0) {
              connMap.delete(ev.id);
              continue;
            }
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
            lastError?: string;
            authChallenge?: {
              id?: string;
              kind?: "form" | "browser" | "openUrl";
              authUrl?: string | null;
              banner?: string;
              message?: string;
              error?: string;
              challenge?: {
                kind?: "form" | "browser" | "openUrl";
                url?: string;
                browser?: {
                  url?: string;
                };
                form?: {
                  fields?: Array<{
                    submissionKey: string;
                    label: string;
                    kind: string;
                    value: string;
                  }>;
                };
              } | null;
            } | null;
          }>;
        }>(raw, {});
        const mapped: VpnEndpointInfo[] = (parsed.endpoints ?? []).map((ep) => {
          const ch = ep.authChallenge;
          const kind = ch?.kind ?? ch?.challenge?.kind;
          const url =
            ch?.authUrl ||
            ch?.challenge?.url ||
            ch?.challenge?.browser?.url ||
            undefined;
          return {
            endpointTag: ep.endpointTag,
            endpointType: ep.endpointType,
            protocolName: ep.protocolName,
            state: ep.state,
            stateText: ep.stateText,
            error: ep.error || ep.lastError || "",
            lastError: ep.lastError,
            challengeId: ch?.id,
            challengeKind: kind,
            challengeBanner: ch?.banner || undefined,
            challengeMessage: ch?.message || undefined,
            challengeError: ch?.error || undefined,
            challengeUrl: url,
            challengeFields: ch?.challenge?.form?.fields,
          };
        });
        vpnEndpoints.set(mapped);
      }),
    );

    stops.push(
      client.on("source_refresh", (raw) => {
        const ev = parseJson<{
          sourceId?: string;
          sourceName?: string;
          status?: "updated" | "not_modified" | "error";
          changed?: boolean;
          reloaded?: boolean;
          outboundsCount?: number;
          endpointsCount?: number;
          error?: string | null;
        }>(raw, {});
        refreshWorkspace();
        const label = ev.sourceName || ev.sourceId || "Source";
        if (ev.status === "updated" && ev.changed) {
          if (ev.reloaded) {
            void refreshDaemonMetadata();
            showNotice(
              `Auto-refreshed "${label}" (${ev.outboundsCount ?? 0} outbounds) and reloaded active Instance`,
            );
          } else if (ev.error) {
            showError(`Auto-refreshed "${label}", but Instance reload failed: ${ev.error}`);
          } else {
            showNotice(
              `Auto-refreshed "${label}": ${ev.outboundsCount ?? 0} outbounds, ${ev.endpointsCount ?? 0} endpoints`,
            );
          }
        } else if (ev.status === "error" && ev.error) {
          showError(`Auto-refresh failed for "${label}": ${ev.error}`);
        }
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
      if (status?.targetKind === "remote") {
        instanceState.set({
          ...instanceState(),
          status: "running",
          lastError: "",
        });
        if (!status.connected || !status.instanceAvailable) {
          targetStatus.set({
            ...status,
            connected: true,
            instanceAvailable: true,
          });
        }
      }
    } catch (err) {
      instanceVersion.set("");
      if (status?.targetKind === "remote") {
        instanceState.set({
          ...instanceState(),
          status: "failed",
          lastError: String(err),
        });
        targetStatus.set({
          ...status,
          connected: false,
          instanceAvailable: false,
        });
      }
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
    const myGen = ++targetSwitchGen;
    beginBusy();
    try {
      const s = settings();
      const activeId = s.active_target_id ?? s.targets[0]?.id ?? "local";
      const activeTarget = s.targets.find((t) => t.id === activeId);
      let status: TargetStatusJs;
      if (!activeTarget || activeTarget.kind === "local") {
        status = await client.ensureLocalDaemon(activeTarget?.id ?? null);
      } else {
        status = await client.connectTarget(activeTarget.id);
      }
      if (myGen !== targetSwitchGen) {
        return;
      }
      targetStatus.set(status);
      if (status.targetKind === "remote" && status.connected) {
        instanceState.set({
          ...DEFAULT_INSTANCE_STATE,
          status: status.instanceAvailable ? "running" : "stopped",
        });
      }
      await refreshDaemonMetadata();
      if (myGen !== targetSwitchGen) {
        return;
      }
      startSubscriptions();
    } catch (e) {
      if (myGen === targetSwitchGen) {
        const s = settings();
        const activeId = s.active_target_id ?? s.targets[0]?.id ?? "local";
        const activeTarget = s.targets.find((t) => t.id === activeId);
        if (activeTarget?.kind === "remote") {
          instanceState.set({
            ...DEFAULT_INSTANCE_STATE,
            status: "failed",
            lastError: String(e),
          });
        }
        showError(String(e));
      }
    } finally {
      endBusy();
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
    const myGen = ++targetSwitchGen;
    beginBusy();
    try {
      const initialSettings = settings();
      const target = initialSettings.targets.find((t) => t.id === targetId);
      const status =
        target?.kind === "local"
          ? await client.ensureLocalDaemon(targetId)
          : await client.connectTarget(targetId);

      if (myGen !== targetSwitchGen) {
        return;
      }

      clearSubscriptions();
      daemonInfo.set(null);
      instanceState.set(
        status.targetKind === "remote" && status.connected
          ? {
              ...DEFAULT_INSTANCE_STATE,
              status: status.instanceAvailable ? "running" : "stopped",
            }
          : { ...DEFAULT_INSTANCE_STATE },
      );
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
      resetGroupTestState();
      logs.set([]);
      liveMetrics.set({ ...DEFAULT_METRICS });
      targetStatus.set(status);

      const latestSettings = settings();
      const nextSettings: AppSettings = { ...latestSettings, active_target_id: targetId };
      client.saveSettings(JSON.stringify(nextSettings));
      settings.set(nextSettings);

      await refreshDaemonMetadata();
      if (myGen !== targetSwitchGen) {
        return;
      }
      startSubscriptions();
      showNotice(`Switched target to ${status.targetName}`);
    } catch (e) {
      if (myGen === targetSwitchGen) {
        showError(String(e));
      }
    } finally {
      endBusy();
    }
  }

  async function startActiveProfile(profileId?: string): Promise<ActionResultJs | null> {
    const id = resolveValidActiveProfileId(profileId);
    if (!id) {
      showError("No Profile selected.");
      return null;
    }
    beginBusy();
    try {
      // R-3: Pass `null` (`None`) on Profile start so system proxy state is computed solely
      // from the target Profile's compiled `SystemProxyIntent`.
      const res = await client.startProfile(id, null);
      if (res.stateJson) {
        instanceState.set(parseJson<InstanceState>(res.stateJson, instanceState()));
      }
      if (res.ok) {
        resetGroupTestState();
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
      endBusy();
    }
  }

  async function reloadActiveProfile(profileId?: string): Promise<ActionResultJs | null> {
    const id = resolveValidActiveProfileId(profileId);
    if (!id) {
      showError("No Profile selected.");
      return null;
    }
    beginBusy();
    try {
      // R-3: Preserve runtime manual enable/disable ONLY when reloading the SAME running Profile;
      // pass `null` (`None`) when switching to a different Profile.
      const curInst = instanceState();
      const isSameRunningProfile =
        (curInst.status === "running" || curInst.status === "reloading") &&
        curInst.profileId === id;
      const proxyOverride = isSameRunningProfile
        ? (systemProxy()?.enabled ?? curInst.systemProxyEnabled)
        : null;
      const res = await client.reloadProfile(id, proxyOverride);
      const parsedState = res.stateJson
        ? parseJson<InstanceState | null>(res.stateJson, null)
        : null;
      if (parsedState) {
        instanceState.set(parsedState);
      }
      if (res.ok) {
        resetGroupTestState();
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
      endBusy();
    }
  }

  async function stopActiveInstance(): Promise<ActionResultJs | null> {
    beginBusy();
    try {
      const res = await client.stopInstance();
      if (res.stateJson) {
        instanceState.set(parseJson<InstanceState>(res.stateJson, { ...DEFAULT_INSTANCE_STATE }));
      }
      connMap.clear();
      connections.set([]);
      groups.set([]);
      resetGroupTestState();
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
      endBusy();
    }
  }

  async function toggleSystemProxy(enabled: boolean) {
    try {
      const cur = systemProxy();
      let host = "";
      let port = 0;
      let bypass: string[] = [];

      if (enabled) {
        const activeId = instanceState().profileId || resolveValidActiveProfileId();
        if (!activeId) {
          showError("No active Profile selected to resolve local proxy inbound.");
          return;
        }
        const compiled = client.compileProfile(activeId);
        const endpoint = resolveLocalProxyEndpointFromCompiled(compiled);
        if (!endpoint) {
          showError(
            `Profile "${activeId}" has no local HTTP, Mixed, or SOCKS proxy inbound (for example, pure TUN).`,
          );
          return;
        }
        host = endpoint.host;
        port = endpoint.port;
        bypass = endpoint.bypassDomains;
      }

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
      if (instanceState().status === "running") {
        instanceState.set({
          ...instanceState(),
          systemProxyEnabled: updated.enabled,
        });
      }
      showNotice(enabled ? `System proxy enabled (${host}:${port})` : "System proxy disabled");
    } catch (e) {
      showError(String(e));
    }
  }

  async function toggleTun(enabled: boolean) {
    const prevSettings = settings();
    const nextSettings: AppSettings = {
      ...prevSettings,
      tun_override: enabled,
    };
    try {
      client.saveSettings(JSON.stringify(nextSettings));
      settings.set(nextSettings);
    } catch (e) {
      showError(`Failed to save TUN setting: ${String(e)}`);
      return;
    }

    const curInst = instanceState();
    const running = curInst.status === "running" || curInst.status === "reloading";
    if (!running) {
      showNotice(
        enabled
          ? "TUN mode enabled (will apply when Instance starts)"
          : "TUN mode disabled (will apply when Instance starts)",
      );
      return;
    }

    const res = await reloadActiveProfile(curInst.profileId || undefined);
    if (res && !res.ok) {
      // Revert persisted tun_override if the live reload failed/rolled back so UI stays honest.
      try {
        client.saveSettings(JSON.stringify(prevSettings));
        settings.set(prevSettings);
      } catch {
        // ignore rollback persistence error
      }
      if (enabled && daemonInfo()?.privilegeMode !== "system") {
        showError(
          `${res.message || "Failed to enable TUN"} — Install the Elevated Daemon in Tools → Settings to grant TUN privileges.`,
        );
      }
    } else if (res?.ok) {
      showNotice(enabled ? "TUN mode enabled" : "TUN mode disabled");
    }
  }

  async function installElevatedService() {
    beginBusy();
    try {
      const raw = await client.installElevatedService();
      const parsed = parseJson<ServiceInstallStatus | null>(raw, null);
      if (parsed) {
        serviceStatus.set(parsed);
      }
      // Re-attach to privileged system daemon if it came online.
      await bootstrapRuntime();
      showNotice(
        parsed?.running
          ? "Elevated Daemon installed and running"
          : "Elevated Daemon service installed",
      );
    } catch (e) {
      showError(`Failed to install Elevated Daemon: ${String(e)}`);
    } finally {
      endBusy();
    }
  }

  async function uninstallElevatedService() {
    beginBusy();
    try {
      const raw = await client.uninstallElevatedService();
      const parsed = parseJson<ServiceInstallStatus | null>(raw, null);
      if (parsed) {
        serviceStatus.set(parsed);
      }
      await bootstrapRuntime();
      showNotice("Elevated Daemon uninstalled; switched back to user-mode Daemon");
    } catch (e) {
      showError(`Failed to uninstall Elevated Daemon: ${String(e)}`);
    } finally {
      endBusy();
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
    testingGroups,
    testedGroupsAt,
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
    toggleTun,
    installElevatedService,
    uninstallElevatedService,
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
      if (testingGroups()[outboundTag]) return;
      const runGen = groupTestSessionGen;
      testingGroups.set({ ...testingGroups(), [outboundTag]: true });
      try {
        await client.urlTest(outboundTag);
        if (runGen === groupTestSessionGen) {
          testedGroupsAt.set({ ...testedGroupsAt(), [outboundTag]: Date.now() });
          showNotice(`Completed latency test for ${outboundTag}`);
        }
      } catch (e) {
        if (runGen === groupTestSessionGen) {
          showError(String(e));
        }
      } finally {
        if (runGen === groupTestSessionGen) {
          const next = { ...testingGroups() };
          delete next[outboundTag];
          testingGroups.set(next);
        }
      }
    },
    async urlTestAll() {
      const tags = Array.from(
        new Set(
          groups()
            .map((g) => g.tag)
            .filter((tag) => tag.length > 0 && !testingGroups()[tag]),
        ),
      );
      if (tags.length === 0) return;

      const runGen = groupTestSessionGen;
      const marked: Record<string, boolean> = { ...testingGroups() };
      for (const tag of tags) {
        marked[tag] = true;
      }
      testingGroups.set(marked);

      const results = await Promise.allSettled(
        tags.map(async (tag) => {
          try {
            await client.urlTest(tag);
            if (runGen === groupTestSessionGen) {
              testedGroupsAt.set({ ...testedGroupsAt(), [tag]: Date.now() });
            }
          } finally {
            if (runGen === groupTestSessionGen) {
              const next = { ...testingGroups() };
              delete next[tag];
              testingGroups.set(next);
            }
          }
        }),
      );

      if (runGen !== groupTestSessionGen) return;

      const failures = results.filter(
        (r): r is PromiseRejectedResult => r.status === "rejected",
      );
      const succeeded = tags.length - failures.length;
      if (failures.length === 0) {
        showNotice(`Completed latency test for ${succeeded} group(s)`);
      } else if (succeeded > 0) {
        showError(
          `Tested ${succeeded}/${tags.length} group(s); ${failures.length} failed (${String(failures[0]?.reason)})`,
        );
      } else {
        showError(String(failures[0]?.reason ?? "Latency test failed"));
      }
    },
    async setGroupExpand(groupTag: string, isExpand: boolean) {
      groups.set(
        groups().map((g) => (g.tag === groupTag ? { ...g, isExpand } : g)),
      );
      try {
        await client.setGroupExpand(groupTag, isExpand);
      } catch {
        // Optional UI preference RPC; local group state already updated.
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
    compileProfileDraft(profileJson: string): CompileResultJs {
      return client.compileProfileDraft(profileJson);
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
      beginBusy();
      try {
        const res = await client.fetchRemoteSource(sourceId);
        refreshWorkspace();
        showNotice(
          res.notModified
            ? `Source "${sourceId}" is up to date (HTTP 304 Not Modified)`
            : `Refreshed "${sourceId}": ${res.outboundsCount} outbounds, ${res.endpointsCount} endpoints`,
        );
        return res;
      } finally {
        endBusy();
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
          const looksClash =
            item.remoteFormat === "clash_yaml" || /\.ya?ml(\?|$)/i.test(remoteUrl);
          const looksJson =
            item.remoteFormat === "json" || /\.json(\?|$)/i.test(remoteUrl);
          const source: SourceRecord = looksClash
            ? {
                id: sourceId,
                name: item.suggestedName || sourceId,
                enabled: true,
                kind: "remote_clash_yaml",
                url: remoteUrl,
                update_interval_secs: 3600,
              }
            : looksJson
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
          beginBusy();
          try {
            const res = await client.fetchRemoteSource(sourceId);
            refreshWorkspace();
            showNotice(
              `Refreshed "${sourceId}": ${res.outboundsCount} outbounds, ${res.endpointsCount} endpoints`,
            );
          } finally {
            endBusy();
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
