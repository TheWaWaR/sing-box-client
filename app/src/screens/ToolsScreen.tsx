import { Clipboard, computed, openUrl, signal, Text, View } from "nsh";
import {
  ActionButton,
  ChipButton,
  FieldInput,
  FieldSwitch,
  isTerminal,
  KeyValueRow,
  SectionCard,
  StatusBadge,
} from "../components/Primitives";
import type { AppStore } from "../state";
import { formatBytes, type VpnEndpointInfo } from "../types";

type ToolsTab = "diagnostics" | "vpn" | "binaries" | "settings";

const SENSITIVE_VPN_FIELD_RE = /pass|secret|otp|pin|token/i;

interface StunProgress {
  phase?: string;
  externalAddr?: string;
  latencyMs?: number;
  natMapping?: string;
  natFiltering?: string;
  isFinal?: boolean;
  error?: string;
  natTypeSupported?: boolean;
}

interface NetworkQualityProgress {
  phase?: string;
  downloadCapacity?: number;
  uploadCapacity?: number;
  downloadRpm?: number;
  uploadRpm?: number;
  idleLatencyMs?: number;
  elapsedMs?: number;
  isFinal?: boolean;
  error?: string;
  downloadCapacityAccuracy?: number;
  uploadCapacityAccuracy?: number;
  downloadRpmAccuracy?: number;
  uploadRpmAccuracy?: number;
}

interface BinaryInstallProgress {
  stage?: string;
  downloadedBytes?: number;
  totalBytes?: number;
  done?: boolean;
  error?: string;
}

function parseJsonSafe<T>(raw: string): T | null {
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

function formatBitrate(bps?: number): string {
  if (typeof bps !== "number" || !Number.isFinite(bps) || bps <= 0) return "—";
  if (bps >= 1_000_000_000) return `${(bps / 1_000_000_000).toFixed(2)} Gbps`;
  if (bps >= 1_000_000) return `${(bps / 1_000_000).toFixed(1)} Mbps`;
  if (bps >= 1_000) return `${(bps / 1_000).toFixed(1)} Kbps`;
  return `${Math.round(bps)} bps`;
}

function tailscaleStateTone(state: string): "ok" | "warn" | "error" | "muted" {
  const lower = state.toLowerCase();
  if (lower.includes("running") || lower.includes("connected")) return "ok";
  if (lower.includes("login") || lower.includes("starting") || lower.includes("needs")) {
    return "warn";
  }
  if (lower.includes("fail") || lower.includes("error")) return "error";
  return "muted";
}

function renderAsciiBar(percent: number): string {
  const clamped = Math.max(0, Math.min(100, Math.round(percent)));
  const width = 20;
  const filled = Math.round((clamped / 100) * width);
  return `[${"#".repeat(filled)}${"-".repeat(width - filled)}] ${clamped}%`;
}

export function ToolsScreen(props: { store: AppStore }) {
  const store = props.store;
  const activeTab = signal<ToolsTab>("diagnostics");
  const daemonAvailable = computed(() => store.targetStatus()?.daemonAvailable ?? false);

  // Diagnostics: STUN state
  const stunServer = signal("stun.cloudflare.com:3478");
  const stunOutbound = signal("");
  const stunRunning = signal(false);
  const stunProgress = signal<StunProgress | null>(null);
  const stunError = signal<string | null>(null);

  // Diagnostics: Network Quality state
  const nqConfigUrl = signal("");
  const nqOutbound = signal("");
  const nqHttp3 = signal(false);
  const nqRunning = signal(false);
  const nqProgress = signal<NetworkQualityProgress | null>(null);
  const nqError = signal<string | null>(null);

  // Tailscale & VPN form drafts keyed by `${endpointTag}:${challengeId}:${submissionKey}`
  const vpnDrafts = signal<Record<string, string>>({});
  const vpnCallbackUrls = signal<Record<string, string>>({});
  const vpnSubmitting = signal<string | null>(null);

  // Binaries install state
  const installVersion = signal("latest");
  const installing = signal(false);
  const installProgress = signal<BinaryInstallProgress | null>(null);
  const installError = signal<string | null>(null);

  const installPercent = computed(() => {
    const p = installProgress();
    if (!p) return 0;
    if (p.done) return 100;
    if (p.totalBytes && p.totalBytes > 0 && p.downloadedBytes) {
      return Math.min(100, Math.round((p.downloadedBytes / p.totalBytes) * 100));
    }
    return 0;
  });

  async function runStunTest() {
    if (stunRunning()) return;
    stunRunning.set(true);
    stunError.set(null);
    stunProgress.set({ phase: "starting" });
    try {
      const server = stunServer().trim() || "stun.cloudflare.com:3478";
      const finalRaw = await store.client.runStunTest(
        server,
        stunOutbound().trim(),
        (raw) => {
          const parsed = parseJsonSafe<StunProgress>(raw);
          if (parsed) {
            stunProgress.set(parsed);
            if (parsed.error) stunError.set(parsed.error);
          }
        },
      );
      const parsedFinal = parseJsonSafe<StunProgress>(finalRaw);
      if (parsedFinal) {
        stunProgress.set(parsedFinal);
        if (parsedFinal.error) stunError.set(parsedFinal.error);
      }
    } catch (err) {
      stunError.set(String(err));
    } finally {
      stunRunning.set(false);
    }
  }

  async function runNetworkQualityTest() {
    if (nqRunning()) return;
    nqRunning.set(true);
    nqError.set(null);
    nqProgress.set({ phase: "starting" });
    try {
      const finalRaw = await store.client.runNetworkQualityTest(
        nqConfigUrl().trim(),
        nqOutbound().trim(),
        nqHttp3(),
        (raw) => {
          const parsed = parseJsonSafe<NetworkQualityProgress>(raw);
          if (parsed) {
            nqProgress.set(parsed);
            if (parsed.error) nqError.set(parsed.error);
          }
        },
      );
      const parsedFinal = parseJsonSafe<NetworkQualityProgress>(finalRaw);
      if (parsedFinal) {
        nqProgress.set(parsedFinal);
        if (parsedFinal.error) nqError.set(parsedFinal.error);
      }
    } catch (err) {
      nqError.set(String(err));
    } finally {
      nqRunning.set(false);
    }
  }

  async function copyAuthUrl(url: string, label = "Tailscale auth URL") {
    try {
      await Clipboard.writeText(url);
      store.showNotice(`Copied ${label} to clipboard`);
    } catch (err) {
      store.showError(`Failed to copy ${label}: ${String(err)}`);
    }
  }

  async function openExternalAuthUrl(url: string) {
    const trimmed = url.trim();
    if (!/^https?:\/\//i.test(trimmed)) {
      store.showError("Refusing to open non-HTTP(S) authentication URL.");
      return;
    }
    try {
      const res = await openUrl(trimmed);
      if (res.opened) {
        store.showNotice("Opened authentication URL in browser");
        return;
      }
    } catch {
      // Fall back to copying URL when openUrl capability or desktop handler is unavailable.
    }
    try {
      await Clipboard.writeText(trimmed);
      store.showNotice("Browser launch unavailable; copied authentication URL to clipboard");
    } catch (err) {
      store.showError(`Failed to open authentication URL: ${String(err)}`);
    }
  }

  async function setTailscaleExitNode(endpointTag: string, stableId: string) {
    try {
      await store.client.tailscaleSetExitNode(endpointTag, stableId);
      store.showNotice(
        stableId
          ? `Selected exit node for ${endpointTag}`
          : `Cleared exit node for ${endpointTag}`,
      );
    } catch (err) {
      store.showError(String(err));
    }
  }

  async function tailscaleLogout(endpointTag: string) {
    try {
      await store.client.tailscaleLogout(endpointTag);
      store.showNotice(`Logged out Tailscale endpoint ${endpointTag}`);
    } catch (err) {
      store.showError(String(err));
    }
  }

  async function tailscaleReauth(endpointTag: string) {
    try {
      await store.client.tailscaleReauthenticate(endpointTag);
      store.showNotice(`Requested re-authentication for ${endpointTag}`);
    } catch (err) {
      store.showError(String(err));
    }
  }

  function getVpnFieldValue(
    endpointTag: string,
    challengeId: string,
    submissionKey: string,
    fallback: string,
  ): string {
    const key = `${endpointTag}:${challengeId}:${submissionKey}`;
    const drafts = vpnDrafts();
    return key in drafts ? drafts[key] : fallback;
  }

  function setVpnFieldValue(
    endpointTag: string,
    challengeId: string,
    submissionKey: string,
    value: string,
  ) {
    const key = `${endpointTag}:${challengeId}:${submissionKey}`;
    vpnDrafts.set({ ...vpnDrafts(), [key]: value });
  }

  async function submitVpnChallenge(ep: VpnEndpointInfo) {
    if (!ep.challengeId || !ep.challengeFields) return;
    const keyPrefix = `${ep.endpointTag}:${ep.challengeId}:`;
    vpnSubmitting.set(ep.endpointTag);
    try {
      const payload: Record<string, string> = {};
      for (const field of ep.challengeFields) {
        payload[field.submissionKey] = getVpnFieldValue(
          ep.endpointTag,
          ep.challengeId,
          field.submissionKey,
          field.value,
        );
      }
      await store.client.submitVpnAuth(
        ep.endpointTag,
        ep.challengeId,
        JSON.stringify(payload),
      );
      store.showNotice(`Submitted VPN authentication for ${ep.endpointTag}`);
    } catch (err) {
      store.showError(String(err));
    } finally {
      const current = vpnDrafts();
      const remaining: Record<string, string> = {};
      for (const [k, v] of Object.entries(current)) {
        if (!k.startsWith(keyPrefix)) {
          remaining[k] = v;
        }
      }
      vpnDrafts.set(remaining);
      vpnSubmitting.set(null);
    }
  }

  async function submitVpnBrowserCallback(ep: VpnEndpointInfo) {
    if (!ep.challengeId) return;
    const key = `${ep.endpointTag}:${ep.challengeId}`;
    const finalUrl = (vpnCallbackUrls()[key] ?? "").trim();
    if (!finalUrl) {
      store.showError("Enter the completed browser callback URL to submit.");
      return;
    }
    vpnSubmitting.set(ep.endpointTag);
    try {
      await store.client.submitVpnAuth(
        ep.endpointTag,
        ep.challengeId,
        JSON.stringify({ browser: { finalUrl } }),
      );
      const next = { ...vpnCallbackUrls() };
      delete next[key];
      vpnCallbackUrls.set(next);
      store.showNotice(`Submitted browser SSO result for ${ep.endpointTag}`);
    } catch (err) {
      store.showError(String(err));
    } finally {
      vpnSubmitting.set(null);
    }
  }

  async function runInstallBinary() {
    if (installing() || !daemonAvailable()) return;
    const version = installVersion().trim() || "latest";
    installing.set(true);
    installError.set(null);
    installProgress.set({ stage: "starting", downloadedBytes: 0, totalBytes: 0, done: false });
    try {
      await store.installBinary(version, (raw) => {
        const parsed = parseJsonSafe<BinaryInstallProgress>(raw);
        if (parsed) {
          installProgress.set(parsed);
          if (parsed.error) installError.set(parsed.error);
        }
      });
    } catch (err) {
      installError.set(String(err));
      store.showError(String(err));
    } finally {
      installing.set(false);
    }
  }

  function updateSetting(
    patch: Partial<{
      close_to_tray: boolean;
      gui_autostart: boolean;
      daemon_autostart: boolean;
      auto_reload_on_source_update: boolean;
    }>,
  ) {
    try {
      store.saveSettings({
        ...store.settings(),
        ...patch,
      });
    } catch (err) {
      store.showError(String(err));
    }
  }

  const formFieldStyle = (basis = 180) =>
    isTerminal()
      ? ({ width: "100%", minWidth: 0 } as const)
      : ({
          flexGrow: 1,
          flexShrink: 1,
          flexBasis: basis,
          minWidth: 0,
          maxWidth: "100%",
        } as const);

  return (
    <View
      class={isTerminal() ? "flex-col gap-2" : "flex-col gap-4"}
      style={{ minWidth: 0 }}
    >
      {/* Sub-navigation Tabs */}
      <View class="flex-row flex-wrap gap-1.5" style={{ minWidth: 0 }}>
        <ChipButton
          label="Diagnostics"
          active={activeTab() === "diagnostics"}
          onPress={() => activeTab.set("diagnostics")}
          testId="tools-tab-diagnostics"
        />
        <ChipButton
          label="Tailscale & VPN"
          active={activeTab() === "vpn"}
          onPress={() => activeTab.set("vpn")}
          testId="tools-tab-vpn"
        />
        <ChipButton
          label="Binaries"
          active={activeTab() === "binaries"}
          onPress={() => activeTab.set("binaries")}
          testId="tools-tab-binaries"
        />
        <ChipButton
          label="Daemon & Settings"
          active={activeTab() === "settings"}
          onPress={() => activeTab.set("settings")}
          testId="tools-tab-settings"
        />
      </View>

      {/* Panel 1: Diagnostics */}
      <If when={activeTab() === "diagnostics"}>
        <View
          class={isTerminal() ? "flex-col gap-2" : "flex-col gap-4"}
          style={{ minWidth: 0 }}
        >
          <SectionCard
            title="STUN NAT Diagnostic"
            subtitle="Probe external address, latency, and NAT mapping/filtering behavior"
            actions={
              <ActionButton
                label={stunRunning() ? "Running..." : "Run STUN Test"}
                variant="primary"
                disabled={stunRunning()}
                onPress={() => {
                  void runStunTest();
                }}
                testId="tools-stun-run"
              />
            }
          >
            <View
              class={isTerminal() ? "flex-col gap-1.5" : "flex-row flex-wrap gap-2"}
              style={{ minWidth: 0 }}
            >
              <View style={formFieldStyle(200)}>
                <FieldInput
                  label="STUN Server"
                  value={stunServer()}
                  placeholder="stun.cloudflare.com:3478"
                  onChange={(v) => stunServer.set(v)}
                  testId="tools-stun-server"
                />
              </View>
              <View style={formFieldStyle(180)}>
                <FieldInput
                  label="Outbound Tag"
                  value={stunOutbound()}
                  placeholder="Optional (default outbound)"
                  onChange={(v) => stunOutbound.set(v)}
                  testId="tools-stun-outbound"
                />
              </View>
            </View>

            <If when={stunProgress() !== null}>
              <View
                class={
                  isTerminal()
                    ? "flex-col gap-1 rounded border border-border bg-muted/30"
                    : "flex-col gap-1 rounded border border-border bg-muted/30 p-2.5"
                }
                style={{
                  minWidth: 0,
                  overflow: "hidden",
                  ...(isTerminal() ? { padding: 6 } : {}),
                }}
              >
                <View
                  class="flex-row flex-wrap items-center gap-2"
                  style={{ minWidth: 0 }}
                >
                  <StatusBadge
                    label={stunProgress()?.phase || (stunRunning() ? "running" : "done")}
                    tone={
                      stunError()
                        ? "error"
                        : stunProgress()?.isFinal
                          ? "ok"
                          : "accent"
                    }
                  />
                </View>
                <KeyValueRow
                  label="External Address"
                  value={stunProgress()?.externalAddr || "—"}
                  mono
                />
                <KeyValueRow
                  label="Latency"
                  value={
                    typeof stunProgress()?.latencyMs === "number" &&
                    (stunProgress()?.latencyMs ?? 0) > 0
                      ? `${stunProgress()?.latencyMs} ms`
                      : "—"
                  }
                  mono
                />
                <KeyValueRow
                  label="NAT Mapping"
                  value={stunProgress()?.natMapping || "—"}
                />
                <KeyValueRow
                  label="NAT Filtering"
                  value={stunProgress()?.natFiltering || "—"}
                />
              </View>
            </If>

            <If when={stunError() !== null}>
              <Text
                class="text-xs text-destructive"
                style={{ flexShrink: 1, minWidth: 0 }}
              >
                {stunError() ?? ""}
              </Text>
            </If>
          </SectionCard>

          <SectionCard
            title="Network Quality Test"
            subtitle="Measure throughput capacity, responsiveness (RPM), and idle latency"
            actions={
              <ActionButton
                label={nqRunning() ? "Running..." : "Run Network Quality"}
                variant="primary"
                disabled={nqRunning()}
                onPress={() => {
                  void runNetworkQualityTest();
                }}
                testId="tools-nq-run"
              />
            }
          >
            <View
              class={isTerminal() ? "flex-col gap-1.5" : "flex-row flex-wrap gap-2"}
              style={{ minWidth: 0 }}
            >
              <View style={formFieldStyle(220)}>
                <FieldInput
                  label="Config URL"
                  value={nqConfigUrl()}
                  placeholder="Optional custom responsiveness config URL"
                  onChange={(v) => nqConfigUrl.set(v)}
                  testId="tools-nq-url"
                />
              </View>
              <View style={formFieldStyle(180)}>
                <FieldInput
                  label="Outbound Tag"
                  value={nqOutbound()}
                  placeholder="Optional (default outbound)"
                  onChange={(v) => nqOutbound.set(v)}
                  testId="tools-nq-outbound"
                />
              </View>
            </View>

            <View style={{ minWidth: 0 }}>
              <FieldSwitch
                label="Use HTTP/3"
                checked={nqHttp3()}
                description="Run responsiveness probes over QUIC / HTTP/3"
                onChange={(checked) => nqHttp3.set(checked)}
              />
            </View>

            <If when={nqProgress() !== null}>
              <View
                class={
                  isTerminal()
                    ? "flex-col gap-1 rounded border border-border bg-muted/30"
                    : "flex-col gap-1 rounded border border-border bg-muted/30 p-2.5"
                }
                style={{
                  minWidth: 0,
                  overflow: "hidden",
                  ...(isTerminal() ? { padding: 6 } : {}),
                }}
              >
                <View
                  class="flex-row flex-wrap items-center gap-2"
                  style={{ minWidth: 0 }}
                >
                  <StatusBadge
                    label={nqProgress()?.phase || (nqRunning() ? "running" : "done")}
                    tone={
                      nqError()
                        ? "error"
                        : nqProgress()?.isFinal
                          ? "ok"
                          : "accent"
                    }
                  />
                </View>
                <KeyValueRow
                  label="Download Capacity"
                  value={formatBitrate(nqProgress()?.downloadCapacity)}
                  mono
                />
                <KeyValueRow
                  label="Upload Capacity"
                  value={formatBitrate(nqProgress()?.uploadCapacity)}
                  mono
                />
                <KeyValueRow
                  label="Responsiveness (Down / Up RPM)"
                  value={
                    nqProgress()?.downloadRpm || nqProgress()?.uploadRpm
                      ? `${nqProgress()?.downloadRpm ?? 0} / ${nqProgress()?.uploadRpm ?? 0} RPM`
                      : "—"
                  }
                  mono
                />
                <KeyValueRow
                  label="Idle Latency"
                  value={
                    typeof nqProgress()?.idleLatencyMs === "number" &&
                    (nqProgress()?.idleLatencyMs ?? 0) > 0
                      ? `${nqProgress()?.idleLatencyMs} ms`
                      : "—"
                  }
                  mono
                />
              </View>
            </If>

            <If when={nqError() !== null}>
              <Text
                class="text-xs text-destructive"
                style={{ flexShrink: 1, minWidth: 0 }}
              >
                {nqError() ?? ""}
              </Text>
            </If>
          </SectionCard>
        </View>
      </If>

      {/* Panel 2: Tailscale & VPN */}
      <If when={activeTab() === "vpn"}>
        <View
          class={isTerminal() ? "flex-col gap-2" : "flex-col gap-4"}
          style={{ minWidth: 0 }}
        >
          <SectionCard
            title="Tailscale Endpoints"
            subtitle={`${store.tailscaleEndpoints().length} active endpoint(s)`}
          >
            <If
              when={store.tailscaleEndpoints().length === 0}
              else={
                <View class="flex-col gap-3" style={{ minWidth: 0 }}>
                  <Each of={store.tailscaleEndpoints()} key={(ep) => ep.endpointTag}>
                    {(ep) => (
                      <View
                        class={
                          isTerminal()
                            ? "flex-col gap-2 rounded border border-border bg-muted/25"
                            : "flex-col gap-2 rounded border border-border bg-muted/25 p-2.5"
                        }
                        style={{
                          minWidth: 0,
                          overflow: "hidden",
                          ...(isTerminal() ? { padding: 6 } : {}),
                        }}
                      >
                        <View
                          class="flex-row flex-wrap items-center justify-between gap-2"
                          style={{ minWidth: 0 }}
                        >
                          <View
                            class="flex-row flex-wrap items-center gap-1.5"
                            style={{ flexShrink: 1, minWidth: 0, maxWidth: "100%" }}
                          >
                            <Text
                              class="text-sm font-semibold text-foreground"
                              style={{ flexShrink: 1, minWidth: 0 }}
                            >
                              {ep().endpointTag}
                            </Text>
                            <StatusBadge
                              label={ep().backendState || "unknown"}
                              tone={tailscaleStateTone(ep().backendState)}
                            />
                          </View>

                          <View
                            class="flex-row flex-wrap items-center gap-1.5"
                            style={{ minWidth: 0, maxWidth: "100%", flexShrink: 1 }}
                          >
                            <If when={Boolean(ep().exitNodeStableId)}>
                              <ActionButton
                                label="Clear Exit Node"
                                variant="secondary"
                                onPress={() => {
                                  void setTailscaleExitNode(ep().endpointTag, "");
                                }}
                                testId={`ts-clear-exit-${ep().endpointTag}`}
                              />
                            </If>
                            <ActionButton
                              label="Reauth"
                              variant="secondary"
                              onPress={() => {
                                void tailscaleReauth(ep().endpointTag);
                              }}
                              testId={`ts-reauth-${ep().endpointTag}`}
                            />
                            <ActionButton
                              label="Logout"
                              variant="danger"
                              onPress={() => {
                                void tailscaleLogout(ep().endpointTag);
                              }}
                              testId={`ts-logout-${ep().endpointTag}`}
                            />
                          </View>
                        </View>

                        <View class="flex-col gap-0.5" style={{ minWidth: 0 }}>
                          <If when={ep().stateText.length > 0}>
                            <KeyValueRow label="Status" value={ep().stateText} />
                          </If>
                          <If when={ep().networkName.length > 0}>
                            <KeyValueRow label="Tailnet" value={ep().networkName} />
                          </If>
                          <If when={ep().magicDnsSuffix.length > 0}>
                            <KeyValueRow
                              label="MagicDNS"
                              value={ep().magicDnsSuffix}
                              mono
                            />
                          </If>
                        </View>

                        <If when={ep().authUrl.length > 0}>
                          <View
                            class={
                              isTerminal()
                                ? "flex-row flex-wrap items-center justify-between gap-2 rounded border border-border bg-background/60"
                                : "flex-row flex-wrap items-center justify-between gap-2 rounded border border-border bg-background/60 px-2 py-1.5"
                            }
                            style={{
                              minWidth: 0,
                              overflow: "hidden",
                              ...(isTerminal() ? { padding: 6 } : {}),
                            }}
                          >
                            <Text
                              class="text-xs text-foreground"
                              style={{
                                flexGrow: 1,
                                flexShrink: 1,
                                flexBasis: 180,
                                minWidth: 0,
                                maxWidth: "100%",
                                fontFamily: "monospace",
                              }}
                            >
                              {ep().authUrl}
                            </Text>
                            <ActionButton
                              label="Copy Auth URL"
                              variant="primary"
                              onPress={() => {
                                void copyAuthUrl(ep().authUrl);
                              }}
                              testId={`ts-copy-auth-${ep().endpointTag}`}
                            />
                          </View>
                        </If>

                        <If when={ep().peers.length > 0}>
                          <View class="flex-col gap-1.5 pt-1" style={{ minWidth: 0 }}>
                            <Text
                              class="text-xs font-medium text-muted-foreground"
                              style={{ flexShrink: 1, minWidth: 0 }}
                            >
                              {`Peers (${ep().peers.length})`}
                            </Text>
                            <Each of={ep().peers} key={(peer) => peer.stableId || peer.hostName}>
                              {(peer) => {
                                const isCurrentExit = computed(
                                  () =>
                                    peer().exitNode ||
                                    (Boolean(ep().exitNodeStableId) &&
                                      ep().exitNodeStableId === peer().stableId),
                                );

                                return (
                                  <View
                                    class={
                                      isTerminal()
                                        ? "flex-row flex-wrap items-center justify-between gap-2 rounded border border-border/60 bg-background/50"
                                        : "flex-row flex-wrap items-center justify-between gap-2 rounded border border-border/60 bg-background/50 px-2 py-1.5"
                                    }
                                    style={{
                                      minWidth: 0,
                                      overflow: "hidden",
                                      ...(isTerminal() ? { padding: 6 } : {}),
                                    }}
                                  >
                                    <View
                                      class="flex-col gap-0.5"
                                      style={{
                                        flexGrow: 1,
                                        flexShrink: 1,
                                        flexBasis: 180,
                                        minWidth: 0,
                                        maxWidth: "100%",
                                      }}
                                    >
                                      <View
                                        class="flex-row flex-wrap items-center gap-1.5"
                                        style={{ minWidth: 0 }}
                                      >
                                        <Text
                                          class="text-xs font-medium text-foreground"
                                          style={{ flexShrink: 1, minWidth: 0 }}
                                        >
                                          {peer().hostName || peer().dnsName}
                                        </Text>
                                        <StatusBadge
                                          label={peer().online ? "Online" : "Offline"}
                                          tone={peer().online ? "ok" : "muted"}
                                        />
                                        <If when={isCurrentExit()}>
                                          <StatusBadge label="Exit Node" tone="accent" />
                                        </If>
                                      </View>
                                      <Text
                                        class="text-xs text-muted-foreground"
                                        style={{
                                          fontFamily: "monospace",
                                          flexShrink: 1,
                                          minWidth: 0,
                                        }}
                                      >
                                        {`${peer().tailscaleIps.join(", ") || "—"} · ${peer().os || "unknown"}`}
                                      </Text>
                                    </View>

                                    <If when={peer().exitNodeOption || isCurrentExit()}>
                                      <ActionButton
                                        label={
                                          isCurrentExit()
                                            ? "Clear Exit Node"
                                            : "Use Exit Node"
                                        }
                                        variant={isCurrentExit() ? "secondary" : "primary"}
                                        onPress={() => {
                                          void setTailscaleExitNode(
                                            ep().endpointTag,
                                            isCurrentExit() ? "" : peer().stableId,
                                          );
                                        }}
                                        testId={`ts-exit-${ep().endpointTag}-${peer().stableId}`}
                                      />
                                    </If>
                                  </View>
                                );
                              }}
                            </Each>
                          </View>
                        </If>
                      </View>
                    )}
                  </Each>
                </View>
              }
            >
              <Text
                class="text-xs text-muted-foreground"
                style={{ flexShrink: 1, minWidth: 0 }}
              >
                No Tailscale endpoints active on the current Instance.
              </Text>
            </If>
          </SectionCard>

          <SectionCard
            title="VPN Endpoints"
            subtitle={`${store.vpnEndpoints().length} active endpoint(s)`}
          >
            <If
              when={store.vpnEndpoints().length === 0}
              else={
                <View class="flex-col gap-3" style={{ minWidth: 0 }}>
                  <Each of={store.vpnEndpoints()} key={(ep) => ep.endpointTag}>
                    {(ep) => (
                      <View
                        class={
                          isTerminal()
                            ? "flex-col gap-2 rounded border border-border bg-muted/25"
                            : "flex-col gap-2 rounded border border-border bg-muted/25 p-2.5"
                        }
                        style={{
                          minWidth: 0,
                          overflow: "hidden",
                          ...(isTerminal() ? { padding: 6 } : {}),
                        }}
                      >
                        <View
                          class="flex-row flex-wrap items-center justify-between gap-2"
                          style={{ minWidth: 0 }}
                        >
                          <View
                            class="flex-row flex-wrap items-center gap-1.5"
                            style={{ flexShrink: 1, minWidth: 0, maxWidth: "100%" }}
                          >
                            <Text
                              class="text-sm font-semibold text-foreground"
                              style={{ flexShrink: 1, minWidth: 0 }}
                            >
                              {ep().endpointTag}
                            </Text>
                            <StatusBadge
                              label={ep().protocolName || ep().endpointType || "VPN"}
                              tone="accent"
                            />
                            <StatusBadge
                              label={ep().state || "unknown"}
                              tone={tailscaleStateTone(ep().state)}
                            />
                          </View>
                        </View>

                        <If when={ep().stateText.length > 0}>
                          <KeyValueRow label="Status" value={ep().stateText} />
                        </If>

                        <If when={ep().error.length > 0}>
                          <Text
                            class="text-xs text-destructive"
                            style={{ flexShrink: 1, minWidth: 0 }}
                          >
                            {ep().error}
                          </Text>
                        </If>

                        <If
                          when={
                            Boolean(ep().challengeId) ||
                            Boolean(ep().challengeUrl) ||
                            Boolean(ep().challengeError) ||
                            (ep().challengeFields?.length ?? 0) > 0
                          }
                        >
                          <View
                            class={
                              isTerminal()
                                ? "flex-col gap-2 rounded border border-border bg-background/60"
                                : "flex-col gap-2 rounded border border-border bg-background/60 p-2.5"
                            }
                            style={{
                              minWidth: 0,
                              overflow: "hidden",
                              ...(isTerminal() ? { padding: 6 } : {}),
                            }}
                          >
                            <If when={Boolean(ep().challengeBanner)}>
                              <Text
                                class="text-xs text-muted-foreground"
                                style={{ flexShrink: 1, minWidth: 0 }}
                              >
                                {ep().challengeBanner ?? ""}
                              </Text>
                            </If>

                            <Text
                              class="text-xs font-semibold text-foreground"
                              style={{ flexShrink: 1, minWidth: 0 }}
                            >
                              {ep().challengeMessage || "Authentication Required"}
                            </Text>

                            <If when={Boolean(ep().challengeError)}>
                              <Text
                                class="text-xs text-destructive"
                                style={{ flexShrink: 1, minWidth: 0 }}
                              >
                                {ep().challengeError ?? ""}
                              </Text>
                            </If>

                            <If when={Boolean(ep().challengeUrl)}>
                              <View
                                class={
                                  isTerminal()
                                    ? "flex-col gap-1.5 rounded border border-border/70 bg-muted/30"
                                    : "flex-col gap-1.5 rounded border border-border/70 bg-muted/30 p-2"
                                }
                                style={{
                                  minWidth: 0,
                                  overflow: "hidden",
                                  ...(isTerminal() ? { padding: 6 } : {}),
                                }}
                              >
                                <Text
                                  class="text-xs text-foreground"
                                  style={{
                                    fontFamily: "monospace",
                                    flexShrink: 1,
                                    minWidth: 0,
                                  }}
                                >
                                  {ep().challengeUrl ?? ""}
                                </Text>
                                <View
                                  class="flex-row flex-wrap items-center gap-1.5"
                                  style={{ minWidth: 0 }}
                                >
                                  <ActionButton
                                    label="Open URL"
                                    variant="primary"
                                    onPress={() => {
                                      void openExternalAuthUrl(ep().challengeUrl ?? "");
                                    }}
                                    testId={`vpn-open-url-${ep().endpointTag}`}
                                  />
                                  <ActionButton
                                    label="Copy URL"
                                    variant="secondary"
                                    onPress={() => {
                                      void copyAuthUrl(
                                        ep().challengeUrl ?? "",
                                        "VPN SSO URL",
                                      );
                                    }}
                                    testId={`vpn-copy-url-${ep().endpointTag}`}
                                  />
                                </View>
                              </View>
                            </If>

                            <If
                              when={
                                ep().challengeKind === "browser" &&
                                Boolean(ep().challengeId)
                              }
                            >
                              <View class="flex-col gap-1.5" style={{ minWidth: 0 }}>
                                <FieldInput
                                  label="Completed Callback / Redirect URL"
                                  value={
                                    vpnCallbackUrls()[
                                      `${ep().endpointTag}:${ep().challengeId ?? ""}`
                                    ] ?? ""
                                  }
                                  placeholder="Paste callback URL after browser SSO if prompted..."
                                  onChange={(v) =>
                                    vpnCallbackUrls.set({
                                      ...vpnCallbackUrls(),
                                      [`${ep().endpointTag}:${ep().challengeId ?? ""}`]: v,
                                    })
                                  }
                                  testId={`vpn-callback-url-${ep().endpointTag}`}
                                />
                                <View
                                  class="flex-row flex-wrap justify-end"
                                  style={{ minWidth: 0 }}
                                >
                                  <ActionButton
                                    label={
                                      vpnSubmitting() === ep().endpointTag
                                        ? "Submitting..."
                                        : "Submit Callback URL"
                                    }
                                    variant="secondary"
                                    disabled={vpnSubmitting() === ep().endpointTag}
                                    onPress={() => {
                                      void submitVpnBrowserCallback(ep());
                                    }}
                                    testId={`vpn-browser-submit-${ep().endpointTag}`}
                                  />
                                </View>
                              </View>
                            </If>

                            <If when={(ep().challengeFields?.length ?? 0) > 0}>
                              <View class="flex-col gap-2" style={{ minWidth: 0 }}>
                                <Each
                                  of={ep().challengeFields ?? []}
                                  key={(f) => f.submissionKey}
                                >
                                  {(field) => (
                                    <FieldInput
                                      label={field().label || field().submissionKey}
                                      value={getVpnFieldValue(
                                        ep().endpointTag,
                                        ep().challengeId ?? "",
                                        field().submissionKey,
                                        field().value,
                                      )}
                                      secure={
                                        SENSITIVE_VPN_FIELD_RE.test(field().kind) ||
                                        SENSITIVE_VPN_FIELD_RE.test(field().submissionKey)
                                      }
                                      onChange={(v) =>
                                        setVpnFieldValue(
                                          ep().endpointTag,
                                          ep().challengeId ?? "",
                                          field().submissionKey,
                                          v,
                                        )
                                      }
                                      testId={`vpn-field-${ep().endpointTag}-${field().submissionKey}`}
                                    />
                                  )}
                                </Each>

                                <View
                                  class="flex-row flex-wrap justify-end"
                                  style={{ minWidth: 0 }}
                                >
                                  <ActionButton
                                    label={
                                      vpnSubmitting() === ep().endpointTag
                                        ? "Submitting..."
                                        : "Submit Auth"
                                    }
                                    variant="primary"
                                    disabled={vpnSubmitting() === ep().endpointTag}
                                    onPress={() => {
                                      void submitVpnChallenge(ep());
                                    }}
                                    testId={`vpn-submit-${ep().endpointTag}`}
                                  />
                                </View>
                              </View>
                            </If>
                          </View>
                        </If>
                      </View>
                    )}
                  </Each>
                </View>
              }
            >
              <Text
                class="text-xs text-muted-foreground"
                style={{ flexShrink: 1, minWidth: 0 }}
              >
                No interactive VPN endpoints active on the current Instance.
              </Text>
            </If>
          </SectionCard>
        </View>
      </If>

      {/* Panel 3: Binaries */}
      <If when={activeTab() === "binaries"}>
        <View
          class={isTerminal() ? "flex-col gap-2" : "flex-col gap-4"}
          style={{ minWidth: 0 }}
        >
          <SectionCard
            title="sing-box Binaries"
            subtitle={
              daemonAvailable()
                ? `${store.binaries().length} discovered binary(s)`
                : "Binary management requires a connected Local Target"
            }
            actions={
              <ActionButton
                label="Refresh"
                variant="secondary"
                disabled={!daemonAvailable()}
                onPress={() => {
                  void store.refreshDaemonMetadata();
                }}
                testId="binaries-refresh"
              />
            }
          >
            <If
              when={store.binaries().length === 0}
              else={
                <View class="flex-col gap-2" style={{ minWidth: 0 }}>
                  <Each of={store.binaries()} key={(b) => b.path}>
                    {(bin) => (
                      <View
                        class={
                          isTerminal()
                            ? "flex-row flex-wrap items-center justify-between gap-2 rounded border border-border bg-muted/30"
                            : "flex-row flex-wrap items-center justify-between gap-2 rounded border border-border bg-muted/30 px-2.5 py-2"
                        }
                        style={{
                          minWidth: 0,
                          overflow: "hidden",
                          ...(isTerminal() ? { padding: 6 } : {}),
                        }}
                      >
                        <View
                          class="flex-col gap-1"
                          style={{
                            flexGrow: 1,
                            flexShrink: 1,
                            flexBasis: 220,
                            minWidth: 0,
                            maxWidth: "100%",
                          }}
                        >
                          <View
                            class="flex-row flex-wrap items-center gap-1.5"
                            style={{ minWidth: 0 }}
                          >
                            <Text
                              class="text-sm font-medium text-foreground"
                              style={{
                                fontFamily: "monospace",
                                flexShrink: 1,
                                minWidth: 0,
                              }}
                            >
                              {bin().version || "unknown version"}
                            </Text>
                            <If when={bin().active}>
                              <StatusBadge label="Active" tone="ok" />
                            </If>
                            <If when={bin().managed}>
                              <StatusBadge label="Managed" tone="accent" />
                            </If>
                            <If when={bin().allowlisted}>
                              <StatusBadge label="Allowlisted" tone="muted" />
                            </If>
                            <If when={!bin().versionSupported}>
                              <StatusBadge label="Unsupported" tone="warn" />
                            </If>
                          </View>
                          <Text
                            class="text-xs text-muted-foreground"
                            style={{
                              fontFamily: "monospace",
                              flexShrink: 1,
                              minWidth: 0,
                            }}
                          >
                            {bin().path}
                          </Text>
                          <Text
                            class="text-xs text-muted-foreground"
                            style={{ flexShrink: 1, minWidth: 0 }}
                          >
                            {`Tags: ${bin().tags.length > 0 ? bin().tags.join(", ") : "—"}`}
                          </Text>
                        </View>

                        <ActionButton
                          label={bin().active ? "Selected" : "Select"}
                          variant={bin().active ? "ghost" : "primary"}
                          disabled={bin().active || store.busy() || !daemonAvailable()}
                          onPress={() => {
                            void store.selectBinary(bin().path);
                          }}
                          testId={`binary-select-${bin().version || bin().path}`}
                        />
                      </View>
                    )}
                  </Each>
                </View>
              }
            >
              <Text
                class="text-xs text-muted-foreground"
                style={{ flexShrink: 1, minWidth: 0 }}
              >
                No sing-box binaries found by the local Daemon. Install a release below.
              </Text>
            </If>
          </SectionCard>

          <SectionCard
            title="Install Release"
            subtitle="Download and verify a sing-box release binary via the local Daemon"
          >
            <View
              class={
                isTerminal() ? "flex-col gap-1.5" : "flex-row flex-wrap items-end gap-2"
              }
              style={{ minWidth: 0 }}
            >
              <View style={formFieldStyle(180)}>
                <FieldInput
                  label="Release Version"
                  value={installVersion()}
                  placeholder="latest or e.g. 1.13.0"
                  onChange={(v) => installVersion.set(v)}
                  testId="binary-install-version"
                />
              </View>
              <ActionButton
                label={installing() ? "Installing..." : "Install Release"}
                variant="primary"
                disabled={installing() || !daemonAvailable()}
                onPress={() => {
                  void runInstallBinary();
                }}
                testId="binary-install-submit"
              />
            </View>

            <If when={installProgress() !== null}>
              <View
                class={
                  isTerminal()
                    ? "flex-col gap-1.5 rounded border border-border bg-muted/30"
                    : "flex-col gap-1.5 rounded border border-border bg-muted/30 p-2.5"
                }
                style={{
                  minWidth: 0,
                  overflow: "hidden",
                  ...(isTerminal() ? { padding: 6 } : {}),
                }}
              >
                <View
                  class="flex-row flex-wrap items-center justify-between gap-2"
                  style={{ minWidth: 0 }}
                >
                  <StatusBadge
                    label={installProgress()?.stage || "installing"}
                    tone={
                      installError()
                        ? "error"
                        : installProgress()?.done
                          ? "ok"
                          : "accent"
                    }
                  />
                  <Text
                    class="text-xs text-muted-foreground"
                    style={{
                      fontFamily: "monospace",
                      flexShrink: 1,
                      minWidth: 0,
                    }}
                  >
                    {installProgress()?.totalBytes
                      ? `${formatBytes(installProgress()?.downloadedBytes ?? 0)} / ${formatBytes(installProgress()?.totalBytes ?? 0)}`
                      : `${installPercent()}%`}
                  </Text>
                </View>

                <If
                  when={isTerminal()}
                  else={
                    <View
                      class="h-2 w-full overflow-hidden rounded bg-muted"
                      style={{ minWidth: 0, overflow: "hidden" }}
                    >
                      <View
                        class="h-2 bg-primary"
                        style={{ width: `${installPercent()}%` }}
                      />
                    </View>
                  }
                >
                  <Text
                    class="text-xs text-foreground"
                    style={{
                      fontFamily: "monospace",
                      flexShrink: 1,
                      minWidth: 0,
                    }}
                  >
                    {renderAsciiBar(installPercent())}
                  </Text>
                </If>
              </View>
            </If>

            <If when={installError() !== null}>
              <Text
                class="text-xs text-destructive"
                style={{ flexShrink: 1, minWidth: 0 }}
              >
                {installError() ?? ""}
              </Text>
            </If>
          </SectionCard>
        </View>
      </If>

      {/* Panel 4: Daemon & Settings */}
      <If when={activeTab() === "settings"}>
        <View
          class={isTerminal() ? "flex-col gap-2" : "flex-col gap-4"}
          style={{ minWidth: 0 }}
        >
          <SectionCard
            title="Daemon Status"
            subtitle="Local sbxd supervisor metadata and OS integration"
            actions={
              <ActionButton
                label="Refresh"
                variant="secondary"
                disabled={!daemonAvailable()}
                onPress={() => {
                  void store.refreshDaemonMetadata();
                }}
                testId="settings-refresh-daemon"
              />
            }
          >
            <If
              when={store.daemonInfo() !== null}
              else={
                <Text
                  class="text-xs text-muted-foreground"
                  style={{ flexShrink: 1, minWidth: 0 }}
                >
                  Local Daemon metadata unavailable.
                </Text>
              }
            >
              <View class="flex-col gap-1" style={{ minWidth: 0 }}>
                <KeyValueRow
                  label="Daemon Version"
                  value={store.daemonInfo()?.daemonVersion || "—"}
                  mono
                />
                <KeyValueRow
                  label="Privilege Mode"
                  value={store.daemonInfo()?.privilegeMode || "—"}
                />
                <KeyValueRow
                  label="Platform"
                  value={`${store.daemonInfo()?.os || "—"} / ${store.daemonInfo()?.arch || "—"}`}
                  mono
                />
                <KeyValueRow
                  label="IPC Socket"
                  value={store.daemonInfo()?.socketPath || "—"}
                  mono
                />
                <KeyValueRow
                  label="Active Binary"
                  value={
                    store.daemonInfo()?.activeBinary
                      ? `${store.daemonInfo()?.activeBinary?.version} (${store.daemonInfo()?.activeBinary?.path})`
                      : "—"
                  }
                  mono
                />
              </View>
            </If>

            <If when={store.serviceStatus() !== null}>
              <View
                class="flex-col gap-1 border-t border-border pt-2"
                style={{ minWidth: 0 }}
              >
                <View
                  class="flex-row flex-wrap items-center gap-1.5"
                  style={{ minWidth: 0 }}
                >
                  <Text
                    class="text-xs font-medium text-muted-foreground"
                    style={{ flexShrink: 1, minWidth: 0 }}
                  >
                    Elevated Daemon Integration:
                  </Text>
                  <StatusBadge
                    label={store.serviceStatus()?.installed ? "Installed" : "Not Installed"}
                    tone={store.serviceStatus()?.installed ? "ok" : "muted"}
                  />
                  <StatusBadge
                    label={store.serviceStatus()?.running ? "Running" : "Stopped"}
                    tone={store.serviceStatus()?.running ? "ok" : "muted"}
                  />
                </View>
                <KeyValueRow
                  label="OS Backend"
                  value={store.serviceStatus()?.backend || "—"}
                />
                <If when={(store.serviceStatus()?.detail ?? "").length > 0}>
                  <KeyValueRow
                    label="Detail"
                    value={store.serviceStatus()?.detail || ""}
                  />
                </If>
                <View class="flex-row flex-wrap items-center gap-2 pt-1" style={{ minWidth: 0 }}>
                  <ActionButton
                    label={
                      store.serviceStatus()?.installed
                        ? "Reinstall Elevated Service"
                        : "Install Elevated Service"
                    }
                    variant="primary"
                    disabled={
                      store.busy() ||
                      !daemonAvailable() ||
                      store.serviceStatus()?.supported === false
                    }
                    onPress={() => {
                      void store.installElevatedService();
                    }}
                    testId="btn-install-elevated-service"
                  />
                  <If when={Boolean(store.serviceStatus()?.installed)}>
                    <ActionButton
                      label="Uninstall Elevated Service"
                      variant="danger"
                      disabled={store.busy() || !daemonAvailable()}
                      onPress={() => {
                        void store.uninstallElevatedService();
                      }}
                      testId="btn-uninstall-elevated-service"
                    />
                  </If>
                </View>
              </View>
            </If>
          </SectionCard>

          <SectionCard
            title="Application Settings"
            subtitle="Desktop lifecycle and Daemon startup preferences"
          >
            <View class="flex-col gap-2" style={{ minWidth: 0 }}>
              <FieldSwitch
                label="Close to Tray"
                checked={store.settings().close_to_tray}
                description="Keep sbx running in the system tray when closing the desktop window"
                onChange={(checked) => updateSetting({ close_to_tray: checked })}
              />
              <FieldSwitch
                label="Launch GUI at Login"
                checked={store.settings().gui_autostart}
                description="Start the sbx desktop app automatically when signing in"
                onChange={(checked) => updateSetting({ gui_autostart: checked })}
              />
              <FieldSwitch
                label="Autostart Daemon"
                checked={store.settings().daemon_autostart}
                description="Keep the local sbxd Daemon started automatically"
                onChange={(checked) => updateSetting({ daemon_autostart: checked })}
              />
              <FieldSwitch
                label="Auto-Reload on Source Update"
                checked={store.settings().auto_reload_on_source_update ?? true}
                description="Automatically recompile and reload the running local Instance when a scheduled Source refresh receives updated nodes"
                onChange={(checked) =>
                  updateSetting({ auto_reload_on_source_update: checked })
                }
                testId="switch-auto-reload-source"
              />
            </View>
          </SectionCard>

          <SectionCard
            title="Workspace Paths"
            subtitle="Configuration and state directories used by sbx"
          >
            <View class="flex-col gap-1" style={{ minWidth: 0 }}>
              <KeyValueRow label="Config Dir" value={store.paths.configDir} mono />
              <KeyValueRow label="State Dir" value={store.paths.stateDir} mono />
              <KeyValueRow label="Settings" value={store.paths.settingsPath} mono />
              <KeyValueRow label="Profiles" value={store.paths.profilesDir} mono />
              <KeyValueRow label="Sources" value={store.paths.sourcesDir} mono />
              <KeyValueRow label="Compiled Configs" value={store.paths.compiledDir} mono />
              <KeyValueRow label="Managed Binaries" value={store.paths.binsDir} mono />
              <KeyValueRow label="Logs Dir" value={store.paths.logsDir} mono />
              <KeyValueRow
                label="Default Socket"
                value={store.paths.defaultSocketPath}
                mono
              />
            </View>
          </SectionCard>
        </View>
      </If>
    </View>
  );
}
