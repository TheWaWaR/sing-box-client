import { computed, signal, Text, View } from "nsh";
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
import {
  formatBytes,
  formatSpeed,
  type InstanceStatusKind,
  type TargetConfig,
} from "../types";

function statusTone(status: InstanceStatusKind): "ok" | "warn" | "error" | "muted" {
  switch (status) {
    case "running":
      return "ok";
    case "starting":
    case "reloading":
      return "warn";
    case "failed":
      return "error";
    default:
      return "muted";
  }
}

function isLoopbackHost(hostname: string): boolean {
  const normalized = hostname.replace(/^\[|\]$/g, "").toLowerCase();
  return normalized === "localhost" || normalized === "127.0.0.1" || normalized === "::1";
}

function redactTargetUrl(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    const queryHint = parsed.search ? "?<redacted>" : "";
    return `${parsed.protocol}//${parsed.host}${parsed.pathname}${queryHint}`;
  } catch {
    return (rawUrl.replace(/\/\/[^/@]+@/, "//<redacted>@").split("?")[0] ?? rawUrl);
  }
}

export function DashboardScreen(props: { store: AppStore }) {
  const store = props.store;
  const newTargetId = signal("");
  const newTargetName = signal("");
  const newTargetUrl = signal("");
  const newTargetSecret = signal("");

  const daemonAvailable = computed(() => store.targetStatus()?.daemonAvailable ?? false);
  const activeProfileId = computed(() => {
    const list = store.profiles();
    const settingId = store.settings().active_profile_id;
    if (settingId && list.some((p) => p.id === settingId)) {
      return settingId;
    }
    const instId = store.instanceState().profileId;
    if (instId && list.some((p) => p.id === instId)) {
      return instId;
    }
    return list[0]?.id || "";
  });
  const activeTargetId = computed(
    () =>
      store.targetStatus()?.targetId ||
      store.settings().active_target_id ||
      store.settings().targets[0]?.id ||
      "",
  );
  const activeVersion = computed(
    () => store.instanceVersion() || store.daemonInfo()?.activeBinary?.version || "—",
  );

  function selectProfile(profileId: string) {
    const current = store.settings();
    if (current.active_profile_id === profileId) return;
    try {
      store.saveSettings({
        ...current,
        active_profile_id: profileId,
      });
    } catch (err) {
      store.showError(String(err));
    }
  }

  function addRemoteTarget() {
    const id = newTargetId().trim();
    const name = newTargetName().trim();
    const url = newTargetUrl().trim();
    const secret = newTargetSecret().trim();

    if (!id || !name || !url) {
      store.showError("Remote Target requires id, name, and URL.");
      return;
    }

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(url);
    } catch {
      store.showError("Remote Target URL must be a valid https:// or http:// URL.");
      return;
    }

    if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
      store.showError("Remote Target URL must use https:// or http://.");
      return;
    }

    if (
      parsedUrl.protocol === "http:" &&
      secret.length > 0 &&
      !isLoopbackHost(parsedUrl.hostname)
    ) {
      store.showError(
        "Cleartext http:// with a secret is blocked for non-loopback hosts. Use https:// or a loopback address (127.0.0.1, localhost, ::1).",
      );
      return;
    }

    const current = store.settings();
    if (current.targets.some((t) => t.id === id)) {
      store.showError(`Target "${id}" already exists.`);
      return;
    }

    const nextTarget: TargetConfig = {
      kind: "remote",
      id,
      name,
      url,
      secret,
    };

    try {
      store.saveSettings({
        ...current,
        targets: [...current.targets, nextTarget],
      });
      newTargetId.set("");
      newTargetName.set("");
      newTargetUrl.set("");
      newTargetSecret.set("");
    } catch (err) {
      store.showError(String(err));
    }
  }

  function removeRemoteTarget(targetId: string) {
    const current = store.settings();
    const target = current.targets.find((t) => t.id === targetId);
    if (!target || target.kind !== "remote") return;

    const remaining = current.targets.filter((t) => t.id !== targetId);
    const fallbackId =
      remaining.find((t) => t.kind === "local")?.id ?? remaining[0]?.id ?? null;
    const removingActive = activeTargetId() === targetId;

    try {
      store.saveSettings({
        ...current,
        active_target_id: removingActive ? fallbackId : current.active_target_id,
        targets: remaining,
      });
      if (removingActive && fallbackId) {
        void store.switchTarget(fallbackId);
      }
    } catch (err) {
      store.showError(String(err));
    }
  }

  const metricTileClass = isTerminal()
    ? "flex-col gap-0.5 rounded border border-border bg-muted/40"
    : "flex-col gap-1 rounded-md border border-border bg-muted/40 px-3 py-2";

  const metricTileStyle = isTerminal()
    ? ({
        minWidth: 0,
        overflow: "hidden",
        paddingHorizontal: 6,
        paddingVertical: 4,
      } as const)
    : ({
        flexGrow: 1,
        flexShrink: 1,
        flexBasis: 140,
        minWidth: 0,
        maxWidth: "100%",
        overflow: "hidden",
      } as const);

  const formFieldStyle = (basis = 160) =>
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
      {/* Runtime Status Card */}
      <SectionCard
        title="Runtime Status"
        subtitle={
          store.targetStatus()
            ? `Target: ${store.targetStatus()?.targetName} (${store.targetStatus()?.targetKind})`
            : "Connecting to Target..."
        }
        actions={
          <View
            class="flex-row flex-wrap items-center gap-1.5"
            style={{ minWidth: 0, maxWidth: "100%", flexShrink: 1 }}
          >
            <StatusBadge
              label={store.instanceState().status}
              tone={statusTone(store.instanceState().status)}
            />
            <If when={store.instanceState().rolledBack}>
              <StatusBadge label="Rolled Back" tone="warn" />
            </If>
            <StatusBadge
              label={store.instanceState().tunActive ? "TUN Active" : "TUN Off"}
              tone={store.instanceState().tunActive ? "accent" : "muted"}
            />
          </View>
        }
      >
        <View class="flex-col gap-2" style={{ minWidth: 0 }}>
          <Text
            class="text-xs text-muted-foreground"
            style={{ flexShrink: 1, minWidth: 0 }}
          >
            Active Profile
          </Text>
          <If
            when={store.profiles().length > 0}
            else={
              <Text
                class="text-xs text-muted-foreground"
                style={{ flexShrink: 1, minWidth: 0 }}
              >
                No Profiles configured yet. Create one in Profiles.
              </Text>
            }
          >
            <View class="flex-row flex-wrap gap-1.5" style={{ minWidth: 0 }}>
              <Each of={store.profiles()} key={(p) => p.id}>
                {(profile) => (
                  <ChipButton
                    label={profile().name || profile().id}
                    active={activeProfileId() === profile().id}
                    onPress={() => selectProfile(profile().id)}
                    testId={`dashboard-profile-${profile().id}`}
                  />
                )}
              </Each>
            </View>
          </If>
        </View>

        <View class="flex-row flex-wrap items-center gap-2" style={{ minWidth: 0 }}>
          <ActionButton
            label="Start"
            variant="primary"
            disabled={store.busy() || !daemonAvailable() || store.profiles().length === 0}
            onPress={() => {
              void store.startActiveProfile(activeProfileId() || undefined);
            }}
            testId="dashboard-start"
          />
          <ActionButton
            label="Reload"
            variant="secondary"
            disabled={store.busy() || !daemonAvailable() || store.profiles().length === 0}
            onPress={() => {
              void store.reloadActiveProfile(activeProfileId() || undefined);
            }}
            testId="dashboard-reload"
          />
          <ActionButton
            label="Stop"
            variant="danger"
            disabled={
              store.busy() ||
              !daemonAvailable() ||
              store.instanceState().status === "stopped"
            }
            onPress={() => {
              void store.stopActiveInstance();
            }}
            testId="dashboard-stop"
          />
        </View>

        <If when={!daemonAvailable()}>
          <Text
            class="text-xs text-muted-foreground"
            style={{ flexShrink: 1, minWidth: 0 }}
          >
            Daemon controls are disabled on Remote Targets (observe-only lifecycle).
          </Text>
        </If>

        <View class="flex-col gap-1" style={{ minWidth: 0 }}>
          <KeyValueRow
            label="Instance Profile"
            value={store.instanceState().profileId || activeProfileId() || "—"}
            mono
          />
          <KeyValueRow label="sing-box Version" value={activeVersion()} mono />
          <KeyValueRow
            label="PID"
            value={store.instanceState().pid > 0 ? String(store.instanceState().pid) : "—"}
            mono
          />
          <If when={store.instanceState().compiledHash.length > 0}>
            <KeyValueRow
              label="Compiled Config"
              value={store.instanceState().compiledHash.slice(0, 12)}
              mono
            />
          </If>
        </View>

        <If when={store.instanceState().lastError.length > 0}>
          <View
            class={
              isTerminal()
                ? "rounded border border-destructive/40 bg-destructive/10"
                : "rounded border border-destructive/40 bg-destructive/10 px-2.5 py-1.5"
            }
            style={{
              minWidth: 0,
              overflow: "hidden",
              ...(isTerminal() ? { paddingHorizontal: 6, paddingVertical: 4 } : {}),
            }}
          >
            <Text
              class="text-xs text-destructive"
              style={{ flexShrink: 1, minWidth: 0 }}
            >
              {store.instanceState().lastError}
            </Text>
          </View>
        </If>
      </SectionCard>

      {/* Live Metrics Card */}
      <SectionCard
        title="Live Metrics"
        subtitle={
          store.liveMetrics().trafficAvailable
            ? "Streaming live Instance telemetry"
            : "Waiting for running Instance telemetry"
        }
      >
        <If
          when={isTerminal()}
          else={
            <View class="flex-row flex-wrap gap-2" style={{ minWidth: 0 }}>
              <View class={metricTileClass} style={metricTileStyle}>
                <Text
                  class="text-xs text-muted-foreground"
                  style={{ flexShrink: 1, minWidth: 0 }}
                >
                  Uplink
                </Text>
                <Text
                  class="text-sm font-semibold text-foreground"
                  style={{ flexShrink: 1, minWidth: 0 }}
                >
                  {formatSpeed(store.liveMetrics().uplink)}
                </Text>
              </View>
              <View class={metricTileClass} style={metricTileStyle}>
                <Text
                  class="text-xs text-muted-foreground"
                  style={{ flexShrink: 1, minWidth: 0 }}
                >
                  Downlink
                </Text>
                <Text
                  class="text-sm font-semibold text-foreground"
                  style={{ flexShrink: 1, minWidth: 0 }}
                >
                  {formatSpeed(store.liveMetrics().downlink)}
                </Text>
              </View>
              <View class={metricTileClass} style={metricTileStyle}>
                <Text
                  class="text-xs text-muted-foreground"
                  style={{ flexShrink: 1, minWidth: 0 }}
                >
                  Total Up / Down
                </Text>
                <Text
                  class="text-sm font-semibold text-foreground"
                  style={{ flexShrink: 1, minWidth: 0 }}
                >
                  {`${formatBytes(store.liveMetrics().uplinkTotal)} / ${formatBytes(store.liveMetrics().downlinkTotal)}`}
                </Text>
              </View>
              <View class={metricTileClass} style={metricTileStyle}>
                <Text
                  class="text-xs text-muted-foreground"
                  style={{ flexShrink: 1, minWidth: 0 }}
                >
                  Memory
                </Text>
                <Text
                  class="text-sm font-semibold text-foreground"
                  style={{ flexShrink: 1, minWidth: 0 }}
                >
                  {formatBytes(store.liveMetrics().memory)}
                </Text>
              </View>
              <View class={metricTileClass} style={metricTileStyle}>
                <Text
                  class="text-xs text-muted-foreground"
                  style={{ flexShrink: 1, minWidth: 0 }}
                >
                  Connections
                </Text>
                <Text
                  class="text-sm font-semibold text-foreground"
                  style={{ flexShrink: 1, minWidth: 0 }}
                >
                  {`${store.liveMetrics().connectionsIn} in / ${store.liveMetrics().connectionsOut} out`}
                </Text>
              </View>
              <View class={metricTileClass} style={metricTileStyle}>
                <Text
                  class="text-xs text-muted-foreground"
                  style={{ flexShrink: 1, minWidth: 0 }}
                >
                  Goroutines
                </Text>
                <Text
                  class="text-sm font-semibold text-foreground"
                  style={{ flexShrink: 1, minWidth: 0 }}
                >
                  {String(store.liveMetrics().goroutines)}
                </Text>
              </View>
            </View>
          }
        >
          <View class="flex-col gap-1" style={{ minWidth: 0 }}>
            <KeyValueRow
              label="Speed (Up / Down)"
              value={`${formatSpeed(store.liveMetrics().uplink)} / ${formatSpeed(store.liveMetrics().downlink)}`}
              mono
            />
            <KeyValueRow
              label="Total (Up / Down)"
              value={`${formatBytes(store.liveMetrics().uplinkTotal)} / ${formatBytes(store.liveMetrics().downlinkTotal)}`}
              mono
            />
            <KeyValueRow
              label="Memory"
              value={formatBytes(store.liveMetrics().memory)}
              mono
            />
            <KeyValueRow
              label="Connections (In / Out)"
              value={`${store.liveMetrics().connectionsIn} / ${store.liveMetrics().connectionsOut}`}
              mono
            />
            <KeyValueRow
              label="Goroutines"
              value={String(store.liveMetrics().goroutines)}
              mono
            />
          </View>
        </If>
      </SectionCard>

      {/* Quick Controls Card */}
      <SectionCard title="Quick Controls" subtitle="Clash mode, TUN mode, and OS system proxy">
        <View class="flex-col gap-1.5" style={{ minWidth: 0 }}>
          <Text
            class="text-xs text-muted-foreground"
            style={{ flexShrink: 1, minWidth: 0 }}
          >
            Clash Mode
          </Text>
          <If
            when={store.clashMode().modeList.length > 0}
            else={
              <Text
                class="text-xs text-muted-foreground"
                style={{ flexShrink: 1, minWidth: 0 }}
              >
                No Clash modes reported. Start an Instance with Clash API enabled.
              </Text>
            }
          >
            <View class="flex-row flex-wrap gap-1.5" style={{ minWidth: 0 }}>
              <Each of={store.clashMode().modeList}>
                {(mode) => (
                  <ChipButton
                    label={mode()}
                    active={store.clashMode().currentMode === mode()}
                    onPress={() => {
                      void store.setClashMode(mode());
                    }}
                    testId={`dashboard-clash-mode-${mode()}`}
                  />
                )}
              </Each>
            </View>
          </If>
        </View>

        <View style={{ minWidth: 0 }}>
          <FieldSwitch
            label="TUN Mode"
            checked={
              store.instanceState().status === "running" ||
              store.instanceState().status === "reloading"
                ? store.instanceState().tunActive
                : Boolean(store.settings().tun_override)
            }
            disabled={store.busy() || !daemonAvailable()}
            description={
              !daemonAvailable()
                ? "Unavailable on Remote Targets"
                : store.daemonInfo()?.privilegeMode === "system"
                  ? "System virtual network interface (privileged sbxd active)"
                  : "System virtual network interface (install Elevated Daemon in Tools → Settings if permission denied)"
            }
            onChange={(checked) => {
              if (!daemonAvailable()) {
                store.showError("TUN Mode requires a connected Local Target.");
                return;
              }
              void store.toggleTun(checked);
            }}
            testId="dashboard-tun-switch"
          />
        </View>

        <View style={{ minWidth: 0 }}>
          <FieldSwitch
            label="System Proxy"
            checked={
              store.systemProxy()?.enabled ?? store.instanceState().systemProxyEnabled
            }
            description={
              !daemonAvailable()
                ? "Unavailable on Remote Targets"
                : store.systemProxy()
                  ? `${store.systemProxy()?.host}:${store.systemProxy()?.port} · ${store.systemProxy()?.backend || "OS backend"}${store.systemProxy()?.supported === false ? " (unsupported)" : ""}`
                  : "127.0.0.1:7890 · Local Daemon proxy control"
            }
            onChange={(checked) => {
              if (!daemonAvailable()) {
                store.showError("System Proxy requires a connected Local Target.");
                return;
              }
              void store.toggleSystemProxy(checked);
            }}
          />
        </View>
      </SectionCard>

      {/* Target Manager Card */}
      <SectionCard
        title="Target Manager"
        subtitle="Switch between Local Daemon and Remote sing-box API Targets"
      >
        <View class="flex-col gap-2" style={{ minWidth: 0 }}>
          <Each of={store.settings().targets} key={(t) => t.id}>
            {(target) => {
              const targetSummary = computed(() => {
                const t = target();
                return t.kind === "remote"
                  ? `${t.id} · ${redactTargetUrl(t.url)}`
                  : `${t.id} · ${t.socket_path || store.paths.defaultSocketPath}`;
              });

              return (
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
                    class="flex-col gap-0.5"
                    style={{
                      flexGrow: 1,
                      flexShrink: 1,
                      flexBasis: 200,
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
                        style={{ flexShrink: 1, minWidth: 0 }}
                      >
                        {target().name}
                      </Text>
                      <StatusBadge
                        label={target().kind === "local" ? "Local" : "Remote"}
                        tone={target().kind === "local" ? "accent" : "muted"}
                      />
                      <If when={activeTargetId() === target().id}>
                        <StatusBadge
                          label={
                            store.targetStatus()?.connected ? "Connected" : "Selected"
                          }
                          tone={store.targetStatus()?.connected ? "ok" : "warn"}
                        />
                      </If>
                    </View>
                    <Text
                      class="text-xs text-muted-foreground"
                      style={{ flexShrink: 1, minWidth: 0 }}
                    >
                      {targetSummary()}
                    </Text>
                  </View>

                  <View
                    class="flex-row flex-wrap items-center gap-1.5"
                    style={{ minWidth: 0, maxWidth: "100%", flexShrink: 1 }}
                  >
                    <ChipButton
                      label={activeTargetId() === target().id ? "Active" : "Switch"}
                      active={activeTargetId() === target().id}
                      onPress={() => {
                        void store.switchTarget(target().id);
                      }}
                      testId={`target-switch-${target().id}`}
                    />
                    <If when={target().kind === "remote"}>
                      <ActionButton
                        label="Remove"
                        variant="danger"
                        onPress={() => removeRemoteTarget(target().id)}
                        testId={`target-remove-${target().id}`}
                      />
                    </If>
                  </View>
                </View>
              );
            }}
          </Each>
        </View>

        <View class="flex-col gap-2 border-t border-border pt-3" style={{ minWidth: 0 }}>
          <Text
            class="text-xs font-semibold text-foreground"
            style={{ flexShrink: 1, minWidth: 0 }}
          >
            Add Remote Target
          </Text>
          <View
            class={isTerminal() ? "flex-col gap-1.5" : "flex-row flex-wrap gap-2"}
            style={{ minWidth: 0 }}
          >
            <View style={formFieldStyle(160)}>
              <FieldInput
                label="Target ID"
                value={newTargetId()}
                placeholder="e.g. home-router"
                onChange={(v) => newTargetId.set(v)}
                testId="remote-target-id"
              />
            </View>
            <View style={formFieldStyle(160)}>
              <FieldInput
                label="Display Name"
                value={newTargetName()}
                placeholder="e.g. Home Router"
                onChange={(v) => newTargetName.set(v)}
                testId="remote-target-name"
              />
            </View>
          </View>
          <View
            class={isTerminal() ? "flex-col gap-1.5" : "flex-row flex-wrap gap-2"}
            style={{ minWidth: 0 }}
          >
            <View style={formFieldStyle(200)}>
              <FieldInput
                label="API URL"
                value={newTargetUrl()}
                placeholder="https://192.168.1.1:9090"
                onChange={(v) => newTargetUrl.set(v)}
                testId="remote-target-url"
              />
            </View>
            <View style={formFieldStyle(160)}>
              <FieldInput
                label="Secret"
                value={newTargetSecret()}
                placeholder="Optional bearer secret"
                secure
                onChange={(v) => newTargetSecret.set(v)}
                testId="remote-target-secret"
              />
            </View>
          </View>
          <View class="flex-row flex-wrap justify-end" style={{ minWidth: 0 }}>
            <ActionButton
              label="Add Remote Target"
              variant="primary"
              onPress={addRemoteTarget}
              testId="remote-target-add"
            />
          </View>
        </View>
      </SectionCard>
    </View>
  );
}
