import { Clipboard, Scroll, Text, View, type JSX } from "nsh";
import { Button } from "nsh/base";
import type { AppStore } from "../state";
import {
  NAV_ITEMS,
  type InstanceStatusKind,
  type ScreenId,
  type TargetConfig,
} from "../types";
import {
  ActionButton,
  BannerBar,
  ChipButton,
  isTerminal,
  StatusBadge,
  type StatusTone,
} from "./Primitives";

const PROXY_URI_PREFIXES: readonly string[] = [
  "vless://",
  "vmess://",
  "ss://",
  "trojan://",
  "hysteria2://",
  "hy2://",
  "tuic://",
  "anytls://",
  "wg://",
  "wireguard://",
  "socks://",
  "socks5://",
  "socks4://",
  "socks4a://",
];

function isAuthenticatedHttpProxyUri(line: string): boolean {
  if (!/^https?:\/\//i.test(line)) return false;
  try {
    const parsed = new URL(line);
    return (
      (parsed.protocol === "http:" || parsed.protocol === "https:") &&
      parsed.username.length > 0 &&
      parsed.password.length > 0 &&
      parsed.hostname.length > 0 &&
      parsed.port.length > 0
    );
  } catch {
    return false;
  }
}

function instanceStatusTone(status: InstanceStatusKind): StatusTone {
  switch (status) {
    case "running":
      return "ok";
    case "starting":
    case "reloading":
      return "warn";
    case "failed":
      return "error";
    case "stopped":
    case "unspecified":
    default:
      return "muted";
  }
}

function instanceStatusLabel(status: InstanceStatusKind): string {
  switch (status) {
    case "running":
      return "Running";
    case "starting":
      return "Starting";
    case "reloading":
      return "Reloading";
    case "failed":
      return "Failed";
    case "stopped":
      return "Stopped";
    case "unspecified":
    default:
      return "Idle";
  }
}

function resolveActiveProfileName(store: AppStore): string {
  const profiles = store.profiles();
  const settingId = store.settings().active_profile_id;
  const validSettingId =
    settingId && profiles.some((p) => p.id === settingId) ? settingId : "";
  const activeId =
    store.instanceState().profileId || validSettingId || profiles[0]?.id || "";
  const matched = profiles.find((p) => p.id === activeId);
  return matched?.name ?? (activeId || "No Profile");
}

function resolveActiveTarget(store: AppStore): TargetConfig | null {
  const settings = store.settings();
  const targets = settings.targets;
  if (targets.length === 0) return null;
  return targets.find((t) => t.id === settings.active_target_id) ?? targets[0] ?? null;
}

function hasProxyUriLine(text: string): boolean {
  const lines = text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith("#"));
  if (lines.length === 0) return false;
  return lines.some((line) => {
    const lower = line.toLowerCase();
    if (PROXY_URI_PREFIXES.some((prefix) => lower.startsWith(prefix))) {
      return true;
    }
    return isAuthenticatedHttpProxyUri(line);
  });
}

function tryDecodeBase64(text: string): string | null {
  const compact = text.replace(/\s+/g, "");
  if (compact.length < 16 || !/^[A-Za-z0-9+/_=-]+$/.test(compact)) {
    return null;
  }
  const normalized = compact.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = normalized.length % 4;
  const padded = padLen === 0 ? normalized : `${normalized}${"=".repeat(4 - padLen)}`;
  try {
    return atob(padded);
  } catch {
    return null;
  }
}

type ClipboardPayloadKind = "passthrough-profile" | "nodes" | "unknown";

function detectClipboardPayload(raw: string): ClipboardPayloadKind {
  const trimmed = raw.trim();
  if (!trimmed) return "unknown";

  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (Array.isArray(parsed)) {
        const hasNode = parsed.some(
          (entry) =>
            typeof entry === "object" &&
            entry !== null &&
            "type" in entry &&
            typeof entry.type === "string",
        );
        return hasNode ? "nodes" : "unknown";
      }
      if (typeof parsed === "object" && parsed !== null) {
        if ("inbounds" in parsed || "route" in parsed || "dns" in parsed) {
          return "passthrough-profile";
        }
        if (
          "outbounds" in parsed ||
          "endpoints" in parsed ||
          ("type" in parsed && typeof parsed.type === "string")
        ) {
          return "nodes";
        }
      }
    } catch {
      return "unknown";
    }
  }

  if (/^\s*proxies\s*:/m.test(trimmed)) {
    return "nodes";
  }

  if (hasProxyUriLine(trimmed)) {
    return "nodes";
  }

  const decoded = tryDecodeBase64(trimmed);
  if (decoded && hasProxyUriLine(decoded)) {
    return "nodes";
  }

  return "unknown";
}

async function handleClipboardQuickImport(store: AppStore): Promise<void> {
  let raw = "";
  try {
    raw = (await Clipboard.readText()).trim();
  } catch (err) {
    store.showError(`Unable to read clipboard: ${String(err)}`);
    return;
  }

  if (!raw) {
    store.showError("Clipboard is empty.");
    return;
  }

  const kind = detectClipboardPayload(raw);
  if (kind === "passthrough-profile") {
    store.queuePendingImport({
      origin: "clipboard",
      kind: "passthrough_profile",
      action: "clipboard-profile",
      suggestedName: "Clipboard Profile",
      displayTarget: `sing-box JSON config (${raw.length} chars)`,
      rawPayload: raw,
    });
    return;
  }

  if (kind === "nodes") {
    const lineCount = raw
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0 && !line.startsWith("#")).length;
    store.queuePendingImport({
      origin: "clipboard",
      kind: "nodes",
      action: "clipboard-nodes",
      suggestedName: "Clipboard Nodes",
      displayTarget: `${lineCount} line(s) (${raw.length} chars)`,
      rawPayload: raw,
    });
    return;
  }

  store.screen.set("sources");
  store.showError(
    "Clipboard does not contain recognized proxy URIs or sing-box JSON. Paste in Sources to import manually.",
  );
}

function PendingImportCard(props: { store: AppStore }): JSX.Element {
  const terminal = isTerminal();

  return (
    <If when={props.store.pendingImport()}>
      {(item) => (
        <View
          testID="pending-import-card"
          class="bg-card border-border"
          style={{
            paddingHorizontal: terminal ? 6 : 14,
            paddingVertical: terminal ? 4 : 10,
            gap: terminal ? 4 : 8,
            borderBottomWidth: 1,
            minWidth: 0,
            maxWidth: "100%",
            maxHeight: terminal ? 120 : 200,
            overflow: "hidden",
            backgroundColor: item().insecureHttp ? "#b4530922" : "#2563eb18",
            borderBottomColor: item().insecureHttp ? "#f59e0b" : "#3b82f6",
          }}
        >
          <View
            style={{
              flexDirection: "row",
              alignItems: "center",
              justifyContent: "space-between",
              flexWrap: "wrap",
              gap: terminal ? 4 : 8,
              minWidth: 0,
            }}
          >
            <View
              style={{
                flexDirection: "row",
                alignItems: "center",
                flexWrap: "wrap",
                gap: terminal ? 4 : 6,
                flexShrink: 1,
                minWidth: 0,
                maxWidth: "100%",
              }}
            >
              <Text
                class="text-foreground"
                style={{
                  fontSize: terminal ? 12 : 13,
                  fontWeight: "bold",
                  flexShrink: 1,
                  minWidth: 0,
                  maxWidth: "100%",
                }}
              >
                {`Confirm Import: ${item().suggestedName}`}
              </Text>
              <StatusBadge
                label={item().origin === "deeplink" ? "Deep Link" : "Clipboard"}
                tone="accent"
              />
              <StatusBadge
                label={
                  item().kind === "remote_source"
                    ? "Remote Source"
                    : item().kind === "passthrough_profile"
                      ? "Passthrough Profile"
                      : "Node Source"
                }
                tone="muted"
              />
              <If when={Boolean(item().insecureHttp)}>
                <StatusBadge
                  label="Cleartext HTTP"
                  tone="warn"
                  testId="pending-import-http-warning"
                />
              </If>
            </View>
            <View
              style={{
                flexDirection: "row",
                alignItems: "center",
                flexWrap: "wrap",
                gap: terminal ? 4 : 6,
                flexShrink: 1,
                minWidth: 0,
                maxWidth: "100%",
              }}
            >
              <ActionButton
                label="Confirm Import"
                variant="primary"
                disabled={props.store.busy()}
                onPress={() => {
                  void props.store.confirmPendingImport();
                }}
                testId="pending-import-confirm"
              />
              <ActionButton
                label="Cancel"
                variant="secondary"
                onPress={() => props.store.dismissPendingImport()}
                testId="pending-import-cancel"
              />
            </View>
          </View>
          <Scroll
            testID="pending-import-scroll"
            style={{
              minWidth: 0,
              minHeight: 0,
              maxHeight: terminal ? 64 : 110,
            }}
            contentStyle={{
              gap: terminal ? 3 : 6,
              minWidth: 0,
              maxWidth: "100%",
            }}
          >
            <Text
              class="text-muted-foreground"
              style={{
                fontSize: terminal ? 11 : 12,
                fontFamily: "monospace",
                flexShrink: 1,
                minWidth: 0,
                maxWidth: "100%",
              }}
            >
              {`Action: ${item().action} · Target: ${item().displayTarget}`}
            </Text>
            <If when={Boolean(item().insecureHttp)}>
              <Text
                style={{
                  fontSize: terminal ? 11 : 12,
                  color: "#f59e0b",
                  flexShrink: 1,
                  minWidth: 0,
                  maxWidth: "100%",
                }}
              >
                Warning: This remote Source uses unencrypted http:// and may be intercepted or tampered with in transit.
              </Text>
            </If>
          </Scroll>
        </View>
      )}
    </If>
  );
}

const RUNTIME_NAV = NAV_ITEMS.filter((item) => item.section === "runtime");
const AUTHORING_NAV = NAV_ITEMS.filter((item) => item.section === "authoring");

function SidebarNavSection(props: {
  heading: string;
  items: ReadonlyArray<(typeof NAV_ITEMS)[number]>;
  store: AppStore;
}): JSX.Element {
  return (
    <View style={{ gap: 4, minWidth: 0 }}>
      <Text
        class="text-muted-foreground"
        style={{
          fontSize: 11,
          fontWeight: "600",
          paddingHorizontal: 6,
          letterSpacing: 0.5,
          flexShrink: 1,
          minWidth: 0,
          maxWidth: "100%",
        }}
      >
        {props.heading}
      </Text>
      <Each of={props.items} key={(item) => item.id}>
        {(item) => {
          const active = () => props.store.screen() === item().id;
          return (
            <Button
              testID={`nav-${item().id}`}
              selected={active()}
              role="tab"
              onPress={() => props.store.screen.set(item().id)}
              class={active() ? "bg-sidebar-primary" : "bg-transparent"}
              style={{
                paddingHorizontal: 10,
                paddingVertical: 7,
                borderRadius: 6,
                alignItems: "flex-start",
                minWidth: 0,
                maxWidth: "100%",
                overflow: "hidden",
              }}
            >
              <Text
                class={
                  active()
                    ? "text-sidebar-primary-foreground"
                    : "text-sidebar-foreground"
                }
                style={{
                  fontSize: 13,
                  fontWeight: active() ? "600" : "normal",
                  flexShrink: 1,
                  minWidth: 0,
                  maxWidth: "100%",
                }}
              >
                {item().label}
              </Text>
            </Button>
          );
        }}
      </Each>
    </View>
  );
}

export interface AppShellProps {
  store: AppStore;
  renderScreen: (id: ScreenId) => JSX.Element;
}

export function AppShell(props: AppShellProps): JSX.Element {
  const terminal = isTerminal();

  const isRunningOrTransitioning = () => {
    const status = props.store.instanceState().status;
    return status === "running" || status === "starting" || status === "reloading";
  };

  const canManageLifecycle = () => {
    const status = props.store.targetStatus();
    if (!status) return true;
    return status.daemonAvailable;
  };

  let cycleCandidateIdx: number | null = null;
  let lastObservedActiveTargetId: string | null = null;
  let cyclingTargets = false;

  const cycleTarget = () => {
    const targets = props.store.settings().targets;
    if (targets.length <= 1) return;
    const active = resolveActiveTarget(props.store);
    const activeId = active?.id ?? null;
    if (activeId !== lastObservedActiveTargetId) {
      lastObservedActiveTargetId = activeId;
      cycleCandidateIdx = null;
    }

    const activeIdx = active ? targets.findIndex((t) => t.id === active.id) : 0;
    const baseIdx =
      cycleCandidateIdx !== null &&
      cycleCandidateIdx >= 0 &&
      cycleCandidateIdx < targets.length
        ? cycleCandidateIdx
        : activeIdx >= 0
          ? activeIdx
          : 0;

    const nextIdx = (baseIdx + 1) % targets.length;
    cycleCandidateIdx = nextIdx;

    if (cyclingTargets) {
      const immediate = targets[nextIdx];
      if (immediate) {
        void props.store.switchTarget(immediate.id);
      }
      return;
    }

    cyclingTargets = true;
    void (async () => {
      try {
        let candidateIdx = nextIdx;
        for (let attempt = 0; attempt < targets.length; attempt += 1) {
          const currentTargets = props.store.settings().targets;
          if (currentTargets.length <= 1) break;
          const normalizedIdx = candidateIdx % currentTargets.length;
          const candidate = currentTargets[normalizedIdx];
          if (!candidate) break;
          cycleCandidateIdx = normalizedIdx;

          await props.store.switchTarget(candidate.id);
          const status = props.store.targetStatus();
          if (status?.targetId === candidate.id && status.connected) {
            lastObservedActiveTargetId = candidate.id;
            cycleCandidateIdx = null;
            return;
          }

          candidateIdx = (normalizedIdx + 1) % currentTargets.length;
          cycleCandidateIdx = candidateIdx;
          if (currentTargets[candidateIdx]?.id === activeId) {
            break;
          }
        }
      } finally {
        cyclingTargets = false;
      }
    })();
  };

  if (terminal) {
    return (
      <View
        class="bg-background"
        style={{ flex: 1, minWidth: 0, minHeight: 0, overflow: "hidden" }}
      >
        <View
          class="bg-card border-border"
          style={{
            flexDirection: "row",
            alignItems: "center",
            flexWrap: "wrap",
            gap: 4,
            paddingHorizontal: 4,
            paddingVertical: 2,
            borderBottomWidth: 1,
            minWidth: 0,
            overflow: "hidden",
          }}
        >
          <Text
            class="text-primary"
            style={{
              fontSize: 12,
              fontWeight: "bold",
              paddingRight: 4,
              flexShrink: 1,
              minWidth: 0,
            }}
          >
            sbx
          </Text>
          <Each of={NAV_ITEMS} key={(item) => item.id}>
            {(item) => (
              <ChipButton
                label={item().shortLabel}
                active={props.store.screen() === item().id}
                onPress={() => props.store.screen.set(item().id)}
                testId={`nav-${item().id}`}
              />
            )}
          </Each>
        </View>

        <View
          class="bg-muted border-border"
          style={{
            flexDirection: "row",
            alignItems: "center",
            justifyContent: "space-between",
            flexWrap: "wrap",
            gap: 4,
            paddingHorizontal: 4,
            paddingVertical: 2,
            borderBottomWidth: 1,
            minWidth: 0,
            overflow: "hidden",
          }}
        >
          <View
            style={{
              flexDirection: "row",
              alignItems: "center",
              flexWrap: "wrap",
              gap: 6,
              flexShrink: 1,
              minWidth: 0,
              maxWidth: "100%",
            }}
          >
            <Button
              testID="tui-target-cycle"
              onPress={cycleTarget}
              class="bg-secondary"
              style={{
                paddingHorizontal: 4,
                paddingVertical: 0,
                flexShrink: 1,
                minWidth: 0,
                maxWidth: "100%",
                overflow: "hidden",
              }}
            >
              <Text
                class="text-secondary-foreground"
                style={{
                  fontSize: 11,
                  flexShrink: 1,
                  minWidth: 0,
                  maxWidth: "100%",
                }}
              >
                {`Target: ${resolveActiveTarget(props.store)?.name ?? "Local"}`}
              </Text>
            </Button>
            <Text
              class="text-foreground"
              style={{
                fontSize: 11,
                flexShrink: 1,
                minWidth: 0,
                maxWidth: "100%",
              }}
            >
              {`Profile: ${resolveActiveProfileName(props.store)}`}
            </Text>
            <StatusBadge
              label={instanceStatusLabel(props.store.instanceState().status)}
              tone={instanceStatusTone(props.store.instanceState().status)}
              testId="shell-instance-status"
            />
          </View>

          <View
            style={{
              flexDirection: "row",
              alignItems: "center",
              flexWrap: "wrap",
              gap: 4,
              flexShrink: 1,
              minWidth: 0,
              maxWidth: "100%",
            }}
          >
            <If
              when={isRunningOrTransitioning()}
              else={
                <ActionButton
                  label="Start"
                  variant="primary"
                  disabled={props.store.busy() || !canManageLifecycle()}
                  onPress={() => void props.store.startActiveProfile()}
                  testId="shell-start"
                />
              }
            >
              <ActionButton
                label="Reload"
                variant="secondary"
                disabled={props.store.busy() || !canManageLifecycle()}
                onPress={() => void props.store.reloadActiveProfile()}
                testId="shell-reload"
              />
              <ActionButton
                label="Stop"
                variant="danger"
                disabled={props.store.busy() || !canManageLifecycle()}
                onPress={() => void props.store.stopActiveInstance()}
                testId="shell-stop"
              />
            </If>
            <ActionButton
              label="Import"
              variant="secondary"
              disabled={props.store.busy()}
              onPress={() => void handleClipboardQuickImport(props.store)}
              testId="shell-clipboard-import"
            />
          </View>
        </View>

        <BannerBar
          notice={props.store.notice()}
          error={props.store.errorBanner()}
          onDismiss={() => props.store.clearMessages()}
        />

        <PendingImportCard store={props.store} />

        <Scroll
          testID="shell-main-scroll"
          style={{ flex: 1, minWidth: 0, minHeight: 0 }}
          contentStyle={{ padding: 4, gap: 4, minWidth: 0, maxWidth: "100%" }}
        >
          {props.renderScreen(props.store.screen())}
        </Scroll>
      </View>
    );
  }

  return (
    <View
      class="bg-background"
      style={{
        flex: 1,
        flexDirection: "row",
        minWidth: 0,
        minHeight: 0,
        overflow: "hidden",
      }}
    >
      <View
        class="bg-sidebar border-sidebar-border"
        style={{
          width: 210,
          maxWidth: "40%",
          flexShrink: 0,
          minWidth: 0,
          minHeight: 0,
          overflow: "hidden",
          borderRightWidth: 1,
          padding: 12,
          gap: 14,
          justifyContent: "space-between",
        }}
      >
        <Scroll
          testID="shell-sidebar-scroll"
          style={{ flex: 1, minWidth: 0, minHeight: 0 }}
          contentStyle={{ gap: 14, minWidth: 0, maxWidth: "100%" }}
        >
          <View style={{ gap: 2, paddingHorizontal: 4, minWidth: 0 }}>
            <Text
              class="text-sidebar-foreground"
              style={{
                fontSize: 18,
                fontWeight: "bold",
                flexShrink: 1,
                minWidth: 0,
                maxWidth: "100%",
              }}
            >
              sbx
            </Text>
            <Text
              class="text-muted-foreground"
              style={{
                fontSize: 11,
                flexShrink: 1,
                minWidth: 0,
                maxWidth: "100%",
              }}
            >
              {props.store.instanceVersion()
                ? `sing-box ${props.store.instanceVersion()}`
                : "sing-box client"}
            </Text>
          </View>

          <SidebarNavSection heading="RUNTIME" items={RUNTIME_NAV} store={props.store} />
          <SidebarNavSection heading="AUTHORING" items={AUTHORING_NAV} store={props.store} />
        </Scroll>

        <View
          class="border-sidebar-border"
          style={{
            borderTopWidth: 1,
            paddingTop: 10,
            gap: 6,
            minWidth: 0,
            maxHeight: "45%",
            overflow: "hidden",
          }}
        >
          <View
            style={{
              flexDirection: "row",
              alignItems: "center",
              justifyContent: "space-between",
              flexWrap: "wrap",
              gap: 4,
              minWidth: 0,
            }}
          >
            <Text
              class="text-muted-foreground"
              style={{
                fontSize: 11,
                fontWeight: "600",
                letterSpacing: 0.5,
                flexShrink: 1,
                minWidth: 0,
              }}
            >
              TARGET
            </Text>
            <StatusBadge
              label={
                props.store.targetStatus()?.connected
                  ? props.store.targetStatus()?.targetKind === "remote"
                    ? "Remote"
                    : "Daemon"
                  : "Offline"
              }
              tone={props.store.targetStatus()?.connected ? "ok" : "muted"}
            />
          </View>
          <Scroll
            testID="shell-targets-scroll"
            style={{ maxHeight: 140, minWidth: 0, minHeight: 0 }}
            contentStyle={{
              flexDirection: "row",
              flexWrap: "wrap",
              gap: 6,
              minWidth: 0,
              maxWidth: "100%",
            }}
          >
            <Each of={props.store.settings().targets} key={(t) => t.id}>
              {(target) => (
                <ChipButton
                  label={target().name}
                  active={resolveActiveTarget(props.store)?.id === target().id}
                  onPress={() => void props.store.switchTarget(target().id)}
                  testId={`target-${target().id}`}
                />
              )}
            </Each>
          </Scroll>
        </View>
      </View>

      <View
        style={{
          flex: 1,
          minWidth: 0,
          minHeight: 0,
          overflow: "hidden",
        }}
      >
        <View
          class="bg-card border-border"
          style={{
            flexDirection: "row",
            alignItems: "center",
            justifyContent: "space-between",
            flexWrap: "wrap",
            gap: 10,
            paddingHorizontal: 16,
            paddingVertical: 10,
            borderBottomWidth: 1,
            minWidth: 0,
            overflow: "hidden",
          }}
        >
          <View
            style={{
              flexDirection: "row",
              alignItems: "center",
              flexWrap: "wrap",
              gap: 10,
              flexShrink: 1,
              minWidth: 0,
              maxWidth: "100%",
            }}
          >
            <Text
              class="text-card-foreground"
              style={{
                fontSize: 14,
                fontWeight: "600",
                flexShrink: 1,
                minWidth: 0,
                maxWidth: "100%",
              }}
            >
              {`Profile: ${resolveActiveProfileName(props.store)}`}
            </Text>
            <StatusBadge
              label={instanceStatusLabel(props.store.instanceState().status)}
              tone={instanceStatusTone(props.store.instanceState().status)}
              testId="shell-instance-status"
            />
            <If when={props.store.instanceState().tunActive}>
              <StatusBadge label="TUN" tone="accent" />
            </If>
            <If when={Boolean(props.store.systemProxy()?.enabled)}>
              <StatusBadge label="SysProxy" tone="accent" />
            </If>
          </View>

          <View
            style={{
              flexDirection: "row",
              alignItems: "center",
              flexWrap: "wrap",
              gap: 6,
              flexShrink: 1,
              minWidth: 0,
              maxWidth: "100%",
            }}
          >
            <ActionButton
              label="Start"
              variant="primary"
              disabled={
                props.store.busy() ||
                !canManageLifecycle() ||
                isRunningOrTransitioning()
              }
              onPress={() => void props.store.startActiveProfile()}
              testId="shell-start"
            />
            <ActionButton
              label="Reload"
              variant="secondary"
              disabled={
                props.store.busy() ||
                !canManageLifecycle() ||
                !isRunningOrTransitioning()
              }
              onPress={() => void props.store.reloadActiveProfile()}
              testId="shell-reload"
            />
            <ActionButton
              label="Stop"
              variant="danger"
              disabled={
                props.store.busy() ||
                !canManageLifecycle() ||
                !isRunningOrTransitioning()
              }
              onPress={() => void props.store.stopActiveInstance()}
              testId="shell-stop"
            />
            <ActionButton
              label="Clipboard Import"
              variant="secondary"
              disabled={props.store.busy()}
              onPress={() => void handleClipboardQuickImport(props.store)}
              testId="shell-clipboard-import"
            />
          </View>
        </View>

        <BannerBar
          notice={props.store.notice()}
          error={props.store.errorBanner()}
          onDismiss={() => props.store.clearMessages()}
        />

        <PendingImportCard store={props.store} />

        <Scroll
          testID="shell-main-scroll"
          style={{ flex: 1, minWidth: 0, minHeight: 0 }}
          contentStyle={{ padding: 16, gap: 12, minWidth: 0, maxWidth: "100%" }}
        >
          {props.renderScreen(props.store.screen())}
        </Scroll>
      </View>
    </View>
  );
}
