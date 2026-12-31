import { appInfo, cleanup, computed, effect, UrlScheme } from "nsh";
import {
  Application,
  currentWindow,
  isAvailable,
  Tray,
  Window,
  type MenuItem,
  type WindowRef,
} from "nsh/desktop";
import trayIcon from "../../assets/tray.svg";
import type { AppStore } from "../state";
import { splitNamespacedTag, type InstanceStatusKind } from "../types";

const MAX_TRAY_GROUP_ITEMS = 18;

interface TraySelectorSnapshot {
  tag: string;
  selected: string;
  totalCount: number;
  visibleTags: string[];
}

function reportGuiAutostartError(store: AppStore, err: unknown): void {
  let isDevBuild = false;
  try {
    isDevBuild = appInfo().development;
  } catch {
    isDevBuild = false;
  }
  if (!isDevBuild) {
    store.showError(`Failed to update GUI launch-at-login: ${String(err)}`);
  }
}

const ALLOWED_DEEP_LINK_ACTIONS: Record<string, true> = {
  "import-remote-profile": true,
  "import-nodes": true,
  "import-profile": true,
};

function formatTrayStatus(status: InstanceStatusKind): string {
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

function decodeSafe(input: string): string {
  try {
    return decodeURIComponent(input);
  } catch {
    return input;
  }
}

function looksLikePassthroughJson(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed.startsWith("{")) return false;
  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return false;
    return "inbounds" in parsed || "route" in parsed || "dns" in parsed;
  } catch {
    return false;
  }
}

function handleDeepLink(store: AppStore, rawUrl: string, showWindow: () => void): void {
  const trimmed = rawUrl.trim();
  if (!trimmed.toLowerCase().startsWith("sing-box://")) {
    return;
  }
  showWindow();

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    store.showError("Invalid sing-box deep link URL.");
    return;
  }

  const rawAction = (
    parsed.hostname ||
    parsed.pathname.replace(/^\/+/, "").split("/")[0] ||
    ""
  ).toLowerCase();
  if (!ALLOWED_DEEP_LINK_ACTIONS[rawAction]) {
    store.showError(`Unsupported sing-box deep link action: ${rawAction || "(none)"}`);
    return;
  }

  const remoteUrl = parsed.searchParams.get("url")?.trim() ?? "";
  const rawData =
    parsed.searchParams.get("data")?.trim() ??
    parsed.searchParams.get("uri")?.trim() ??
    parsed.searchParams.get("config")?.trim() ??
    "";
  const labelFromHash = parsed.hash ? decodeSafe(parsed.hash.slice(1)).trim() : "";
  const labelFromParam = parsed.searchParams.get("name")?.trim() ?? "";

  if (rawAction === "import-remote-profile") {
    if (!remoteUrl) {
      store.showError("Deep link import-remote-profile is missing a url parameter.");
      return;
    }
    let parsedRemote: URL;
    try {
      parsedRemote = new URL(remoteUrl);
    } catch {
      store.showError("Deep link contains an invalid remote URL.");
      return;
    }
    if (parsedRemote.protocol !== "http:" && parsedRemote.protocol !== "https:") {
      store.showError("Deep link remote URL must use http:// or https://.");
      return;
    }
    const displayName = labelFromHash || labelFromParam || parsedRemote.hostname || "Deep Link";
    const formatParam = parsed.searchParams.get("format")?.toLowerCase();
    const remoteFormat =
      formatParam === "json"
        ? "json"
        : formatParam === "clash" || formatParam === "yaml" || formatParam === "clash_yaml"
          ? "clash_yaml"
          : undefined;
    store.queuePendingImport({
      origin: "deeplink",
      kind: "remote_source",
      action: rawAction,
      suggestedName: displayName,
      displayTarget: `${parsedRemote.protocol}//${parsedRemote.host}${parsedRemote.pathname}${parsedRemote.search ? "?<redacted>" : ""}`,
      remoteUrl,
      remoteFormat,
      insecureHttp: parsedRemote.protocol === "http:",
    });
    return;
  }

  if (rawAction === "import-profile") {
    if (!rawData) {
      store.showError("Deep link import-profile is missing a configuration payload.");
      return;
    }
    if (!looksLikePassthroughJson(rawData)) {
      store.showError("Deep link import-profile payload must be a valid sing-box JSON object.");
      return;
    }
    const displayName = labelFromHash || labelFromParam || "Deep Link Profile";
    store.queuePendingImport({
      origin: "deeplink",
      kind: "passthrough_profile",
      action: rawAction,
      suggestedName: displayName,
      displayTarget: `sing-box JSON config (${rawData.length} chars)`,
      rawPayload: rawData,
    });
    return;
  }

  // rawAction === "import-nodes"
  if (!rawData) {
    store.showError("Deep link import-nodes is missing node payload data.");
    return;
  }
  const lineCount = rawData
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith("#")).length;
  const displayName = labelFromHash || labelFromParam || "Deep Link Nodes";
  store.queuePendingImport({
    origin: "deeplink",
    kind: "nodes",
    action: rawAction,
    suggestedName: displayName,
    displayTarget: `${lineCount} line(s) (${rawData.length} chars)`,
    rawPayload: rawData,
  });
}

function captureWindow(): WindowRef | null {
  try {
    return currentWindow();
  } catch {
    return Window.get("main");
  }
}

export function installDesktopIntegration(store: AppStore): () => void {
  if (!isAvailable) {
    return () => {};
  }

  let disposed = false;
  const win = captureWindow();
  const stopFns: Array<() => void> = [];

  const showMainWindow = () => {
    const target = win ?? Window.get("main");
    if (!target) return;
    try {
      target.show();
      target.focus();
    } catch {
      // Ignore if window already closed
    }
  };

  // Sync quit mode and window close-to-tray behavior
  effect(() => {
    const closeToTray = store.settings().close_to_tray;
    if (disposed) return;
    try {
      Application.setQuitMode(closeToTray ? "explicit" : "platform");
    } catch {
      // Ignore unsupported quit mode environments
    }
    if (win) {
      try {
        win.set({ closeOnPress: !closeToTray });
      } catch {
        // Ignore if window is unavailable
      }
    }
  });

  // F-8: Reconcile OS launch-at-login state on GUI startup so changes toggled from TUI
  // (`--target tui`) take effect on the next GUI launch, surfacing errors in non-dev builds.
  const initialAutostart = store.settings().gui_autostart;
  void Application.launchAtLogin()
    .then((osAutostart) => {
      if (disposed || osAutostart === initialAutostart) return;
      return Application.setLaunchAtLogin(initialAutostart);
    })
    .catch((err) => {
      if (!disposed) {
        reportGuiAutostartError(store, err);
      }
    });

  let lastAutostart = initialAutostart;
  effect(() => {
    const autostart = store.settings().gui_autostart;
    if (disposed) return;
    if (lastAutostart === autostart) return;
    lastAutostart = autostart;
    void Application.setLaunchAtLogin(autostart).catch((err) => {
      if (!disposed) {
        reportGuiAutostartError(store, err);
      }
    });
  });

  // F-9: Project tray selector group structurally (excluding fluctuating urlTestDelay ping values
  // and capping submenu items) so latency checks never trigger full DBus / NSStatusItem rebuilds.
  const trayPrimarySelector = computed<TraySelectorSnapshot | null>(
    () => {
      const primary = store.groups().find((g) => g.selectable && g.items.length > 0);
      if (!primary) return null;
      const allTags = primary.items.map((item) => item.tag);
      let visibleTags = allTags.slice(0, MAX_TRAY_GROUP_ITEMS);
      if (
        primary.selected &&
        allTags.includes(primary.selected) &&
        !visibleTags.includes(primary.selected)
      ) {
        visibleTags = [
          ...visibleTags.slice(0, MAX_TRAY_GROUP_ITEMS - 1),
          primary.selected,
        ];
      }
      return {
        tag: primary.tag,
        selected: primary.selected,
        totalCount: allTags.length,
        visibleTags,
      };
    },
    {
      equals: (prev, next) => {
        if (prev === next) return true;
        if (!prev || !next) return false;
        if (
          prev.tag !== next.tag ||
          prev.selected !== next.selected ||
          prev.totalCount !== next.totalCount ||
          prev.visibleTags.length !== next.visibleTags.length
        ) {
          return false;
        }
        for (let i = 0; i < prev.visibleTags.length; i += 1) {
          if (prev.visibleTags[i] !== next.visibleTags[i]) return false;
        }
        return true;
      },
    },
  );

  // Sync system tray menu with live runtime signals
  effect(() => {
    const state = store.instanceState();
    const profiles = store.profiles();
    const clashMode = store.clashMode();
    const primarySelector = trayPrimarySelector();
    const proxy = store.systemProxy();
    const busy = store.busy();
    const settings = store.settings();
    const targetStatus = store.targetStatus();
    if (disposed) return;

    const validSettingProfileId =
      settings.active_profile_id &&
      profiles.some((p) => p.id === settings.active_profile_id)
        ? settings.active_profile_id
        : "";
    const activeProfileId =
      state.profileId || validSettingProfileId || profiles[0]?.id || "";
    const activeProfile = profiles.find((p) => p.id === activeProfileId);
    const activeProfileName = activeProfile?.name ?? (activeProfileId || "None");
    const statusLabel = formatTrayStatus(state.status);
    const running =
      state.status === "running" ||
      state.status === "starting" ||
      state.status === "reloading";
    const canManageLifecycle = targetStatus ? targetStatus.daemonAvailable : true;

    const profileSubmenu: MenuItem[] =
      profiles.length > 0
        ? profiles.map((profile) => ({
            label: profile.name,
            checked: profile.id === activeProfileId,
            disabled: busy || !canManageLifecycle,
            onSelect: () => {
              if (running) {
                void store.reloadActiveProfile(profile.id);
              } else {
                void store.startActiveProfile(profile.id);
              }
            },
          }))
        : [{ label: "No Profiles", disabled: true }];

    const clashModeSubmenu: MenuItem[] = clashMode.modeList.map((mode) => ({
      label: mode,
      checked: mode === clashMode.currentMode,
      onSelect: () => {
        void store.setClashMode(mode);
      },
    }));

    const selectorSubmenu: MenuItem[] = primarySelector
      ? [
          ...primarySelector.visibleTags.map((tag): MenuItem => {
            const parts = splitNamespacedTag(tag);
            const displayLabel = parts.source ? `${parts.label} [${parts.source}]` : parts.label;
            return {
              label: displayLabel,
              checked: tag === primarySelector.selected,
              onSelect: () => {
                void store.selectOutbound(primarySelector.tag, tag);
              },
            };
          }),
          { type: "separator" },
          {
            label:
              primarySelector.totalCount > primarySelector.visibleTags.length
                ? `Open Groups... (${primarySelector.totalCount} nodes)`
                : "Open Groups...",
            onSelect: () => {
              store.screen.set("groups");
              showMainWindow();
            },
          },
        ]
      : [];

    const menu: Array<MenuItem | false> = [
      {
        label: `sbx — ${statusLabel} (${activeProfileName})`,
        disabled: true,
      },
      { type: "separator" },
      {
        label: "Start",
        disabled: busy || !canManageLifecycle || running,
        onSelect: () => {
          void store.startActiveProfile();
        },
      },
      {
        label: "Reload",
        disabled: busy || !canManageLifecycle || !running,
        onSelect: () => {
          void store.reloadActiveProfile();
        },
      },
      {
        label: "Stop",
        disabled: busy || !canManageLifecycle || !running,
        onSelect: () => {
          void store.stopActiveInstance();
        },
      },
      { type: "separator" },
      {
        label: "Profiles",
        submenu: profileSubmenu,
      },
      clashModeSubmenu.length > 0 && {
        label: `Clash Mode (${clashMode.currentMode || "default"})`,
        submenu: clashModeSubmenu,
      },
      primarySelector !== null &&
        selectorSubmenu.length > 0 && {
          label: `Group: ${primarySelector.tag}`,
          submenu: selectorSubmenu,
        },
      { type: "separator" },
      {
        label: "TUN Mode",
        checked: running ? state.tunActive : Boolean(settings.tun_override),
        disabled: busy || !canManageLifecycle,
        onSelect: () => {
          const curTun = running ? state.tunActive : Boolean(settings.tun_override);
          void store.toggleTun(!curTun);
        },
      },
      {
        label: "System Proxy",
        checked: Boolean(proxy?.enabled),
        disabled: busy || !canManageLifecycle || (proxy !== null && !proxy.supported),
        onSelect: () => {
          void store.toggleSystemProxy(!(proxy?.enabled ?? false));
        },
      },
      { type: "separator" },
      {
        label: "Show Window",
        onSelect: showMainWindow,
      },
      {
        label: "Quit",
        onSelect: () => Application.quit(),
      },
    ];

    try {
      Tray.set({
        icon: trayIcon,
        tooltip: `sbx — ${statusLabel} (${activeProfileName})`,
        menu,
        onClick: showMainWindow,
      });
    } catch {
      // Ignore tray errors on headless or restricted environments
    }
  });

  if (win) {
    stopFns.push(
      win.on("closePress", () => {
        if (disposed) return;
        if (store.settings().close_to_tray) {
          win.hide();
        } else {
          Application.quit();
        }
      }),
    );
  }

  stopFns.push(
    Application.on("reopen", () => {
      if (!disposed) {
        showMainWindow();
      }
    }),
  );

  stopFns.push(
    UrlScheme.on("open", ({ url }) => {
      if (!disposed) {
        handleDeepLink(store, url, showMainWindow);
      }
    }),
  );

  const dispose = () => {
    if (disposed) return;
    disposed = true;
    while (stopFns.length > 0) {
      const stop = stopFns.pop();
      try {
        stop?.();
      } catch {
        // Ignore teardown errors
      }
    }
    try {
      Tray.set(null);
    } catch {
      // Ignore tray teardown errors
    }
    if (win) {
      try {
        win.set({ closeOnPress: true });
      } catch {
        // Ignore if window already closed
      }
    }
  };

  try {
    cleanup(dispose);
  } catch {
    // Allow imperative callers outside a reactive owner to manage disposal via the returned function
  }

  return dispose;
}
