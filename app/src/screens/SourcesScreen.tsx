import { Clipboard, computed, Text, View } from "nsh";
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
  type SourceRecord,
  type SourceWithSummary,
  type SubscriptionUserInfo,
} from "../types";
import { getSourcesDraftSession, type SourcesPendingSwitch } from "./authoringDrafts";

type SourceKindTag = SourceRecord["kind"];

const SOURCE_KINDS: ReadonlyArray<{ kind: SourceKindTag; label: string }> = [
  { kind: "manual", label: "Manual" },
  { kind: "remote_json", label: "Remote JSON" },
  { kind: "remote_uri_list", label: "Remote URI List" },
  { kind: "remote_clash_yaml", label: "Remote Clash YAML" },
];

// Lazy-load snapshots above this threshold and window rendered rows per page (F-9).
const LARGE_SNAPSHOT_LAZY_THRESHOLD = 50;
const SNAPSHOT_PAGE_SIZE = 40;

function kindBadgeLabel(kind: SourceKindTag): string {
  if (kind === "remote_json") return "remote_json";
  if (kind === "remote_uri_list") return "remote_uri_list";
  if (kind === "remote_clash_yaml") return "remote_clash_yaml";
  return "manual";
}

function formatSubscriptionMeta(info: SubscriptionUserInfo): {
  quotaText: string | null;
  percentUsed: number | null;
  expireText: string | null;
  expireTone: "ok" | "warn" | "error" | "muted";
} {
  const up = info.upload_bytes ?? 0;
  const down = info.download_bytes ?? 0;
  const used = up + down;
  const total = info.total_bytes ?? null;
  let quotaText: string | null = null;
  let percentUsed: number | null = null;
  if (total !== null && total > 0) {
    const remaining = Math.max(0, total - used);
    percentUsed = Math.min(100, Math.round((used / total) * 100));
    quotaText = `${formatBytes(used)} / ${formatBytes(total)} (${formatBytes(remaining)} left)`;
  } else if (info.upload_bytes != null || info.download_bytes != null) {
    quotaText = `Used ${formatBytes(used)} (↑ ${formatBytes(up)} · ↓ ${formatBytes(down)})`;
  }

  let expireText: string | null = null;
  let expireTone: "ok" | "warn" | "error" | "muted" = "muted";
  if (info.expire_unix_secs != null && info.expire_unix_secs > 0) {
    const expireMs = info.expire_unix_secs * 1000;
    const diffDays = Math.ceil((expireMs - Date.now()) / (86_400 * 1000));
    const dateStr = new Date(expireMs).toISOString().slice(0, 10);
    if (diffDays <= 0) {
      expireText = `Expired ${dateStr}`;
      expireTone = "error";
    } else if (diffDays <= 7) {
      expireText = `Expires ${dateStr} (${diffDays}d)`;
      expireTone = "warn";
    } else {
      expireText = `Expires ${dateStr} (${diffDays}d)`;
      expireTone = "ok";
    }
  }
  return { quotaText, percentUsed, expireText, expireTone };
}

function formatTimestamp(unixMs: number): string {
  if (!Number.isFinite(unixMs) || unixMs <= 0) return "never";
  try {
    return `${new Date(unixMs).toISOString().replace("T", " ").slice(0, 19)} UTC`;
  } catch {
    return String(unixMs);
  }
}

function summarizeNodeEndpoint(node: Record<string, unknown>): string {
  const server = typeof node.server === "string" ? node.server : "";
  const port =
    typeof node.server_port === "number" || typeof node.server_port === "string"
      ? String(node.server_port)
      : "";
  if (server && port) return `${server}:${port}`;
  if (server) return server;

  if (Array.isArray(node.peers) && node.peers.length > 0) {
    const first = node.peers[0];
    if (first && typeof first === "object" && !Array.isArray(first)) {
      const peer = first as Record<string, unknown>;
      const addr = typeof peer.address === "string" ? peer.address : "";
      const pPort =
        typeof peer.port === "number" || typeof peer.port === "string" ? String(peer.port) : "";
      if (addr && pPort) return `${addr}:${pPort}`;
      if (addr) return addr;
    }
    return `${node.peers.length} peer(s)`;
  }

  if (Array.isArray(node.address) && node.address.length > 0) {
    return node.address.map((a) => String(a)).join(", ");
  }

  return "—";
}

export function SourcesScreen(props: { store: AppStore }) {
  const store = props.store;
  const terminal = isTerminal();

  const session = getSourcesDraftSession(store);
  const {
    selectedId,
    creatingNew,
    pendingSwitch,
    cleanSourceSig,
    draftId,
    draftName,
    draftKind,
    draftUrl,
    draftHttpClient,
    draftUpdateInterval,
    draftUseProxy,
    draftUserAgent,
    draftEnabled,
    draftNotes,
    formError,
    importText,
    lastImportResult,
    refreshingRemote,
    snapshot,
    snapshotLoadedForId,
    inspectorExpanded,
    snapshotFilter,
    outboundPage,
    endpointPage,
  } = session;

  const selectedEntry = computed<SourceWithSummary | null>(() => {
    if (creatingNew()) return null;
    const id = selectedId();
    return store.sources().find((item) => item.source.id === id) ?? null;
  });

  function computeSourceSignature(): string {
    return JSON.stringify([
      creatingNew(),
      selectedId(),
      draftId(),
      draftName(),
      draftKind(),
      draftUrl(),
      draftHttpClient(),
      draftUpdateInterval(),
      draftUseProxy(),
      draftUserAgent(),
      draftEnabled(),
      draftNotes(),
    ]);
  }

  const isDirty = computed(() => {
    if (!creatingNew() && !selectedEntry()) return false;
    return computeSourceSignature() !== cleanSourceSig();
  });

  function loadSnapshotFor(sourceId: string, forceExpand = true) {
    if (!sourceId) {
      snapshot.set(null);
      snapshotLoadedForId.set("");
      inspectorExpanded.set(false);
      return;
    }
    const loaded = store.getSnapshot(sourceId);
    snapshot.set(loaded);
    snapshotLoadedForId.set(sourceId);
    outboundPage.set(0);
    endpointPage.set(0);
    if (forceExpand) {
      inspectorExpanded.set(true);
    }
  }

  function prepareSnapshotForSelection(entry: SourceWithSummary) {
    outboundPage.set(0);
    endpointPage.set(0);
    const summary = entry.snapshotSummary;
    if (!summary) {
      snapshot.set(null);
      snapshotLoadedForId.set(entry.source.id);
      inspectorExpanded.set(false);
      return;
    }
    const totalCount = summary.outboundsCount + summary.endpointsCount;
    if (totalCount > LARGE_SNAPSHOT_LAZY_THRESHOLD) {
      // Defer heavy JSON deserialization and node list mounting until requested (F-9).
      snapshot.set(null);
      snapshotLoadedForId.set("");
      inspectorExpanded.set(false);
    } else {
      loadSnapshotFor(entry.source.id, true);
    }
  }

  function loadSourceIntoDraft(src: SourceRecord) {
    formError.set(null);
    pendingSwitch.set(null);
    creatingNew.set(false);
    draftId.set(src.id);
    draftName.set(src.name);
    draftKind.set(src.kind);
    draftEnabled.set(src.enabled);
    draftNotes.set(src.notes ?? "");
    if (src.kind === "remote_json") {
      draftUrl.set(src.url);
      draftHttpClient.set(src.http_client ?? "");
      draftUpdateInterval.set(
        src.update_interval_secs != null ? String(src.update_interval_secs) : "",
      );
      draftUseProxy.set(Boolean(src.use_proxy));
      draftUserAgent.set(src.user_agent ?? "");
    } else if (src.kind === "remote_uri_list" || src.kind === "remote_clash_yaml") {
      draftUrl.set(src.url);
      draftHttpClient.set("");
      draftUpdateInterval.set(
        src.update_interval_secs != null ? String(src.update_interval_secs) : "",
      );
      draftUseProxy.set(Boolean(src.use_proxy));
      draftUserAgent.set(src.user_agent ?? "");
    } else {
      draftUrl.set("");
      draftHttpClient.set("");
      draftUpdateInterval.set("");
      draftUseProxy.set(false);
      draftUserAgent.set("");
    }
    cleanSourceSig.set(computeSourceSignature());
  }

  function selectSource(entry: SourceWithSummary) {
    selectedId.set(entry.source.id);
    loadSourceIntoDraft(entry.source);
    // Always clear transient import & filter inputs when switching Sources (F-3).
    importText.set("");
    snapshotFilter.set("");
    lastImportResult.set(null);
    prepareSnapshotForSelection(entry);
  }

  function startNewSource() {
    creatingNew.set(true);
    selectedId.set("");
    pendingSwitch.set(null);
    formError.set(null);
    draftId.set("");
    draftName.set("");
    draftKind.set("manual");
    draftUrl.set("");
    draftHttpClient.set("");
    draftUpdateInterval.set("");
    draftUseProxy.set(false);
    draftUserAgent.set("");
    draftEnabled.set(true);
    draftNotes.set("");
    // Always clear transient import & filter inputs when starting a new Source (F-3).
    importText.set("");
    snapshotFilter.set("");
    lastImportResult.set(null);
    snapshot.set(null);
    snapshotLoadedForId.set("");
    inspectorExpanded.set(false);
    outboundPage.set(0);
    endpointPage.set(0);
    cleanSourceSig.set(computeSourceSignature());
  }

  function requestSelectSource(entry: SourceWithSummary) {
    if (!creatingNew() && selectedId() === entry.source.id) {
      pendingSwitch.set(null);
      return;
    }
    if (isDirty()) {
      pendingSwitch.set({ type: "select_source", sourceId: entry.source.id });
      return;
    }
    selectSource(entry);
  }

  function requestStartNewSource() {
    if (creatingNew() && !isDirty()) {
      pendingSwitch.set(null);
      return;
    }
    if (isDirty()) {
      pendingSwitch.set({ type: "new_source" });
      return;
    }
    startNewSource();
  }

  function executePendingSwitch(target: SourcesPendingSwitch) {
    pendingSwitch.set(null);
    if (target.type === "select_source") {
      const found = store.sources().find((item) => item.source.id === target.sourceId);
      if (found) {
        selectSource(found);
      }
    } else {
      startNewSource();
    }
  }

  // Initialize once per AppStore session; preserve active drafts across tab switches & modals (F-3).
  if (!session.initialized) {
    session.initialized = true;
    const initialSources = store.sources();
    if (initialSources.length > 0) {
      selectSource(initialSources[0]!);
    }
  } else if (!creatingNew() && !selectedEntry()) {
    const remaining = store.sources();
    if (remaining.length > 0) {
      selectSource(remaining[0]!);
    }
  }

  function handleSaveSource(): boolean {
    formError.set(null);
    const id = draftId().trim();
    const name = draftName().trim() || id;
    const kind = draftKind();
    if (!id) {
      formError.set("Source ID is required (e.g. my-nodes).");
      return false;
    }

    const intervalRaw = draftUpdateInterval().trim();
    let updateIntervalSecs: number | null = null;
    if (intervalRaw.length > 0) {
      const parsed = Number.parseInt(intervalRaw, 10);
      if (!Number.isFinite(parsed) || parsed < 0) {
        formError.set("Update interval must be a non-negative integer in seconds.");
        return false;
      }
      updateIntervalSecs = parsed;
    }

    let record: SourceRecord;
    if (kind === "manual") {
      record = {
        id,
        name,
        enabled: draftEnabled(),
        notes: draftNotes().trim() || null,
        kind: "manual",
      };
    } else {
      const url = draftUrl().trim();
      if (!url) {
        formError.set("URL is required for remote Sources.");
        return false;
      }
      const useProxy = draftUseProxy();
      const userAgent = draftUserAgent().trim() || null;
      if (kind === "remote_json") {
        record = {
          id,
          name,
          enabled: draftEnabled(),
          notes: draftNotes().trim() || null,
          kind: "remote_json",
          url,
          http_client: draftHttpClient().trim() || null,
          update_interval_secs: updateIntervalSecs,
          use_proxy: useProxy,
          user_agent: userAgent,
        };
      } else if (kind === "remote_clash_yaml") {
        record = {
          id,
          name,
          enabled: draftEnabled(),
          notes: draftNotes().trim() || null,
          kind: "remote_clash_yaml",
          url,
          update_interval_secs: updateIntervalSecs,
          use_proxy: useProxy,
          user_agent: userAgent,
        };
      } else {
        record = {
          id,
          name,
          enabled: draftEnabled(),
          notes: draftNotes().trim() || null,
          kind: "remote_uri_list",
          url,
          update_interval_secs: updateIntervalSecs,
          use_proxy: useProxy,
          user_agent: userAgent,
        };
      }
    }

    try {
      store.saveSource(record);
      creatingNew.set(false);
      selectedId.set(record.id);
      loadSourceIntoDraft(record);
      const savedEntry = store.sources().find((item) => item.source.id === record.id);
      if (savedEntry) {
        prepareSnapshotForSelection(savedEntry);
      } else {
        loadSnapshotFor(record.id, false);
      }
      return true;
    } catch (e) {
      formError.set(String(e));
      store.showError(String(e));
      return false;
    }
  }

  function handleToggleEnabled(src: SourceRecord, nextEnabled: boolean) {
    try {
      const updated: SourceRecord = { ...src, enabled: nextEnabled };
      store.saveSource(updated);
      if (selectedId() === src.id && !creatingNew()) {
        const wasDirty = isDirty();
        draftEnabled.set(nextEnabled);
        if (!wasDirty) {
          cleanSourceSig.set(computeSourceSignature());
        }
      }
    } catch (e) {
      store.showError(String(e));
    }
  }

  function resetSourceDrafts() {
    creatingNew.set(false);
    selectedId.set("");
    pendingSwitch.set(null);
    cleanSourceSig.set("");
    formError.set(null);
    draftId.set("");
    draftName.set("");
    draftKind.set("manual");
    draftUrl.set("");
    draftHttpClient.set("");
    draftUpdateInterval.set("");
    draftUseProxy.set(false);
    draftUserAgent.set("");
    draftEnabled.set(true);
    draftNotes.set("");
    importText.set("");
    lastImportResult.set(null);
    snapshot.set(null);
    snapshotLoadedForId.set("");
    inspectorExpanded.set(false);
    snapshotFilter.set("");
    outboundPage.set(0);
    endpointPage.set(0);
  }

  function handleDeleteSource(id: string) {
    try {
      store.deleteSource(id);
      if (selectedId() === id) {
        const remaining = store.sources();
        if (remaining.length > 0) {
          selectSource(remaining[0]!);
        } else {
          resetSourceDrafts();
        }
      }
    } catch (e) {
      store.showError(String(e));
    }
  }

  async function handleFetchRemote(sourceId: string) {
    refreshingRemote.set(true);
    formError.set(null);
    try {
      const res = await store.fetchRemoteSource(sourceId);
      if (selectedId() !== sourceId || creatingNew()) return;
      lastImportResult.set(res);
      loadSnapshotFor(sourceId, true);
    } catch (e) {
      if (selectedId() === sourceId && !creatingNew()) {
        formError.set(String(e));
      }
      store.showError(String(e));
    } finally {
      refreshingRemote.set(false);
    }
  }

  async function handlePasteClipboard() {
    try {
      const text = await Clipboard.readText();
      if (!text.trim()) {
        store.showError("Clipboard has no text.");
        return;
      }
      importText.set(text);
    } catch (e) {
      store.showError(`Clipboard read failed: ${String(e)}`);
    }
  }

  function handleImportNodes() {
    const id = selectedId();
    if (!id || creatingNew()) {
      formError.set("Save or select a Source before importing nodes.");
      return;
    }
    const raw = importText().trim();
    if (!raw) {
      formError.set("Paste share URIs, a base64 list, or sing-box JSON to import.");
      return;
    }
    formError.set(null);
    try {
      const res = store.importNodesToSource(id, raw);
      lastImportResult.set(res);
      loadSnapshotFor(id, true);
      importText.set("");
    } catch (e) {
      formError.set(String(e));
      store.showError(String(e));
    }
  }

  function updateSnapshotFilter(query: string) {
    snapshotFilter.set(query);
    outboundPage.set(0);
    endpointPage.set(0);
    const curId = selectedId();
    if (query.trim().length > 0 && curId && snapshotLoadedForId() !== curId) {
      loadSnapshotFor(curId, true);
    }
  }

  const filteredOutbounds = computed(() => {
    const snap = snapshot();
    if (!snap) return [];
    const q = snapshotFilter().trim().toLowerCase();
    if (!q) return snap.outbounds;
    return snap.outbounds.filter((item) => {
      const tag = String(item.tag ?? "").toLowerCase();
      const ty = String(item.type ?? "").toLowerCase();
      const srv = String(item.server ?? "").toLowerCase();
      return tag.includes(q) || ty.includes(q) || srv.includes(q);
    });
  });

  const outboundTotalPages = computed(() =>
    Math.max(1, Math.ceil(filteredOutbounds().length / SNAPSHOT_PAGE_SIZE)),
  );

  const clampedOutboundPage = computed(() =>
    Math.max(0, Math.min(outboundPage(), outboundTotalPages() - 1)),
  );

  const pagedOutbounds = computed(() => {
    const start = clampedOutboundPage() * SNAPSHOT_PAGE_SIZE;
    return filteredOutbounds().slice(start, start + SNAPSHOT_PAGE_SIZE);
  });

  const filteredEndpoints = computed(() => {
    const snap = snapshot();
    if (!snap) return [];
    const q = snapshotFilter().trim().toLowerCase();
    if (!q) return snap.endpoints;
    return snap.endpoints.filter((item) => {
      const tag = String(item.tag ?? "").toLowerCase();
      const ty = String(item.type ?? "").toLowerCase();
      return tag.includes(q) || ty.includes(q);
    });
  });

  const endpointTotalPages = computed(() =>
    Math.max(1, Math.ceil(filteredEndpoints().length / SNAPSHOT_PAGE_SIZE)),
  );

  const clampedEndpointPage = computed(() =>
    Math.max(0, Math.min(endpointPage(), endpointTotalPages() - 1)),
  );

  const pagedEndpoints = computed(() => {
    const start = clampedEndpointPage() * SNAPSHOT_PAGE_SIZE;
    return filteredEndpoints().slice(start, start + SNAPSHOT_PAGE_SIZE);
  });

  const currentSnapshotSummary = computed(() => selectedEntry()?.snapshotSummary ?? null);

  const sourceListSection = (
    <SectionCard
      title="Sources"
      subtitle={`${store.sources().length} configured`}
      actions={
        <ActionButton
          label="+ New Source"
          variant="primary"
          onPress={requestStartNewSource}
          testId="btn-new-source"
        />
      }
    >
      <View style={{ gap: 8, minWidth: 0 }}>
        <Each of={store.sources()} key={(s) => s.source.id}>
          {(entry) => {
            const src = () => entry().source;
            const summary = () => entry().snapshotSummary;
            const isSelected = () => !creatingNew() && selectedId() === src().id;
            return (
              <View
                class={
                  isSelected()
                    ? "bg-accent border border-primary rounded"
                    : "bg-card border border-border rounded"
                }
                style={{
                  padding: terminal ? 6 : 10,
                  gap: 6,
                  cursor: "pointer",
                  minWidth: 0,
                  maxWidth: "100%",
                  overflow: "hidden",
                }}
                onPress={() => requestSelectSource(entry())}
                testID={`source-item-${src().id}`}
              >
                <View
                  style={{
                    flexDirection: "row",
                    justifyContent: "space-between",
                    alignItems: "center",
                    flexWrap: "wrap",
                    gap: 6,
                    minWidth: 0,
                  }}
                >
                  <View
                    style={{
                      flexGrow: 1,
                      flexShrink: 1,
                      flexBasis: 110,
                      minWidth: 0,
                      maxWidth: "100%",
                      gap: 2,
                    }}
                  >
                    <Text
                      class="text-foreground font-semibold"
                      style={{ flexShrink: 1, minWidth: 0, maxWidth: "100%" }}
                    >
                      {src().name}
                    </Text>
                    <Text
                      class="text-muted-foreground"
                      style={{
                        fontSize: 12,
                        flexShrink: 1,
                        minWidth: 0,
                        maxWidth: "100%",
                      }}
                    >
                      {src().id}
                    </Text>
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
                    <If when={isSelected() && isDirty()}>
                      <StatusBadge label="Unsaved" tone="warn" />
                    </If>
                    <StatusBadge
                      label={kindBadgeLabel(src().kind)}
                      tone={src().kind === "manual" ? "muted" : "accent"}
                    />
                    <StatusBadge
                      label={src().enabled ? "Enabled" : "Disabled"}
                      tone={src().enabled ? "ok" : "warn"}
                    />
                  </View>
                </View>

                <View
                  style={{
                    flexDirection: "row",
                    justifyContent: "space-between",
                    alignItems: "center",
                    flexWrap: "wrap",
                    gap: 6,
                    minWidth: 0,
                    maxWidth: "100%",
                  }}
                >
                  <Text
                    class="text-muted-foreground"
                    style={{
                      fontSize: 12,
                      flexShrink: 1,
                      minWidth: 0,
                      maxWidth: "100%",
                    }}
                  >
                    {summary()
                      ? `${summary()!.outboundsCount} outbounds, ${summary()!.endpointsCount} endpoints`
                      : "No cached snapshot"}
                  </Text>
                  <View
                    style={{
                      flexDirection: "row",
                      flexWrap: "wrap",
                      alignItems: "center",
                      gap: 6,
                      flexShrink: 1,
                      minWidth: 0,
                      maxWidth: "100%",
                    }}
                  >
                    <ActionButton
                      label={src().enabled ? "Disable" : "Enable"}
                      variant="ghost"
                      onPress={() => handleToggleEnabled(src(), !src().enabled)}
                    />
                    <ActionButton
                      label="Delete"
                      variant="danger"
                      onPress={() => handleDeleteSource(src().id)}
                      testId={`btn-delete-source-${src().id}`}
                    />
                  </View>
                </View>

                <If when={Boolean(summary()?.subscriptionInfo)}>
                  {() => {
                    const meta = formatSubscriptionMeta(summary()!.subscriptionInfo!);
                    return (
                      <View style={{ gap: 4, minWidth: 0 }}>
                        <View
                          style={{
                            flexDirection: "row",
                            flexWrap: "wrap",
                            alignItems: "center",
                            justifyContent: "space-between",
                            gap: 6,
                            minWidth: 0,
                          }}
                        >
                          <If when={meta.quotaText !== null}>
                            <Text
                              class="text-muted-foreground"
                              style={{
                                fontSize: 11,
                                fontFamily: "monospace",
                                flexShrink: 1,
                                minWidth: 0,
                              }}
                            >
                              {meta.quotaText ?? ""}
                            </Text>
                          </If>
                          <If when={meta.expireText !== null}>
                            <StatusBadge label={meta.expireText ?? ""} tone={meta.expireTone} />
                          </If>
                        </View>
                        <If when={meta.percentUsed !== null && !terminal}>
                          <View
                            class="h-1.5 w-full overflow-hidden rounded bg-muted"
                            style={{ minWidth: 0, overflow: "hidden" }}
                          >
                            <View
                              class="h-1.5 bg-primary"
                              style={{ width: `${meta.percentUsed ?? 0}%` }}
                            />
                          </View>
                        </If>
                      </View>
                    );
                  }}
                </If>
              </View>
            );
          }}
        </Each>

        <If when={store.sources().length === 0}>
          <Text
            class="text-muted-foreground"
            style={{ flexShrink: 1, minWidth: 0 }}
          >
            No Sources yet. Press "+ New Source" to create a manual or remote Source.
          </Text>
        </If>
      </View>
    </SectionCard>
  );

  const detailColumn = (
    <View
      style={
        terminal
          ? { width: "100%", minWidth: 0, gap: 8 }
          : {
              flexGrow: 999,
              flexShrink: 1,
              flexBasis: 380,
              minWidth: 0,
              maxWidth: "100%",
              gap: 12,
            }
      }
    >
      <If when={pendingSwitch()}>
        {(pending) => (
          <View
            testID="source-unsaved-confirm"
            class="bg-card border border-primary rounded"
            style={{
              padding: terminal ? 6 : 10,
              gap: 8,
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
                minWidth: 0,
              }}
            >
              <StatusBadge label="Unsaved Changes" tone="warn" />
              <Text
                class="text-foreground font-semibold"
                style={{ flexShrink: 1, minWidth: 0, maxWidth: "100%" }}
              >
                {creatingNew()
                  ? "New Source form has unsaved edits. Save before switching?"
                  : `Source "${selectedId()}" has unsaved edits. Save before switching?`}
              </Text>
            </View>
            <View
              style={{
                flexDirection: "row",
                flexWrap: "wrap",
                alignItems: "center",
                gap: 6,
                minWidth: 0,
              }}
            >
              <ActionButton
                label="Save & Switch"
                variant="primary"
                onPress={() => {
                  const target = pending();
                  if (handleSaveSource()) {
                    executePendingSwitch(target);
                  }
                }}
                testId="btn-source-save-and-switch"
              />
              <ActionButton
                label="Discard Changes"
                variant="danger"
                onPress={() => executePendingSwitch(pending())}
                testId="btn-source-discard-switch"
              />
              <ActionButton
                label="Cancel"
                variant="secondary"
                onPress={() => pendingSwitch.set(null)}
                testId="btn-source-cancel-switch"
              />
            </View>
          </View>
        )}
      </If>

      <If when={formError()}>
        {(err) => (
          <View
            class="bg-destructive/15 border border-destructive rounded"
            style={{
              padding: terminal ? 6 : 10,
              minWidth: 0,
              overflow: "hidden",
            }}
          >
            <Text
              class="text-destructive"
              style={{ flexShrink: 1, minWidth: 0, maxWidth: "100%" }}
            >
              {err()}
            </Text>
          </View>
        )}
      </If>

      <SectionCard
        title={creatingNew() ? "Create New Source" : `Source Settings: ${draftId() || "None"}`}
        subtitle="Sources refresh outbounds and endpoints independently without altering Routing, DNS, or Ingress"
        actions={
          <View
            style={{
              flexDirection: "row",
              flexWrap: "wrap",
              alignItems: "center",
              gap: 6,
              flexShrink: 1,
              minWidth: 0,
              maxWidth: "100%",
            }}
          >
            <If when={isDirty()}>
              <StatusBadge label="Unsaved Changes" tone="warn" testId="badge-source-dirty" />
            </If>
            <ActionButton
              label="Save Source"
              variant="primary"
              onPress={() => {
                handleSaveSource();
              }}
              testId="btn-save-source"
            />
            <If
              when={
                !creatingNew() &&
                Boolean(selectedId()) &&
                draftKind() !== "manual"
              }
            >
              <ActionButton
                label={refreshingRemote() ? "Refreshing..." : "Refresh Now"}
                variant="secondary"
                disabled={refreshingRemote() || store.busy()}
                onPress={() => {
                  void handleFetchRemote(selectedId());
                }}
                testId="btn-refresh-remote-source"
              />
            </If>
          </View>
        }
      >
        <View style={{ gap: 10, minWidth: 0 }}>
          <View
            style={
              terminal
                ? { flexDirection: "column", gap: 10, minWidth: 0 }
                : {
                    flexDirection: "row",
                    flexWrap: "wrap",
                    gap: 10,
                    minWidth: 0,
                  }
            }
          >
            <View
              style={
                terminal
                  ? { width: "100%", minWidth: 0 }
                  : {
                      flexGrow: 1,
                      flexShrink: 1,
                      flexBasis: 180,
                      minWidth: 0,
                      maxWidth: "100%",
                    }
              }
            >
              <If
                when={creatingNew() || !selectedEntry()}
                else={<KeyValueRow label="Source ID" value={draftId()} mono />}
              >
                <FieldInput
                  label="Source ID"
                  value={draftId()}
                  placeholder="e.g. airport-us"
                  onChange={(v) => draftId.set(v)}
                  testId="input-source-id"
                />
              </If>
            </View>
            <View
              style={
                terminal
                  ? { width: "100%", minWidth: 0 }
                  : {
                      flexGrow: 1,
                      flexShrink: 1,
                      flexBasis: 180,
                      minWidth: 0,
                      maxWidth: "100%",
                    }
              }
            >
              <FieldInput
                label="Display Name"
                value={draftName()}
                placeholder="e.g. Primary Nodes"
                onChange={(v) => draftName.set(v)}
                testId="input-source-name"
              />
            </View>
          </View>

          <View style={{ gap: 6, minWidth: 0 }}>
            <Text
              class="text-muted-foreground"
              style={{ fontSize: 12, flexShrink: 1, minWidth: 0 }}
            >
              Source Kind
            </Text>
            <View
              style={{
                flexDirection: "row",
                flexWrap: "wrap",
                gap: 6,
                minWidth: 0,
              }}
            >
              <Each of={SOURCE_KINDS} key={(k) => k.kind}>
                {(item) => (
                  <ChipButton
                    label={item().label}
                    active={draftKind() === item().kind}
                    onPress={() => draftKind.set(item().kind)}
                    testId={`chip-source-kind-${item().kind}`}
                  />
                )}
              </Each>
            </View>
          </View>

          <If when={draftKind() !== "manual"}>
            <View style={{ gap: 10, minWidth: 0 }}>
              <View style={{ minWidth: 0, width: "100%" }}>
                <FieldInput
                  label="Remote URL"
                  value={draftUrl()}
                  placeholder="https://example.com/nodes"
                  onChange={(v) => draftUrl.set(v)}
                  testId="input-source-url"
                />
              </View>
              <View
                style={
                  terminal
                    ? { flexDirection: "column", gap: 10, minWidth: 0 }
                    : {
                        flexDirection: "row",
                        flexWrap: "wrap",
                        gap: 10,
                        minWidth: 0,
                      }
                }
              >
                <View
                  style={
                    terminal
                      ? { width: "100%", minWidth: 0 }
                      : {
                          flexGrow: 1,
                          flexShrink: 1,
                          flexBasis: 180,
                          minWidth: 0,
                          maxWidth: "100%",
                        }
                  }
                >
                  <FieldInput
                    label="Update Interval (seconds)"
                    value={draftUpdateInterval()}
                    placeholder="3600 (optional)"
                    onChange={(v) => draftUpdateInterval.set(v)}
                    testId="input-source-interval"
                  />
                </View>
                <View
                  style={
                    terminal
                      ? { width: "100%", minWidth: 0 }
                      : {
                          flexGrow: 1,
                          flexShrink: 1,
                          flexBasis: 180,
                          minWidth: 0,
                          maxWidth: "100%",
                        }
                  }
                >
                  <FieldInput
                    label="Custom User-Agent (optional)"
                    value={draftUserAgent()}
                    placeholder={
                      draftKind() === "remote_clash_yaml"
                        ? "default sbx/... (e.g. clash-verge/v2.0)"
                        : "default sbx/..."
                    }
                    onChange={(v) => draftUserAgent.set(v)}
                    testId="input-source-user-agent"
                  />
                </View>
                <If when={draftKind() === "remote_json"}>
                  <View
                    style={
                      terminal
                        ? { width: "100%", minWidth: 0 }
                        : {
                            flexGrow: 1,
                            flexShrink: 1,
                            flexBasis: 180,
                            minWidth: 0,
                            maxWidth: "100%",
                          }
                    }
                  >
                    <FieldInput
                      label="HTTP Client Tag (optional)"
                      value={draftHttpClient()}
                      placeholder="e.g. default-http"
                      onChange={(v) => draftHttpClient.set(v)}
                    />
                  </View>
                </If>
              </View>
              <FieldSwitch
                label="Fetch via Active Local Proxy"
                checked={draftUseProxy()}
                onChange={(checked) => draftUseProxy.set(checked)}
                description="Route subscription refresh through the running local sing-box proxy inbound"
                testId="switch-source-use-proxy"
              />
            </View>
          </If>

          <FieldInput
            label="Notes"
            value={draftNotes()}
            placeholder="Optional notes"
            onChange={(v) => draftNotes.set(v)}
          />

          <FieldSwitch
            label="Enabled"
            checked={draftEnabled()}
            onChange={(checked) => draftEnabled.set(checked)}
            description="Include this Source's snapshot when compiling attached Profiles"
          />
        </View>
      </SectionCard>

      <If when={lastImportResult()}>
        {(res) => (
          <SectionCard
            title={`Last Import Result (${res().sourceId})`}
            subtitle={`Detected format: ${res().format}`}
            actions={
              <ActionButton
                label="Dismiss"
                variant="ghost"
                onPress={() => lastImportResult.set(null)}
              />
            }
          >
            <View style={{ gap: 6, minWidth: 0 }}>
              <View
                style={{
                  flexDirection: "row",
                  flexWrap: "wrap",
                  gap: 6,
                  minWidth: 0,
                }}
              >
                <StatusBadge label={`${res().outboundsCount} Outbounds`} tone="ok" />
                <StatusBadge label={`${res().endpointsCount} Endpoints`} tone="accent" />
                <StatusBadge
                  label={`${res().warnings.length} Warnings`}
                  tone={res().warnings.length > 0 ? "warn" : "muted"}
                />
              </View>
              <View style={{ gap: 4, minWidth: 0, overflow: "hidden" }}>
                <KeyValueRow label="Content Hash" value={res().contentHash} mono />
                <KeyValueRow label="Fetched At" value={formatTimestamp(res().fetchedAtUnixMs)} mono />
              </View>
              <If when={res().warnings.length > 0}>
                <View
                  class="bg-muted/30 border border-border rounded"
                  style={{
                    padding: terminal ? 6 : 8,
                    gap: 4,
                    minWidth: 0,
                    overflow: "hidden",
                  }}
                >
                  <Text
                    class="text-foreground font-semibold"
                    style={{ fontSize: 12, flexShrink: 1, minWidth: 0 }}
                  >
                    Importer Warnings
                  </Text>
                  <Each of={res().warnings} key="index">
                    {(w) => (
                      <Text
                        class="text-muted-foreground"
                        style={{
                          fontSize: 12,
                          flexShrink: 1,
                          minWidth: 0,
                          maxWidth: "100%",
                        }}
                      >
                        {`• ${w()}`}
                      </Text>
                    )}
                  </Each>
                </View>
              </If>
            </View>
          </SectionCard>
        )}
      </If>

      <If when={!creatingNew() && Boolean(selectedId())}>
        <SectionCard
          title={`Import Nodes into "${selectedId()}"`}
          subtitle="Supports Clash/Mihomo YAML (proxies:), vless://, vmess://, ss://, trojan://, hy2://, tuic://, anytls://, wg://, base64 URI lists, or native sing-box JSON"
          actions={
            <View
              style={{
                flexDirection: "row",
                flexWrap: "wrap",
                alignItems: "center",
                gap: 6,
                flexShrink: 1,
                minWidth: 0,
                maxWidth: "100%",
              }}
            >
              <ActionButton
                label="Paste Clipboard"
                variant="secondary"
                onPress={() => {
                  void handlePasteClipboard();
                }}
                testId="btn-paste-clipboard"
              />
              <ActionButton
                label="Import into Source"
                variant="primary"
                onPress={handleImportNodes}
                testId="btn-import-nodes"
              />
              <If when={importText().length > 0}>
                <ActionButton
                  label="Clear"
                  variant="ghost"
                  onPress={() => importText.set("")}
                />
              </If>
            </View>
          }
        >
          <View style={{ minWidth: 0, width: "100%", overflow: "hidden" }}>
            <FieldInput
              label="Raw URIs / Base64 / Native sing-box JSON"
              value={importText()}
              placeholder="Paste one or more share URIs (vless://..., hy2://..., wg://...), base64 text, or sing-box JSON"
              onChange={(v) => importText.set(v)}
              multiline
              testId="input-import-nodes"
            />
          </View>
        </SectionCard>
      </If>

      <If when={!creatingNew() && Boolean(selectedId())}>
        <SectionCard
          title="Snapshot Inspector"
          subtitle={
            snapshot()
              ? `${snapshot()!.outbounds.length} outbounds, ${snapshot()!.endpoints.length} endpoints`
              : currentSnapshotSummary()
                ? `${currentSnapshotSummary()!.outboundsCount} outbounds, ${currentSnapshotSummary()!.endpointsCount} endpoints (lazy-loaded)`
                : "No cached snapshot on disk yet"
          }
          actions={
            <View
              style={{
                flexDirection: "row",
                flexWrap: "wrap",
                alignItems: "center",
                gap: 6,
                flexShrink: 1,
                minWidth: 0,
                maxWidth: "100%",
              }}
            >
              <If when={Boolean(snapshot())}>
                <ActionButton
                  label={inspectorExpanded() ? "Collapse Nodes" : "Expand Nodes"}
                  variant="secondary"
                  onPress={() => inspectorExpanded.set(!inspectorExpanded())}
                />
              </If>
              <ActionButton
                label="Reload Snapshot"
                variant="ghost"
                onPress={() => loadSnapshotFor(selectedId(), true)}
              />
            </View>
          }
        >
          <If
            when={Boolean(snapshot() || currentSnapshotSummary())}
            else={
              <Text
                class="text-muted-foreground"
                style={{ flexShrink: 1, minWidth: 0 }}
              >
                Import nodes above or press "Refresh Now" on a remote Source to populate the cached
                snapshot.
              </Text>
            }
          >
            <View style={{ gap: 10, minWidth: 0 }}>
              <View style={{ gap: 4, minWidth: 0, overflow: "hidden" }}>
                <KeyValueRow
                  label="Fetched At"
                  value={formatTimestamp(
                    snapshot()?.fetched_at_unix_ms ??
                      currentSnapshotSummary()?.fetchedAtUnixMs ??
                      0,
                  )}
                  mono
                />
                <KeyValueRow
                  label="Content Hash"
                  value={
                    snapshot()?.content_hash ?? currentSnapshotSummary()?.contentHash ?? "—"
                  }
                  mono
                />
              </View>

              <FieldInput
                label="Filter Nodes"
                value={snapshotFilter()}
                placeholder="Filter by tag, type, or server..."
                onChange={updateSnapshotFilter}
              />

              <If
                when={Boolean(snapshot()) && inspectorExpanded()}
                else={
                  <View
                    class="bg-muted/30 border border-border rounded"
                    style={{
                      padding: terminal ? 6 : 10,
                      flexDirection: "row",
                      flexWrap: "wrap",
                      justifyContent: "space-between",
                      alignItems: "center",
                      gap: 8,
                      minWidth: 0,
                      overflow: "hidden",
                    }}
                  >
                    <Text
                      class="text-muted-foreground"
                      style={{
                        fontSize: 12,
                        flexGrow: 1,
                        flexShrink: 1,
                        flexBasis: 160,
                        minWidth: 0,
                        maxWidth: "100%",
                      }}
                    >
                      {snapshot()
                        ? `Node list collapsed (${snapshot()!.outbounds.length + snapshot()!.endpoints.length} total nodes).`
                        : `Large snapshot (${(currentSnapshotSummary()?.outboundsCount ?? 0) + (currentSnapshotSummary()?.endpointsCount ?? 0)} nodes) deferred to keep navigation instant.`}
                    </Text>
                    <ActionButton
                      label={
                        snapshot()
                          ? "Show Nodes"
                          : `Inspect Nodes (${(currentSnapshotSummary()?.outboundsCount ?? 0) + (currentSnapshotSummary()?.endpointsCount ?? 0)})`
                      }
                      variant="primary"
                      onPress={() => {
                        if (snapshot()) {
                          inspectorExpanded.set(true);
                        } else {
                          loadSnapshotFor(selectedId(), true);
                        }
                      }}
                      testId="btn-inspect-snapshot-nodes"
                    />
                  </View>
                }
              >
                <View style={{ gap: 10, minWidth: 0 }}>
                  <View style={{ gap: 6, minWidth: 0 }}>
                    <View
                      style={{
                        flexDirection: "row",
                        flexWrap: "wrap",
                        justifyContent: "space-between",
                        alignItems: "center",
                        gap: 6,
                        minWidth: 0,
                        maxWidth: "100%",
                      }}
                    >
                      <Text
                        class="text-foreground font-semibold"
                        style={{ flexShrink: 1, minWidth: 0, maxWidth: "100%" }}
                      >
                        {`Outbounds (${filteredOutbounds().length})`}
                      </Text>
                      <If when={filteredOutbounds().length > SNAPSHOT_PAGE_SIZE}>
                        <View
                          style={{
                            flexDirection: "row",
                            flexWrap: "wrap",
                            alignItems: "center",
                            gap: 4,
                            flexShrink: 1,
                            minWidth: 0,
                            maxWidth: "100%",
                          }}
                        >
                          <Text
                            class="text-muted-foreground"
                            style={{
                              fontSize: 12,
                              flexShrink: 1,
                              minWidth: 0,
                              maxWidth: "100%",
                            }}
                          >
                            {`${clampedOutboundPage() * SNAPSHOT_PAGE_SIZE + 1}–${Math.min(
                              (clampedOutboundPage() + 1) * SNAPSHOT_PAGE_SIZE,
                              filteredOutbounds().length,
                            )} of ${filteredOutbounds().length} (Page ${clampedOutboundPage() + 1}/${outboundTotalPages()})`}
                          </Text>
                          <ActionButton
                            label="Prev"
                            variant="secondary"
                            disabled={clampedOutboundPage() === 0}
                            onPress={() =>
                              outboundPage.set(Math.max(0, clampedOutboundPage() - 1))
                            }
                          />
                          <ActionButton
                            label="Next"
                            variant="secondary"
                            disabled={clampedOutboundPage() + 1 >= outboundTotalPages()}
                            onPress={() =>
                              outboundPage.set(
                                Math.min(outboundTotalPages() - 1, clampedOutboundPage() + 1),
                              )
                            }
                          />
                        </View>
                      </If>
                    </View>

                    <If
                      when={filteredOutbounds().length > 0}
                      else={
                        <Text
                          class="text-muted-foreground"
                          style={{ flexShrink: 1, minWidth: 0 }}
                        >
                          No outbounds match.
                        </Text>
                      }
                    >
                      <View style={{ gap: 4, minWidth: 0 }}>
                        <Each of={pagedOutbounds()} key="index">
                          {(ob) => (
                            <View
                              class="border border-border rounded bg-card"
                              style={{
                                padding: terminal ? 4 : 8,
                                flexDirection: "row",
                                justifyContent: "space-between",
                                alignItems: "center",
                                flexWrap: "wrap",
                                gap: 6,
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
                                  flexGrow: 1,
                                  flexShrink: 1,
                                  flexBasis: 140,
                                  minWidth: 0,
                                  maxWidth: "100%",
                                }}
                              >
                                <StatusBadge
                                  label={String(ob().type ?? "unknown")}
                                  tone="accent"
                                />
                                <Text
                                  class="text-foreground font-semibold"
                                  style={{
                                    flexShrink: 1,
                                    minWidth: 0,
                                    maxWidth: "100%",
                                  }}
                                >
                                  {String(ob().tag ?? "(untagged)")}
                                </Text>
                              </View>
                              <Text
                                class="text-muted-foreground"
                                style={{
                                  fontFamily: "monospace",
                                  fontSize: 12,
                                  flexShrink: 1,
                                  minWidth: 0,
                                  maxWidth: "100%",
                                }}
                              >
                                {summarizeNodeEndpoint(ob())}
                              </Text>
                            </View>
                          )}
                        </Each>
                      </View>
                    </If>
                  </View>

                  <View style={{ gap: 6, minWidth: 0 }}>
                    <View
                      style={{
                        flexDirection: "row",
                        flexWrap: "wrap",
                        justifyContent: "space-between",
                        alignItems: "center",
                        gap: 6,
                        minWidth: 0,
                        maxWidth: "100%",
                      }}
                    >
                      <Text
                        class="text-foreground font-semibold"
                        style={{ flexShrink: 1, minWidth: 0, maxWidth: "100%" }}
                      >
                        {`Endpoints (${filteredEndpoints().length})`}
                      </Text>
                      <If when={filteredEndpoints().length > SNAPSHOT_PAGE_SIZE}>
                        <View
                          style={{
                            flexDirection: "row",
                            flexWrap: "wrap",
                            alignItems: "center",
                            gap: 4,
                            flexShrink: 1,
                            minWidth: 0,
                            maxWidth: "100%",
                          }}
                        >
                          <Text
                            class="text-muted-foreground"
                            style={{
                              fontSize: 12,
                              flexShrink: 1,
                              minWidth: 0,
                              maxWidth: "100%",
                            }}
                          >
                            {`${clampedEndpointPage() * SNAPSHOT_PAGE_SIZE + 1}–${Math.min(
                              (clampedEndpointPage() + 1) * SNAPSHOT_PAGE_SIZE,
                              filteredEndpoints().length,
                            )} of ${filteredEndpoints().length} (Page ${clampedEndpointPage() + 1}/${endpointTotalPages()})`}
                          </Text>
                          <ActionButton
                            label="Prev"
                            variant="secondary"
                            disabled={clampedEndpointPage() === 0}
                            onPress={() =>
                              endpointPage.set(Math.max(0, clampedEndpointPage() - 1))
                            }
                          />
                          <ActionButton
                            label="Next"
                            variant="secondary"
                            disabled={clampedEndpointPage() + 1 >= endpointTotalPages()}
                            onPress={() =>
                              endpointPage.set(
                                Math.min(endpointTotalPages() - 1, clampedEndpointPage() + 1),
                              )
                            }
                          />
                        </View>
                      </If>
                    </View>

                    <If
                      when={filteredEndpoints().length > 0}
                      else={
                        <Text
                          class="text-muted-foreground"
                          style={{ flexShrink: 1, minWidth: 0 }}
                        >
                          No endpoints match.
                        </Text>
                      }
                    >
                      <View style={{ gap: 4, minWidth: 0 }}>
                        <Each of={pagedEndpoints()} key="index">
                          {(ep) => (
                            <View
                              class="border border-border rounded bg-card"
                              style={{
                                padding: terminal ? 4 : 8,
                                flexDirection: "row",
                                justifyContent: "space-between",
                                alignItems: "center",
                                flexWrap: "wrap",
                                gap: 6,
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
                                  flexGrow: 1,
                                  flexShrink: 1,
                                  flexBasis: 140,
                                  minWidth: 0,
                                  maxWidth: "100%",
                                }}
                              >
                                <StatusBadge
                                  label={String(ep().type ?? "endpoint")}
                                  tone="ok"
                                />
                                <Text
                                  class="text-foreground font-semibold"
                                  style={{
                                    flexShrink: 1,
                                    minWidth: 0,
                                    maxWidth: "100%",
                                  }}
                                >
                                  {String(ep().tag ?? "(untagged)")}
                                </Text>
                              </View>
                              <Text
                                class="text-muted-foreground"
                                style={{
                                  fontFamily: "monospace",
                                  fontSize: 12,
                                  flexShrink: 1,
                                  minWidth: 0,
                                  maxWidth: "100%",
                                }}
                              >
                                {summarizeNodeEndpoint(ep())}
                              </Text>
                            </View>
                          )}
                        </Each>
                      </View>
                    </If>
                  </View>
                </View>
              </If>
            </View>
          </If>
        </SectionCard>
      </If>
    </View>
  );

  return (
    <View style={{ gap: terminal ? 8 : 14, minWidth: 0 }}>
      <View
        style={
          terminal
            ? { flexDirection: "column", gap: 8, minWidth: 0 }
            : {
                flexDirection: "row",
                flexWrap: "wrap",
                alignItems: "flex-start",
                gap: 14,
                minWidth: 0,
              }
        }
      >
        <View
          style={
            terminal
              ? { width: "100%", minWidth: 0 }
              : {
                  flexGrow: 1,
                  flexShrink: 1,
                  flexBasis: 280,
                  minWidth: 0,
                  maxWidth: "100%",
                }
          }
        >
          {sourceListSection}
        </View>
        {detailColumn}
      </View>
    </View>
  );
}
