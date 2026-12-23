import { Clipboard, computed, signal, Text, View } from "nsh";
import type { ImportResultJs } from "sbx-native";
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
import type { SourceRecord, SourceSnapshot, SourceWithSummary } from "../types";

type SourceKindTag = SourceRecord["kind"];

const SOURCE_KINDS: ReadonlyArray<{ kind: SourceKindTag; label: string }> = [
  { kind: "manual", label: "Manual" },
  { kind: "remote_json", label: "Remote JSON" },
  { kind: "remote_uri_list", label: "Remote URI List" },
];

function kindBadgeLabel(kind: SourceKindTag): string {
  if (kind === "remote_json") return "remote_json";
  if (kind === "remote_uri_list") return "remote_uri_list";
  return "manual";
}

function formatTimestamp(unixMs: number): string {
  if (!Number.isFinite(unixMs) || unixMs <= 0) return "never";
  try {
    return new Date(unixMs).toISOString().replace("T", " ").slice(0, 19) + " UTC";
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

  const selectedId = signal<string>("");
  const creatingNew = signal<boolean>(false);

  // Source create / edit draft signals
  const draftId = signal("");
  const draftName = signal("");
  const draftKind = signal<SourceKindTag>("manual");
  const draftUrl = signal("");
  const draftHttpClient = signal("");
  const draftUpdateInterval = signal("");
  const draftEnabled = signal(true);
  const draftNotes = signal("");
  const formError = signal<string | null>(null);

  // Import & refresh feedback
  const importText = signal("");
  const lastImportResult = signal<ImportResultJs | null>(null);
  const refreshingRemote = signal(false);

  // Cached snapshot inspector state
  const snapshot = signal<SourceSnapshot | null>(null);
  const snapshotFilter = signal("");

  const selectedEntry = computed<SourceWithSummary | null>(() => {
    if (creatingNew()) return null;
    const id = selectedId();
    return store.sources().find((item) => item.source.id === id) ?? null;
  });

  function loadSnapshotFor(sourceId: string) {
    if (!sourceId) {
      snapshot.set(null);
      return;
    }
    snapshot.set(store.getSnapshot(sourceId));
  }

  function loadSourceIntoDraft(src: SourceRecord) {
    formError.set(null);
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
    } else if (src.kind === "remote_uri_list") {
      draftUrl.set(src.url);
      draftHttpClient.set("");
      draftUpdateInterval.set(
        src.update_interval_secs != null ? String(src.update_interval_secs) : "",
      );
    } else {
      draftUrl.set("");
      draftHttpClient.set("");
      draftUpdateInterval.set("");
    }
  }

  function selectSource(entry: SourceWithSummary) {
    selectedId.set(entry.source.id);
    loadSourceIntoDraft(entry.source);
    lastImportResult.set(null);
    loadSnapshotFor(entry.source.id);
  }

  function startNewSource() {
    creatingNew.set(true);
    selectedId.set("");
    formError.set(null);
    draftId.set("");
    draftName.set("");
    draftKind.set("manual");
    draftUrl.set("");
    draftHttpClient.set("");
    draftUpdateInterval.set("");
    draftEnabled.set(true);
    draftNotes.set("");
    lastImportResult.set(null);
    snapshot.set(null);
  }

  const initialSources = store.sources();
  if (initialSources.length > 0) {
    selectSource(initialSources[0]!);
  }

  function handleSaveSource() {
    formError.set(null);
    const id = draftId().trim();
    const name = draftName().trim() || id;
    const kind = draftKind();
    if (!id) {
      formError.set("Source ID is required (e.g. my-nodes).");
      return;
    }

    const intervalRaw = draftUpdateInterval().trim();
    let updateIntervalSecs: number | null = null;
    if (intervalRaw.length > 0) {
      const parsed = Number.parseInt(intervalRaw, 10);
      if (!Number.isFinite(parsed) || parsed < 0) {
        formError.set("Update interval must be a non-negative integer in seconds.");
        return;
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
        return;
      }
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
        };
      }
    }

    try {
      store.saveSource(record);
      creatingNew.set(false);
      selectedId.set(record.id);
      loadSourceIntoDraft(record);
      loadSnapshotFor(record.id);
    } catch (e) {
      formError.set(String(e));
      store.showError(String(e));
    }
  }

  function handleToggleEnabled(src: SourceRecord, nextEnabled: boolean) {
    try {
      const updated: SourceRecord = { ...src, enabled: nextEnabled };
      store.saveSource(updated);
      if (selectedId() === src.id && !creatingNew()) {
        draftEnabled.set(nextEnabled);
      }
    } catch (e) {
      store.showError(String(e));
    }
  }

  function resetSourceDrafts() {
    creatingNew.set(false);
    selectedId.set("");
    formError.set(null);
    draftId.set("");
    draftName.set("");
    draftKind.set("manual");
    draftUrl.set("");
    draftHttpClient.set("");
    draftUpdateInterval.set("");
    draftEnabled.set(true);
    draftNotes.set("");
    importText.set("");
    lastImportResult.set(null);
    snapshot.set(null);
    snapshotFilter.set("");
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
      loadSnapshotFor(sourceId);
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
      loadSnapshotFor(id);
      importText.set("");
    } catch (e) {
      formError.set(String(e));
      store.showError(String(e));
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

  const sourceListSection = (
    <SectionCard
      title="Sources"
      subtitle={`${store.sources().length} configured`}
      actions={
        <ActionButton
          label="+ New Source"
          variant="primary"
          onPress={startNewSource}
          testId="btn-new-source"
        />
      }
    >
      <View style={{ gap: 8 }}>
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
                style={{ padding: terminal ? 6 : 10, gap: 6, cursor: "pointer" }}
                onPress={() => selectSource(entry())}
                testID={`source-item-${src().id}`}
              >
                <View
                  style={{
                    flexDirection: "row",
                    justifyContent: "space-between",
                    alignItems: "center",
                    flexWrap: "wrap",
                    gap: 6,
                  }}
                >
                  <View style={{ gap: 2 }}>
                    <Text class="text-foreground font-semibold">{src().name}</Text>
                    <Text class="text-muted-foreground" style={{ fontSize: 12 }}>
                      {src().id}
                    </Text>
                  </View>
                  <View style={{ flexDirection: "row", alignItems: "center", gap: 6 }}>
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
                  }}
                >
                  <Text class="text-muted-foreground" style={{ fontSize: 12 }}>
                    {summary()
                      ? `${summary()!.outboundsCount} outbounds, ${summary()!.endpointsCount} endpoints`
                      : "No cached snapshot"}
                  </Text>
                  <View style={{ flexDirection: "row", gap: 6 }}>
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
              </View>
            );
          }}
        </Each>

        <If when={store.sources().length === 0}>
          <Text class="text-muted-foreground">
            No Sources yet. Press "+ New Source" to create a manual or remote Source.
          </Text>
        </If>
      </View>
    </SectionCard>
  );

  const detailColumn = (
    <View style={{ flex: 1, gap: terminal ? 8 : 12 }}>
      <If when={formError()}>
        {(err) => (
          <View
            class="bg-destructive/15 border border-destructive rounded"
            style={{ padding: 10 }}
          >
            <Text class="text-destructive">{err()}</Text>
          </View>
        )}
      </If>

      <SectionCard
        title={creatingNew() ? "Create New Source" : `Source Settings: ${draftId() || "None"}`}
        subtitle="Sources refresh outbounds and endpoints independently without altering Routing, DNS, or Ingress"
        actions={
          <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 6 }}>
            <ActionButton
              label="Save Source"
              variant="primary"
              onPress={handleSaveSource}
              testId="btn-save-source"
            />
            <If
              when={
                !creatingNew() &&
                Boolean(selectedId()) &&
                (draftKind() === "remote_json" || draftKind() === "remote_uri_list")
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
        <View style={{ gap: 10 }}>
          <View style={{ flexDirection: terminal ? "column" : "row", gap: 10 }}>
            <View style={{ flex: 1 }}>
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
            <View style={{ flex: 1 }}>
              <FieldInput
                label="Display Name"
                value={draftName()}
                placeholder="e.g. Primary Nodes"
                onChange={(v) => draftName.set(v)}
                testId="input-source-name"
              />
            </View>
          </View>

          <View style={{ gap: 6 }}>
            <Text class="text-muted-foreground" style={{ fontSize: 12 }}>
              Source Kind
            </Text>
            <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 6 }}>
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
            <View style={{ gap: 10 }}>
              <FieldInput
                label="Remote URL"
                value={draftUrl()}
                placeholder="https://example.com/nodes"
                onChange={(v) => draftUrl.set(v)}
                testId="input-source-url"
              />
              <View style={{ flexDirection: terminal ? "column" : "row", gap: 10 }}>
                <View style={{ flex: 1 }}>
                  <FieldInput
                    label="Update Interval (seconds)"
                    value={draftUpdateInterval()}
                    placeholder="3600 (optional)"
                    onChange={(v) => draftUpdateInterval.set(v)}
                    testId="input-source-interval"
                  />
                </View>
                <If when={draftKind() === "remote_json"}>
                  <View style={{ flex: 1 }}>
                    <FieldInput
                      label="HTTP Client Tag (optional)"
                      value={draftHttpClient()}
                      placeholder="e.g. default-http"
                      onChange={(v) => draftHttpClient.set(v)}
                    />
                  </View>
                </If>
              </View>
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
            <View style={{ gap: 6 }}>
              <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 6 }}>
                <StatusBadge label={`${res().outboundsCount} Outbounds`} tone="ok" />
                <StatusBadge label={`${res().endpointsCount} Endpoints`} tone="accent" />
                <StatusBadge
                  label={`${res().warnings.length} Warnings`}
                  tone={res().warnings.length > 0 ? "warn" : "muted"}
                />
              </View>
              <KeyValueRow label="Content Hash" value={res().contentHash} mono />
              <KeyValueRow label="Fetched At" value={formatTimestamp(res().fetchedAtUnixMs)} mono />
              <If when={res().warnings.length > 0}>
                <View
                  class="bg-muted/30 border border-border rounded"
                  style={{ padding: 8, gap: 4 }}
                >
                  <Text class="text-foreground font-semibold" style={{ fontSize: 12 }}>
                    Importer Warnings
                  </Text>
                  <Each of={res().warnings} key="index">
                    {(w) => (
                      <Text class="text-muted-foreground" style={{ fontSize: 12 }}>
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
          subtitle="Supports vless://, vmess://, ss://, trojan://, hy2://, tuic://, anytls://, wg://, base64 URI lists, or native sing-box JSON"
          actions={
            <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 6 }}>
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
          <FieldInput
            label="Raw URIs / Base64 / Native sing-box JSON"
            value={importText()}
            placeholder="Paste one or more share URIs (vless://..., hy2://..., wg://...), base64 text, or sing-box JSON"
            onChange={(v) => importText.set(v)}
            multiline
            testId="input-import-nodes"
          />
        </SectionCard>
      </If>

      <If when={!creatingNew() && Boolean(selectedId())}>
        <SectionCard
          title="Snapshot Inspector"
          subtitle={
            snapshot()
              ? `${snapshot()!.outbounds.length} outbounds, ${snapshot()!.endpoints.length} endpoints`
              : "No cached snapshot on disk yet"
          }
          actions={
            <ActionButton
              label="Reload Snapshot"
              variant="ghost"
              onPress={() => loadSnapshotFor(selectedId())}
            />
          }
        >
          <If
            when={snapshot()}
            else={
              <Text class="text-muted-foreground">
                Import nodes above or press "Refresh Now" on a remote Source to populate the cached
                snapshot.
              </Text>
            }
          >
            {(snap) => (
              <View style={{ gap: 10 }}>
                <View style={{ gap: 4 }}>
                  <KeyValueRow
                    label="Fetched At"
                    value={formatTimestamp(snap().fetched_at_unix_ms)}
                    mono
                  />
                  <KeyValueRow label="Content Hash" value={snap().content_hash} mono />
                </View>

                <FieldInput
                  label="Filter Nodes"
                  value={snapshotFilter()}
                  placeholder="Filter by tag, type, or server..."
                  onChange={(v) => snapshotFilter.set(v)}
                />

                <View style={{ gap: 6 }}>
                  <Text class="text-foreground font-semibold">
                    Outbounds ({filteredOutbounds().length})
                  </Text>
                  <If
                    when={filteredOutbounds().length > 0}
                    else={<Text class="text-muted-foreground">No outbounds match.</Text>}
                  >
                    <View style={{ gap: 4 }}>
                      <Each of={filteredOutbounds()} key="index">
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
                            }}
                          >
                            <View style={{ flexDirection: "row", alignItems: "center", gap: 6 }}>
                              <StatusBadge
                                label={String(ob().type ?? "unknown")}
                                tone="accent"
                              />
                              <Text class="text-foreground font-semibold">
                                {String(ob().tag ?? "(untagged)")}
                              </Text>
                            </View>
                            <Text
                              class="text-muted-foreground"
                              style={{ fontFamily: "monospace", fontSize: 12 }}
                            >
                              {summarizeNodeEndpoint(ob())}
                            </Text>
                          </View>
                        )}
                      </Each>
                    </View>
                  </If>
                </View>

                <View style={{ gap: 6 }}>
                  <Text class="text-foreground font-semibold">
                    Endpoints ({filteredEndpoints().length})
                  </Text>
                  <If
                    when={filteredEndpoints().length > 0}
                    else={<Text class="text-muted-foreground">No endpoints match.</Text>}
                  >
                    <View style={{ gap: 4 }}>
                      <Each of={filteredEndpoints()} key="index">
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
                            }}
                          >
                            <View style={{ flexDirection: "row", alignItems: "center", gap: 6 }}>
                              <StatusBadge
                                label={String(ep().type ?? "endpoint")}
                                tone="ok"
                              />
                              <Text class="text-foreground font-semibold">
                                {String(ep().tag ?? "(untagged)")}
                              </Text>
                            </View>
                            <Text
                              class="text-muted-foreground"
                              style={{ fontFamily: "monospace", fontSize: 12 }}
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
            )}
          </If>
        </SectionCard>
      </If>
    </View>
  );

  return (
    <View style={{ gap: terminal ? 8 : 14 }}>
      <View
        style={{
          flexDirection: terminal ? "column" : "row",
          alignItems: "stretch",
          gap: terminal ? 8 : 14,
        }}
      >
        <View style={{ width: terminal ? "100%" : 300 }}>{sourceListSection}</View>
        {detailColumn}
      </View>
    </View>
  );
}
