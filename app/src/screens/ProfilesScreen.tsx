import { Clipboard, computed, Scroll, signal, Text, View } from "nsh";
import type { CheckResultJs, CompileResultJs } from "sbx-native";
import {
  ActionButton,
  ChipButton,
  FieldInput,
  isTerminal,
  KeyValueRow,
  SectionCard,
  StatusBadge,
} from "../components/Primitives";
import type { AppStore } from "../state";
import {
  MODULE_KINDS,
  type CompileDiagnostic,
  type ModuleKind,
  type ModuleRef,
  type ProfileRecord,
  type SourceOrigin,
  type SystemProxyIntent,
} from "../types";

interface DeprecatedSchemaIssue {
  pointer: string;
  message: string;
  deprecated?: boolean;
}

interface DiffLine {
  kind: "context" | "add" | "del" | "skip";
  text: string;
}

const KIND_LABELS: Record<ModuleKind, string> = {
  ingress: "Ingress",
  groups: "Groups",
  routing: "Routing",
  dns: "DNS",
  infra: "Infra",
  patch: "Patch",
};

const SENSITIVE_JSON_KEYS: Record<string, true> = {
  password: true,
  uuid: true,
  private_key: true,
  secret: true,
  token: true,
  key: true,
  pre_shared_key: true,
};

function redactSensitiveValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => redactSensitiveValue(item));
  }
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_JSON_KEYS[k.toLowerCase()] && v !== null && v !== undefined && v !== "") {
        out[k] = "<redacted>";
      } else {
        out[k] = redactSensitiveValue(v);
      }
    }
    return out;
  }
  return value;
}

function redactCompiledJson(rawJson: string): string {
  try {
    const parsed: unknown = JSON.parse(rawJson);
    return JSON.stringify(redactSensitiveValue(parsed), null, 2);
  } catch {
    return rawJson;
  }
}

function safeParseJson<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function hasModuleRef(list: readonly ModuleRef[], kind: ModuleKind, id: string): boolean {
  return list.some((m) => m.kind === kind && m.id === id);
}

function toggleModuleRef(list: readonly ModuleRef[], kind: ModuleKind, id: string): ModuleRef[] {
  if (hasModuleRef(list, kind, id)) {
    return list.filter((m) => !(m.kind === kind && m.id === id));
  }
  return [...list, { kind, id }];
}

function toggleString(list: readonly string[], value: string): string[] {
  if (list.includes(value)) {
    return list.filter((item) => item !== value);
  }
  return [...list, value];
}


/**
 * Deterministic line diff with bounded DP table and unchanged-block collapsing
 * so both wide GUI and compact TUI render cleanly without lag.
 */
function computeLineDiff(previousText: string, currentText: string): DiffLine[] {
  if (previousText === currentText) {
    return [];
  }
  const a = previousText.split("\n");
  const b = currentText.split("\n");

  let start = 0;
  while (start < a.length && start < b.length && a[start] === b[start]) {
    start += 1;
  }
  let endA = a.length - 1;
  let endB = b.length - 1;
  while (endA >= start && endB >= start && a[endA] === b[endB]) {
    endA -= 1;
    endB -= 1;
  }

  const raw: DiffLine[] = [];
  for (let i = 0; i < start; i += 1) {
    raw.push({ kind: "context", text: a[i] ?? "" });
  }

  const midA = a.slice(start, endA + 1);
  const midB = b.slice(start, endB + 1);
  const m = midA.length;
  const n = midB.length;

  if (m * n <= 200_000) {
    const dp = new Int32Array((m + 1) * (n + 1));
    const stride = n + 1;
    for (let i = m - 1; i >= 0; i -= 1) {
      for (let j = n - 1; j >= 0; j -= 1) {
        if (midA[i] === midB[j]) {
          dp[i * stride + j] = dp[(i + 1) * stride + (j + 1)] + 1;
        } else {
          const down = dp[(i + 1) * stride + j];
          const right = dp[i * stride + (j + 1)];
          dp[i * stride + j] = down >= right ? down : right;
        }
      }
    }
    let i = 0;
    let j = 0;
    while (i < m && j < n) {
      if (midA[i] === midB[j]) {
        raw.push({ kind: "context", text: midA[i] ?? "" });
        i += 1;
        j += 1;
      } else if (dp[(i + 1) * stride + j] >= dp[i * stride + (j + 1)]) {
        raw.push({ kind: "del", text: midA[i] ?? "" });
        i += 1;
      } else {
        raw.push({ kind: "add", text: midB[j] ?? "" });
        j += 1;
      }
    }
    while (i < m) {
      raw.push({ kind: "del", text: midA[i] ?? "" });
      i += 1;
    }
    while (j < n) {
      raw.push({ kind: "add", text: midB[j] ?? "" });
      j += 1;
    }
  } else {
    for (const line of midA) {
      raw.push({ kind: "del", text: line });
    }
    for (const line of midB) {
      raw.push({ kind: "add", text: line });
    }
  }

  for (let i = endA + 1; i < a.length; i += 1) {
    raw.push({ kind: "context", text: a[i] ?? "" });
  }

  // Collapse long unchanged context runs (> 6 lines) while keeping 2 lines of surrounding context.
  const collapsed: DiffLine[] = [];
  let idx = 0;
  while (idx < raw.length) {
    if (raw[idx]?.kind !== "context") {
      collapsed.push(raw[idx]!);
      idx += 1;
      continue;
    }
    let runEnd = idx;
    while (runEnd < raw.length && raw[runEnd]?.kind === "context") {
      runEnd += 1;
    }
    const runLen = runEnd - idx;
    if (runLen <= 6) {
      for (let k = idx; k < runEnd; k += 1) {
        collapsed.push(raw[k]!);
      }
    } else {
      const keepStart = idx === 0 ? 0 : 2;
      const keepEnd = runEnd === raw.length ? 0 : 2;
      for (let k = 0; k < keepStart; k += 1) {
        collapsed.push(raw[idx + k]!);
      }
      const hidden = runLen - keepStart - keepEnd;
      if (hidden > 0) {
        collapsed.push({ kind: "skip", text: `... ${hidden} unchanged lines ...` });
      }
      for (let k = runEnd - keepEnd; k < runEnd; k += 1) {
        collapsed.push(raw[k]!);
      }
    }
    idx = runEnd;
  }
  return collapsed;
}

export function ProfilesScreen(props: { store: AppStore }) {
  const store = props.store;
  const terminal = isTerminal();

  const selectedId = signal<string>("");
  const createFormMode = signal<"none" | "composed" | "passthrough">("none");

  // New composed profile form
  const newId = signal("");
  const newName = signal("");
  const newNotes = signal("");

  // Import passthrough form
  const importId = signal("");
  const importName = signal("");
  const importRawJson = signal("");

  // Active profile editor draft signals
  const draftMode = signal<"composed" | "passthrough">("composed");
  const draftName = signal("");
  const draftNotes = signal("");
  const draftSources = signal<string[]>([]);
  const draftModules = signal<ModuleRef[]>([]);
  const draftOverlayModules = signal<ModuleRef[]>([]);
  const draftPassthroughJson = signal("{}");
  const editorError = signal<string | null>(null);

  // Compile, Diff & Verify signals
  const compileResult = signal<CompileResultJs | null>(null);
  const checkResult = signal<CheckResultJs | null>(null);
  const attributedOrigin = signal<SourceOrigin | null>(null);
  const previewTab = signal<"json" | "diff">("json");
  const checking = signal(false);

  const selectedProfile = computed<ProfileRecord | null>(() => {
    const id = selectedId();
    return store.profiles().find((p) => p.id === id) ?? null;
  });

  function loadDraftFromProfile(profile: ProfileRecord) {
    editorError.set(null);
    draftMode.set(profile.mode);
    draftName.set(profile.name);
    draftNotes.set(profile.notes ?? "");
    if (profile.mode === "composed") {
      draftSources.set([...profile.sources]);
      draftModules.set(profile.modules.map((m) => ({ kind: m.kind, id: m.id })));
      draftOverlayModules.set([]);
      draftPassthroughJson.set("{}");
    } else {
      draftSources.set([]);
      draftModules.set([]);
      draftOverlayModules.set(profile.overlay_modules.map((m) => ({ kind: m.kind, id: m.id })));
      draftPassthroughJson.set(JSON.stringify(profile.config, null, 2));
    }
  }

  function selectProfile(profile: ProfileRecord) {
    selectedId.set(profile.id);
    loadDraftFromProfile(profile);
    compileResult.set(null);
    checkResult.set(null);
    attributedOrigin.set(null);
    previewTab.set("json");
  }

  const initialProfiles = store.profiles();
  if (initialProfiles.length > 0) {
    const preferred =
      initialProfiles.find((p) => p.id === store.settings().active_profile_id) ??
      initialProfiles[0]!;
    selectProfile(preferred);
  }

  const compiledDiagnostics = computed<CompileDiagnostic[]>(() => {
    const res = compileResult();
    if (!res) return [];
    return safeParseJson<CompileDiagnostic[]>(res.diagnosticsJson, []);
  });

  const compiledProxyIntent = computed<SystemProxyIntent | null>(() => {
    const res = compileResult();
    if (!res?.systemProxyIntentJson) return null;
    return safeParseJson<SystemProxyIntent | null>(res.systemProxyIntentJson, null);
  });

  const deprecatedIssues = computed<DeprecatedSchemaIssue[]>(() => {
    const res = checkResult();
    if (!res) return [];
    return safeParseJson<DeprecatedSchemaIssue[]>(res.deprecatedIssuesJson, []);
  });

  const diffLines = computed<DiffLine[]>(() => {
    const res = compileResult();
    if (!res || !res.previousJson) return [];
    return computeLineDiff(res.previousJson, res.canonicalJson);
  });

  function handleCreateComposed() {
    const id = newId().trim();
    const name = newName().trim() || id;
    if (!id) {
      editorError.set("Profile ID is required (e.g. my-profile).");
      return;
    }
    try {
      const record: ProfileRecord = {
        id,
        name,
        notes: newNotes().trim() || null,
        mode: "composed",
        sources: [],
        modules: [],
        inline_patch: null,
      };
      store.saveProfile(record);
      newId.set("");
      newName.set("");
      newNotes.set("");
      createFormMode.set("none");
      selectProfile(record);
    } catch (e) {
      editorError.set(String(e));
      store.showError(String(e));
    }
  }

  async function handlePastePassthrough() {
    try {
      const text = await Clipboard.readText();
      if (!text.trim()) {
        store.showError("Clipboard is empty");
        return;
      }
      importRawJson.set(text);
    } catch (e) {
      store.showError(`Clipboard read failed: ${String(e)}`);
    }
  }

  function handleImportPassthrough() {
    const id = importId().trim();
    const name = importName().trim() || id;
    const raw = importRawJson().trim();
    if (!id) {
      editorError.set("Passthrough Profile ID is required.");
      return;
    }
    if (!raw) {
      editorError.set("Paste or enter sing-box JSON to import.");
      return;
    }
    try {
      const saved = store.importPassthroughProfile(id, name, raw);
      importId.set("");
      importName.set("");
      importRawJson.set("");
      createFormMode.set("none");
      selectProfile(saved);
    } catch (e) {
      editorError.set(String(e));
      store.showError(String(e));
    }
  }

  function handleSaveCurrent() {
    const cur = selectedProfile();
    if (!cur) return;
    editorError.set(null);
    const name = draftName().trim() || cur.id;
    const notes = draftNotes().trim() || null;

    try {
      let next: ProfileRecord;
      if (cur.mode === "composed") {
        next = {
          id: cur.id,
          name,
          notes,
          mode: "composed",
          sources: draftSources(),
          modules: draftModules(),
          inline_patch: cur.inline_patch ?? null,
        };
      } else {
        const parsed: unknown = JSON.parse(draftPassthroughJson());
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          throw new Error("Passthrough config must be a JSON object.");
        }
        next = {
          id: cur.id,
          name,
          notes,
          mode: "passthrough",
          config: parsed as Record<string, unknown>,
          overlay_modules: draftOverlayModules(),
        };
      }
      store.saveProfile(next);
      loadDraftFromProfile(next);
      compileResult.set(null);
      checkResult.set(null);
      attributedOrigin.set(null);
    } catch (e) {
      editorError.set(String(e));
      store.showError(String(e));
    }
  }

  function resetProfileEditor() {
    selectedId.set("");
    editorError.set(null);
    draftMode.set("composed");
    draftName.set("");
    draftNotes.set("");
    draftSources.set([]);
    draftModules.set([]);
    draftOverlayModules.set([]);
    draftPassthroughJson.set("{}");
    compileResult.set(null);
    checkResult.set(null);
    attributedOrigin.set(null);
    previewTab.set("json");
  }

  function handleDeleteCurrent() {
    const cur = selectedProfile();
    if (!cur) return;
    try {
      store.deleteProfile(cur.id);
      const remaining = store.profiles();
      if (remaining.length > 0) {
        const next =
          remaining.find((p) => p.id === store.settings().active_profile_id) ??
          remaining[0]!;
        selectProfile(next);
      } else {
        resetProfileEditor();
      }
    } catch (e) {
      store.showError(String(e));
    }
  }

  function handleSetActive() {
    const cur = selectedProfile();
    if (!cur) return;
    try {
      store.saveSettings({
        ...store.settings(),
        active_profile_id: cur.id,
      });
    } catch (e) {
      store.showError(String(e));
    }
  }

  function handleCompilePreview(): CompileResultJs | null {
    const cur = selectedProfile();
    if (!cur) return null;
    editorError.set(null);
    try {
      const compiled = store.compileProfile(cur.id);
      compileResult.set(compiled);
      checkResult.set(null);
      attributedOrigin.set(null);
      store.showNotice(`Compiled "${cur.id}" (${compiled.sha256.slice(0, 12)})`);
      return compiled;
    } catch (e) {
      editorError.set(String(e));
      store.showError(String(e));
      return null;
    }
  }

  async function handleCheckConfig() {
    const cur = selectedProfile();
    if (!cur) return;
    const targetId = selectedId();
    checking.set(true);
    editorError.set(null);
    try {
      const compiled =
        compileResult()?.profileId === cur.id ? compileResult()! : handleCompilePreview();
      if (!compiled) return;
      const res = await store.checkConfig(compiled.canonicalJson);
      if (selectedId() !== targetId) return;
      checkResult.set(res);
      if (!res.ok) {
        const errText = res.errorSummary || res.stderr;
        const originRaw = store.client.attributeError(compiled.sourceMapJson, errText);
        if (selectedId() !== targetId) return;
        attributedOrigin.set(safeParseJson<SourceOrigin | null>(originRaw, null));
        store.showError(res.errorSummary || "sing-box check failed");
      } else {
        attributedOrigin.set(null);
        store.showNotice("sing-box check passed");
      }
    } catch (e) {
      if (selectedId() !== targetId) return;
      editorError.set(String(e));
      store.showError(String(e));
    } finally {
      checking.set(false);
    }
  }

  async function handleCopyCompiled(redact: boolean) {
    const res = compileResult();
    if (!res) return;
    try {
      const text = redact ? redactCompiledJson(res.canonicalJson) : res.canonicalJson;
      await Clipboard.writeText(text);
      if (redact) {
        store.showNotice("Copied redacted Compiled Config JSON to clipboard");
      } else {
        store.showNotice(
          "Warning: copied UNREDACTED Compiled Config JSON (contains secrets/credentials) to clipboard",
        );
      }
    } catch (e) {
      store.showError(`Clipboard write failed: ${String(e)}`);
    }
  }

  const profileListSection = (
    <SectionCard
      title="Profiles"
      subtitle={`${store.profiles().length} configured`}
      actions={
        <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 6 }}>
          <ActionButton
            label={createFormMode() === "composed" ? "Close" : "+ New Composed"}
            variant={createFormMode() === "composed" ? "secondary" : "primary"}
            onPress={() =>
              createFormMode.set(createFormMode() === "composed" ? "none" : "composed")
            }
            testId="btn-new-composed-profile"
          />
          <ActionButton
            label={createFormMode() === "passthrough" ? "Close" : "+ Import Passthrough"}
            variant="secondary"
            onPress={() =>
              createFormMode.set(createFormMode() === "passthrough" ? "none" : "passthrough")
            }
            testId="btn-import-passthrough-profile"
          />
        </View>
      }
    >
      <If when={createFormMode() === "composed"}>
        <View
          class="bg-muted/40 border border-border rounded"
          style={{ padding: 10, gap: 8, marginBottom: 8 }}
        >
          <Text class="text-foreground font-semibold">New Composed Profile</Text>
          <FieldInput
            label="Profile ID"
            value={newId()}
            placeholder="e.g. work-proxy"
            onChange={(v) => newId.set(v)}
            testId="input-new-profile-id"
          />
          <FieldInput
            label="Display Name"
            value={newName()}
            placeholder="e.g. Work Proxy"
            onChange={(v) => newName.set(v)}
            testId="input-new-profile-name"
          />
          <FieldInput
            label="Notes"
            value={newNotes()}
            placeholder="Optional description"
            onChange={(v) => newNotes.set(v)}
          />
          <View style={{ flexDirection: "row", gap: 8 }}>
            <ActionButton
              label="Create Profile"
              variant="primary"
              onPress={handleCreateComposed}
              testId="btn-create-composed-submit"
            />
            <ActionButton
              label="Cancel"
              variant="ghost"
              onPress={() => createFormMode.set("none")}
            />
          </View>
        </View>
      </If>

      <If when={createFormMode() === "passthrough"}>
        <View
          class="bg-muted/40 border border-border rounded"
          style={{ padding: 10, gap: 8, marginBottom: 8 }}
        >
          <Text class="text-foreground font-semibold">Import Passthrough sing-box JSON</Text>
          <FieldInput
            label="Profile ID"
            value={importId()}
            placeholder="e.g. legacy-box"
            onChange={(v) => importId.set(v)}
            testId="input-import-passthrough-id"
          />
          <FieldInput
            label="Display Name"
            value={importName()}
            placeholder="e.g. Imported Config"
            onChange={(v) => importName.set(v)}
          />
          <FieldInput
            label="sing-box JSON / JSONC"
            value={importRawJson()}
            placeholder='{"inbounds": [], "outbounds": []}'
            onChange={(v) => importRawJson.set(v)}
            multiline
            testId="input-import-passthrough-json"
          />
          <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 8 }}>
            <ActionButton
              label="Import Passthrough"
              variant="primary"
              onPress={handleImportPassthrough}
              testId="btn-import-passthrough-submit"
            />
            <ActionButton
              label="Paste Clipboard"
              variant="secondary"
              onPress={() => {
                void handlePastePassthrough();
              }}
            />
            <ActionButton
              label="Cancel"
              variant="ghost"
              onPress={() => createFormMode.set("none")}
            />
          </View>
        </View>
      </If>

      <View
        style={{
          flexDirection: terminal ? "row" : "column",
          flexWrap: terminal ? "wrap" : "nowrap",
          gap: 6,
        }}
      >
        <Each of={store.profiles()} key={(p) => p.id}>
          {(p) => {
            const isSelected = () => selectedId() === p().id;
            const isActiveSetting = () => store.settings().active_profile_id === p().id;
            const isRunning = () =>
              store.instanceState().profileId === p().id &&
              store.instanceState().status === "running";
            return (
              <View
                class={
                  isSelected()
                    ? "bg-accent border border-primary rounded"
                    : "bg-card border border-border rounded"
                }
                style={{
                  padding: terminal ? 6 : 10,
                  gap: 4,
                  cursor: "pointer",
                  minWidth: terminal ? 150 : undefined,
                }}
                onPress={() => selectProfile(p())}
                testID={`profile-item-${p().id}`}
              >
                <View
                  style={{
                    flexDirection: "row",
                    justifyContent: "space-between",
                    alignItems: "center",
                    gap: 6,
                  }}
                >
                  <Text class="text-foreground font-semibold">{p().name}</Text>
                  <StatusBadge
                    label={p().mode === "composed" ? "Composed" : "Passthrough"}
                    tone={p().mode === "composed" ? "accent" : "muted"}
                  />
                </View>
                <View
                  style={{
                    flexDirection: "row",
                    alignItems: "center",
                    flexWrap: "wrap",
                    gap: 6,
                  }}
                >
                  <Text class="text-muted-foreground" style={{ fontSize: 12 }}>
                    {p().id}
                  </Text>
                  <If when={isRunning()}>
                    <StatusBadge label="Running" tone="ok" />
                  </If>
                  <If when={!isRunning() && isActiveSetting()}>
                    <StatusBadge label="Active" tone="ok" />
                  </If>
                </View>
              </View>
            );
          }}
        </Each>
      </View>
    </SectionCard>
  );

  const editorAndCompileArea = (
    <View style={{ flex: 1, gap: terminal ? 8 : 12 }}>
      <If when={editorError()}>
        {(err) => (
          <View
            class="bg-destructive/15 border border-destructive rounded"
            style={{ padding: 10 }}
          >
            <Text class="text-destructive">{err()}</Text>
          </View>
        )}
      </If>

      <If
        when={selectedProfile()}
        else={
          <SectionCard title="No Profile Selected" subtitle="Create or select a Profile to edit." />
        }
      >
        {(prof) => (
          <View style={{ gap: terminal ? 8 : 12 }}>
            <SectionCard
              title={`Edit Profile: ${prof().id}`}
              subtitle={
                prof().mode === "composed"
                  ? "Composed from Sources and orthogonal Modules"
                  : "Passthrough native sing-box JSON with optional overlay Modules"
              }
              actions={
                <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 6 }}>
                  <ActionButton
                    label="Save Profile"
                    variant="primary"
                    onPress={handleSaveCurrent}
                    testId="btn-save-profile"
                  />
                  <ActionButton
                    label={
                      store.settings().active_profile_id === prof().id
                        ? "Active Profile"
                        : "Set Active"
                    }
                    variant="secondary"
                    disabled={store.settings().active_profile_id === prof().id}
                    onPress={handleSetActive}
                  />
                  <ActionButton
                    label="Delete"
                    variant="danger"
                    onPress={handleDeleteCurrent}
                    testId="btn-delete-profile"
                  />
                </View>
              }
            >
              <View style={{ gap: 10 }}>
                <View
                  style={{
                    flexDirection: terminal ? "column" : "row",
                    gap: 10,
                  }}
                >
                  <View style={{ flex: 1 }}>
                    <FieldInput
                      label="Name"
                      value={draftName()}
                      onChange={(v) => draftName.set(v)}
                      testId="input-profile-name"
                    />
                  </View>
                  <View style={{ flex: 1 }}>
                    <FieldInput
                      label="Notes"
                      value={draftNotes()}
                      placeholder="Optional notes"
                      onChange={(v) => draftNotes.set(v)}
                    />
                  </View>
                </View>

                <If when={draftMode() === "composed"}>
                  <View style={{ gap: 10 }}>
                    <View style={{ gap: 6 }}>
                      <Text class="text-foreground font-semibold">
                        Attached Sources ({draftSources().length})
                      </Text>
                      <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 6 }}>
                        <Each of={store.sources()} key={(s) => s.source.id}>
                          {(s) => {
                            const id = () => s().source.id;
                            const count = () =>
                              (s().snapshotSummary?.outboundsCount ?? 0) +
                              (s().snapshotSummary?.endpointsCount ?? 0);
                            return (
                              <ChipButton
                                label={`${s().source.name} (${id()}, ${count()})`}
                                active={draftSources().includes(id())}
                                onPress={() => draftSources.set(toggleString(draftSources(), id()))}
                                testId={`chip-profile-source-${id()}`}
                              />
                            );
                          }}
                        </Each>
                        <If when={store.sources().length === 0}>
                          <Text class="text-muted-foreground">
                            No Sources configured yet. Add one in the Sources screen.
                          </Text>
                        </If>
                      </View>
                    </View>

                    <View style={{ gap: 8 }}>
                      <Text class="text-foreground font-semibold">
                        Attached Modules ({draftModules().length})
                      </Text>
                      <Each of={MODULE_KINDS} key={(k) => k}>
                        {(kind) => {
                          const modsOfKind = () =>
                            store.modules().filter((m) => m.kind === kind());
                          return (
                            <View
                              class="border border-border rounded"
                              style={{ padding: 8, gap: 6 }}
                            >
                              <Text class="text-muted-foreground font-semibold" style={{ fontSize: 12 }}>
                                {KIND_LABELS[kind()]} ({modsOfKind().length})
                              </Text>
                              <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 6 }}>
                                <Each of={modsOfKind()} key={(m) => `${m.kind}/${m.id}`}>
                                  {(m) => (
                                    <ChipButton
                                      label={`${m().name} (${m().id})`}
                                      active={hasModuleRef(draftModules(), kind(), m().id)}
                                      onPress={() =>
                                        draftModules.set(
                                          toggleModuleRef(draftModules(), kind(), m().id),
                                        )
                                      }
                                      testId={`chip-profile-mod-${kind()}-${m().id}`}
                                    />
                                  )}
                                </Each>
                                <If when={modsOfKind().length === 0}>
                                  <Text class="text-muted-foreground" style={{ fontSize: 12 }}>
                                    None available
                                  </Text>
                                </If>
                              </View>
                            </View>
                          );
                        }}
                      </Each>
                    </View>
                  </View>
                </If>

                <If when={draftMode() === "passthrough"}>
                  <View style={{ gap: 10 }}>
                    <View style={{ gap: 8 }}>
                      <Text class="text-foreground font-semibold">
                        Overlay Modules ({draftOverlayModules().length})
                      </Text>
                      <Each of={MODULE_KINDS} key={(k) => k}>
                        {(kind) => {
                          const modsOfKind = () =>
                            store.modules().filter((m) => m.kind === kind());
                          return (
                            <If when={modsOfKind().length > 0}>
                              <View
                                class="border border-border rounded"
                                style={{ padding: 8, gap: 6 }}
                              >
                                <Text class="text-muted-foreground font-semibold" style={{ fontSize: 12 }}>
                                  {KIND_LABELS[kind()]}
                                </Text>
                                <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 6 }}>
                                  <Each of={modsOfKind()} key={(m) => `${m.kind}/${m.id}`}>
                                    {(m) => (
                                      <ChipButton
                                        label={`${m().name} (${m().id})`}
                                        active={hasModuleRef(draftOverlayModules(), kind(), m().id)}
                                        onPress={() =>
                                          draftOverlayModules.set(
                                            toggleModuleRef(draftOverlayModules(), kind(), m().id),
                                          )
                                        }
                                      />
                                    )}
                                  </Each>
                                </View>
                              </View>
                            </If>
                          );
                        }}
                      </Each>
                    </View>

                    <FieldInput
                      label="Base sing-box JSON"
                      value={draftPassthroughJson()}
                      onChange={(v) => draftPassthroughJson.set(v)}
                      multiline
                      testId="input-passthrough-json"
                    />
                  </View>
                </If>
              </View>
            </SectionCard>

            <SectionCard
              title="Compile, Diff & Verify"
              subtitle="Deterministic Compiled Config generation, sing-box check, and Source Map error attribution"
              actions={
                <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 6 }}>
                  <ActionButton
                    label="Compile Preview"
                    variant="primary"
                    onPress={() => {
                      handleCompilePreview();
                    }}
                    testId="btn-compile-preview"
                  />
                  <ActionButton
                    label={checking() ? "Checking..." : "Run sing-box check"}
                    variant="secondary"
                    disabled={checking()}
                    onPress={() => {
                      void handleCheckConfig();
                    }}
                    testId="btn-run-check"
                  />
                  <ActionButton
                    label="Apply & Start"
                    variant="secondary"
                    disabled={store.busy()}
                    onPress={() => {
                      void store.startActiveProfile(prof().id);
                    }}
                    testId="btn-apply-start"
                  />
                  <ActionButton
                    label="Apply & Reload"
                    variant="secondary"
                    disabled={store.busy()}
                    onPress={() => {
                      void store.reloadActiveProfile(prof().id);
                    }}
                    testId="btn-apply-reload"
                  />
                </View>
              }
            >
              <If
                when={compileResult()}
                else={
                  <Text class="text-muted-foreground">
                    Press "Compile Preview" to generate the deterministic Compiled Config, inspect
                    Source Map diagnostics, or diff against the previous build.
                  </Text>
                }
              >
                {(res) => (
                  <View style={{ gap: 10 }}>
                    <View
                      style={{
                        flexDirection: "row",
                        flexWrap: "wrap",
                        alignItems: "center",
                        gap: 8,
                      }}
                    >
                      <StatusBadge
                        label={res().hasTun ? "TUN Included" : "No TUN"}
                        tone={res().hasTun ? "warn" : "muted"}
                      />
                      <StatusBadge
                        label={
                          compiledProxyIntent()?.enabled
                            ? `System Proxy ${compiledProxyIntent()!.host}:${compiledProxyIntent()!.port}`
                            : "System Proxy Off"
                        }
                        tone={compiledProxyIntent()?.enabled ? "accent" : "muted"}
                      />
                      <If when={checkResult()}>
                        {(chk) => (
                          <StatusBadge
                            label={chk().ok ? "sing-box check: PASS" : "sing-box check: FAIL"}
                            tone={chk().ok ? "ok" : "error"}
                          />
                        )}
                      </If>
                    </View>

                    <View style={{ gap: 4 }}>
                      <KeyValueRow label="SHA-256" value={res().sha256} mono />
                      <KeyValueRow label="Compiled Path" value={res().compiledPath} mono />
                      <If when={compiledProxyIntent()}>
                        {(intent) => (
                          <KeyValueRow
                            label="System Proxy Intent"
                            value={`${intent().enabled ? "enabled" : "disabled"} (${intent().host}:${intent().port}, ${intent().bypass_domains.length} bypass domains)`}
                            mono
                          />
                        )}
                      </If>
                    </View>

                    <If when={checkResult()}>
                      {(chk) => (
                        <View
                          class={
                            chk().ok
                              ? "bg-muted/30 border border-border rounded"
                              : "bg-destructive/10 border border-destructive rounded"
                          }
                          style={{ padding: 10, gap: 6 }}
                        >
                          <View
                            style={{
                              flexDirection: "row",
                              flexWrap: "wrap",
                              alignItems: "center",
                              gap: 8,
                            }}
                          >
                            <StatusBadge
                              label={chk().ok ? "Verified" : "Validation Error"}
                              tone={chk().ok ? "ok" : "error"}
                            />
                            <Text class="text-muted-foreground" style={{ fontSize: 12 }}>
                              {chk().usedDaemon
                                ? "Checked via local Daemon"
                                : `Checked via local binary${chk().binaryVersion ? ` (${chk().binaryVersion})` : ""}`}
                            </Text>
                          </View>

                          <If when={attributedOrigin()}>
                            {(origin) => (
                              <View
                                class="bg-card border border-destructive rounded"
                                style={{
                                  padding: 8,
                                  flexDirection: "row",
                                  flexWrap: "wrap",
                                  alignItems: "center",
                                  gap: 8,
                                }}
                              >
                                <Text class="text-foreground font-semibold">
                                  Attributed Source Map Origin:
                                </Text>
                                <StatusBadge
                                  label={
                                    origin().detail
                                      ? `${origin().kind}:${origin().id} (${origin().detail})`
                                      : `${origin().kind}:${origin().id}`
                                  }
                                  tone="error"
                                />
                              </View>
                            )}
                          </If>

                          <If when={!chk().ok && (chk().errorSummary || chk().stderr)}>
                            <Text
                              class="text-destructive"
                              style={{ fontFamily: "monospace", fontSize: 12 }}
                            >
                              {chk().errorSummary || chk().stderr}
                            </Text>
                          </If>

                          <If when={deprecatedIssues().length > 0}>
                            <View style={{ gap: 4 }}>
                              <Text class="text-foreground font-semibold" style={{ fontSize: 12 }}>
                                Tier 3 Deprecation Guardrails ({deprecatedIssues().length})
                              </Text>
                              <Each of={deprecatedIssues()} key="index">
                                {(issue) => (
                                  <Text
                                    class="text-destructive"
                                    style={{ fontFamily: "monospace", fontSize: 12 }}
                                  >
                                    {`${issue().pointer}: ${issue().message}`}
                                  </Text>
                                )}
                              </Each>
                            </View>
                          </If>
                        </View>
                      )}
                    </If>

                    <If when={compiledDiagnostics().length > 0}>
                      <View style={{ gap: 6 }}>
                        <Text class="text-foreground font-semibold">
                          Compile Diagnostics ({compiledDiagnostics().length})
                        </Text>
                        <Each of={compiledDiagnostics()} key="index">
                          {(diag) => (
                            <View
                              class="border border-border rounded bg-card"
                              style={{ padding: 8, gap: 4 }}
                            >
                              <View
                                style={{
                                  flexDirection: "row",
                                  flexWrap: "wrap",
                                  alignItems: "center",
                                  gap: 6,
                                }}
                              >
                                <StatusBadge
                                  label={diag().severity.toUpperCase()}
                                  tone={diag().severity === "error" ? "error" : "warn"}
                                />
                                <If when={diag().origin}>
                                  {(origin) => (
                                    <StatusBadge
                                      label={
                                        origin().detail
                                          ? `${origin().kind}:${origin().id} (${origin().detail})`
                                          : `${origin().kind}:${origin().id}`
                                      }
                                      tone="accent"
                                    />
                                  )}
                                </If>
                                <If when={diag().pointer}>
                                  {(ptr) => (
                                    <Text
                                      class="text-muted-foreground"
                                      style={{ fontFamily: "monospace", fontSize: 12 }}
                                    >
                                      {ptr()}
                                    </Text>
                                  )}
                                </If>
                              </View>
                              <Text class="text-foreground" style={{ fontSize: 13 }}>
                                {diag().message}
                              </Text>
                            </View>
                          )}
                        </Each>
                      </View>
                    </If>

                    <View
                      style={{
                        flexDirection: "row",
                        flexWrap: "wrap",
                        justifyContent: "space-between",
                        alignItems: "center",
                        gap: 8,
                      }}
                    >
                      <View style={{ flexDirection: "row", gap: 6 }}>
                        <ChipButton
                          label="Compiled JSON"
                          active={previewTab() === "json"}
                          onPress={() => previewTab.set("json")}
                          testId="tab-compiled-json"
                        />
                        <ChipButton
                          label="Diff vs Previous"
                          active={previewTab() === "diff"}
                          onPress={() => previewTab.set("diff")}
                          testId="tab-compiled-diff"
                        />
                      </View>
                      <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 6 }}>
                        <ActionButton
                          label="Copy Redacted JSON"
                          variant="secondary"
                          onPress={() => {
                            void handleCopyCompiled(true);
                          }}
                          testId="btn-copy-redacted-json"
                        />
                        <ActionButton
                          label="Copy Unredacted"
                          variant="ghost"
                          onPress={() => {
                            void handleCopyCompiled(false);
                          }}
                          testId="btn-copy-unredacted-json"
                        />
                      </View>
                    </View>

                    <If when={previewTab() === "json"}>
                      <Scroll
                        class="bg-muted/30 border border-border rounded"
                        style={{ maxHeight: terminal ? 220 : 360, padding: terminal ? 4 : 8 }}
                      >
                        <Text
                          class="text-foreground"
                          style={{ fontFamily: "monospace", fontSize: 12 }}
                        >
                          {res().canonicalJson}
                        </Text>
                      </Scroll>
                    </If>

                    <If when={previewTab() === "diff"}>
                      <If
                        when={Boolean(res().previousJson)}
                        else={
                          <Text class="text-muted-foreground">
                            No previous Compiled Config on disk for diffing.
                          </Text>
                        }
                      >
                        <If
                          when={diffLines().length > 0}
                          else={
                            <Text class="text-muted-foreground">
                              Compiled Config is byte-identical to the previous build.
                            </Text>
                          }
                        >
                          <Scroll
                            class="bg-muted/30 border border-border rounded"
                            style={{ maxHeight: terminal ? 220 : 360, padding: terminal ? 4 : 8 }}
                          >
                            <View style={{ gap: 2 }}>
                              <Each of={diffLines()} key="index">
                                {(line) => {
                                  const prefix = () => {
                                    const k = line().kind;
                                    if (k === "add") return "+ ";
                                    if (k === "del") return "- ";
                                    if (k === "skip") return "@@ ";
                                    return "  ";
                                  };
                                  const color = () => {
                                    const k = line().kind;
                                    if (k === "add") return "#22c55e";
                                    if (k === "del") return "#ef4444";
                                    if (k === "skip") return "#94a3b8";
                                    return undefined;
                                  };
                                  return (
                                    <Text
                                      class={color() ? undefined : "text-foreground"}
                                      style={{
                                        fontFamily: "monospace",
                                        fontSize: 12,
                                        color: color(),
                                      }}
                                    >
                                      {`${prefix()}${line().text}`}
                                    </Text>
                                  );
                                }}
                              </Each>
                            </View>
                          </Scroll>
                        </If>
                      </If>
                    </If>
                  </View>
                )}
              </If>
            </SectionCard>
          </View>
        )}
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
        <View style={{ width: terminal ? "100%" : 280 }}>{profileListSection}</View>
        {editorAndCompileArea}
      </View>
    </View>
  );
}
