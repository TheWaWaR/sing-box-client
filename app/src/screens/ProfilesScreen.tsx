import { Clipboard, computed, Scroll, Text, View } from "nsh";
import type { CompileResultJs } from "sbx-native";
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
import {
  getProfilesDraftSession,
  parseJsoncObject,
  redactCompiledJson,
  type ProfilesPendingSwitch,
} from "./authoringDrafts";

interface DeprecatedSchemaIssue {
  pointer: string;
  message: string;
  deprecated?: boolean;
}

interface DiffLine {
  kind: "context" | "add" | "del" | "skip";
  text: string;
}

interface NumberedLine {
  lineNumber: number;
  text: string;
}

interface DraftCompileCapableStore {
  compileProfileDraft?: (profileJson: string) => CompileResultJs;
}

interface DraftCompileCapableClient {
  compileProfileDraft?: (profileJson: string) => CompileResultJs;
}

const KIND_LABELS: Record<ModuleKind, string> = {
  ingress: "Ingress",
  groups: "Groups",
  routing: "Routing",
  dns: "DNS",
  infra: "Infra",
  patch: "Patch",
};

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
 * Deterministic line diff with bounded DP table, linear O(N) anchor matching for
 * multi-thousand-line configs, and unchanged-block collapsing so both GUI and TUI
 * compute diffs instantaneously without lag.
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
          dp[i * stride + j] = dp[(i + 1) * stride + (j + 1)]! + 1;
        } else {
          const down = dp[(i + 1) * stride + j]!;
          const right = dp[i * stride + (j + 1)]!;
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
      } else if (dp[(i + 1) * stride + j]! >= dp[i * stride + (j + 1)]!) {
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
    // Bounded-lookahead linear sync for multi-thousand-line configs so diff calculation stays O(N).
    let i = 0;
    let j = 0;
    const LOOKAHEAD = 16;
    while (i < m && j < n) {
      if (midA[i] === midB[j]) {
        raw.push({ kind: "context", text: midA[i] ?? "" });
        i += 1;
        j += 1;
        continue;
      }
      let matchInB = -1;
      let matchInA = -1;
      const maxK = Math.min(LOOKAHEAD, Math.max(m - i, n - j));
      for (let k = 1; k <= maxK; k += 1) {
        if (j + k < n && midA[i] === midB[j + k]) {
          matchInB = j + k;
          break;
        }
        if (i + k < m && midA[i + k] === midB[j]) {
          matchInA = i + k;
          break;
        }
      }
      if (matchInB !== -1) {
        while (j < matchInB) {
          raw.push({ kind: "add", text: midB[j] ?? "" });
          j += 1;
        }
      } else if (matchInA !== -1) {
        while (i < matchInA) {
          raw.push({ kind: "del", text: midA[i] ?? "" });
          i += 1;
        }
      } else {
        raw.push({ kind: "del", text: midA[i] ?? "" });
        raw.push({ kind: "add", text: midB[j] ?? "" });
        i += 1;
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
  const previewWindowSize = terminal ? 80 : 160;

  const session = getProfilesDraftSession(store);
  const {
    selectedId,
    createFormMode,
    pendingSwitch,
    cleanProfileSig,
    compiledDraftSig,
    newId,
    newName,
    newNotes,
    importId,
    importName,
    importRawJson,
    draftMode,
    draftName,
    draftNotes,
    draftSources,
    draftModules,
    draftOverlayModules,
    draftPassthroughJson,
    editorError,
    compileResult,
    checkResult,
    attributedOrigin,
    previewTab,
    checking,
    jsonWindowStart,
    jsonSearchQuery,
    diffWindowStart,
  } = session;

  const selectedProfile = computed<ProfileRecord | null>(() => {
    const id = selectedId();
    return store.profiles().find((p) => p.id === id) ?? null;
  });

  function computeProfileSignature(): string {
    return JSON.stringify([
      selectedId(),
      draftMode(),
      draftName(),
      draftNotes(),
      draftSources(),
      draftModules(),
      draftOverlayModules(),
      draftPassthroughJson(),
    ]);
  }

  const isDirty = computed(() => {
    if (!selectedProfile()) return false;
    return computeProfileSignature() !== cleanProfileSig();
  });

  function invalidateCompileOutputs() {
    compileResult.set(null);
    checkResult.set(null);
    attributedOrigin.set(null);
    compiledDraftSig.set("");
    jsonWindowStart.set(0);
    diffWindowStart.set(0);
  }

  function loadCleanProfile(profile: ProfileRecord) {
    editorError.set(null);
    pendingSwitch.set(null);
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
    cleanProfileSig.set(computeProfileSignature());
  }

  function selectProfileImmediate(profile: ProfileRecord) {
    selectedId.set(profile.id);
    loadCleanProfile(profile);
    invalidateCompileOutputs();
    jsonSearchQuery.set("");
    previewTab.set("json");
  }

  function requestSelectProfile(profile: ProfileRecord) {
    if (selectedId() === profile.id) {
      pendingSwitch.set(null);
      return;
    }
    if (isDirty()) {
      pendingSwitch.set({ type: "select_profile", profileId: profile.id });
      return;
    }
    selectProfileImmediate(profile);
  }

  function requestToggleCreateForm(mode: "composed" | "passthrough") {
    if (createFormMode() === mode) {
      createFormMode.set("none");
      pendingSwitch.set(null);
      return;
    }
    if (isDirty()) {
      pendingSwitch.set({ type: "open_create_form", mode });
      return;
    }
    createFormMode.set(mode);
  }

  function executePendingSwitch(target: ProfilesPendingSwitch) {
    pendingSwitch.set(null);
    if (target.type === "select_profile") {
      const found = store.profiles().find((p) => p.id === target.profileId);
      if (found) {
        selectProfileImmediate(found);
      }
    } else {
      createFormMode.set(target.mode);
    }
  }

  // Initialize once per AppStore session; preserve active drafts across tab switches & modals (F-3).
  if (!session.initialized) {
    session.initialized = true;
    const initialProfiles = store.profiles();
    if (initialProfiles.length > 0) {
      const preferred =
        initialProfiles.find((p) => p.id === store.settings().active_profile_id) ??
        initialProfiles[0]!;
      selectProfileImmediate(preferred);
    }
  } else if (!selectedProfile() && createFormMode() === "none") {
    const remaining = store.profiles();
    if (remaining.length > 0) {
      const preferred =
        remaining.find((p) => p.id === store.settings().active_profile_id) ?? remaining[0]!;
      selectProfileImmediate(preferred);
    }
  }

  // Draft field mutators immediately invalidate stale compileResult & attributedOrigin (F-2).
  function updateDraftName(value: string) {
    draftName.set(value);
    invalidateCompileOutputs();
  }

  function updateDraftNotes(value: string) {
    draftNotes.set(value);
    invalidateCompileOutputs();
  }

  function toggleDraftSource(sourceId: string) {
    draftSources.set(toggleString(draftSources(), sourceId));
    invalidateCompileOutputs();
  }

  function toggleDraftModule(kind: ModuleKind, id: string) {
    draftModules.set(toggleModuleRef(draftModules(), kind, id));
    invalidateCompileOutputs();
  }

  function toggleDraftOverlayModule(kind: ModuleKind, id: string) {
    draftOverlayModules.set(toggleModuleRef(draftOverlayModules(), kind, id));
    invalidateCompileOutputs();
  }

  function updateDraftPassthroughJson(value: string) {
    draftPassthroughJson.set(value);
    invalidateCompileOutputs();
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

  // Virtualized / line-windowed Compiled JSON & Diff slices (F-9).
  const allJsonLines = computed<NumberedLine[]>(() => {
    const res = compileResult();
    if (!res) return [];
    return res.canonicalJson.split("\n").map((text, idx) => ({
      lineNumber: idx + 1,
      text,
    }));
  });

  const filteredJsonLines = computed<NumberedLine[]>(() => {
    const lines = allJsonLines();
    const q = jsonSearchQuery().trim().toLowerCase();
    if (!q) return lines;
    return lines.filter((line) => line.text.toLowerCase().includes(q));
  });

  const clampedJsonWindowStart = computed(() => {
    const total = filteredJsonLines().length;
    if (total <= previewWindowSize) return 0;
    const maxStart = Math.max(0, total - previewWindowSize);
    return Math.max(0, Math.min(jsonWindowStart(), maxStart));
  });

  const visibleJsonLines = computed<NumberedLine[]>(() => {
    const lines = filteredJsonLines();
    const start = clampedJsonWindowStart();
    return lines.slice(start, start + previewWindowSize);
  });

  const diffLines = computed<DiffLine[]>(() => {
    const res = compileResult();
    if (!res || !res.previousJson) return [];
    return computeLineDiff(res.previousJson, res.canonicalJson);
  });

  const clampedDiffWindowStart = computed(() => {
    const total = diffLines().length;
    if (total <= previewWindowSize) return 0;
    const maxStart = Math.max(0, total - previewWindowSize);
    return Math.max(0, Math.min(diffWindowStart(), maxStart));
  });

  const visibleDiffLines = computed<DiffLine[]>(() => {
    const lines = diffLines();
    const start = clampedDiffWindowStart();
    return lines.slice(start, start + previewWindowSize);
  });

  function buildDraftProfileRecord(cur: ProfileRecord): ProfileRecord {
    const name = draftName().trim() || cur.id;
    const notes = draftNotes().trim() || null;

    if (cur.mode === "composed") {
      return {
        id: cur.id,
        name,
        notes,
        mode: "composed",
        sources: [...draftSources()],
        modules: draftModules().map((m) => ({ kind: m.kind, id: m.id })),
        inline_patch: cur.inline_patch ?? null,
      };
    }

    const parsed = parseJsoncObject(
      draftPassthroughJson(),
      "Passthrough config must be a JSON object.",
    );
    return {
      id: cur.id,
      name,
      notes,
      mode: "passthrough",
      config: parsed,
      overlay_modules: draftOverlayModules().map((m) => ({ kind: m.kind, id: m.id })),
    };
  }

  function saveCurrentProfileDraft(): ProfileRecord | null {
    const cur = selectedProfile();
    if (!cur) return null;
    editorError.set(null);
    try {
      const next = buildDraftProfileRecord(cur);
      store.saveProfile(next);
      loadCleanProfile(next);
      invalidateCompileOutputs();
      return next;
    } catch (e) {
      editorError.set(String(e));
      store.showError(String(e));
      return null;
    }
  }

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
      selectProfileImmediate(record);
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
      selectProfileImmediate(saved);
    } catch (e) {
      editorError.set(String(e));
      store.showError(String(e));
    }
  }

  function resetProfileEditor() {
    selectedId.set("");
    pendingSwitch.set(null);
    cleanProfileSig.set("");
    editorError.set(null);
    draftMode.set("composed");
    draftName.set("");
    draftNotes.set("");
    draftSources.set([]);
    draftModules.set([]);
    draftOverlayModules.set([]);
    draftPassthroughJson.set("{}");
    invalidateCompileOutputs();
    jsonSearchQuery.set("");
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
        selectProfileImmediate(next);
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

  /**
   * Compiles the current in-memory draft (validating fields & JSON first).
   * Uses `compileProfileDraft` via runtime feature detection when available on `store`
   * or `store.client`, falling back cleanly to saving a dirty draft before `compileProfile` (F-2).
   */
  function handleCompilePreview(): CompileResultJs | null {
    const cur = selectedProfile();
    if (!cur) return null;
    editorError.set(null);
    try {
      const draftProfile = buildDraftProfileRecord(cur);
      const storeWithDraft = store as unknown as DraftCompileCapableStore;
      const clientWithDraft = store.client as unknown as DraftCompileCapableClient;

      let compiled: CompileResultJs;
      if (!isDirty()) {
        // When clean on disk, compileProfile also persists baseline compiled/<id>.json for diffing.
        compiled = store.compileProfile(cur.id);
      } else if (typeof storeWithDraft.compileProfileDraft === "function") {
        compiled = storeWithDraft.compileProfileDraft(JSON.stringify(draftProfile));
      } else if (typeof clientWithDraft.compileProfileDraft === "function") {
        compiled = clientWithDraft.compileProfileDraft(JSON.stringify(draftProfile));
      } else {
        store.saveProfile(draftProfile);
        loadCleanProfile(draftProfile);
        compiled = store.compileProfile(cur.id);
      }

      compileResult.set(compiled);
      compiledDraftSig.set(computeProfileSignature());
      checkResult.set(null);
      attributedOrigin.set(null);
      jsonWindowStart.set(0);
      diffWindowStart.set(0);
      store.showNotice(
        `Compiled "${cur.id}"${isDirty() ? " (draft)" : ""} (${compiled.sha256.slice(0, 12)})`,
      );
      return compiled;
    } catch (e) {
      editorError.set(String(e));
      store.showError(String(e));
      return null;
    }
  }

  async function handleCheckConfig() {
    if (checking()) return;
    const cur = selectedProfile();
    if (!cur) return;
    const targetId = selectedId();
    checking.set(true);
    editorError.set(null);
    try {
      const currentSig = computeProfileSignature();
      const existing = compileResult();
      const compiled =
        existing && existing.profileId === cur.id && compiledDraftSig() === currentSig
          ? existing
          : handleCompilePreview();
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

  async function handleApplyAndRun(action: "start" | "reload") {
    const cur = selectedProfile();
    if (!cur) return;

    // Always validate and save unsaved draft edits BEFORE starting or reloading (F-2).
    if (isDirty()) {
      const saved = saveCurrentProfileDraft();
      if (!saved) return;
    }

    if (action === "start") {
      await store.startActiveProfile(cur.id);
    } else {
      await store.reloadActiveProfile(cur.id);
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
            label={createFormMode() === "composed" ? "Close" : "+ New Composed"}
            variant={createFormMode() === "composed" ? "secondary" : "primary"}
            onPress={() => requestToggleCreateForm("composed")}
            testId="btn-new-composed-profile"
          />
          <ActionButton
            label={createFormMode() === "passthrough" ? "Close" : "+ Import Passthrough"}
            variant="secondary"
            onPress={() => requestToggleCreateForm("passthrough")}
            testId="btn-import-passthrough-profile"
          />
        </View>
      }
    >
      <If when={createFormMode() === "composed"}>
        <View
          class="bg-muted/40 border border-border rounded"
          style={{
            padding: terminal ? 6 : 10,
            gap: 8,
            marginBottom: 8,
            minWidth: 0,
            overflow: "hidden",
          }}
        >
          <Text
            class="text-foreground font-semibold"
            style={{ flexShrink: 1, minWidth: 0 }}
          >
            New Composed Profile
          </Text>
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
          <View
            style={{
              flexDirection: "row",
              flexWrap: "wrap",
              alignItems: "center",
              gap: 8,
              minWidth: 0,
            }}
          >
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
          style={{
            padding: terminal ? 6 : 10,
            gap: 8,
            marginBottom: 8,
            minWidth: 0,
            overflow: "hidden",
          }}
        >
          <Text
            class="text-foreground font-semibold"
            style={{ flexShrink: 1, minWidth: 0 }}
          >
            Import Passthrough sing-box JSON
          </Text>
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
          <View style={{ minWidth: 0, width: "100%", overflow: "hidden" }}>
            <FieldInput
              label="sing-box JSON / JSONC"
              value={importRawJson()}
              placeholder='{"inbounds": [], "outbounds": []}'
              onChange={(v) => importRawJson.set(v)}
              multiline
              testId="input-import-passthrough-json"
            />
          </View>
          <View
            style={{
              flexDirection: "row",
              flexWrap: "wrap",
              alignItems: "center",
              gap: 8,
              minWidth: 0,
            }}
          >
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
          minWidth: 0,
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
                style={
                  terminal
                    ? {
                        padding: 6,
                        gap: 4,
                        cursor: "pointer",
                        flexGrow: 1,
                        flexShrink: 1,
                        flexBasis: 160,
                        minWidth: 0,
                        maxWidth: "100%",
                        overflow: "hidden",
                      }
                    : {
                        padding: 10,
                        gap: 4,
                        cursor: "pointer",
                        minWidth: 0,
                        maxWidth: "100%",
                        overflow: "hidden",
                      }
                }
                onPress={() => requestSelectProfile(p())}
                testID={`profile-item-${p().id}`}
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
                  <Text
                    class="text-foreground font-semibold"
                    style={{
                      flexGrow: 1,
                      flexShrink: 1,
                      flexBasis: 110,
                      minWidth: 0,
                      maxWidth: "100%",
                    }}
                  >
                    {p().name}
                  </Text>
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
                    minWidth: 0,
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
                    {p().id}
                  </Text>
                  <If when={isSelected() && isDirty()}>
                    <StatusBadge label="Unsaved" tone="warn" />
                  </If>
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
            testID="profile-unsaved-confirm"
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
                {`Profile "${selectedId()}" has unsaved edits. Save before switching?`}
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
                  if (saveCurrentProfileDraft()) {
                    executePendingSwitch(target);
                  }
                }}
                testId="btn-profile-save-and-switch"
              />
              <ActionButton
                label="Discard Changes"
                variant="danger"
                onPress={() => executePendingSwitch(pending())}
                testId="btn-profile-discard-switch"
              />
              <ActionButton
                label="Cancel"
                variant="secondary"
                onPress={() => pendingSwitch.set(null)}
                testId="btn-profile-cancel-switch"
              />
            </View>
          </View>
        )}
      </If>

      <If when={editorError()}>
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

      <If
        when={selectedProfile()}
        else={
          <SectionCard title="No Profile Selected" subtitle="Create or select a Profile to edit." />
        }
      >
        {(prof) => (
          <View style={{ gap: terminal ? 8 : 12, minWidth: 0 }}>
            <SectionCard
              title={`Edit Profile: ${prof().id}`}
              subtitle={
                prof().mode === "composed"
                  ? "Composed from Sources and orthogonal Modules"
                  : "Passthrough native sing-box JSON with optional overlay Modules"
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
                  <If when={isDirty()}>
                    <StatusBadge label="Unsaved Changes" tone="warn" testId="badge-profile-dirty" />
                  </If>
                  <ActionButton
                    label="Save Profile"
                    variant="primary"
                    onPress={() => {
                      saveCurrentProfileDraft();
                    }}
                    testId="btn-save-profile"
                  />
                  <If when={isDirty()}>
                    <ActionButton
                      label="Revert"
                      variant="ghost"
                      onPress={() => {
                        loadCleanProfile(prof());
                        invalidateCompileOutputs();
                      }}
                    />
                  </If>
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
                    <FieldInput
                      label="Name"
                      value={draftName()}
                      onChange={updateDraftName}
                      testId="input-profile-name"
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
                      label="Notes"
                      value={draftNotes()}
                      placeholder="Optional notes"
                      onChange={updateDraftNotes}
                    />
                  </View>
                </View>

                <If when={draftMode() === "composed"}>
                  <View style={{ gap: 10, minWidth: 0 }}>
                    <View style={{ gap: 6, minWidth: 0 }}>
                      <Text
                        class="text-foreground font-semibold"
                        style={{ flexShrink: 1, minWidth: 0 }}
                      >
                        Attached Sources ({draftSources().length})
                      </Text>
                      <View
                        style={{
                          flexDirection: "row",
                          flexWrap: "wrap",
                          gap: 6,
                          minWidth: 0,
                        }}
                      >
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
                                onPress={() => toggleDraftSource(id())}
                                testId={`chip-profile-source-${id()}`}
                              />
                            );
                          }}
                        </Each>
                        <If when={store.sources().length === 0}>
                          <Text
                            class="text-muted-foreground"
                            style={{ flexShrink: 1, minWidth: 0 }}
                          >
                            No Sources configured yet. Add one in the Sources screen.
                          </Text>
                        </If>
                      </View>
                    </View>

                    <View style={{ gap: 8, minWidth: 0 }}>
                      <Text
                        class="text-foreground font-semibold"
                        style={{ flexShrink: 1, minWidth: 0 }}
                      >
                        Attached Modules ({draftModules().length})
                      </Text>
                      <Each of={MODULE_KINDS} key={(k) => k}>
                        {(kind) => {
                          const modsOfKind = () =>
                            store.modules().filter((m) => m.kind === kind());
                          return (
                            <View
                              class="border border-border rounded"
                              style={{
                                padding: terminal ? 6 : 8,
                                gap: 6,
                                minWidth: 0,
                                overflow: "hidden",
                              }}
                            >
                              <Text
                                class="text-muted-foreground font-semibold"
                                style={{ fontSize: 12, flexShrink: 1, minWidth: 0 }}
                              >
                                {KIND_LABELS[kind()]} ({modsOfKind().length})
                              </Text>
                              <View
                                style={{
                                  flexDirection: "row",
                                  flexWrap: "wrap",
                                  gap: 6,
                                  minWidth: 0,
                                }}
                              >
                                <Each of={modsOfKind()} key={(m) => `${m.kind}/${m.id}`}>
                                  {(m) => (
                                    <ChipButton
                                      label={`${m().name} (${m().id})`}
                                      active={hasModuleRef(draftModules(), kind(), m().id)}
                                      onPress={() => toggleDraftModule(kind(), m().id)}
                                      testId={`chip-profile-mod-${kind()}-${m().id}`}
                                    />
                                  )}
                                </Each>
                                <If when={modsOfKind().length === 0}>
                                  <Text
                                    class="text-muted-foreground"
                                    style={{ fontSize: 12, flexShrink: 1, minWidth: 0 }}
                                  >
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
                  <View style={{ gap: 10, minWidth: 0 }}>
                    <View style={{ gap: 8, minWidth: 0 }}>
                      <Text
                        class="text-foreground font-semibold"
                        style={{ flexShrink: 1, minWidth: 0 }}
                      >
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
                                style={{
                                  padding: terminal ? 6 : 8,
                                  gap: 6,
                                  minWidth: 0,
                                  overflow: "hidden",
                                }}
                              >
                                <Text
                                  class="text-muted-foreground font-semibold"
                                  style={{ fontSize: 12, flexShrink: 1, minWidth: 0 }}
                                >
                                  {KIND_LABELS[kind()]}
                                </Text>
                                <View
                                  style={{
                                    flexDirection: "row",
                                    flexWrap: "wrap",
                                    gap: 6,
                                    minWidth: 0,
                                  }}
                                >
                                  <Each of={modsOfKind()} key={(m) => `${m.kind}/${m.id}`}>
                                    {(m) => (
                                      <ChipButton
                                        label={`${m().name} (${m().id})`}
                                        active={hasModuleRef(
                                          draftOverlayModules(),
                                          kind(),
                                          m().id,
                                        )}
                                        onPress={() => toggleDraftOverlayModule(kind(), m().id)}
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

                    <View style={{ minWidth: 0, width: "100%", overflow: "hidden" }}>
                      <FieldInput
                        label="Base sing-box JSON"
                        value={draftPassthroughJson()}
                        onChange={updateDraftPassthroughJson}
                        multiline
                        testId="input-passthrough-json"
                      />
                    </View>
                  </View>
                </If>
              </View>
            </SectionCard>

            <SectionCard
              title="Compile, Diff & Verify"
              subtitle="Deterministic Compiled Config generation, sing-box check, and Source Map error attribution"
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
                      void handleApplyAndRun("start");
                    }}
                    testId="btn-apply-start"
                  />
                  <ActionButton
                    label="Apply & Reload"
                    variant="secondary"
                    disabled={store.busy()}
                    onPress={() => {
                      void handleApplyAndRun("reload");
                    }}
                    testId="btn-apply-reload"
                  />
                </View>
              }
            >
              <If
                when={compileResult()}
                else={
                  <Text
                    class="text-muted-foreground"
                    style={{ flexShrink: 1, minWidth: 0 }}
                  >
                    {isDirty()
                      ? 'Draft modified — press "Compile Preview" or "Run sing-box check" to evaluate your current unsaved draft, or "Apply & Start / Reload" to save and run.'
                      : 'Press "Compile Preview" to generate the deterministic Compiled Config, inspect Source Map diagnostics, or diff against the previous build.'}
                  </Text>
                }
              >
                {(res) => (
                  <View style={{ gap: 10, minWidth: 0 }}>
                    <View
                      style={{
                        flexDirection: "row",
                        flexWrap: "wrap",
                        alignItems: "center",
                        gap: 8,
                        minWidth: 0,
                      }}
                    >
                      <If when={isDirty()}>
                        <StatusBadge label="Draft Preview (Unsaved)" tone="warn" />
                      </If>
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

                    <View style={{ gap: 4, minWidth: 0, overflow: "hidden" }}>
                      <KeyValueRow label="SHA-256" value={res().sha256} mono />
                      <KeyValueRow
                        label="Compiled Path"
                        value={res().compiledPath || "(in-memory draft preview)"}
                        mono
                      />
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
                          style={{
                            padding: terminal ? 6 : 10,
                            gap: 6,
                            minWidth: 0,
                            overflow: "hidden",
                          }}
                        >
                          <View
                            style={{
                              flexDirection: "row",
                              flexWrap: "wrap",
                              alignItems: "center",
                              gap: 8,
                              minWidth: 0,
                            }}
                          >
                            <StatusBadge
                              label={chk().ok ? "Verified" : "Validation Error"}
                              tone={chk().ok ? "ok" : "error"}
                            />
                            <Text
                              class="text-muted-foreground"
                              style={{
                                fontSize: 12,
                                flexShrink: 1,
                                minWidth: 0,
                                maxWidth: "100%",
                              }}
                            >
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
                                  padding: terminal ? 6 : 8,
                                  flexDirection: "row",
                                  flexWrap: "wrap",
                                  alignItems: "center",
                                  gap: 8,
                                  minWidth: 0,
                                  overflow: "hidden",
                                }}
                              >
                                <Text
                                  class="text-foreground font-semibold"
                                  style={{ flexShrink: 1, minWidth: 0 }}
                                >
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
                            <View style={{ minWidth: 0, width: "100%", overflow: "hidden" }}>
                              <Text
                                class="text-destructive"
                                style={{
                                  fontFamily: "monospace",
                                  fontSize: 12,
                                  flexShrink: 1,
                                  minWidth: 0,
                                  maxWidth: "100%",
                                }}
                              >
                                {chk().errorSummary || chk().stderr}
                              </Text>
                            </View>
                          </If>

                          <If when={deprecatedIssues().length > 0}>
                            <View style={{ gap: 4, minWidth: 0, overflow: "hidden" }}>
                              <Text
                                class="text-foreground font-semibold"
                                style={{ fontSize: 12, flexShrink: 1, minWidth: 0 }}
                              >
                                Tier 3 Deprecation Guardrails ({deprecatedIssues().length})
                              </Text>
                              <Each of={deprecatedIssues()} key="index">
                                {(issue) => (
                                  <Text
                                    class="text-destructive"
                                    style={{
                                      fontFamily: "monospace",
                                      fontSize: 12,
                                      flexShrink: 1,
                                      minWidth: 0,
                                      maxWidth: "100%",
                                    }}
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
                      <View style={{ gap: 6, minWidth: 0 }}>
                        <Text
                          class="text-foreground font-semibold"
                          style={{ flexShrink: 1, minWidth: 0 }}
                        >
                          Compile Diagnostics ({compiledDiagnostics().length})
                        </Text>
                        <Each of={compiledDiagnostics()} key="index">
                          {(diag) => (
                            <View
                              class="border border-border rounded bg-card"
                              style={{
                                padding: terminal ? 6 : 8,
                                gap: 4,
                                minWidth: 0,
                                overflow: "hidden",
                              }}
                            >
                              <View
                                style={{
                                  flexDirection: "row",
                                  flexWrap: "wrap",
                                  alignItems: "center",
                                  gap: 6,
                                  minWidth: 0,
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
                                      style={{
                                        fontFamily: "monospace",
                                        fontSize: 12,
                                        flexShrink: 1,
                                        minWidth: 0,
                                        maxWidth: "100%",
                                      }}
                                    >
                                      {ptr()}
                                    </Text>
                                  )}
                                </If>
                              </View>
                              <Text
                                class="text-foreground"
                                style={{
                                  fontSize: 13,
                                  flexShrink: 1,
                                  minWidth: 0,
                                  maxWidth: "100%",
                                }}
                              >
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
                        minWidth: 0,
                        maxWidth: "100%",
                      }}
                    >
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
                        <StatusBadge
                          label={`${allJsonLines().length} lines`}
                          tone="muted"
                        />
                      </View>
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
                      <View style={{ gap: 6, minWidth: 0 }}>
                        <If when={allJsonLines().length > 40 || jsonSearchQuery().length > 0}>
                          <FieldInput
                            label="Filter Compiled Lines"
                            value={jsonSearchQuery()}
                            placeholder="Find tag, domain, rule_set, server..."
                            onChange={(v) => {
                              jsonSearchQuery.set(v);
                              jsonWindowStart.set(0);
                            }}
                            testId="input-compiled-json-search"
                          />
                        </If>

                        <If when={filteredJsonLines().length > previewWindowSize}>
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
                              class="text-muted-foreground"
                              style={{
                                fontSize: 12,
                                flexShrink: 1,
                                minWidth: 0,
                                maxWidth: "100%",
                              }}
                            >
                              {`Showing lines ${clampedJsonWindowStart() + 1}–${Math.min(
                                clampedJsonWindowStart() + previewWindowSize,
                                filteredJsonLines().length,
                              )} of ${filteredJsonLines().length}`}
                            </Text>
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
                              <ActionButton
                                label="Top"
                                variant="ghost"
                                disabled={clampedJsonWindowStart() === 0}
                                onPress={() => jsonWindowStart.set(0)}
                              />
                              <ActionButton
                                label="Prev"
                                variant="secondary"
                                disabled={clampedJsonWindowStart() === 0}
                                onPress={() =>
                                  jsonWindowStart.set(
                                    Math.max(0, clampedJsonWindowStart() - previewWindowSize),
                                  )
                                }
                              />
                              <ActionButton
                                label="Next"
                                variant="secondary"
                                disabled={
                                  clampedJsonWindowStart() + previewWindowSize >=
                                  filteredJsonLines().length
                                }
                                onPress={() =>
                                  jsonWindowStart.set(
                                    Math.min(
                                      Math.max(0, filteredJsonLines().length - previewWindowSize),
                                      clampedJsonWindowStart() + previewWindowSize,
                                    ),
                                  )
                                }
                              />
                              <ActionButton
                                label="Bottom"
                                variant="ghost"
                                disabled={
                                  clampedJsonWindowStart() + previewWindowSize >=
                                  filteredJsonLines().length
                                }
                                onPress={() =>
                                  jsonWindowStart.set(
                                    Math.max(0, filteredJsonLines().length - previewWindowSize),
                                  )
                                }
                              />
                            </View>
                          </View>
                        </If>

                        <Scroll
                          class="bg-muted/30 border border-border rounded"
                          style={{
                            maxHeight: terminal ? 220 : 360,
                            minWidth: 0,
                            width: "100%",
                            overflow: "hidden",
                          }}
                          contentStyle={{
                            padding: terminal ? 4 : 8,
                            minWidth: 0,
                          }}
                        >
                          <If
                            when={visibleJsonLines().length > 0}
                            else={
                              <Text
                                class="text-muted-foreground"
                                style={{ flexShrink: 1, minWidth: 0 }}
                              >
                                No lines match the current filter.
                              </Text>
                            }
                          >
                            <View style={{ gap: 1, minWidth: 0, width: "100%", overflow: "hidden" }}>
                              <Each of={visibleJsonLines()} key={(line) => line.lineNumber}>
                                {(line) => (
                                  <View
                                    style={{
                                      flexDirection: "row",
                                      alignItems: "flex-start",
                                      minWidth: 0,
                                      width: "100%",
                                      overflow: "hidden",
                                    }}
                                  >
                                    <Text
                                      class="text-muted-foreground"
                                      style={{
                                        fontFamily: "monospace",
                                        fontSize: 12,
                                        flexShrink: 1,
                                        minWidth: 0,
                                      }}
                                    >
                                      {`${String(line().lineNumber).padStart(4, " ")} │ `}
                                    </Text>
                                    <Text
                                      class="text-foreground"
                                      style={{
                                        fontFamily: "monospace",
                                        fontSize: 12,
                                        flex: 1,
                                        flexShrink: 1,
                                        minWidth: 0,
                                      }}
                                    >
                                      {line().text}
                                    </Text>
                                  </View>
                                )}
                              </Each>
                            </View>
                          </If>
                        </Scroll>
                      </View>
                    </If>

                    <If when={previewTab() === "diff"}>
                      <If
                        when={Boolean(res().previousJson)}
                        else={
                          <Text
                            class="text-muted-foreground"
                            style={{ flexShrink: 1, minWidth: 0 }}
                          >
                            No previous Compiled Config on disk for diffing.
                          </Text>
                        }
                      >
                        <If
                          when={diffLines().length > 0}
                          else={
                            <Text
                              class="text-muted-foreground"
                              style={{ flexShrink: 1, minWidth: 0 }}
                            >
                              Compiled Config is byte-identical to the previous build.
                            </Text>
                          }
                        >
                          <View style={{ gap: 6, minWidth: 0 }}>
                            <If when={diffLines().length > previewWindowSize}>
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
                                  class="text-muted-foreground"
                                  style={{
                                    fontSize: 12,
                                    flexShrink: 1,
                                    minWidth: 0,
                                    maxWidth: "100%",
                                  }}
                                >
                                  {`Showing diff rows ${clampedDiffWindowStart() + 1}–${Math.min(
                                    clampedDiffWindowStart() + previewWindowSize,
                                    diffLines().length,
                                  )} of ${diffLines().length}`}
                                </Text>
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
                                  <ActionButton
                                    label="Top"
                                    variant="ghost"
                                    disabled={clampedDiffWindowStart() === 0}
                                    onPress={() => diffWindowStart.set(0)}
                                  />
                                  <ActionButton
                                    label="Prev"
                                    variant="secondary"
                                    disabled={clampedDiffWindowStart() === 0}
                                    onPress={() =>
                                      diffWindowStart.set(
                                        Math.max(0, clampedDiffWindowStart() - previewWindowSize),
                                      )
                                    }
                                  />
                                  <ActionButton
                                    label="Next"
                                    variant="secondary"
                                    disabled={
                                      clampedDiffWindowStart() + previewWindowSize >=
                                      diffLines().length
                                    }
                                    onPress={() =>
                                      diffWindowStart.set(
                                        Math.min(
                                          Math.max(0, diffLines().length - previewWindowSize),
                                          clampedDiffWindowStart() + previewWindowSize,
                                        ),
                                      )
                                    }
                                  />
                                  <ActionButton
                                    label="Bottom"
                                    variant="ghost"
                                    disabled={
                                      clampedDiffWindowStart() + previewWindowSize >=
                                      diffLines().length
                                    }
                                    onPress={() =>
                                      diffWindowStart.set(
                                        Math.max(0, diffLines().length - previewWindowSize),
                                      )
                                    }
                                  />
                                </View>
                              </View>
                            </If>

                            <Scroll
                              class="bg-muted/30 border border-border rounded"
                              style={{
                                maxHeight: terminal ? 220 : 360,
                                minWidth: 0,
                                width: "100%",
                                overflow: "hidden",
                              }}
                              contentStyle={{
                                padding: terminal ? 4 : 8,
                                minWidth: 0,
                              }}
                            >
                              <View
                                style={{
                                  gap: 2,
                                  minWidth: 0,
                                  width: "100%",
                                  overflow: "hidden",
                                }}
                              >
                                <Each of={visibleDiffLines()} key="index">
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
                                      <View
                                        style={{
                                          flexDirection: "row",
                                          alignItems: "flex-start",
                                          minWidth: 0,
                                          width: "100%",
                                          overflow: "hidden",
                                        }}
                                      >
                                        <Text
                                          class={color() ? undefined : "text-muted-foreground"}
                                          style={{
                                            fontFamily: "monospace",
                                            fontSize: 12,
                                            color: color(),
                                            flexShrink: 1,
                                            minWidth: 0,
                                          }}
                                        >
                                          {prefix()}
                                        </Text>
                                        <Text
                                          class={color() ? undefined : "text-foreground"}
                                          style={{
                                            fontFamily: "monospace",
                                            fontSize: 12,
                                            color: color(),
                                            flex: 1,
                                            flexShrink: 1,
                                            minWidth: 0,
                                          }}
                                        >
                                          {line().text}
                                        </Text>
                                      </View>
                                    );
                                  }}
                                </Each>
                              </View>
                            </Scroll>
                          </View>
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
                  flexBasis: 270,
                  minWidth: 0,
                  maxWidth: "100%",
                }
          }
        >
          {profileListSection}
        </View>
        {editorAndCompileArea}
      </View>
    </View>
  );
}
