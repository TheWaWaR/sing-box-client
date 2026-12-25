import { computed, Text, View } from "nsh";
import { Button } from "nsh/base";
import { isAvailable } from "nsh/desktop";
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
  MODULE_KINDS,
  type ArrayPatchMode,
  type ArrayPatchOp,
  type DetourBinding,
  type DnsModuleData,
  type GroupSpec,
  type GroupsModuleData,
  type InfraModuleData,
  type IngressModuleData,
  type ModuleKind,
  type ModuleRecord,
  type NodeFilter,
  type PatchModuleData,
  type RoutingModuleData,
  type SourceOrigin,
} from "../types";
import {
  getModulesDraftSession,
  hasJsoncComments,
  parseJsoncObject,
  parseJsoncValue,
  parseRawModuleJsonc,
  type ArrayPatchOpDraft,
  type ConditionRowDraft,
  type DetourBindingDraft,
  type GroupDraft,
  type ModulesPendingSwitch,
  type NodeFilterDraft,
  type PipelineRuleDraft,
} from "./authoringDrafts";

const KIND_META: Record<ModuleKind, { label: string; short: string; desc: string }> = {
  ingress: {
    label: "Ingress",
    short: "Ing",
    desc: "Inbounds (Mixed, SOCKS, HTTP, TUN) and System Proxy Intent",
  },
  groups: {
    label: "Groups",
    short: "Grp",
    desc: "Selector / URL-test groups, NodeFilters, and Detour Bindings",
  },
  routing: {
    label: "Routing",
    short: "Rte",
    desc: "Ordered pipeline rules (ADR-0003), rule_set, and final outbound",
  },
  dns: {
    label: "DNS",
    short: "DNS",
    desc: "Typed sing-box >= 1.14 DNS servers and ordered DNS pipeline rules",
  },
  infra: {
    label: "Infra",
    short: "Inf",
    desc: "Log, NTP, certificate store, cache_file, and shared runtime services",
  },
  patch: {
    label: "Patch",
    short: "Pat",
    desc: "RFC 7396 merge patch and explicit JSON Pointer array operations",
  },
};

const ROUTE_NON_FINAL_ACTIONS = ["sniff", "resolve", "route-options"] as const;
const ROUTE_FINAL_ACTIONS = ["route", "reject", "hijack-dns", "bypass"] as const;
const ALL_ROUTE_ACTIONS = [...ROUTE_NON_FINAL_ACTIONS, ...ROUTE_FINAL_ACTIONS] as const;

const DNS_NON_FINAL_ACTIONS = ["evaluate"] as const;
const DNS_FINAL_ACTIONS = ["route", "respond", "reject", "predefined"] as const;
const ALL_DNS_ACTIONS = [...DNS_FINAL_ACTIONS, ...DNS_NON_FINAL_ACTIONS] as const;

const DNS_SERVER_TYPES = [
  "local",
  "hosts",
  "udp",
  "tcp",
  "tls",
  "https",
  "h3",
  "quic",
  "dhcp",
  "fakeip",
  "tailscale",
  "resolved",
] as const;

const LOG_LEVELS = ["trace", "debug", "info", "warn", "error", "fatal", "panic"] as const;
const CERT_STORES = ["system", "mozilla", "chrome", "none"] as const;
const ARRAY_PATCH_MODES: readonly ArrayPatchMode[] = ["prepend", "append", "replace"];

const ROUTE_QUICK_CONDITION_KEYS = [
  "domain",
  "domain_suffix",
  "domain_regex",
  "ip_cidr",
  "rule_set",
  "protocol",
  "process_name",
  "port",
  "clash_mode",
  "ip_is_private",
  "invert",
] as const;

const DNS_QUICK_CONDITION_KEYS = [
  "domain",
  "domain_suffix",
  "domain_regex",
  "rule_set",
  "query_type",
  "clash_mode",
  "source_ip_cidr",
  "ip_is_private",
  "invert",
] as const;

const ROUTE_ACTION_KEYS: Record<string, true> = {
  action: true,
  outbound: true,
  method: true,
  server: true,
};
const DNS_ACTION_KEYS: Record<string, true> = {
  action: true,
  server: true,
  method: true,
};

// Regex list keys MUST use newline separation so `{m,n}` quantifiers and commas inside
// patterns are never split into broken fragments (F-4).
const LINE_LIST_CONDITION_KEYS: Record<string, true> = {
  domain_regex: true,
  process_path_regex: true,
};

// Non-regex list keys where commas cannot appear inside individual entries.
const LIST_CONDITION_KEYS: Record<string, true> = {
  domain: true,
  domain_suffix: true,
  domain_keyword: true,
  ip_cidr: true,
  source_ip_cidr: true,
  rule_set: true,
  protocol: true,
  process_name: true,
  process_path: true,
  port_range: true,
  source_port_range: true,
  inbound: true,
  network: true,
  query_type: true,
};

const NUMERIC_CONDITION_KEYS: Record<string, true> = {
  port: true,
  source_port: true,
};
const BOOLEAN_CONDITION_KEYS: Record<string, true> = {
  ip_is_private: true,
  invert: true,
  disable_cache: true,
  no_drop: true,
};

function splitCsv(text: string): string[] {
  return text
    .split(",")
    .map((part) => part.trim())
    .filter((part) => part.length > 0);
}

function splitLines(text: string): string[] {
  return text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
}

function splitCsvOrLines(text: string): string[] {
  return text
    .split(/[,\r\n]+/)
    .map((part) => part.trim())
    .filter((part) => part.length > 0);
}

function toggleInList(list: readonly string[], item: string): string[] {
  return list.includes(item) ? list.filter((x) => x !== item) : [...list, item];
}

function moveItem<T>(list: readonly T[], index: number, delta: number): T[] {
  const target = index + delta;
  if (target < 0 || target >= list.length) return [...list];
  const copy = [...list];
  const [moved] = copy.splice(index, 1);
  if (moved !== undefined) {
    copy.splice(target, 0, moved);
  }
  return copy;
}

function formatConditionValue(key: string, value: unknown): string {
  if (typeof value === "string") return value;
  if (typeof value === "boolean" || typeof value === "number") return String(value);
  if (Array.isArray(value)) {
    if (LINE_LIST_CONDITION_KEYS[key]) {
      if (value.length === 0) return "[]";
      if (value.every((v) => typeof v === "string" && !v.includes("\n"))) {
        return (value as string[]).join("\n");
      }
      return JSON.stringify(value);
    }
    const allPrimitive = value.every(
      (v) => typeof v === "string" || typeof v === "number",
    );
    if (allPrimitive && value.length > 0) {
      return value.map((v) => String(v)).join(", ");
    }
    return JSON.stringify(value);
  }
  return JSON.stringify(value);
}

function parseConditionValue(key: string, rawInput: string): unknown {
  const trimmed = rawInput.trim();

  if (LINE_LIST_CONDITION_KEYS[key]) {
    if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
      try {
        const parsed = parseJsoncValue(trimmed);
        if (Array.isArray(parsed) && parsed.every((item) => typeof item === "string")) {
          return parsed;
        }
      } catch {
        // Treat as raw regex character class (e.g. `[a-z0-9]{1,3}`) rather than JSON array.
      }
    }
    const lines = splitLines(rawInput);
    if (lines.length === 0) return "";
    return lines.length === 1 ? lines[0]! : lines;
  }

  if (trimmed.startsWith("[") || trimmed.startsWith("{")) {
    return parseJsoncValue(trimmed);
  }
  if (trimmed === "true") return true;
  if (trimmed === "false") return false;
  if (BOOLEAN_CONDITION_KEYS[key]) {
    return trimmed === "1" || trimmed.toLowerCase() === "yes" || trimmed.toLowerCase() === "true";
  }
  if (NUMERIC_CONDITION_KEYS[key]) {
    if (trimmed.includes(",") || trimmed.includes("\n")) {
      const nums = splitCsvOrLines(trimmed).map((item) => {
        const n = Number.parseInt(item, 10);
        if (!Number.isFinite(n)) throw new Error(`Invalid number "${item}" for condition "${key}"`);
        return n;
      });
      return nums.length === 1 ? nums[0] : nums;
    }
    const n = Number.parseInt(trimmed, 10);
    if (!Number.isFinite(n)) throw new Error(`Invalid number "${trimmed}" for condition "${key}"`);
    return n;
  }
  if (LIST_CONDITION_KEYS[key] && (trimmed.includes(",") || trimmed.includes("\n"))) {
    return splitCsvOrLines(trimmed);
  }
  return trimmed;
}

function ruleToDraft(rule: Record<string, unknown>, isDns: boolean): PipelineRuleDraft {
  const reserved = isDns ? DNS_ACTION_KEYS : ROUTE_ACTION_KEYS;
  const action =
    typeof rule.action === "string" && rule.action.length > 0 ? rule.action : "route";
  const outbound = typeof rule.outbound === "string" ? rule.outbound : "";
  const server = typeof rule.server === "string" ? rule.server : "";
  const method = typeof rule.method === "string" ? rule.method : "";
  const conditions: ConditionRowDraft[] = [];
  for (const [k, v] of Object.entries(rule)) {
    if (reserved[k]) continue;
    conditions.push({ key: k, valueText: formatConditionValue(k, v) });
  }
  return {
    action,
    outbound,
    server,
    method,
    conditions,
    newCondKey: "domain_suffix",
    newCondValue: "",
  };
}

function draftToRule(draft: PipelineRuleDraft, isDns: boolean): Record<string, unknown> {
  const obj: Record<string, unknown> = {};
  for (const cond of draft.conditions) {
    const key = cond.key.trim();
    if (!key) continue;
    obj[key] = parseConditionValue(key, cond.valueText);
  }
  obj.action = draft.action;
  if (isDns) {
    if ((draft.action === "route" || draft.action === "evaluate") && draft.server.trim()) {
      obj.server = draft.server.trim();
    }
    if (draft.action === "reject" && draft.method.trim()) {
      obj.method = draft.method.trim();
    }
  } else {
    // sing-box >= 1.14 supports target `outbound` on both `route` and scoped `bypass` rules (F-4).
    if ((draft.action === "route" || draft.action === "bypass") && draft.outbound.trim()) {
      obj.outbound = draft.outbound.trim();
    }
    if (draft.action === "reject" && draft.method.trim()) {
      obj.method = draft.method.trim();
    }
    if (draft.action === "resolve" && draft.server.trim()) {
      obj.server = draft.server.trim();
    }
  }
  return obj;
}

function createDefaultModule(
  kind: ModuleKind,
  id: string,
  name: string,
  notes: string | null,
): ModuleRecord {
  switch (kind) {
    case "ingress":
      return {
        id,
        name,
        notes,
        kind: "ingress",
        data: {
          inbounds: [
            {
              type: "mixed",
              tag: "mixed-in",
              listen: "127.0.0.1",
              listen_port: 7890,
            },
          ],
          system_proxy: {
            enabled: false,
            host: "127.0.0.1",
            port: 7890,
            bypass_domains: ["localhost", "127.0.0.1", "::1"],
          },
        },
      };
    case "groups":
      return {
        id,
        name,
        notes,
        kind: "groups",
        data: {
          groups: [
            {
              tag: "proxy",
              kind: "selector",
              explicit_members: ["auto", "direct"],
              filters: [
                {
                  sources: [],
                  outbound_types: [],
                  include_regex: null,
                  exclude_regex: null,
                  include_endpoints: true,
                },
              ],
              default: "auto",
              empty_fallback: "direct",
            },
            {
              tag: "auto",
              kind: "url_test",
              explicit_members: [],
              filters: [
                {
                  sources: [],
                  outbound_types: [],
                  include_regex: null,
                  exclude_regex: null,
                  include_endpoints: false,
                },
              ],
              url: "https://www.gstatic.com/generate_204",
              interval: "3m",
              tolerance: 50,
              empty_fallback: "direct",
            },
          ],
          detour_bindings: [],
          extra_outbounds: [{ type: "direct", tag: "direct" }],
          extra_endpoints: [],
        },
      };
    case "routing":
      return {
        id,
        name,
        notes,
        kind: "routing",
        data: {
          rules: [
            { action: "sniff" },
            { protocol: "dns", action: "hijack-dns" },
            { ip_is_private: true, action: "route", outbound: "direct" },
          ],
          rule_set: [],
          final_outbound: "proxy",
          options: { auto_detect_interface: true },
        },
      };
    case "dns":
      return {
        id,
        name,
        notes,
        kind: "dns",
        data: {
          servers: [
            { tag: "local", type: "local" },
            { tag: "remote", type: "https", server: "1.1.1.1", detour: "proxy" },
          ],
          rules: [],
          final_server: "remote",
          options: {},
        },
      };
    case "infra":
      return {
        id,
        name,
        notes,
        kind: "infra",
        data: {
          log: { level: "info", timestamp: true },
          ntp: null,
          certificate: { store: "system" },
          certificate_providers: [],
          http_clients: [],
          network_namespaces: [],
          cache_file: { enabled: true },
          services: [],
          experimental_extra: {},
        },
      };
    case "patch":
      return {
        id,
        name,
        notes,
        kind: "patch",
        data: {
          merge: {},
          array_ops: [],
        },
      };
  }
}

function uniqueInboundTag(inbounds: readonly Record<string, unknown>[], baseTag: string): string {
  const existing = new Set(inbounds.map((item) => String(item.tag ?? "")));
  if (!existing.has(baseTag)) return baseTag;
  let n = 2;
  while (existing.has(`${baseTag}-${n}`)) {
    n += 1;
  }
  return `${baseTag}-${n}`;
}

export function ModulesScreen(props: { store: AppStore }) {
  const store = props.store;
  const terminal = isTerminal();
  const desktopAvailable =
    typeof isAvailable === "function"
      ? (isAvailable as unknown as () => boolean)()
      : Boolean(isAvailable);
  const canUseExternalEditor = desktopAvailable && !terminal;

  const session = getModulesDraftSession(store);
  const {
    activeKind,
    selectedModuleId,
    editorMode,
    showNewForm,
    openingEditor,
    pendingSwitch,
    rawCommentsWarning,
    cleanStructuredSig,
    cleanRawJsonc,
    rawLoadedForKey,
    rawOrigin,
    lastRawSyncedStructuredSig,
    newModId,
    newModName,
    newModNotes,
    draftName,
    draftNotes,
    editorError,
    rawJsonc,
    rawError,
    checkingProfile,
    quickCheckResult,
    draftInbounds,
    draftProxyEnabled,
    draftProxyHost,
    draftProxyPort,
    draftProxyBypassText,
    draftGroups,
    draftDetours,
    draftExtraOutbounds,
    draftExtraEndpoints,
    draftRouteRules,
    draftRuleSets,
    draftFinalOutbound,
    draftRouteOptions,
    newRsTag,
    newRsType,
    newRsFormat,
    newRsLocation,
    newRsHttpClient,
    draftDnsServers,
    draftDnsRules,
    draftFinalServer,
    draftDnsOptions,
    newDnsTag,
    newDnsType,
    newDnsServer,
    newDnsDetour,
    draftLogLevel,
    draftLogTimestamp,
    draftLogExtra,
    draftNtpEnabled,
    draftNtpServer,
    draftNtpPort,
    draftNtpExtra,
    draftCertStore,
    draftCertExtra,
    draftCacheEnabled,
    draftCachePath,
    draftCacheExtra,
    draftInfraCounts,
    draftPatchMergeText,
    draftPatchOps,
  } = session;

  const modulesForKind = computed(() =>
    store.modules().filter((m) => m.kind === activeKind()),
  );

  const selectedModule = computed<ModuleRecord | null>(() => {
    const kind = activeKind();
    const id = selectedModuleId();
    return store.modules().find((m) => m.kind === kind && m.id === id) ?? null;
  });

  function computeStructuredSignature(): string {
    return JSON.stringify([
      activeKind(),
      selectedModuleId(),
      draftName(),
      draftNotes(),
      draftInbounds(),
      draftProxyEnabled(),
      draftProxyHost(),
      draftProxyPort(),
      draftProxyBypassText(),
      draftGroups(),
      draftDetours(),
      draftExtraOutbounds(),
      draftExtraEndpoints(),
      draftRouteRules(),
      draftRuleSets(),
      draftFinalOutbound(),
      draftRouteOptions(),
      draftDnsServers(),
      draftDnsRules(),
      draftFinalServer(),
      draftDnsOptions(),
      draftLogLevel(),
      draftLogTimestamp(),
      draftLogExtra(),
      draftNtpEnabled(),
      draftNtpServer(),
      draftNtpPort(),
      draftNtpExtra(),
      draftCertStore(),
      draftCertExtra(),
      draftCacheEnabled(),
      draftCachePath(),
      draftCacheExtra(),
      draftInfraCounts(),
      draftPatchMergeText(),
      draftPatchOps(),
    ]);
  }

  const structuredDirty = computed(() => {
    if (!selectedModule()) return false;
    return computeStructuredSignature() !== cleanStructuredSig();
  });

  const rawDirty = computed(() => {
    const cur = selectedModule();
    if (!cur) return false;
    const key = `${cur.kind}/${cur.id}`;
    if (rawLoadedForKey() !== key) return false;
    return rawJsonc() !== cleanRawJsonc();
  });

  const isDirty = computed(() => {
    if (!selectedModule()) return false;
    if (editorMode() === "raw") {
      return rawDirty() || structuredDirty();
    }
    return structuredDirty() || (rawOrigin() === "user_raw" && rawDirty());
  });

  function applyModuleToStructuredSignals(mod: ModuleRecord) {
    draftName.set(mod.name);
    draftNotes.set(mod.notes ?? "");

    switch (mod.kind) {
      case "ingress": {
        draftInbounds.set(mod.data.inbounds.map((ib) => ({ ...ib })));
        const sp = mod.data.system_proxy;
        draftProxyEnabled.set(Boolean(sp?.enabled));
        draftProxyHost.set(sp?.host || "127.0.0.1");
        draftProxyPort.set(String(sp?.port || 7890));
        draftProxyBypassText.set(
          (sp?.bypass_domains ?? ["localhost", "127.0.0.1", "::1"]).join(", "),
        );
        break;
      }
      case "groups": {
        draftGroups.set(
          mod.data.groups.map((g) => ({
            tag: g.tag,
            kind: g.kind,
            explicitMembersText: g.explicit_members.join(", "),
            filters: g.filters.map((f) => ({
              sources: [...f.sources],
              outboundTypesText: f.outbound_types.join(", "),
              includeRegex: f.include_regex ?? "",
              excludeRegex: f.exclude_regex ?? "",
              includeEndpoints: f.include_endpoints,
            })),
            defaultTag: g.default ?? "",
            emptyFallback: g.empty_fallback ?? "",
            url: g.url ?? "",
            interval: g.interval ?? "",
            toleranceText: g.tolerance != null ? String(g.tolerance) : "",
            idleTimeout: g.idle_timeout ?? "",
            interruptExistConnections: g.interrupt_exist_connections ?? null,
          })),
        );
        draftDetours.set(
          mod.data.detour_bindings.map((d) => ({
            id: d.id,
            targetSources: [...d.target_sources],
            targetTagsText: d.target_tags.join(", "),
            includeRegex: d.include_regex ?? "",
            detour: d.detour,
          })),
        );
        draftExtraOutbounds.set(mod.data.extra_outbounds.map((o) => ({ ...o })));
        draftExtraEndpoints.set(mod.data.extra_endpoints.map((e) => ({ ...e })));
        break;
      }
      case "routing": {
        draftRouteRules.set(mod.data.rules.map((r) => ruleToDraft(r, false)));
        draftRuleSets.set(mod.data.rule_set.map((rs) => ({ ...rs })));
        draftFinalOutbound.set(mod.data.final_outbound ?? "");
        draftRouteOptions.set({ ...mod.data.options });
        break;
      }
      case "dns": {
        draftDnsServers.set(mod.data.servers.map((s) => ({ ...s })));
        draftDnsRules.set(mod.data.rules.map((r) => ruleToDraft(r, true)));
        draftFinalServer.set(mod.data.final_server ?? "");
        draftDnsOptions.set({ ...mod.data.options });
        break;
      }
      case "infra": {
        const logObj = mod.data.log ?? {};
        draftLogLevel.set(typeof logObj.level === "string" ? logObj.level : "info");
        draftLogTimestamp.set(logObj.timestamp !== false);
        draftLogExtra.set({ ...logObj });

        const ntpObj = mod.data.ntp ?? null;
        draftNtpEnabled.set(Boolean(ntpObj && ntpObj.enabled !== false));
        draftNtpServer.set(
          ntpObj && typeof ntpObj.server === "string" ? ntpObj.server : "time.apple.com",
        );
        draftNtpPort.set(
          ntpObj && typeof ntpObj.server_port === "number" ? String(ntpObj.server_port) : "123",
        );
        draftNtpExtra.set(ntpObj ? { ...ntpObj } : {});

        const certObj = mod.data.certificate ?? {};
        draftCertStore.set(typeof certObj.store === "string" ? certObj.store : "system");
        draftCertExtra.set({ ...certObj });

        const cacheObj = mod.data.cache_file ?? {};
        draftCacheEnabled.set(Boolean(cacheObj.enabled));
        draftCachePath.set(typeof cacheObj.path === "string" ? cacheObj.path : "");
        draftCacheExtra.set({ ...cacheObj });

        draftInfraCounts.set({
          httpClients: mod.data.http_clients.map((x) => ({ ...x })),
          certProviders: mod.data.certificate_providers.map((x) => ({ ...x })),
          netNamespaces: mod.data.network_namespaces.map((x) => ({ ...x })),
          services: mod.data.services.map((x) => ({ ...x })),
          experimentalExtra: { ...mod.data.experimental_extra },
        });
        break;
      }
      case "patch": {
        draftPatchMergeText.set(
          mod.data.merge ? JSON.stringify(mod.data.merge, null, 2) : "{}",
        );
        draftPatchOps.set(
          mod.data.array_ops.map((op) => ({
            pointer: op.pointer,
            mode: op.mode,
            itemsText: JSON.stringify(op.items, null, 2),
          })),
        );
        break;
      }
    }
  }

  function readDiskRawSafe(kind: ModuleKind, id: string): string | null {
    try {
      return store.readModuleRaw(kind, id);
    } catch {
      return null;
    }
  }

  function loadRawFromDisk(kind: ModuleKind, id: string) {
    rawError.set(null);
    rawCommentsWarning.set(null);
    try {
      const diskText = store.readModuleRaw(kind, id);
      rawJsonc.set(diskText);
      cleanRawJsonc.set(diskText);
      rawLoadedForKey.set(`${kind}/${id}`);
      rawOrigin.set("clean");
      lastRawSyncedStructuredSig.set("");
    } catch (e) {
      rawError.set(String(e));
    }
  }

  function loadCleanModule(mod: ModuleRecord, syncRawBuffer: boolean) {
    editorError.set(null);
    rawError.set(null);
    rawCommentsWarning.set(null);
    pendingSwitch.set(null);
    selectedModuleId.set(mod.id);
    applyModuleToStructuredSignals(mod);
    cleanStructuredSig.set(computeStructuredSignature());
    lastRawSyncedStructuredSig.set("");

    if (syncRawBuffer) {
      loadRawFromDisk(mod.kind, mod.id);
    } else {
      rawJsonc.set("");
      cleanRawJsonc.set("");
      rawLoadedForKey.set("");
      rawOrigin.set("clean");
    }
  }

  function selectModuleImmediate(mod: ModuleRecord) {
    loadCleanModule(mod, editorMode() === "raw");
  }

  function resetModuleDrafts() {
    selectedModuleId.set("");
    pendingSwitch.set(null);
    rawCommentsWarning.set(null);
    cleanStructuredSig.set("");
    cleanRawJsonc.set("");
    rawLoadedForKey.set("");
    rawOrigin.set("clean");
    lastRawSyncedStructuredSig.set("");
    draftName.set("");
    draftNotes.set("");
    editorError.set(null);
    rawJsonc.set("");
    rawError.set(null);
    draftInbounds.set([]);
    draftProxyEnabled.set(false);
    draftProxyHost.set("127.0.0.1");
    draftProxyPort.set("7890");
    draftProxyBypassText.set("localhost, 127.0.0.1, ::1");
    draftGroups.set([]);
    draftDetours.set([]);
    draftExtraOutbounds.set([]);
    draftExtraEndpoints.set([]);
    draftRouteRules.set([]);
    draftRuleSets.set([]);
    draftFinalOutbound.set("");
    draftRouteOptions.set({});
    draftDnsServers.set([]);
    draftDnsRules.set([]);
    draftFinalServer.set("");
    draftDnsOptions.set({});
    draftLogLevel.set("info");
    draftLogTimestamp.set(true);
    draftLogExtra.set({});
    draftNtpEnabled.set(false);
    draftNtpServer.set("time.apple.com");
    draftNtpPort.set("123");
    draftNtpExtra.set({});
    draftCertStore.set("system");
    draftCertExtra.set({});
    draftCacheEnabled.set(true);
    draftCachePath.set("");
    draftCacheExtra.set({});
    draftInfraCounts.set({
      httpClients: [],
      certProviders: [],
      netNamespaces: [],
      services: [],
      experimentalExtra: {},
    });
    draftPatchMergeText.set("{}");
    draftPatchOps.set([]);
  }

  function switchKindImmediate(kind: ModuleKind) {
    activeKind.set(kind);
    showNewForm.set(false);
    pendingSwitch.set(null);
    editorError.set(null);
    rawError.set(null);
    rawCommentsWarning.set(null);
    const list = store.modules().filter((m) => m.kind === kind);
    if (list.length > 0) {
      selectModuleImmediate(list[0]!);
    } else {
      resetModuleDrafts();
    }
  }

  function requestSelectModule(mod: ModuleRecord) {
    if (mod.kind === activeKind() && mod.id === selectedModuleId()) {
      pendingSwitch.set(null);
      return;
    }
    if (isDirty()) {
      pendingSwitch.set({ type: "select_module", mod });
      return;
    }
    selectModuleImmediate(mod);
  }

  function requestSwitchKind(kind: ModuleKind) {
    if (kind === activeKind()) {
      pendingSwitch.set(null);
      return;
    }
    if (isDirty()) {
      pendingSwitch.set({ type: "switch_kind", kind });
      return;
    }
    switchKindImmediate(kind);
  }

  function requestToggleNewForm() {
    if (showNewForm()) {
      showNewForm.set(false);
      pendingSwitch.set(null);
      return;
    }
    if (isDirty()) {
      pendingSwitch.set({ type: "open_new_form" });
      return;
    }
    showNewForm.set(true);
  }

  function executePendingSwitch(target: ModulesPendingSwitch) {
    pendingSwitch.set(null);
    if (target.type === "select_module") {
      selectModuleImmediate(target.mod);
    } else if (target.type === "switch_kind") {
      switchKindImmediate(target.kind);
    } else {
      showNewForm.set(true);
    }
  }

  // Initialize once per AppStore session; preserve active drafts across tab switches & modals (F-3).
  if (!session.initialized) {
    session.initialized = true;
    const initialMods = modulesForKind();
    if (initialMods.length > 0) {
      selectModuleImmediate(initialMods[0]!);
    }
  } else if (!selectedModule() && !showNewForm()) {
    const fallbackMods = modulesForKind();
    if (fallbackMods.length > 0) {
      selectModuleImmediate(fallbackMods[0]!);
    } else if (selectedModuleId()) {
      resetModuleDrafts();
    }
  }

  function buildStructuredModule(cur: ModuleRecord): ModuleRecord {
    const base = {
      id: cur.id,
      name: draftName().trim() || cur.id,
      notes: draftNotes().trim() || null,
    };

    switch (cur.kind) {
      case "ingress": {
        const proxyPortRaw = draftProxyPort().trim();
        const portNum = /^\d+$/.test(proxyPortRaw)
          ? Number.parseInt(proxyPortRaw, 10)
          : Number.NaN;
        if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
          throw new Error("System Proxy port must be an integer between 1 and 65535.");
        }
        const validatedInbounds = draftInbounds().map((ib, idx) => {
          const ibType = String(ib.type ?? "").toLowerCase();
          if (ibType === "tun") {
            return ib;
          }
          const rawPort = ib.listen_port;
          let parsedPort: number;
          if (typeof rawPort === "number") {
            parsedPort = rawPort;
          } else if (typeof rawPort === "string" && /^\d+$/.test(rawPort.trim())) {
            parsedPort = Number.parseInt(rawPort.trim(), 10);
          } else {
            parsedPort = Number.NaN;
          }
          if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
            const label = String(ib.tag || ib.type || `#${idx + 1}`);
            throw new Error(
              `Inbound "${label}" listen_port must be an integer between 1 and 65535.`,
            );
          }
          return { ...ib, listen_port: parsedPort };
        });
        const data: IngressModuleData = {
          inbounds: validatedInbounds,
          system_proxy: {
            enabled: draftProxyEnabled(),
            host: draftProxyHost().trim() || "127.0.0.1",
            port: portNum,
            bypass_domains: splitCsv(draftProxyBypassText()),
          },
        };
        return { ...base, kind: "ingress", data };
      }

      case "groups": {
        const groups: GroupSpec[] = draftGroups().map((g) => {
          const filters: NodeFilter[] = g.filters.map((f) => ({
            sources: f.sources,
            outbound_types: splitCsv(f.outboundTypesText),
            include_regex: f.includeRegex.trim() || null,
            exclude_regex: f.excludeRegex.trim() || null,
            include_endpoints: f.includeEndpoints,
          }));
          const tolRaw = g.toleranceText.trim();
          let tolerance: number | null = null;
          if (tolRaw.length > 0) {
            const parsedTol = Number.parseInt(tolRaw, 10);
            if (!Number.isFinite(parsedTol) || parsedTol < 0) {
              throw new Error(`Invalid tolerance "${tolRaw}" on group "${g.tag}"`);
            }
            tolerance = parsedTol;
          }
          return {
            tag: g.tag.trim(),
            kind: g.kind,
            explicit_members: splitCsv(g.explicitMembersText),
            filters,
            default: g.defaultTag.trim() || null,
            interrupt_exist_connections: g.interruptExistConnections,
            url: g.url.trim() || null,
            interval: g.interval.trim() || null,
            tolerance,
            idle_timeout: g.idleTimeout.trim() || null,
            empty_fallback: g.emptyFallback.trim() || null,
          };
        });
        const detourBindings: DetourBinding[] = draftDetours().map((d) => ({
          id: d.id.trim(),
          target_sources: d.targetSources,
          target_tags: splitCsv(d.targetTagsText),
          include_regex: d.includeRegex.trim() || null,
          detour: d.detour.trim(),
        }));
        const data: GroupsModuleData = {
          groups,
          detour_bindings: detourBindings,
          extra_outbounds: draftExtraOutbounds(),
          extra_endpoints: draftExtraEndpoints(),
        };
        return { ...base, kind: "groups", data };
      }

      case "routing": {
        const rules = draftRouteRules().map((r) => draftToRule(r, false));
        const data: RoutingModuleData = {
          rules,
          rule_set: draftRuleSets(),
          final_outbound: draftFinalOutbound().trim() || null,
          options: draftRouteOptions(),
        };
        return { ...base, kind: "routing", data };
      }

      case "dns": {
        const rules = draftDnsRules().map((r) => draftToRule(r, true));
        const data: DnsModuleData = {
          servers: draftDnsServers(),
          rules,
          final_server: draftFinalServer().trim() || null,
          options: draftDnsOptions(),
        };
        return { ...base, kind: "dns", data };
      }

      case "infra": {
        const logObj: Record<string, unknown> = {
          ...draftLogExtra(),
          level: draftLogLevel(),
          timestamp: draftLogTimestamp(),
        };

        let ntpObj: Record<string, unknown> | null = null;
        if (draftNtpEnabled()) {
          const ntpPort = Number.parseInt(draftNtpPort().trim() || "123", 10);
          if (!Number.isFinite(ntpPort) || ntpPort < 1 || ntpPort > 65535) {
            throw new Error("NTP server port must be between 1 and 65535.");
          }
          ntpObj = {
            ...draftNtpExtra(),
            enabled: true,
            server: draftNtpServer().trim() || "time.apple.com",
            server_port: ntpPort,
          };
        }

        const certObj: Record<string, unknown> = {
          ...draftCertExtra(),
          store: draftCertStore(),
        };

        const cacheObj: Record<string, unknown> = {
          ...draftCacheExtra(),
          enabled: draftCacheEnabled(),
        };
        if (draftCachePath().trim()) {
          cacheObj.path = draftCachePath().trim();
        } else {
          delete cacheObj.path;
        }

        const extras = draftInfraCounts();
        const data: InfraModuleData = {
          log: logObj,
          ntp: ntpObj,
          certificate: certObj,
          certificate_providers: extras.certProviders,
          http_clients: extras.httpClients,
          network_namespaces: extras.netNamespaces,
          cache_file: cacheObj,
          services: extras.services,
          experimental_extra: extras.experimentalExtra,
        };
        return { ...base, kind: "infra", data };
      }

      case "patch": {
        const mergeRaw = draftPatchMergeText().trim();
        let mergeObj: Record<string, unknown> | null = null;
        if (mergeRaw.length > 0 && mergeRaw !== "null") {
          mergeObj = parseJsoncObject(mergeRaw, "Patch merge must be a JSON object.");
        }
        const arrayOps: ArrayPatchOp[] = draftPatchOps().map((op, idx) => {
          const ptr = op.pointer.trim();
          if (!ptr.startsWith("/")) {
            throw new Error(`Array patch #${idx + 1} pointer must start with "/".`);
          }
          const parsedItems = parseJsoncValue(op.itemsText.trim() || "[]");
          if (!Array.isArray(parsedItems)) {
            throw new Error(`Array patch #${idx + 1} items must be a JSON array.`);
          }
          return {
            pointer: ptr,
            mode: op.mode,
            items: parsedItems,
          };
        });
        const data: PatchModuleData = {
          merge: mergeObj,
          array_ops: arrayOps,
        };
        return { ...base, kind: "patch", data };
      }
    }
  }

  /**
   * Bidirectional in-memory conversion between Structured and Raw JSONC modes (F-3).
   * Never overwrites unsaved edits from stale disk content; blocks mode transition
   * with a visible error if the active buffer cannot currently be converted cleanly.
   */
  function switchEditorMode(mode: "structured" | "raw") {
    if (editorMode() === mode) return;
    const cur = selectedModule();
    if (!cur) {
      editorMode.set(mode);
      return;
    }

    const key = `${cur.kind}/${cur.id}`;

    if (mode === "raw") {
      editorError.set(null);
      rawError.set(null);

      // If no unsaved edits exist anywhere, load verbatim JSONC (preserving disk comments).
      if (!isDirty()) {
        loadRawFromDisk(cur.kind, cur.id);
        editorMode.set("raw");
        return;
      }

      // If raw JSONC was edited, converted to Structured, and no further structured
      // changes were made, keep the user's raw JSONC text (including unsaved comments) intact.
      if (
        rawLoadedForKey() === key &&
        lastRawSyncedStructuredSig() !== "" &&
        computeStructuredSignature() === lastRawSyncedStructuredSig()
      ) {
        editorMode.set("raw");
        return;
      }

      // Otherwise convert current in-memory Structured draft -> formatted JSON.
      try {
        const built = buildStructuredModule(cur);
        const diskBaseline =
          rawLoadedForKey() === key
            ? cleanRawJsonc()
            : (readDiskRawSafe(cur.kind, cur.id) ?? `${JSON.stringify(cur, null, 2)}\n`);
        cleanRawJsonc.set(diskBaseline);
        rawLoadedForKey.set(key);
        const formatted = `${JSON.stringify(built, null, 2)}\n`;
        rawJsonc.set(formatted);
        rawOrigin.set("from_structured");
        lastRawSyncedStructuredSig.set(computeStructuredSignature());
        rawCommentsWarning.set(
          hasJsoncComments(diskBaseline)
            ? "Note: Converted unsaved Structured edits into JSON. Saving Raw JSONC will replace comments from the file on disk (use Reload from Disk to restore original comments)."
            : null,
        );
        editorMode.set("raw");
      } catch (e) {
        editorError.set(String(e));
        store.showError(String(e));
      }
      return;
    }

    // Switching Raw JSONC -> Structured
    rawError.set(null);
    editorError.set(null);

    if (rawLoadedForKey() !== key || !rawDirty()) {
      if (!structuredDirty()) {
        applyModuleToStructuredSignals(cur);
        cleanStructuredSig.set(computeStructuredSignature());
      }
      rawCommentsWarning.set(null);
      editorMode.set("structured");
      return;
    }

    try {
      const parsedMod = parseRawModuleJsonc(rawJsonc(), cur.kind, cur.id);
      applyModuleToStructuredSignals(parsedMod);
      lastRawSyncedStructuredSig.set(computeStructuredSignature());
      rawCommentsWarning.set(
        hasJsoncComments(rawJsonc())
          ? "Note: Unsaved JSONC comments remain in the Raw JSONC buffer until edited here. Saving from Structured mode writes canonical JSON (switch back to Raw JSONC before saving to preserve comments)."
          : null,
      );
      editorMode.set("structured");
    } catch (e) {
      rawError.set(String(e));
      store.showError(String(e));
    }
  }

  function handleCreateModule() {
    const id = newModId().trim();
    const name = newModName().trim() || id;
    if (!id) {
      editorError.set("Module ID is required.");
      return;
    }
    try {
      const mod = createDefaultModule(activeKind(), id, name, newModNotes().trim() || null);
      store.saveModule(mod);
      newModId.set("");
      newModName.set("");
      newModNotes.set("");
      showNewForm.set(false);
      selectModuleImmediate(mod);
    } catch (e) {
      editorError.set(String(e));
      store.showError(String(e));
    }
  }

  function handleDeleteSelected() {
    const cur = selectedModule();
    if (!cur) return;
    try {
      store.deleteModule(cur.kind, cur.id);
      const remaining = store.modules().filter((m) => m.kind === activeKind());
      if (remaining.length > 0) {
        selectModuleImmediate(remaining[0]!);
      } else {
        resetModuleDrafts();
      }
    } catch (e) {
      store.showError(String(e));
    }
  }

  function handleSaveStructured(): boolean {
    const cur = selectedModule();
    if (!cur) return false;
    editorError.set(null);
    try {
      const next = buildStructuredModule(cur);
      store.saveModule(next);
      loadCleanModule(next, true);
      return true;
    } catch (e) {
      editorError.set(String(e));
      store.showError(String(e));
      return false;
    }
  }

  function handleSaveRaw(): boolean {
    const cur = selectedModule();
    if (!cur) return false;
    rawError.set(null);
    try {
      const updated = store.writeModuleRaw(cur.kind, cur.id, rawJsonc());
      loadCleanModule(updated, true);
      return true;
    } catch (e) {
      rawError.set(String(e));
      store.showError(String(e));
      return false;
    }
  }

  function saveCurrentModuleDraft(): boolean {
    return editorMode() === "structured" ? handleSaveStructured() : handleSaveRaw();
  }

  function handleReloadRawFromDisk() {
    const cur = selectedModule();
    if (!cur) return;
    loadCleanModule(cur, true);
  }

  async function handleOpenExternalEditor() {
    if (!canUseExternalEditor) {
      switchEditorMode("raw");
      store.showNotice(
        "External TTY $EDITOR is disabled in TUI mode; switched to built-in Raw JSONC editor.",
      );
      return;
    }
    if (openingEditor()) return;

    const cur = selectedModule();
    if (!cur) return;
    const targetKind = cur.kind;
    const targetId = cur.id;
    editorError.set(null);
    rawError.set(null);

    // Validate & persist any unsaved draft before spawning $EDITOR so changes are never discarded (F-1).
    if (isDirty()) {
      const saved = saveCurrentModuleDraft();
      if (!saved) return;
    }

    openingEditor.set(true);
    try {
      const updated = await store.openModuleInEditor(targetKind, targetId);
      if (activeKind() !== targetKind || selectedModuleId() !== targetId) return;
      loadCleanModule(updated, true);
    } catch (e) {
      if (activeKind() === targetKind && selectedModuleId() === targetId) {
        editorError.set(String(e));
      }
      store.showError(String(e));
    } finally {
      openingEditor.set(false);
    }
  }

  async function handleCheckActiveProfile() {
    if (checkingProfile()) return;

    // Validate & persist any dirty Module draft first so check evaluates current edits (F-2).
    if (selectedModule() && isDirty()) {
      const saved = saveCurrentModuleDraft();
      if (!saved) return;
    }

    const activeId = store.settings().active_profile_id;
    const targetProfileId =
      (activeId && store.profiles().some((p) => p.id === activeId) ? activeId : "") ||
      store.profiles()[0]?.id ||
      "";
    if (!targetProfileId) {
      store.showError("No Profile available to check.");
      return;
    }
    checkingProfile.set(true);
    quickCheckResult.set(null);
    try {
      const compiled = store.compileProfile(targetProfileId);
      const check = await store.checkConfig(compiled.canonicalJson);
      let origin: SourceOrigin | null = null;
      if (!check.ok) {
        const rawOrigin = store.client.attributeError(
          compiled.sourceMapJson,
          check.errorSummary || check.stderr,
        );
        if (rawOrigin) {
          try {
            origin = JSON.parse(rawOrigin) as SourceOrigin;
          } catch {
            origin = null;
          }
        }
        store.showError(check.errorSummary || `Profile "${targetProfileId}" failed check`);
      } else {
        store.showNotice(`Profile "${targetProfileId}" passed sing-box check`);
      }
      quickCheckResult.set({ profileId: targetProfileId, check, origin });
    } catch (e) {
      store.showError(String(e));
    } finally {
      checkingProfile.set(false);
    }
  }

  // --- Ingress preset helpers ---
  function addInboundPreset(preset: "mixed" | "socks" | "http" | "tun") {
    const cur = draftInbounds();
    let inbound: Record<string, unknown>;
    if (preset === "mixed") {
      inbound = {
        type: "mixed",
        tag: uniqueInboundTag(cur, "mixed-in"),
        listen: "127.0.0.1",
        listen_port: 7890,
      };
    } else if (preset === "socks") {
      inbound = {
        type: "socks",
        tag: uniqueInboundTag(cur, "socks-in"),
        listen: "127.0.0.1",
        listen_port: 1080,
      };
    } else if (preset === "http") {
      inbound = {
        type: "http",
        tag: uniqueInboundTag(cur, "http-in"),
        listen: "127.0.0.1",
        listen_port: 8080,
      };
    } else {
      inbound = {
        type: "tun",
        tag: uniqueInboundTag(cur, "tun-in"),
        interface_name: "sbx0",
        address: ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
        auto_route: true,
        strict_route: true,
      };
    }
    draftInbounds.set([...cur, inbound]);
  }

  // --- Shared pipeline rule editor renderer (used by Routing & DNS) ---
  function renderPipelineRulesEditor(
    rulesSignal: typeof draftRouteRules,
    isDns: boolean,
  ) {
    const actions = isDns ? ALL_DNS_ACTIONS : ALL_ROUTE_ACTIONS;
    const quickKeys = isDns ? DNS_QUICK_CONDITION_KEYS : ROUTE_QUICK_CONDITION_KEYS;
    const isNonFinal = (action: string) =>
      isDns
        ? action === "evaluate"
        : action === "sniff" || action === "resolve" || action === "route-options";

    const updateRule = (idx: number, updater: (prev: PipelineRuleDraft) => PipelineRuleDraft) => {
      rulesSignal.set(rulesSignal().map((r, i) => (i === idx ? updater(r) : r)));
    };

    const addRuleWithAction = (action: string) => {
      const next: PipelineRuleDraft = {
        action,
        outbound: !isDns && action === "route" ? draftFinalOutbound() || "proxy" : "",
        server:
          isDns && (action === "route" || action === "evaluate")
            ? draftFinalServer() || "remote"
            : "",
        method: action === "reject" ? "default" : "",
        conditions: [],
        newCondKey: "domain_suffix",
        newCondValue: "",
      };
      rulesSignal.set([...rulesSignal(), next]);
    };

    return (
      <View style={{ gap: 8, minWidth: 0 }}>
        <View
          style={{
            flexDirection: "row",
            flexWrap: "wrap",
            justifyContent: "space-between",
            alignItems: "center",
            gap: 6,
            minWidth: 0,
          }}
        >
          <Text
            class="text-foreground font-semibold"
            style={{ flexShrink: 1, minWidth: 0, maxWidth: "100%" }}
          >
            {isDns
              ? `DNS Pipeline Rules (${rulesSignal().length})`
              : `Routing Pipeline Rules (${rulesSignal().length})`}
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
              label="+ Add Rule"
              variant="primary"
              onPress={() => addRuleWithAction("route")}
              testId={isDns ? "btn-add-dns-rule" : "btn-add-route-rule"}
            />
            <If when={!isDns}>
              <ActionButton
                label="+ Sniff Stage"
                variant="secondary"
                onPress={() => addRuleWithAction("sniff")}
              />
              <ActionButton
                label="+ Hijack DNS"
                variant="secondary"
                onPress={() =>
                  rulesSignal.set([
                    ...rulesSignal(),
                    {
                      action: "hijack-dns",
                      outbound: "",
                      server: "",
                      method: "",
                      conditions: [{ key: "protocol", valueText: "dns" }],
                      newCondKey: "domain_suffix",
                      newCondValue: "",
                    },
                  ])
                }
              />
            </If>
            <If when={isDns}>
              <ActionButton
                label="+ Evaluate Stage"
                variant="secondary"
                onPress={() => addRuleWithAction("evaluate")}
              />
            </If>
          </View>
        </View>

        <If when={rulesSignal().length === 0}>
          <Text class="text-muted-foreground" style={{ flexShrink: 1, minWidth: 0 }}>
            No rules defined yet.
          </Text>
        </If>

        <Each of={rulesSignal()} key="index">
          {(rule, idx) => {
            const nonFinal = () => isNonFinal(rule().action);
            return (
              <View
                class={
                  nonFinal()
                    ? "bg-muted/30 border border-primary/50 rounded"
                    : "bg-card border border-border rounded"
                }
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
                    flexWrap: "wrap",
                    justifyContent: "space-between",
                    alignItems: "center",
                    gap: 6,
                    minWidth: 0,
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
                    <Text
                      class="text-muted-foreground font-semibold"
                      style={{ fontSize: 12, flexShrink: 1, minWidth: 0, maxWidth: "100%" }}
                    >
                      {`#${idx() + 1}`}
                    </Text>
                    <StatusBadge
                      label={nonFinal() ? `STAGE: ${rule().action}` : `FINAL: ${rule().action}`}
                      tone={
                        nonFinal()
                          ? "accent"
                          : rule().action === "reject"
                            ? "error"
                            : "ok"
                      }
                    />
                  </View>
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
                      label="Up"
                      variant="ghost"
                      disabled={idx() === 0}
                      onPress={() => rulesSignal.set(moveItem(rulesSignal(), idx(), -1))}
                    />
                    <ActionButton
                      label="Down"
                      variant="ghost"
                      disabled={idx() === rulesSignal().length - 1}
                      onPress={() => rulesSignal.set(moveItem(rulesSignal(), idx(), 1))}
                    />
                    <ActionButton
                      label="Remove"
                      variant="danger"
                      onPress={() =>
                        rulesSignal.set(rulesSignal().filter((_, i) => i !== idx()))
                      }
                    />
                  </View>
                </View>

                <View style={{ gap: 4, minWidth: 0 }}>
                  <Text class="text-muted-foreground" style={{ fontSize: 12 }}>
                    Action
                  </Text>
                  <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 4, minWidth: 0 }}>
                    <Each of={actions} key={(a) => a}>
                      {(act) => (
                        <ChipButton
                          label={act()}
                          active={rule().action === act()}
                          onPress={() =>
                            updateRule(idx(), (prev) => ({ ...prev, action: act() }))
                          }
                        />
                      )}
                    </Each>
                  </View>
                </View>

                <If when={!isDns && (rule().action === "route" || rule().action === "bypass")}>
                  <FieldInput
                    label={
                      rule().action === "bypass"
                        ? "Target Outbound Tag (optional for scoped bypass)"
                        : "Target Outbound Tag"
                    }
                    value={rule().outbound}
                    placeholder={
                      rule().action === "bypass"
                        ? "Optional outbound tag (empty = global bypass)"
                        : "e.g. proxy, direct"
                    }
                    onChange={(v) =>
                      updateRule(idx(), (prev) => ({ ...prev, outbound: v }))
                    }
                  />
                </If>

                <If when={!isDns && rule().action === "resolve"}>
                  <FieldInput
                    label="DNS Server Tag (optional)"
                    value={rule().server}
                    placeholder="e.g. remote"
                    onChange={(v) =>
                      updateRule(idx(), (prev) => ({ ...prev, server: v }))
                    }
                  />
                </If>

                <If when={isDns && (rule().action === "route" || rule().action === "evaluate")}>
                  <FieldInput
                    label="Target DNS Server Tag"
                    value={rule().server}
                    placeholder="e.g. local, remote"
                    onChange={(v) =>
                      updateRule(idx(), (prev) => ({ ...prev, server: v }))
                    }
                  />
                </If>

                <If when={rule().action === "reject"}>
                  <View style={{ gap: 4, minWidth: 0 }}>
                    <Text class="text-muted-foreground" style={{ fontSize: 12 }}>
                      Reject Method
                    </Text>
                    <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 4, minWidth: 0 }}>
                      <Each
                        of={
                          isDns
                            ? (["default", "drop"] as const)
                            : (["default", "drop", "reply"] as const)
                        }
                        key={(m) => m}
                      >
                        {(m) => (
                          <ChipButton
                            label={m()}
                            active={(rule().method || "default") === m()}
                            onPress={() =>
                              updateRule(idx(), (prev) => ({ ...prev, method: m() }))
                            }
                          />
                        )}
                      </Each>
                    </View>
                  </View>
                </If>

                <View style={{ gap: 6, minWidth: 0 }}>
                  <Text class="text-muted-foreground font-semibold" style={{ fontSize: 12 }}>
                    {`Conditions (${rule().conditions.length})`}
                  </Text>
                  <Each of={rule().conditions} key="index">
                    {(cond, cIdx) => {
                      const isLineRegex = () => Boolean(LINE_LIST_CONDITION_KEYS[cond().key.trim()]);
                      return (
                        <View
                          style={{
                            flexDirection: terminal ? "column" : "row",
                            flexWrap: terminal ? "nowrap" : "wrap",
                            alignItems: terminal ? "stretch" : "flex-end",
                            gap: 6,
                            minWidth: 0,
                          }}
                        >
                          <View
                            style={
                              terminal
                                ? { width: "100%", minWidth: 0 }
                                : {
                                    flexGrow: 1,
                                    flexShrink: 1,
                                    flexBasis: 140,
                                    minWidth: 0,
                                    maxWidth: "100%",
                                  }
                            }
                          >
                            <FieldInput
                              label="Key"
                              value={cond().key}
                              onChange={(v) =>
                                updateRule(idx(), (prev) => ({
                                  ...prev,
                                  conditions: prev.conditions.map((c, j) =>
                                    j === cIdx() ? { ...c, key: v } : c,
                                  ),
                                }))
                              }
                            />
                          </View>
                          <View
                            style={
                              terminal
                                ? { width: "100%", minWidth: 0, overflow: "hidden" }
                                : {
                                    flexGrow: 3,
                                    flexShrink: 1,
                                    flexBasis: 200,
                                    minWidth: 0,
                                    maxWidth: "100%",
                                    overflow: "hidden",
                                  }
                            }
                          >
                            <FieldInput
                              label={
                                isLineRegex()
                                  ? "Regex(es) (one per line; commas preserved)"
                                  : "Value (scalar, CSV, or JSON)"
                              }
                              value={cond().valueText}
                              multiline={isLineRegex()}
                              onChange={(v) =>
                                updateRule(idx(), (prev) => ({
                                  ...prev,
                                  conditions: prev.conditions.map((c, j) =>
                                    j === cIdx() ? { ...c, valueText: v } : c,
                                  ),
                                }))
                              }
                            />
                          </View>
                          <ActionButton
                            label="Remove"
                            variant="ghost"
                            onPress={() =>
                              updateRule(idx(), (prev) => ({
                                ...prev,
                                conditions: prev.conditions.filter((_, j) => j !== cIdx()),
                              }))
                            }
                          />
                        </View>
                      );
                    }}
                  </Each>

                  <View
                    class="bg-muted/20 border border-border rounded"
                    style={{ padding: 6, gap: 6, minWidth: 0, overflow: "hidden" }}
                  >
                    <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 4, minWidth: 0 }}>
                      <Each of={quickKeys} key={(k) => k}>
                        {(qk) => (
                          <ChipButton
                            label={qk()}
                            active={rule().newCondKey === qk()}
                            onPress={() =>
                              updateRule(idx(), (prev) => ({
                                ...prev,
                                newCondKey: qk(),
                                newCondValue:
                                  qk() === "ip_is_private" || qk() === "invert"
                                    ? "true"
                                    : prev.newCondValue,
                              }))
                            }
                          />
                        )}
                      </Each>
                    </View>
                    <View
                      style={{
                        flexDirection: terminal ? "column" : "row",
                        flexWrap: terminal ? "nowrap" : "wrap",
                        alignItems: terminal ? "stretch" : "flex-end",
                        gap: 6,
                        minWidth: 0,
                      }}
                    >
                      <View
                        style={
                          terminal
                            ? { width: "100%", minWidth: 0 }
                            : {
                                flexGrow: 1,
                                flexShrink: 1,
                                flexBasis: 140,
                                minWidth: 0,
                                maxWidth: "100%",
                              }
                        }
                      >
                        <FieldInput
                          label="Condition Key"
                          value={rule().newCondKey}
                          placeholder="e.g. domain_suffix"
                          onChange={(v) =>
                            updateRule(idx(), (prev) => ({ ...prev, newCondKey: v }))
                          }
                        />
                      </View>
                      <View
                        style={
                          terminal
                            ? { width: "100%", minWidth: 0, overflow: "hidden" }
                            : {
                                flexGrow: 3,
                                flexShrink: 1,
                                flexBasis: 200,
                                minWidth: 0,
                                maxWidth: "100%",
                                overflow: "hidden",
                              }
                        }
                      >
                        <FieldInput
                          label={
                            LINE_LIST_CONDITION_KEYS[rule().newCondKey.trim()]
                              ? "Condition Value (one regex per line)"
                              : "Condition Value"
                          }
                          value={rule().newCondValue}
                          placeholder={
                            LINE_LIST_CONDITION_KEYS[rule().newCondKey.trim()]
                              ? "e.g. ^([a-z0-9-]+\\.){1,3}example\\.com$"
                              : 'e.g. .cn, .local or ["a","b"] or true'
                          }
                          multiline={Boolean(LINE_LIST_CONDITION_KEYS[rule().newCondKey.trim()])}
                          onChange={(v) =>
                            updateRule(idx(), (prev) => ({ ...prev, newCondValue: v }))
                          }
                        />
                      </View>
                      <ActionButton
                        label="+ Add Condition"
                        variant="secondary"
                        onPress={() => {
                          const key = rule().newCondKey.trim();
                          const val = rule().newCondValue.trim();
                          if (!key || !val) return;
                          updateRule(idx(), (prev) => ({
                            ...prev,
                            conditions: [...prev.conditions, { key, valueText: val }],
                            newCondValue: "",
                          }));
                        }}
                      />
                    </View>
                  </View>
                </View>
              </View>
            );
          }}
        </Each>
      </View>
    );
  }

  const kindTabsBar = (
    <View
      style={{
        flexDirection: "row",
        flexWrap: "wrap",
        alignItems: "center",
        gap: 6,
        minWidth: 0,
      }}
    >
      <Each of={MODULE_KINDS} key={(k) => k}>
        {(kind) => {
          const count = () => store.modules().filter((m) => m.kind === kind()).length;
          const label = () =>
            terminal
              ? `${KIND_META[kind()].short}(${count()})`
              : `${KIND_META[kind()].label} (${count()})`;
          return (
            <ChipButton
              label={label()}
              active={activeKind() === kind()}
              onPress={() => requestSwitchKind(kind())}
              testId={`tab-module-kind-${kind()}`}
            />
          );
        }}
      </Each>
    </View>
  );

  const moduleListPanel = (
    <SectionCard
      title={`${KIND_META[activeKind()].label} Modules`}
      subtitle={KIND_META[activeKind()].desc}
      actions={
        <ActionButton
          label={showNewForm() ? "Close" : "+ New Module"}
          variant="primary"
          onPress={requestToggleNewForm}
          testId="btn-new-module"
        />
      }
    >
      <If when={showNewForm()}>
        <View
          class="bg-muted/40 border border-border rounded"
          style={{
            padding: terminal ? 6 : 8,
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
            {`New ${KIND_META[activeKind()].label} Module`}
          </Text>
          <FieldInput
            label="Module ID"
            value={newModId()}
            placeholder={`e.g. custom-${activeKind()}`}
            onChange={(v) => newModId.set(v)}
            testId="input-new-module-id"
          />
          <FieldInput
            label="Display Name"
            value={newModName()}
            placeholder="Optional name"
            onChange={(v) => newModName.set(v)}
          />
          <FieldInput
            label="Notes"
            value={newModNotes()}
            placeholder="Optional notes"
            onChange={(v) => newModNotes.set(v)}
          />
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
              label="Create Module"
              variant="primary"
              onPress={handleCreateModule}
              testId="btn-create-module-submit"
            />
            <ActionButton
              label="Cancel"
              variant="ghost"
              onPress={() => showNewForm.set(false)}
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
        <Each of={modulesForKind()} key={(m) => `${m.kind}/${m.id}`}>
          {(mod) => {
            const isSelected = () => selectedModuleId() === mod().id;
            return (
              <View
                class={
                  isSelected()
                    ? "bg-accent border border-primary rounded"
                    : "bg-card border border-border rounded"
                }
                style={{
                  padding: terminal ? 6 : 10,
                  gap: 3,
                  cursor: "pointer",
                  minWidth: 0,
                  maxWidth: "100%",
                  overflow: "hidden",
                  ...(terminal
                    ? { flexGrow: 1, flexShrink: 1, flexBasis: 140 }
                    : {}),
                }}
                onPress={() => requestSelectModule(mod())}
                testID={`module-item-${mod().kind}-${mod().id}`}
              >
                <View
                  style={{
                    flexDirection: "row",
                    flexWrap: "wrap",
                    justifyContent: "space-between",
                    alignItems: "center",
                    gap: 4,
                    minWidth: 0,
                  }}
                >
                  <Text
                    class="text-foreground font-semibold"
                    style={{
                      flexGrow: 1,
                      flexShrink: 1,
                      flexBasis: 80,
                      minWidth: 0,
                      maxWidth: "100%",
                    }}
                  >
                    {mod().name}
                  </Text>
                  <If when={isSelected() && isDirty()}>
                    <StatusBadge label="Unsaved" tone="warn" />
                  </If>
                </View>
                <Text
                  class="text-muted-foreground"
                  style={{ fontSize: 12, flexShrink: 1, minWidth: 0 }}
                >
                  {mod().id}
                </Text>
              </View>
            );
          }}
        </Each>

        <If when={modulesForKind().length === 0}>
          <Text
            class="text-muted-foreground"
            style={{ flexShrink: 1, minWidth: 0 }}
          >
            No modules of this kind yet. Create one above.
          </Text>
        </If>
      </View>
    </SectionCard>
  );

  function renderStructuredBody() {
    return (
      <View style={{ gap: 12, minWidth: 0 }}>
        <If when={rawCommentsWarning()}>
          {(warnText) => (
            <View
              class="bg-muted/40 border border-border rounded"
              style={{ padding: terminal ? 6 : 8, minWidth: 0, overflow: "hidden" }}
            >
              <Text
                class="text-muted-foreground"
                style={{ fontSize: 12, flexShrink: 1, minWidth: 0 }}
              >
                {warnText()}
              </Text>
            </View>
          )}
        </If>

        <View
          style={{
            flexDirection: terminal ? "column" : "row",
            flexWrap: terminal ? "nowrap" : "wrap",
            gap: 10,
            minWidth: 0,
          }}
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
              label="Module Name"
              value={draftName()}
              onChange={(v) => draftName.set(v)}
              testId="input-module-name"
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
              onChange={(v) => draftNotes.set(v)}
            />
          </View>
        </View>

        {/* ==================== INGRESS ==================== */}
        <If when={activeKind() === "ingress"}>
          <View style={{ gap: 12, minWidth: 0 }}>
            <View style={{ gap: 6, minWidth: 0 }}>
              <Text class="text-foreground font-semibold">Quick-Add Inbound Presets</Text>
              <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 6, minWidth: 0 }}>
                <ActionButton
                  label="+ Mixed 7890"
                  variant="secondary"
                  onPress={() => addInboundPreset("mixed")}
                  testId="btn-preset-mixed"
                />
                <ActionButton
                  label="+ SOCKS 1080"
                  variant="secondary"
                  onPress={() => addInboundPreset("socks")}
                />
                <ActionButton
                  label="+ HTTP 8080"
                  variant="secondary"
                  onPress={() => addInboundPreset("http")}
                />
                <ActionButton
                  label="+ TUN"
                  variant="secondary"
                  onPress={() => addInboundPreset("tun")}
                  testId="btn-preset-tun"
                />
              </View>
            </View>

            <View style={{ gap: 6, minWidth: 0 }}>
              <Text class="text-foreground font-semibold">
                {`Inbounds (${draftInbounds().length})`}
              </Text>
              <Each of={draftInbounds()} key="index">
                {(ib, idx) => {
                  const ty = () => String(ib().type ?? "unknown");
                  const isTun = () => ty() === "tun";
                  const updateInbound = (patch: Record<string, unknown>) => {
                    draftInbounds.set(
                      draftInbounds().map((item, i) =>
                        i === idx() ? { ...item, ...patch } : item,
                      ),
                    );
                  };
                  return (
                    <View
                      class="border border-border rounded bg-card"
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
                          justifyContent: "space-between",
                          alignItems: "center",
                          flexWrap: "wrap",
                          gap: 6,
                          minWidth: 0,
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
                          <StatusBadge label={ty()} tone={isTun() ? "warn" : "accent"} />
                          <Text
                            class="text-foreground font-semibold"
                            style={{ flexShrink: 1, minWidth: 0, maxWidth: "100%" }}
                          >
                            {String(ib().tag ?? "(untagged)")}
                          </Text>
                        </View>
                        <ActionButton
                          label="Remove"
                          variant="danger"
                          onPress={() =>
                            draftInbounds.set(draftInbounds().filter((_, i) => i !== idx()))
                          }
                        />
                      </View>

                      <If
                        when={isTun()}
                        else={
                          <View
                            style={{
                              flexDirection: terminal ? "column" : "row",
                              flexWrap: terminal ? "nowrap" : "wrap",
                              gap: 8,
                              minWidth: 0,
                            }}
                          >
                            <View
                              style={
                                terminal
                                  ? { width: "100%", minWidth: 0 }
                                  : {
                                      flexGrow: 1,
                                      flexShrink: 1,
                                      flexBasis: 140,
                                      minWidth: 0,
                                      maxWidth: "100%",
                                    }
                              }
                            >
                              <FieldInput
                                label="Tag"
                                value={String(ib().tag ?? "")}
                                onChange={(v) => updateInbound({ tag: v })}
                              />
                            </View>
                            <View
                              style={
                                terminal
                                  ? { width: "100%", minWidth: 0 }
                                  : {
                                      flexGrow: 1,
                                      flexShrink: 1,
                                      flexBasis: 140,
                                      minWidth: 0,
                                      maxWidth: "100%",
                                    }
                              }
                            >
                              <FieldInput
                                label="Listen"
                                value={String(ib().listen ?? "127.0.0.1")}
                                onChange={(v) => updateInbound({ listen: v })}
                              />
                            </View>
                            <View
                              style={
                                terminal
                                  ? { width: "100%", minWidth: 0 }
                                  : {
                                      flexGrow: 1,
                                      flexShrink: 1,
                                      flexBasis: 100,
                                      minWidth: 0,
                                      maxWidth: "100%",
                                    }
                              }
                            >
                              <FieldInput
                                label="Port"
                                value={String(ib().listen_port ?? "")}
                                onChange={(v) => {
                                  const trimmed = v.trim();
                                  const n = /^\d+$/.test(trimmed)
                                    ? Number.parseInt(trimmed, 10)
                                    : Number.NaN;
                                  updateInbound({
                                    listen_port: Number.isInteger(n) ? n : v,
                                  });
                                }}
                              />
                            </View>
                          </View>
                        }
                      >
                        <View style={{ gap: 8, minWidth: 0 }}>
                          <View
                            style={{
                              flexDirection: terminal ? "column" : "row",
                              flexWrap: terminal ? "nowrap" : "wrap",
                              gap: 8,
                              minWidth: 0,
                            }}
                          >
                            <View
                              style={
                                terminal
                                  ? { width: "100%", minWidth: 0 }
                                  : {
                                      flexGrow: 1,
                                      flexShrink: 1,
                                      flexBasis: 150,
                                      minWidth: 0,
                                      maxWidth: "100%",
                                    }
                              }
                            >
                              <FieldInput
                                label="Tag"
                                value={String(ib().tag ?? "tun-in")}
                                onChange={(v) => updateInbound({ tag: v })}
                              />
                            </View>
                            <View
                              style={
                                terminal
                                  ? { width: "100%", minWidth: 0 }
                                  : {
                                      flexGrow: 1,
                                      flexShrink: 1,
                                      flexBasis: 150,
                                      minWidth: 0,
                                      maxWidth: "100%",
                                    }
                              }
                            >
                              <FieldInput
                                label="Interface Name"
                                value={String(ib().interface_name ?? "sbx0")}
                                onChange={(v) => updateInbound({ interface_name: v })}
                              />
                            </View>
                          </View>
                          <FieldInput
                            label="TUN Addresses (CSV, sing-box >= 1.14 unified `address`)"
                            value={
                              Array.isArray(ib().address)
                                ? (ib().address as unknown[]).map(String).join(", ")
                                : ""
                            }
                            onChange={(v) => updateInbound({ address: splitCsv(v) })}
                          />
                          <FieldSwitch
                            label="Auto Route"
                            checked={ib().auto_route !== false}
                            onChange={(checked) => updateInbound({ auto_route: checked })}
                          />
                        </View>
                      </If>
                    </View>
                  );
                }}
              </Each>
            </View>

            <View
              class="border border-border rounded"
              style={{
                padding: terminal ? 6 : 10,
                gap: 8,
                minWidth: 0,
                overflow: "hidden",
              }}
            >
              <Text class="text-foreground font-semibold">System Proxy Intent</Text>
              <FieldSwitch
                label="Enable OS System Proxy on Start / Reload"
                checked={draftProxyEnabled()}
                onChange={(checked) => draftProxyEnabled.set(checked)}
              />
              <View
                style={{
                  flexDirection: terminal ? "column" : "row",
                  flexWrap: terminal ? "nowrap" : "wrap",
                  gap: 8,
                  minWidth: 0,
                }}
              >
                <View
                  style={
                    terminal
                      ? { width: "100%", minWidth: 0 }
                      : {
                          flexGrow: 2,
                          flexShrink: 1,
                          flexBasis: 160,
                          minWidth: 0,
                          maxWidth: "100%",
                        }
                  }
                >
                  <FieldInput
                    label="Host"
                    value={draftProxyHost()}
                    onChange={(v) => draftProxyHost.set(v)}
                  />
                </View>
                <View
                  style={
                    terminal
                      ? { width: "100%", minWidth: 0 }
                      : {
                          flexGrow: 1,
                          flexShrink: 1,
                          flexBasis: 110,
                          minWidth: 0,
                          maxWidth: "100%",
                        }
                  }
                >
                  <FieldInput
                    label="Port"
                    value={draftProxyPort()}
                    onChange={(v) => draftProxyPort.set(v)}
                  />
                </View>
              </View>
              <FieldInput
                label="Bypass Domains (comma-separated)"
                value={draftProxyBypassText()}
                onChange={(v) => draftProxyBypassText.set(v)}
              />
            </View>
          </View>
        </If>

        {/* ==================== GROUPS ==================== */}
        <If when={activeKind() === "groups"}>
          <View style={{ gap: 12, minWidth: 0 }}>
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
                style={{ flexShrink: 1, minWidth: 0, maxWidth: "100%" }}
              >
                {`Group Specs (${draftGroups().length})`}
              </Text>
              <ActionButton
                label="+ Add Group"
                variant="primary"
                onPress={() =>
                  draftGroups.set([
                    ...draftGroups(),
                    {
                      tag: `group-${draftGroups().length + 1}`,
                      kind: "selector",
                      explicitMembersText: "direct",
                      filters: [
                        {
                          sources: [],
                          outboundTypesText: "",
                          includeRegex: "",
                          excludeRegex: "",
                          includeEndpoints: true,
                        },
                      ],
                      defaultTag: "",
                      emptyFallback: "direct",
                      url: "",
                      interval: "",
                      toleranceText: "",
                      idleTimeout: "",
                      interruptExistConnections: null,
                    },
                  ])
                }
                testId="btn-add-group-spec"
              />
            </View>

            <Each of={draftGroups()} key="index">
              {(grp, gIdx) => {
                const updateGroup = (updater: (prev: GroupDraft) => GroupDraft) => {
                  draftGroups.set(
                    draftGroups().map((item, i) => (i === gIdx() ? updater(item) : item)),
                  );
                };
                return (
                  <View
                    class="border border-border rounded bg-card"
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
                        justifyContent: "space-between",
                        alignItems: "center",
                        flexWrap: "wrap",
                        gap: 6,
                        minWidth: 0,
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
                        <StatusBadge
                          label={grp().kind}
                          tone={grp().kind === "selector" ? "accent" : "ok"}
                        />
                        <Text
                          class="text-foreground font-semibold"
                          style={{ flexShrink: 1, minWidth: 0, maxWidth: "100%" }}
                        >
                          {grp().tag || "(untagged)"}
                        </Text>
                      </View>
                      <ActionButton
                        label="Remove Group"
                        variant="danger"
                        onPress={() =>
                          draftGroups.set(draftGroups().filter((_, i) => i !== gIdx()))
                        }
                      />
                    </View>

                    <View
                      style={{
                        flexDirection: terminal ? "column" : "row",
                        flexWrap: terminal ? "nowrap" : "wrap",
                        gap: 8,
                        minWidth: 0,
                      }}
                    >
                      <View
                        style={
                          terminal
                            ? { width: "100%", minWidth: 0 }
                            : {
                                flexGrow: 1,
                                flexShrink: 1,
                                flexBasis: 160,
                                minWidth: 0,
                                maxWidth: "100%",
                              }
                        }
                      >
                        <FieldInput
                          label="Group Tag"
                          value={grp().tag}
                          onChange={(v) => updateGroup((p) => ({ ...p, tag: v }))}
                        />
                      </View>
                      <View
                        style={{
                          gap: 4,
                          flexShrink: 1,
                          minWidth: 0,
                          maxWidth: "100%",
                        }}
                      >
                        <Text class="text-muted-foreground" style={{ fontSize: 12 }}>
                          Kind
                        </Text>
                        <View
                          style={{
                            flexDirection: "row",
                            flexWrap: "wrap",
                            gap: 6,
                            minWidth: 0,
                          }}
                        >
                          <ChipButton
                            label="selector"
                            active={grp().kind === "selector"}
                            onPress={() => updateGroup((p) => ({ ...p, kind: "selector" }))}
                          />
                          <ChipButton
                            label="url_test"
                            active={grp().kind === "url_test"}
                            onPress={() => updateGroup((p) => ({ ...p, kind: "url_test" }))}
                          />
                        </View>
                      </View>
                    </View>

                    <FieldInput
                      label="Explicit Members (comma-separated tags)"
                      value={grp().explicitMembersText}
                      placeholder="e.g. auto, direct"
                      onChange={(v) => updateGroup((p) => ({ ...p, explicitMembersText: v }))}
                    />

                    <View
                      style={{
                        flexDirection: terminal ? "column" : "row",
                        flexWrap: terminal ? "nowrap" : "wrap",
                        gap: 8,
                        minWidth: 0,
                      }}
                    >
                      <View
                        style={
                          terminal
                            ? { width: "100%", minWidth: 0 }
                            : {
                                flexGrow: 1,
                                flexShrink: 1,
                                flexBasis: 160,
                                minWidth: 0,
                                maxWidth: "100%",
                              }
                        }
                      >
                        <FieldInput
                          label="Default Member"
                          value={grp().defaultTag}
                          placeholder="Optional default tag"
                          onChange={(v) => updateGroup((p) => ({ ...p, defaultTag: v }))}
                        />
                      </View>
                      <View
                        style={
                          terminal
                            ? { width: "100%", minWidth: 0 }
                            : {
                                flexGrow: 1,
                                flexShrink: 1,
                                flexBasis: 160,
                                minWidth: 0,
                                maxWidth: "100%",
                              }
                        }
                      >
                        <FieldInput
                          label="Empty Fallback"
                          value={grp().emptyFallback}
                          placeholder="e.g. direct"
                          onChange={(v) => updateGroup((p) => ({ ...p, emptyFallback: v }))}
                        />
                      </View>
                    </View>

                    <If when={grp().kind === "url_test"}>
                      <View
                        style={{
                          flexDirection: terminal ? "column" : "row",
                          flexWrap: terminal ? "nowrap" : "wrap",
                          gap: 8,
                          minWidth: 0,
                        }}
                      >
                        <View
                          style={
                            terminal
                              ? { width: "100%", minWidth: 0 }
                              : {
                                  flexGrow: 2,
                                  flexShrink: 1,
                                  flexBasis: 220,
                                  minWidth: 0,
                                  maxWidth: "100%",
                                }
                          }
                        >
                          <FieldInput
                            label="Probe URL"
                            value={grp().url}
                            placeholder="https://www.gstatic.com/generate_204"
                            onChange={(v) => updateGroup((p) => ({ ...p, url: v }))}
                          />
                        </View>
                        <View
                          style={
                            terminal
                              ? { width: "100%", minWidth: 0 }
                              : {
                                  flexGrow: 1,
                                  flexShrink: 1,
                                  flexBasis: 120,
                                  minWidth: 0,
                                  maxWidth: "100%",
                                }
                          }
                        >
                          <FieldInput
                            label="Interval"
                            value={grp().interval}
                            placeholder="3m"
                            onChange={(v) => updateGroup((p) => ({ ...p, interval: v }))}
                          />
                        </View>
                        <View
                          style={
                            terminal
                              ? { width: "100%", minWidth: 0 }
                              : {
                                  flexGrow: 1,
                                  flexShrink: 1,
                                  flexBasis: 120,
                                  minWidth: 0,
                                  maxWidth: "100%",
                                }
                          }
                        >
                          <FieldInput
                            label="Tolerance (ms)"
                            value={grp().toleranceText}
                            placeholder="50"
                            onChange={(v) => updateGroup((p) => ({ ...p, toleranceText: v }))}
                          />
                        </View>
                      </View>
                    </If>

                    <View style={{ gap: 6, minWidth: 0 }}>
                      <View
                        style={{
                          flexDirection: "row",
                          flexWrap: "wrap",
                          justifyContent: "space-between",
                          alignItems: "center",
                          gap: 6,
                          minWidth: 0,
                        }}
                      >
                        <Text
                          class="text-muted-foreground font-semibold"
                          style={{ fontSize: 12, flexShrink: 1, minWidth: 0, maxWidth: "100%" }}
                        >
                          {`NodeFilters (${grp().filters.length})`}
                        </Text>
                        <ActionButton
                          label="+ Add Filter"
                          variant="ghost"
                          onPress={() =>
                            updateGroup((p) => ({
                              ...p,
                              filters: [
                                ...p.filters,
                                {
                                  sources: [],
                                  outboundTypesText: "",
                                  includeRegex: "",
                                  excludeRegex: "",
                                  includeEndpoints: false,
                                },
                              ],
                            }))
                          }
                        />
                      </View>

                      <Each of={grp().filters} key="index">
                        {(flt, fIdx) => {
                          const updateFilter = (
                            updater: (prev: NodeFilterDraft) => NodeFilterDraft,
                          ) => {
                            updateGroup((p) => ({
                              ...p,
                              filters: p.filters.map((item, j) =>
                                j === fIdx() ? updater(item) : item,
                              ),
                            }));
                          };
                          return (
                            <View
                              class="bg-muted/20 border border-border rounded"
                              style={{
                                padding: terminal ? 6 : 8,
                                gap: 6,
                                minWidth: 0,
                                overflow: "hidden",
                              }}
                            >
                              <View
                                style={{
                                  flexDirection: "row",
                                  flexWrap: "wrap",
                                  justifyContent: "space-between",
                                  alignItems: "center",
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
                                  {`Filter #${fIdx() + 1} (empty Sources = match all attached)`}
                                </Text>
                                <ActionButton
                                  label="Remove"
                                  variant="ghost"
                                  onPress={() =>
                                    updateGroup((p) => ({
                                      ...p,
                                      filters: p.filters.filter((_, j) => j !== fIdx()),
                                    }))
                                  }
                                />
                              </View>

                              <View
                                style={{
                                  flexDirection: "row",
                                  flexWrap: "wrap",
                                  gap: 4,
                                  minWidth: 0,
                                }}
                              >
                                <Each of={store.sources()} key={(s) => s.source.id}>
                                  {(srcEntry) => (
                                    <ChipButton
                                      label={srcEntry().source.id}
                                      active={flt().sources.includes(srcEntry().source.id)}
                                      onPress={() =>
                                        updateFilter((prev) => ({
                                          ...prev,
                                          sources: toggleInList(
                                            prev.sources,
                                            srcEntry().source.id,
                                          ),
                                        }))
                                      }
                                    />
                                  )}
                                </Each>
                              </View>

                              <FieldInput
                                label="Outbound Types (CSV, empty = all)"
                                value={flt().outboundTypesText}
                                placeholder="e.g. vless, trojan, shadowsocks"
                                onChange={(v) =>
                                  updateFilter((prev) => ({ ...prev, outboundTypesText: v }))
                                }
                              />

                              <View
                                style={{
                                  flexDirection: terminal ? "column" : "row",
                                  flexWrap: terminal ? "nowrap" : "wrap",
                                  gap: 8,
                                  minWidth: 0,
                                }}
                              >
                                <View
                                  style={
                                    terminal
                                      ? { width: "100%", minWidth: 0 }
                                      : {
                                          flexGrow: 1,
                                          flexShrink: 1,
                                          flexBasis: 160,
                                          minWidth: 0,
                                          maxWidth: "100%",
                                        }
                                  }
                                >
                                  <FieldInput
                                    label="Include Regex"
                                    value={flt().includeRegex}
                                    placeholder="e.g. (?i)(JP|SG)"
                                    onChange={(v) =>
                                      updateFilter((prev) => ({ ...prev, includeRegex: v }))
                                    }
                                  />
                                </View>
                                <View
                                  style={
                                    terminal
                                      ? { width: "100%", minWidth: 0 }
                                      : {
                                          flexGrow: 1,
                                          flexShrink: 1,
                                          flexBasis: 160,
                                          minWidth: 0,
                                          maxWidth: "100%",
                                        }
                                  }
                                >
                                  <FieldInput
                                    label="Exclude Regex"
                                    value={flt().excludeRegex}
                                    placeholder="e.g. (?i)expired"
                                    onChange={(v) =>
                                      updateFilter((prev) => ({ ...prev, excludeRegex: v }))
                                    }
                                  />
                                </View>
                              </View>

                              <FieldSwitch
                                label="Include Endpoints (WireGuard / Tailscale)"
                                checked={flt().includeEndpoints}
                                onChange={(checked) =>
                                  updateFilter((prev) => ({
                                    ...prev,
                                    includeEndpoints: checked,
                                  }))
                                }
                              />
                            </View>
                          );
                        }}
                      </Each>
                    </View>
                  </View>
                );
              }}
            </Each>

            {/* Detour Bindings */}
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
                style={{ flexShrink: 1, minWidth: 0, maxWidth: "100%" }}
              >
                {`Detour Bindings (${draftDetours().length})`}
              </Text>
              <ActionButton
                label="+ Add Detour Binding"
                variant="secondary"
                onPress={() =>
                  draftDetours.set([
                    ...draftDetours(),
                    {
                      id: `binding-${draftDetours().length + 1}`,
                      targetSources: [],
                      targetTagsText: "",
                      includeRegex: "",
                      detour: "proxy",
                    },
                  ])
                }
                testId="btn-add-detour-binding"
              />
            </View>

            <Each of={draftDetours()} key="index">
              {(binding, bIdx) => {
                const updateBinding = (
                  updater: (prev: DetourBindingDraft) => DetourBindingDraft,
                ) => {
                  draftDetours.set(
                    draftDetours().map((item, i) => (i === bIdx() ? updater(item) : item)),
                  );
                };
                return (
                  <View
                    class="border border-border rounded bg-card"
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
                        flexWrap: "wrap",
                        justifyContent: "space-between",
                        alignItems: "center",
                        gap: 6,
                        minWidth: 0,
                      }}
                    >
                      <Text
                        class="text-foreground font-semibold"
                        style={{ flexShrink: 1, minWidth: 0, maxWidth: "100%" }}
                      >
                        {`Detour Binding: ${binding().id || `#${bIdx() + 1}`}`}
                      </Text>
                      <ActionButton
                        label="Remove"
                        variant="danger"
                        onPress={() =>
                          draftDetours.set(draftDetours().filter((_, i) => i !== bIdx()))
                        }
                      />
                    </View>

                    <View
                      style={{
                        flexDirection: terminal ? "column" : "row",
                        flexWrap: terminal ? "nowrap" : "wrap",
                        gap: 8,
                        minWidth: 0,
                      }}
                    >
                      <View
                        style={
                          terminal
                            ? { width: "100%", minWidth: 0 }
                            : {
                                flexGrow: 1,
                                flexShrink: 1,
                                flexBasis: 160,
                                minWidth: 0,
                                maxWidth: "100%",
                              }
                        }
                      >
                        <FieldInput
                          label="Binding ID"
                          value={binding().id}
                          onChange={(v) => updateBinding((p) => ({ ...p, id: v }))}
                        />
                      </View>
                      <View
                        style={
                          terminal
                            ? { width: "100%", minWidth: 0 }
                            : {
                                flexGrow: 1,
                                flexShrink: 1,
                                flexBasis: 160,
                                minWidth: 0,
                                maxWidth: "100%",
                              }
                        }
                      >
                        <FieldInput
                          label="Upstream Detour Tag"
                          value={binding().detour}
                          placeholder="e.g. landing-group"
                          onChange={(v) => updateBinding((p) => ({ ...p, detour: v }))}
                        />
                      </View>
                    </View>

                    <View style={{ gap: 4, minWidth: 0 }}>
                      <Text class="text-muted-foreground" style={{ fontSize: 12 }}>
                        Target Sources
                      </Text>
                      <View
                        style={{
                          flexDirection: "row",
                          flexWrap: "wrap",
                          gap: 4,
                          minWidth: 0,
                        }}
                      >
                        <Each of={store.sources()} key={(s) => s.source.id}>
                          {(srcEntry) => (
                            <ChipButton
                              label={srcEntry().source.id}
                              active={binding().targetSources.includes(srcEntry().source.id)}
                              onPress={() =>
                                updateBinding((p) => ({
                                  ...p,
                                  targetSources: toggleInList(
                                    p.targetSources,
                                    srcEntry().source.id,
                                  ),
                                }))
                              }
                            />
                          )}
                        </Each>
                      </View>
                    </View>

                    <View
                      style={{
                        flexDirection: terminal ? "column" : "row",
                        flexWrap: terminal ? "nowrap" : "wrap",
                        gap: 8,
                        minWidth: 0,
                      }}
                    >
                      <View
                        style={
                          terminal
                            ? { width: "100%", minWidth: 0 }
                            : {
                                flexGrow: 1,
                                flexShrink: 1,
                                flexBasis: 160,
                                minWidth: 0,
                                maxWidth: "100%",
                              }
                        }
                      >
                        <FieldInput
                          label="Target Tags (CSV)"
                          value={binding().targetTagsText}
                          placeholder="e.g. src/us-1, custom-node"
                          onChange={(v) => updateBinding((p) => ({ ...p, targetTagsText: v }))}
                        />
                      </View>
                      <View
                        style={
                          terminal
                            ? { width: "100%", minWidth: 0 }
                            : {
                                flexGrow: 1,
                                flexShrink: 1,
                                flexBasis: 160,
                                minWidth: 0,
                                maxWidth: "100%",
                              }
                        }
                      >
                        <FieldInput
                          label="Include Regex"
                          value={binding().includeRegex}
                          placeholder="Optional tag regex"
                          onChange={(v) => updateBinding((p) => ({ ...p, includeRegex: v }))}
                        />
                      </View>
                    </View>
                  </View>
                );
              }}
            </Each>

            {/* Extra outbounds / endpoints summary */}
            <View
              class="border border-border rounded"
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
                  justifyContent: "space-between",
                  alignItems: "center",
                  flexWrap: "wrap",
                  gap: 6,
                  minWidth: 0,
                }}
              >
                <Text
                  class="text-foreground font-semibold"
                  style={{ flexShrink: 1, minWidth: 0, maxWidth: "100%" }}
                >
                  Extra Outbounds & Endpoints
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
                  <If
                    when={!draftExtraOutbounds().some((o) => String(o.tag ?? "") === "direct")}
                  >
                    <ActionButton
                      label="+ Add direct"
                      variant="secondary"
                      onPress={() =>
                        draftExtraOutbounds.set([
                          ...draftExtraOutbounds(),
                          { type: "direct", tag: "direct" },
                        ])
                      }
                    />
                  </If>
                  <ActionButton
                    label="Edit in Raw JSONC"
                    variant="ghost"
                    onPress={() => switchEditorMode("raw")}
                  />
                </View>
              </View>
              <KeyValueRow
                label="extra_outbounds"
                value={
                  draftExtraOutbounds().length > 0
                    ? draftExtraOutbounds()
                        .map((o) => `${String(o.tag ?? "?")} (${String(o.type ?? "?")})`)
                        .join(", ")
                    : "0"
                }
                mono
              />
              <KeyValueRow
                label="extra_endpoints"
                value={
                  draftExtraEndpoints().length > 0
                    ? draftExtraEndpoints()
                        .map((e) => `${String(e.tag ?? "?")} (${String(e.type ?? "?")})`)
                        .join(", ")
                    : "0"
                }
                mono
              />
            </View>
          </View>
        </If>

        {/* ==================== ROUTING ==================== */}
        <If when={activeKind() === "routing"}>
          <View style={{ gap: 12, minWidth: 0 }}>
            <FieldInput
              label="Final Outbound"
              value={draftFinalOutbound()}
              placeholder="e.g. proxy or direct"
              onChange={(v) => draftFinalOutbound.set(v)}
              testId="input-routing-final"
            />

            {renderPipelineRulesEditor(draftRouteRules, false)}

            <View
              class="border border-border rounded"
              style={{
                padding: terminal ? 6 : 10,
                gap: 8,
                minWidth: 0,
                overflow: "hidden",
              }}
            >
              <Text class="text-foreground font-semibold">
                {`Rule Sets (${draftRuleSets().length})`}
              </Text>

              <Each of={draftRuleSets()} key="index">
                {(rs, idx) => (
                  <View
                    class="bg-card border border-border rounded"
                    style={{
                      padding: terminal ? 6 : 8,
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
                        gap: 2,
                        flexGrow: 1,
                        flexShrink: 1,
                        flexBasis: 160,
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
                          minWidth: 0,
                        }}
                      >
                        <StatusBadge label={String(rs().type ?? "remote")} tone="accent" />
                        <StatusBadge label={String(rs().format ?? "binary")} tone="muted" />
                        <Text
                          class="text-foreground font-semibold"
                          style={{ flexShrink: 1, minWidth: 0, maxWidth: "100%" }}
                        >
                          {String(rs().tag ?? "(untagged)")}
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
                        {String(rs().url ?? rs().path ?? "")}
                        {rs().http_client ? ` [http_client=${String(rs().http_client)}]` : ""}
                      </Text>
                    </View>
                    <ActionButton
                      label="Remove"
                      variant="danger"
                      onPress={() =>
                        draftRuleSets.set(draftRuleSets().filter((_, i) => i !== idx()))
                      }
                    />
                  </View>
                )}
              </Each>

              <View
                class="bg-muted/20 border border-border rounded"
                style={{ padding: terminal ? 6 : 8, gap: 8, minWidth: 0, overflow: "hidden" }}
              >
                <Text class="text-muted-foreground font-semibold" style={{ fontSize: 12 }}>
                  Add Rule Set
                </Text>
                <View
                  style={{
                    flexDirection: terminal ? "column" : "row",
                    flexWrap: terminal ? "nowrap" : "wrap",
                    gap: 8,
                    minWidth: 0,
                  }}
                >
                  <View
                    style={
                      terminal
                        ? { width: "100%", minWidth: 0 }
                        : {
                            flexGrow: 1,
                            flexShrink: 1,
                            flexBasis: 160,
                            minWidth: 0,
                            maxWidth: "100%",
                          }
                    }
                  >
                    <FieldInput
                      label="Tag"
                      value={newRsTag()}
                      placeholder="e.g. geosite-cn"
                      onChange={(v) => newRsTag.set(v)}
                    />
                  </View>
                  <View
                    style={{
                      gap: 4,
                      flexShrink: 1,
                      minWidth: 0,
                      maxWidth: "100%",
                    }}
                  >
                    <Text class="text-muted-foreground" style={{ fontSize: 12 }}>
                      Type & Format
                    </Text>
                    <View
                      style={{
                        flexDirection: "row",
                        flexWrap: "wrap",
                        gap: 4,
                        minWidth: 0,
                      }}
                    >
                      <ChipButton
                        label="remote"
                        active={newRsType() === "remote"}
                        onPress={() => newRsType.set("remote")}
                      />
                      <ChipButton
                        label="local"
                        active={newRsType() === "local"}
                        onPress={() => newRsType.set("local")}
                      />
                      <ChipButton
                        label="binary"
                        active={newRsFormat() === "binary"}
                        onPress={() => newRsFormat.set("binary")}
                      />
                      <ChipButton
                        label="source"
                        active={newRsFormat() === "source"}
                        onPress={() => newRsFormat.set("source")}
                      />
                    </View>
                  </View>
                </View>
                <FieldInput
                  label={newRsType() === "remote" ? "URL" : "Local Path"}
                  value={newRsLocation()}
                  placeholder={
                    newRsType() === "remote"
                      ? "https://raw.githubusercontent.com/.../rule-set.srs"
                      : "/path/to/rule-set.srs"
                  }
                  onChange={(v) => newRsLocation.set(v)}
                />
                <If when={newRsType() === "remote"}>
                  <FieldInput
                    label="HTTP Client Tag (optional, sing-box >= 1.14)"
                    value={newRsHttpClient()}
                    placeholder="Optional http_client tag"
                    onChange={(v) => newRsHttpClient.set(v)}
                  />
                </If>
                <ActionButton
                  label="+ Add Rule Set"
                  variant="secondary"
                  onPress={() => {
                    const tag = newRsTag().trim();
                    const loc = newRsLocation().trim();
                    if (!tag || !loc) return;
                    const entry: Record<string, unknown> = {
                      tag,
                      type: newRsType(),
                      format: newRsFormat(),
                    };
                    if (newRsType() === "remote") {
                      entry.url = loc;
                      if (newRsHttpClient().trim()) {
                        entry.http_client = newRsHttpClient().trim();
                      }
                    } else {
                      entry.path = loc;
                    }
                    draftRuleSets.set([...draftRuleSets(), entry]);
                    newRsTag.set("");
                    newRsLocation.set("");
                    newRsHttpClient.set("");
                  }}
                />
              </View>
            </View>
          </View>
        </If>

        {/* ==================== DNS ==================== */}
        <If when={activeKind() === "dns"}>
          <View style={{ gap: 12, minWidth: 0 }}>
            <FieldInput
              label="Final DNS Server"
              value={draftFinalServer()}
              placeholder="e.g. remote"
              onChange={(v) => draftFinalServer.set(v)}
              testId="input-dns-final"
            />

            <View
              class="border border-border rounded"
              style={{
                padding: terminal ? 6 : 10,
                gap: 8,
                minWidth: 0,
                overflow: "hidden",
              }}
            >
              <Text class="text-foreground font-semibold">
                {`Typed DNS Servers (${draftDnsServers().length})`}
              </Text>

              <Each of={draftDnsServers()} key="index">
                {(srv, idx) => (
                  <View
                    class="bg-card border border-border rounded"
                    style={{
                      padding: terminal ? 6 : 8,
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
                        flexBasis: 160,
                        minWidth: 0,
                        maxWidth: "100%",
                      }}
                    >
                      <StatusBadge label={String(srv().type ?? "unknown")} tone="accent" />
                      <Text
                        class="text-foreground font-semibold"
                        style={{ flexShrink: 1, minWidth: 0, maxWidth: "100%" }}
                      >
                        {String(srv().tag ?? "(untagged)")}
                      </Text>
                      <If when={Boolean(srv().server)}>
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
                          {String(srv().server)}
                        </Text>
                      </If>
                      <If when={Boolean(srv().detour)}>
                        <StatusBadge label={`detour:${String(srv().detour)}`} tone="muted" />
                      </If>
                    </View>
                    <ActionButton
                      label="Remove"
                      variant="danger"
                      onPress={() =>
                        draftDnsServers.set(draftDnsServers().filter((_, i) => i !== idx()))
                      }
                    />
                  </View>
                )}
              </Each>

              <View
                class="bg-muted/20 border border-border rounded"
                style={{ padding: terminal ? 6 : 8, gap: 8, minWidth: 0, overflow: "hidden" }}
              >
                <Text
                  class="text-muted-foreground font-semibold"
                  style={{ fontSize: 12, flexShrink: 1, minWidth: 0 }}
                >
                  Add Typed DNS Server (sing-box &gt;= 1.14)
                </Text>
                <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 4, minWidth: 0 }}>
                  <Each of={DNS_SERVER_TYPES} key={(t) => t}>
                    {(t) => (
                      <ChipButton
                        label={t()}
                        active={newDnsType() === t()}
                        onPress={() => newDnsType.set(t())}
                      />
                    )}
                  </Each>
                </View>
                <View
                  style={{
                    flexDirection: terminal ? "column" : "row",
                    flexWrap: terminal ? "nowrap" : "wrap",
                    gap: 8,
                    minWidth: 0,
                  }}
                >
                  <View
                    style={
                      terminal
                        ? { width: "100%", minWidth: 0 }
                        : {
                            flexGrow: 1,
                            flexShrink: 1,
                            flexBasis: 140,
                            minWidth: 0,
                            maxWidth: "100%",
                          }
                    }
                  >
                    <FieldInput
                      label="Tag"
                      value={newDnsTag()}
                      placeholder="e.g. cloudflare"
                      onChange={(v) => newDnsTag.set(v)}
                    />
                  </View>
                  <View
                    style={
                      terminal
                        ? { width: "100%", minWidth: 0 }
                        : {
                            flexGrow: 2,
                            flexShrink: 1,
                            flexBasis: 200,
                            minWidth: 0,
                            maxWidth: "100%",
                          }
                    }
                  >
                    <FieldInput
                      label="Server (optional for local/dhcp/fakeip)"
                      value={newDnsServer()}
                      placeholder="1.1.1.1"
                      onChange={(v) => newDnsServer.set(v)}
                    />
                  </View>
                  <View
                    style={
                      terminal
                        ? { width: "100%", minWidth: 0 }
                        : {
                            flexGrow: 1,
                            flexShrink: 1,
                            flexBasis: 140,
                            minWidth: 0,
                            maxWidth: "100%",
                          }
                    }
                  >
                    <FieldInput
                      label="Detour (optional)"
                      value={newDnsDetour()}
                      placeholder="e.g. proxy"
                      onChange={(v) => newDnsDetour.set(v)}
                    />
                  </View>
                </View>
                <ActionButton
                  label="+ Add DNS Server"
                  variant="secondary"
                  onPress={() => {
                    const tag = newDnsTag().trim();
                    if (!tag) return;
                    const entry: Record<string, unknown> = {
                      tag,
                      type: newDnsType(),
                    };
                    if (newDnsServer().trim()) entry.server = newDnsServer().trim();
                    if (newDnsDetour().trim()) entry.detour = newDnsDetour().trim();
                    draftDnsServers.set([...draftDnsServers(), entry]);
                    newDnsTag.set("");
                    newDnsDetour.set("");
                  }}
                />
              </View>
            </View>

            {renderPipelineRulesEditor(draftDnsRules, true)}
          </View>
        </If>

        {/* ==================== INFRA ==================== */}
        <If when={activeKind() === "infra"}>
          <View style={{ gap: 12, minWidth: 0 }}>
            <View
              class="border border-border rounded"
              style={{
                padding: terminal ? 6 : 10,
                gap: 8,
                minWidth: 0,
                overflow: "hidden",
              }}
            >
              <Text class="text-foreground font-semibold">Logging</Text>
              <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 4, minWidth: 0 }}>
                <Each of={LOG_LEVELS} key={(lvl) => lvl}>
                  {(lvl) => (
                    <ChipButton
                      label={lvl()}
                      active={draftLogLevel() === lvl()}
                      onPress={() => draftLogLevel.set(lvl())}
                    />
                  )}
                </Each>
              </View>
              <FieldSwitch
                label="Include Timestamp"
                checked={draftLogTimestamp()}
                onChange={(checked) => draftLogTimestamp.set(checked)}
              />
            </View>

            <View
              class="border border-border rounded"
              style={{
                padding: terminal ? 6 : 10,
                gap: 8,
                minWidth: 0,
                overflow: "hidden",
              }}
            >
              <Text class="text-foreground font-semibold">NTP Time Sync</Text>
              <FieldSwitch
                label="Enable NTP"
                checked={draftNtpEnabled()}
                onChange={(checked) => draftNtpEnabled.set(checked)}
              />
              <If when={draftNtpEnabled()}>
                <View
                  style={{
                    flexDirection: terminal ? "column" : "row",
                    flexWrap: terminal ? "nowrap" : "wrap",
                    gap: 8,
                    minWidth: 0,
                  }}
                >
                  <View
                    style={
                      terminal
                        ? { width: "100%", minWidth: 0 }
                        : {
                            flexGrow: 2,
                            flexShrink: 1,
                            flexBasis: 180,
                            minWidth: 0,
                            maxWidth: "100%",
                          }
                    }
                  >
                    <FieldInput
                      label="NTP Server"
                      value={draftNtpServer()}
                      onChange={(v) => draftNtpServer.set(v)}
                    />
                  </View>
                  <View
                    style={
                      terminal
                        ? { width: "100%", minWidth: 0 }
                        : {
                            flexGrow: 1,
                            flexShrink: 1,
                            flexBasis: 100,
                            minWidth: 0,
                            maxWidth: "100%",
                          }
                    }
                  >
                    <FieldInput
                      label="Port"
                      value={draftNtpPort()}
                      onChange={(v) => draftNtpPort.set(v)}
                    />
                  </View>
                </View>
              </If>
            </View>

            <View
              class="border border-border rounded"
              style={{
                padding: terminal ? 6 : 10,
                gap: 8,
                minWidth: 0,
                overflow: "hidden",
              }}
            >
              <Text class="text-foreground font-semibold">Certificate Store</Text>
              <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 4, minWidth: 0 }}>
                <Each of={CERT_STORES} key={(st) => st}>
                  {(st) => (
                    <ChipButton
                      label={st()}
                      active={draftCertStore() === st()}
                      onPress={() => draftCertStore.set(st())}
                    />
                  )}
                </Each>
              </View>
            </View>

            <View
              class="border border-border rounded"
              style={{
                padding: terminal ? 6 : 10,
                gap: 8,
                minWidth: 0,
                overflow: "hidden",
              }}
            >
              <Text class="text-foreground font-semibold">Cache File</Text>
              <FieldSwitch
                label="Enable experimental.cache_file"
                checked={draftCacheEnabled()}
                onChange={(checked) => draftCacheEnabled.set(checked)}
              />
              <If when={draftCacheEnabled()}>
                <FieldInput
                  label="Cache File Path (optional)"
                  value={draftCachePath()}
                  placeholder="Default state directory"
                  onChange={(v) => draftCachePath.set(v)}
                />
              </If>
            </View>

            <View
              class="border border-border rounded"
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
                  justifyContent: "space-between",
                  alignItems: "center",
                  gap: 6,
                  minWidth: 0,
                }}
              >
                <Text
                  class="text-foreground font-semibold"
                  style={{ flexShrink: 1, minWidth: 0, maxWidth: "100%" }}
                >
                  Advanced Infra Sections
                </Text>
                <ActionButton
                  label="Edit Full JSONC"
                  variant="ghost"
                  onPress={() => switchEditorMode("raw")}
                />
              </View>
              <KeyValueRow
                label="http_clients"
                value={String(draftInfraCounts().httpClients.length)}
                mono
              />
              <KeyValueRow
                label="certificate_providers"
                value={String(draftInfraCounts().certProviders.length)}
                mono
              />
              <KeyValueRow
                label="network_namespaces"
                value={String(draftInfraCounts().netNamespaces.length)}
                mono
              />
              <KeyValueRow
                label="services"
                value={String(draftInfraCounts().services.length)}
                mono
              />
            </View>
          </View>
        </If>

        {/* ==================== PATCH ==================== */}
        <If when={activeKind() === "patch"}>
          <View style={{ gap: 12, minWidth: 0 }}>
            <View
              style={{
                minWidth: 0,
                width: "100%",
                maxWidth: "100%",
                overflow: "hidden",
              }}
            >
              <FieldInput
                label="RFC 7396 Merge Patch (JSON Object)"
                value={draftPatchMergeText()}
                placeholder='{"log": {"level": "debug"}}'
                onChange={(v) => draftPatchMergeText.set(v)}
                multiline
                testId="input-patch-merge"
              />
            </View>

            <View style={{ gap: 8, minWidth: 0 }}>
              <View
                style={{
                  flexDirection: "row",
                  flexWrap: "wrap",
                  justifyContent: "space-between",
                  alignItems: "center",
                  gap: 6,
                  minWidth: 0,
                }}
              >
                <Text
                  class="text-foreground font-semibold"
                  style={{ flexShrink: 1, minWidth: 0, maxWidth: "100%" }}
                >
                  {`Array Patch Operations (${draftPatchOps().length})`}
                </Text>
                <ActionButton
                  label="+ Add Array Op"
                  variant="secondary"
                  onPress={() =>
                    draftPatchOps.set([
                      ...draftPatchOps(),
                      { pointer: "/route/rules", mode: "append", itemsText: "[]" },
                    ])
                  }
                  testId="btn-add-array-patch-op"
                />
              </View>

              <Each of={draftPatchOps()} key="index">
                {(op, idx) => {
                  const updateOp = (updater: (prev: ArrayPatchOpDraft) => ArrayPatchOpDraft) => {
                    draftPatchOps.set(
                      draftPatchOps().map((item, i) => (i === idx() ? updater(item) : item)),
                    );
                  };
                  return (
                    <View
                      class="border border-border rounded bg-card"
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
                          flexWrap: "wrap",
                          justifyContent: "space-between",
                          alignItems: "center",
                          gap: 6,
                          minWidth: 0,
                        }}
                      >
                        <Text
                          class="text-foreground font-semibold"
                          style={{ flexShrink: 1, minWidth: 0, maxWidth: "100%" }}
                        >
                          {`Op #${idx() + 1}`}
                        </Text>
                        <ActionButton
                          label="Remove"
                          variant="danger"
                          onPress={() =>
                            draftPatchOps.set(draftPatchOps().filter((_, i) => i !== idx()))
                          }
                        />
                      </View>
                      <FieldInput
                        label="RFC 6901 JSON Pointer"
                        value={op().pointer}
                        placeholder="/route/rules"
                        onChange={(v) => updateOp((p) => ({ ...p, pointer: v }))}
                      />
                      <View
                        style={{
                          flexDirection: "row",
                          flexWrap: "wrap",
                          gap: 4,
                          minWidth: 0,
                        }}
                      >
                        <Each of={ARRAY_PATCH_MODES} key={(m) => m}>
                          {(m) => (
                            <ChipButton
                              label={m()}
                              active={op().mode === m()}
                              onPress={() => updateOp((p) => ({ ...p, mode: m() }))}
                            />
                          )}
                        </Each>
                      </View>
                      <View
                        style={{
                          minWidth: 0,
                          width: "100%",
                          maxWidth: "100%",
                          overflow: "hidden",
                        }}
                      >
                        <FieldInput
                          label="Items (JSON Array)"
                          value={op().itemsText}
                          placeholder='[{"domain": ["example.com"], "action": "reject"}]'
                          onChange={(v) => updateOp((p) => ({ ...p, itemsText: v }))}
                          multiline
                        />
                      </View>
                    </View>
                  );
                }}
              </Each>
            </View>
          </View>
        </If>
      </View>
    );
  }

  const editorPanel = (
    <View
      style={
        terminal
          ? { width: "100%", minWidth: 0, maxWidth: "100%", gap: 8 }
          : {
              flexGrow: 999,
              flexShrink: 1,
              flexBasis: 420,
              minWidth: 0,
              maxWidth: "100%",
              gap: 12,
            }
      }
    >
      <If when={pendingSwitch()}>
        {(pending) => (
          <View
            testID="module-unsaved-confirm"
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
                {`Module "${selectedModuleId()}" has unsaved edits. Save before switching?`}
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
                  if (saveCurrentModuleDraft()) {
                    executePendingSwitch(target);
                  }
                }}
                testId="btn-module-save-and-switch"
              />
              <ActionButton
                label="Discard Changes"
                variant="danger"
                onPress={() => executePendingSwitch(pending())}
                testId="btn-module-discard-switch"
              />
              <ActionButton
                label="Cancel"
                variant="secondary"
                onPress={() => pendingSwitch.set(null)}
                testId="btn-module-cancel-switch"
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
            <Text class="text-destructive" style={{ flexShrink: 1, minWidth: 0 }}>
              {err()}
            </Text>
          </View>
        )}
      </If>

      <If when={quickCheckResult()}>
        {(res) => (
          <View
            class={
              res().check.ok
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
                justifyContent: "space-between",
                alignItems: "center",
                flexWrap: "wrap",
                gap: 6,
                minWidth: 0,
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
                <StatusBadge
                  label={
                    res().check.ok
                      ? `Check "${res().profileId}": PASS`
                      : `Check "${res().profileId}": FAIL`
                  }
                  tone={res().check.ok ? "ok" : "error"}
                />
                <If when={res().origin}>
                  {(origin) => (
                    <StatusBadge
                      label={`${origin().kind}:${origin().id}`}
                      tone="error"
                    />
                  )}
                </If>
              </View>
              <ActionButton
                label="Dismiss"
                variant="ghost"
                onPress={() => quickCheckResult.set(null)}
              />
            </View>
            <If when={!res().check.ok}>
              <Text
                class="text-destructive"
                style={{
                  fontFamily: "monospace",
                  fontSize: 12,
                  flexShrink: 1,
                  minWidth: 0,
                }}
              >
                {res().check.errorSummary || res().check.stderr}
              </Text>
            </If>
          </View>
        )}
      </If>

      <If
        when={selectedModule()}
        else={
          <SectionCard
            title="No Module Selected"
            subtitle="Select a Module or create a new one for this kind."
          />
        }
      >
        {(mod) => (
          <SectionCard
            title={`${KIND_META[mod().kind].label} / ${mod().id}`}
            subtitle={
              editorMode() === "structured"
                ? "Structured editor (lossless for native sing-box >= 1.14 fields)"
                : "Raw JSONC editor (preserves comments and formatting)"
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
                  <StatusBadge label="Unsaved Changes" tone="warn" testId="badge-module-dirty" />
                </If>
                <ChipButton
                  label="Structured"
                  active={editorMode() === "structured"}
                  onPress={() => switchEditorMode("structured")}
                  testId="mode-module-structured"
                />
                <ChipButton
                  label="Raw JSONC"
                  active={editorMode() === "raw"}
                  onPress={() => switchEditorMode("raw")}
                  testId="mode-module-raw"
                />
                <If
                  when={canUseExternalEditor}
                  else={
                    <Button
                      testID="btn-open-in-editor"
                      accessibilityLabel="Open in $EDITOR"
                      onPress={() => switchEditorMode("raw")}
                      class="bg-secondary border-border"
                      style={{
                        paddingHorizontal: terminal ? 6 : 11,
                        paddingVertical: terminal ? 1 : 6,
                        borderRadius: terminal ? 0 : 6,
                        borderWidth: terminal ? 0 : 1,
                        alignItems: "center",
                        justifyContent: "center",
                        flexShrink: 1,
                        minWidth: 0,
                        maxWidth: "100%",
                      }}
                    >
                      <Text
                        class="text-secondary-foreground"
                        style={{
                          fontSize: terminal ? 12 : 13,
                          fontWeight: "500",
                          flexShrink: 1,
                          minWidth: 0,
                        }}
                      >
                        Edit in Raw JSONC
                      </Text>
                    </Button>
                  }
                >
                  <ActionButton
                    label={openingEditor() ? "Opening $EDITOR..." : "Open in $EDITOR"}
                    variant="secondary"
                    disabled={openingEditor()}
                    onPress={() => {
                      void handleOpenExternalEditor();
                    }}
                    testId="btn-open-in-editor"
                  />
                </If>
                <ActionButton
                  label={checkingProfile() ? "Checking..." : "Check Active Profile"}
                  variant="secondary"
                  disabled={checkingProfile() || openingEditor()}
                  onPress={() => {
                    void handleCheckActiveProfile();
                  }}
                  testId="btn-check-active-profile"
                />
                <ActionButton
                  label={editorMode() === "structured" ? "Save Module" : "Save Raw JSONC"}
                  variant="primary"
                  disabled={openingEditor()}
                  onPress={() => {
                    saveCurrentModuleDraft();
                  }}
                  testId="btn-save-module"
                />
                <ActionButton
                  label="Delete"
                  variant="danger"
                  disabled={openingEditor()}
                  onPress={handleDeleteSelected}
                  testId="btn-delete-module"
                />
              </View>
            }
          >
            <If
              when={editorMode() === "structured"}
              else={
                <View style={{ gap: 8, minWidth: 0 }}>
                  <If when={rawCommentsWarning()}>
                    {(warnText) => (
                      <View
                        class="bg-muted/40 border border-border rounded"
                        style={{
                          padding: terminal ? 6 : 8,
                          minWidth: 0,
                          overflow: "hidden",
                        }}
                      >
                        <Text
                          class="text-muted-foreground"
                          style={{ fontSize: 12, flexShrink: 1, minWidth: 0 }}
                        >
                          {warnText()}
                        </Text>
                      </View>
                    )}
                  </If>
                  <If when={rawError()}>
                    {(err) => (
                      <View
                        class="bg-destructive/15 border border-destructive rounded"
                        style={{
                          padding: terminal ? 6 : 8,
                          minWidth: 0,
                          overflow: "hidden",
                        }}
                      >
                        <Text
                          class="text-destructive"
                          style={{
                            fontFamily: "monospace",
                            fontSize: 12,
                            flexShrink: 1,
                            minWidth: 0,
                          }}
                        >
                          {err()}
                        </Text>
                      </View>
                    )}
                  </If>
                  <View
                    style={{
                      minWidth: 0,
                      width: "100%",
                      maxWidth: "100%",
                      overflow: "hidden",
                    }}
                  >
                    <FieldInput
                      label={`Verbatim JSONC (${mod().kind}/${mod().id}.jsonc)`}
                      value={rawJsonc()}
                      onChange={(v) => {
                        rawJsonc.set(v);
                        rawOrigin.set("user_raw");
                        lastRawSyncedStructuredSig.set("");
                      }}
                      multiline
                      testId="input-module-raw-jsonc"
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
                      label="Save Raw JSONC"
                      variant="primary"
                      onPress={() => {
                        handleSaveRaw();
                      }}
                    />
                    <ActionButton
                      label="Reload from Disk"
                      variant="ghost"
                      onPress={handleReloadRawFromDisk}
                    />
                  </View>
                </View>
              }
            >
              {renderStructuredBody()}
            </If>
          </SectionCard>
        )}
      </If>
    </View>
  );

  return (
    <View style={{ gap: terminal ? 8 : 14, minWidth: 0 }}>
      {kindTabsBar}
      <View
        style={{
          flexDirection: terminal ? "column" : "row",
          flexWrap: terminal ? "nowrap" : "wrap",
          alignItems: "stretch",
          gap: terminal ? 8 : 14,
          minWidth: 0,
        }}
      >
        <View
          style={
            terminal
              ? { width: "100%", minWidth: 0, maxWidth: "100%" }
              : {
                  flexGrow: 1,
                  flexShrink: 1,
                  flexBasis: 240,
                  minWidth: 0,
                  maxWidth: "100%",
                }
          }
        >
          {moduleListPanel}
        </View>
        {editorPanel}
      </View>
    </View>
  );
}
