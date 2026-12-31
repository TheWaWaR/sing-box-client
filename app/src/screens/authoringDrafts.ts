// Persistent module-scope authoring draft sessions, JSONC helpers, and credential redaction
// shared across ModulesScreen, ProfilesScreen, and SourcesScreen so tab switches, deep-link
// modals, and editor mode transitions never silently discard unsaved work.

import { signal, type Signal } from "nsh";
import type { CheckResultJs, CompileResultJs, ImportResultJs } from "sbx-native";
import type { AppStore } from "../state";
import type {
  ArrayPatchMode,
  ArrayPatchOp,
  DetourBinding,
  DnsModuleData,
  GroupKind,
  GroupSpec,
  GroupsModuleData,
  InfraModuleData,
  IngressModuleData,
  ModuleKind,
  ModuleRecord,
  ModuleRef,
  NodeFilter,
  PatchModuleData,
  RoutingModuleData,
  SourceOrigin,
  SourceRecord,
  SourceSnapshot,
  SystemProxyIntent,
} from "../types";

// ---------------------------------------------------------------------------
// Spec-accurate UTF-8 JSONC comment + trailing-comma preprocessor
// (mirrors crates/sbx-import/src/jsonc.rs)
// ---------------------------------------------------------------------------

export function hasJsoncComments(input: string): boolean {
  const src = input.startsWith("\uFEFF") ? input.slice(1) : input;
  let i = 0;
  let inString = false;
  while (i < src.length) {
    const ch = src[i]!;
    if (inString) {
      if (ch === "\\" && i + 1 < src.length) {
        i += 2;
        continue;
      }
      if (ch === '"') {
        inString = false;
      }
      i += 1;
      continue;
    }
    if (ch === '"') {
      inString = true;
      i += 1;
      continue;
    }
    if (ch === "/" && i + 1 < src.length && (src[i + 1] === "/" || src[i + 1] === "*")) {
      return true;
    }
    i += 1;
  }
  return false;
}

function stripJsoncCommentsOnly(input: string): string {
  const src = input.startsWith("\uFEFF") ? input.slice(1) : input;
  let out = "";
  let i = 0;
  let inString = false;

  while (i < src.length) {
    const ch = src[i]!;
    if (inString) {
      if (ch === "\\" && i + 1 < src.length) {
        out += ch + src[i + 1]!;
        i += 2;
        continue;
      }
      if (ch === '"') {
        inString = false;
      }
      out += ch;
      i += 1;
      continue;
    }

    if (ch === '"') {
      inString = true;
      out += ch;
      i += 1;
      continue;
    }

    if (ch === "/" && i + 1 < src.length && src[i + 1] === "/") {
      i += 2;
      while (i < src.length && src[i] !== "\n" && src[i] !== "\r") {
        i += 1;
      }
      continue;
    }

    if (ch === "/" && i + 1 < src.length && src[i + 1] === "*") {
      i += 2;
      let closed = false;
      let newlines = "";
      while (i < src.length) {
        if (src[i] === "*" && i + 1 < src.length && src[i + 1] === "/") {
          i += 2;
          closed = true;
          break;
        }
        if (src[i] === "\n" || src[i] === "\r") {
          newlines += src[i]!;
        }
        i += 1;
      }
      if (closed) {
        out += ` ${newlines}`;
      } else {
        // Leave invalid token intact so JSON.parse rejects unterminated block comments.
        out += "/*";
      }
      continue;
    }

    out += ch;
    i += 1;
  }

  return out;
}

function stripTrailingCommas(input: string): string {
  let out = "";
  let i = 0;
  let inString = false;
  let lastSig = "";

  while (i < input.length) {
    const ch = input[i]!;
    if (inString) {
      if (ch === "\\" && i + 1 < input.length) {
        out += ch + input[i + 1]!;
        i += 2;
        continue;
      }
      if (ch === '"') {
        inString = false;
        lastSig = '"';
      }
      out += ch;
      i += 1;
      continue;
    }

    if (ch === '"') {
      inString = true;
      out += ch;
      i += 1;
      continue;
    }

    if (ch === ",") {
      const precedesValidValue =
        lastSig !== "" &&
        lastSig !== "[" &&
        lastSig !== "{" &&
        lastSig !== "," &&
        lastSig !== ":";
      if (precedesValidValue) {
        let j = i + 1;
        while (
          j < input.length &&
          (input[j] === " " || input[j] === "\t" || input[j] === "\r" || input[j] === "\n")
        ) {
          j += 1;
        }
        if (j < input.length && (input[j] === "}" || input[j] === "]")) {
          i += 1;
          continue;
        }
      }
      lastSig = ",";
      out += ",";
      i += 1;
      continue;
    }

    if (ch !== " " && ch !== "\t" && ch !== "\r" && ch !== "\n") {
      lastSig = ch;
    }
    out += ch;
    i += 1;
  }

  return out;
}

export function stripJsonc(input: string): string {
  return stripTrailingCommas(stripJsoncCommentsOnly(input));
}

export function parseJsoncValue(raw: string): unknown {
  const cleaned = stripJsonc(raw).trim();
  if (!cleaned) {
    throw new Error("JSONC input is empty.");
  }
  return JSON.parse(cleaned) as unknown;
}

export function parseJsoncObject(
  raw: string,
  errorMessage = "Expected a JSON object.",
): Record<string, unknown> {
  const parsed = parseJsoncValue(raw);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(errorMessage);
  }
  return parsed as Record<string, unknown>;
}

// ---------------------------------------------------------------------------
// In-memory Raw JSONC -> ModuleRecord parser & normalizer (F-3)
// ---------------------------------------------------------------------------

function isPlainObject(val: unknown): val is Record<string, unknown> {
  return val !== null && typeof val === "object" && !Array.isArray(val);
}

function asObjectArray(val: unknown, fieldLabel: string): Record<string, unknown>[] {
  if (val === undefined || val === null) return [];
  if (!Array.isArray(val)) {
    throw new Error(`"${fieldLabel}" must be a JSON array.`);
  }
  return val.map((item, idx) => {
    if (!isPlainObject(item)) {
      throw new Error(`"${fieldLabel}[${idx}]" must be a JSON object.`);
    }
    return { ...item };
  });
}

function asStringArray(val: unknown, fieldLabel: string): string[] {
  if (val === undefined || val === null) return [];
  if (!Array.isArray(val)) {
    throw new Error(`"${fieldLabel}" must be an array of strings.`);
  }
  return val.map((item, idx) => {
    if (typeof item !== "string") {
      throw new Error(`"${fieldLabel}[${idx}]" must be a string.`);
    }
    return item;
  });
}

function asOptionalObject(
  val: unknown,
  fieldLabel: string,
): Record<string, unknown> | null {
  if (val === undefined || val === null) return null;
  if (!isPlainObject(val)) {
    throw new Error(`"${fieldLabel}" must be a JSON object or null.`);
  }
  return { ...val };
}

export function parseRawModuleJsonc(
  rawJsonc: string,
  expectedKind: ModuleKind,
  expectedId: string,
): ModuleRecord {
  const root = parseJsoncObject(rawJsonc, "Module JSONC root must be a JSON object.");

  if (typeof root.id !== "string" || root.id.trim() !== expectedId) {
    throw new Error(
      `Module JSON "id" must remain "${expectedId}" (found ${JSON.stringify(root.id)}).`,
    );
  }
  if (typeof root.kind !== "string" || root.kind !== expectedKind) {
    throw new Error(
      `Module JSON "kind" must remain "${expectedKind}" (found ${JSON.stringify(root.kind)}).`,
    );
  }
  if (typeof root.name !== "string") {
    throw new Error('Module JSON requires a string "name" field.');
  }
  if (root.notes !== undefined && root.notes !== null && typeof root.notes !== "string") {
    throw new Error('Module JSON "notes" must be a string or null.');
  }
  if (!isPlainObject(root.data)) {
    throw new Error('Module JSON requires an object "data" field.');
  }

  const base = {
    id: expectedId,
    name: root.name,
    notes: typeof root.notes === "string" ? root.notes : null,
  };
  const d = root.data;

  switch (expectedKind) {
    case "ingress": {
      const inbounds = asObjectArray(d.inbounds, "data.inbounds");
      let systemProxy: SystemProxyIntent | null = null;
      if (d.system_proxy !== undefined && d.system_proxy !== null) {
        if (!isPlainObject(d.system_proxy)) {
          throw new Error('"data.system_proxy" must be an object or null.');
        }
        const sp = d.system_proxy;
        if (typeof sp.enabled !== "boolean") {
          throw new Error('"data.system_proxy.enabled" must be a boolean.');
        }
        if (
          typeof sp.port !== "number" ||
          !Number.isInteger(sp.port) ||
          sp.port < 1 ||
          sp.port > 65535
        ) {
          throw new Error('"data.system_proxy.port" must be an integer between 1 and 65535.');
        }
        if (sp.host !== undefined && typeof sp.host !== "string") {
          throw new Error('"data.system_proxy.host" must be a string.');
        }
        systemProxy = {
          enabled: sp.enabled,
          host: typeof sp.host === "string" && sp.host.length > 0 ? sp.host : "127.0.0.1",
          port: sp.port,
          bypass_domains: asStringArray(
            sp.bypass_domains,
            "data.system_proxy.bypass_domains",
          ),
        };
      }
      const data: IngressModuleData = {
        inbounds,
        system_proxy: systemProxy,
      };
      return { ...base, kind: "ingress", data };
    }

    case "groups": {
      const rawGroups = d.groups === undefined || d.groups === null ? [] : d.groups;
      if (!Array.isArray(rawGroups)) {
        throw new Error('"data.groups" must be an array.');
      }
      const groups: GroupSpec[] = rawGroups.map((gItem, idx) => {
        if (!isPlainObject(gItem)) {
          throw new Error(`"data.groups[${idx}]" must be an object.`);
        }
        if (typeof gItem.tag !== "string") {
          throw new Error(`"data.groups[${idx}].tag" must be a string.`);
        }
        if (gItem.kind !== "selector" && gItem.kind !== "url_test") {
          throw new Error(
            `"data.groups[${idx}].kind" must be "selector" or "url_test".`,
          );
        }
        const rawFilters =
          gItem.filters === undefined || gItem.filters === null ? [] : gItem.filters;
        if (!Array.isArray(rawFilters)) {
          throw new Error(`"data.groups[${idx}].filters" must be an array.`);
        }
        const filters: NodeFilter[] = rawFilters.map((fItem, fIdx) => {
          if (!isPlainObject(fItem)) {
            throw new Error(
              `"data.groups[${idx}].filters[${fIdx}]" must be an object.`,
            );
          }
          return {
            sources: asStringArray(
              fItem.sources,
              `data.groups[${idx}].filters[${fIdx}].sources`,
            ),
            outbound_types: asStringArray(
              fItem.outbound_types,
              `data.groups[${idx}].filters[${fIdx}].outbound_types`,
            ),
            include_regex:
              typeof fItem.include_regex === "string" ? fItem.include_regex : null,
            exclude_regex:
              typeof fItem.exclude_regex === "string" ? fItem.exclude_regex : null,
            include_endpoints: Boolean(fItem.include_endpoints),
          };
        });
        let tolerance: number | null = null;
        if (gItem.tolerance !== undefined && gItem.tolerance !== null) {
          if (
            typeof gItem.tolerance !== "number" ||
            !Number.isInteger(gItem.tolerance) ||
            gItem.tolerance < 0
          ) {
            throw new Error(
              `"data.groups[${idx}].tolerance" must be a non-negative integer.`,
            );
          }
          tolerance = gItem.tolerance;
        }
        return {
          tag: gItem.tag,
          kind: gItem.kind as GroupKind,
          explicit_members: asStringArray(
            gItem.explicit_members,
            `data.groups[${idx}].explicit_members`,
          ),
          filters,
          default: typeof gItem.default === "string" ? gItem.default : null,
          interrupt_exist_connections:
            typeof gItem.interrupt_exist_connections === "boolean"
              ? gItem.interrupt_exist_connections
              : null,
          url: typeof gItem.url === "string" ? gItem.url : null,
          interval: typeof gItem.interval === "string" ? gItem.interval : null,
          tolerance,
          idle_timeout:
            typeof gItem.idle_timeout === "string" ? gItem.idle_timeout : null,
          empty_fallback:
            typeof gItem.empty_fallback === "string" ? gItem.empty_fallback : null,
        };
      });

      const rawDetours =
        d.detour_bindings === undefined || d.detour_bindings === null
          ? []
          : d.detour_bindings;
      if (!Array.isArray(rawDetours)) {
        throw new Error('"data.detour_bindings" must be an array.');
      }
      const detourBindings: DetourBinding[] = rawDetours.map((bItem, idx) => {
        if (!isPlainObject(bItem)) {
          throw new Error(`"data.detour_bindings[${idx}]" must be an object.`);
        }
        if (typeof bItem.id !== "string" || typeof bItem.detour !== "string") {
          throw new Error(
            `"data.detour_bindings[${idx}]" requires string "id" and "detour" fields.`,
          );
        }
        return {
          id: bItem.id,
          target_sources: asStringArray(
            bItem.target_sources,
            `data.detour_bindings[${idx}].target_sources`,
          ),
          target_tags: asStringArray(
            bItem.target_tags,
            `data.detour_bindings[${idx}].target_tags`,
          ),
          include_regex:
            typeof bItem.include_regex === "string" ? bItem.include_regex : null,
          detour: bItem.detour,
        };
      });

      const data: GroupsModuleData = {
        groups,
        detour_bindings: detourBindings,
        extra_outbounds: asObjectArray(d.extra_outbounds, "data.extra_outbounds"),
        extra_endpoints: asObjectArray(d.extra_endpoints, "data.extra_endpoints"),
      };
      return { ...base, kind: "groups", data };
    }

    case "routing": {
      const options =
        d.options === undefined || d.options === null
          ? {}
          : isPlainObject(d.options)
            ? { ...d.options }
            : (() => {
                throw new Error('"data.options" must be a JSON object.');
              })();
      if (
        d.final_outbound !== undefined &&
        d.final_outbound !== null &&
        typeof d.final_outbound !== "string"
      ) {
        throw new Error('"data.final_outbound" must be a string or null.');
      }
      const data: RoutingModuleData = {
        rules: asObjectArray(d.rules, "data.rules"),
        rule_set: asObjectArray(d.rule_set, "data.rule_set"),
        final_outbound: typeof d.final_outbound === "string" ? d.final_outbound : null,
        options,
      };
      return { ...base, kind: "routing", data };
    }

    case "dns": {
      const options =
        d.options === undefined || d.options === null
          ? {}
          : isPlainObject(d.options)
            ? { ...d.options }
            : (() => {
                throw new Error('"data.options" must be a JSON object.');
              })();
      if (
        d.final_server !== undefined &&
        d.final_server !== null &&
        typeof d.final_server !== "string"
      ) {
        throw new Error('"data.final_server" must be a string or null.');
      }
      const data: DnsModuleData = {
        servers: asObjectArray(d.servers, "data.servers"),
        rules: asObjectArray(d.rules, "data.rules"),
        final_server: typeof d.final_server === "string" ? d.final_server : null,
        options,
      };
      return { ...base, kind: "dns", data };
    }

    case "infra": {
      const experimentalExtra =
        d.experimental_extra === undefined || d.experimental_extra === null
          ? {}
          : isPlainObject(d.experimental_extra)
            ? { ...d.experimental_extra }
            : (() => {
                throw new Error('"data.experimental_extra" must be a JSON object.');
              })();
      const data: InfraModuleData = {
        log: asOptionalObject(d.log, "data.log"),
        ntp: asOptionalObject(d.ntp, "data.ntp"),
        certificate: asOptionalObject(d.certificate, "data.certificate"),
        certificate_providers: asObjectArray(
          d.certificate_providers,
          "data.certificate_providers",
        ),
        http_clients: asObjectArray(d.http_clients, "data.http_clients"),
        network_namespaces: asObjectArray(
          d.network_namespaces,
          "data.network_namespaces",
        ),
        cache_file: asOptionalObject(d.cache_file, "data.cache_file"),
        services: asObjectArray(d.services, "data.services"),
        experimental_extra: experimentalExtra,
      };
      return { ...base, kind: "infra", data };
    }

    case "patch": {
      const merge = asOptionalObject(d.merge, "data.merge");
      const rawOps = d.array_ops === undefined || d.array_ops === null ? [] : d.array_ops;
      if (!Array.isArray(rawOps)) {
        throw new Error('"data.array_ops" must be an array.');
      }
      const arrayOps: ArrayPatchOp[] = rawOps.map((opItem, idx) => {
        if (!isPlainObject(opItem)) {
          throw new Error(`"data.array_ops[${idx}]" must be an object.`);
        }
        if (typeof opItem.pointer !== "string" || !opItem.pointer.startsWith("/")) {
          throw new Error(
            `"data.array_ops[${idx}].pointer" must be a JSON Pointer starting with "/".`,
          );
        }
        if (
          opItem.mode !== "prepend" &&
          opItem.mode !== "append" &&
          opItem.mode !== "replace"
        ) {
          throw new Error(
            `"data.array_ops[${idx}].mode" must be "prepend", "append", or "replace".`,
          );
        }
        if (!Array.isArray(opItem.items)) {
          throw new Error(`"data.array_ops[${idx}].items" must be a JSON array.`);
        }
        return {
          pointer: opItem.pointer,
          mode: opItem.mode as ArrayPatchMode,
          items: [...opItem.items],
        };
      });
      const data: PatchModuleData = {
        merge,
        array_ops: arrayOps,
      };
      return { ...base, kind: "patch", data };
    }
  }
}

// ---------------------------------------------------------------------------
// Complete credential redaction for Compiled Config JSON (F-10)
// ---------------------------------------------------------------------------

const NON_SENSITIVE_EXACT_KEYS: ReadonlySet<string> = new Set([
  "public_key",
  "peer_public_key",
  "server_public_key",
  "accepted_public_keys",
  "certificate_public_key_sha256",
  "ssh_host_keys",
  "host_key",
  "host_key_algorithms",
  "certificate",
  "certificate_path",
  "certificate_directory_path",
  "certificate_sha256",
  "client_certificate",
  "query_type",
  "domain_keyword",
  "key_auth",
  "key_expiry",
  "auth_method",
  "auth_type",
  "auth_timeout",
]);

export function isSensitiveJsonKey(rawKey: string): boolean {
  const lower = rawKey.trim().toLowerCase().replace(/-/g, "_");
  if (!lower || NON_SENSITIVE_EXACT_KEYS.has(lower)) {
    return false;
  }
  if (lower.includes("public_key") || lower.includes("host_key")) {
    return false;
  }
  if (
    lower.includes("password") ||
    lower.includes("passphrase") ||
    lower.includes("secret") ||
    lower.includes("token") ||
    lower.includes("private_key")
  ) {
    return true;
  }
  if (
    lower === "pre_shared_key" ||
    lower === "preshared_key" ||
    lower === "auth_key" ||
    lower === "auth_str" ||
    lower === "auth" ||
    lower === "authorization" ||
    lower === "proxy_authorization" ||
    lower === "uuid" ||
    lower === "key" ||
    lower === "api_key" ||
    lower.endsWith("_api_key") ||
    lower === "access_key" ||
    lower === "encryption_key"
  ) {
    return true;
  }
  return false;
}

export function redactSensitiveValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => redactSensitiveValue(item));
  }
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (isSensitiveJsonKey(k)) {
        if (v === null || v === undefined || v === "" || typeof v === "boolean") {
          out[k] = v;
        } else if (Array.isArray(v)) {
          out[k] = v.map((item) => {
            if (item === null || item === undefined || item === "" || typeof item === "boolean") {
              return item;
            }
            if (typeof item === "object") {
              return redactSensitiveValue(item);
            }
            return "<redacted>";
          });
        } else if (typeof v === "object") {
          out[k] = redactSensitiveValue(v);
        } else {
          out[k] = "<redacted>";
        }
      } else {
        out[k] = redactSensitiveValue(v);
      }
    }
    return out;
  }
  return value;
}

export function redactCompiledJson(rawJson: string): string {
  try {
    const parsed: unknown = JSON.parse(rawJson);
    return JSON.stringify(redactSensitiveValue(parsed), null, 2);
  } catch {
    return rawJson;
  }
}

// ---------------------------------------------------------------------------
// Persistent Draft Sessions keyed by AppStore (F-3)
// ---------------------------------------------------------------------------

export interface NodeFilterDraft {
  sources: string[];
  outboundTypesText: string;
  includeRegex: string;
  excludeRegex: string;
  includeEndpoints: boolean;
}

export interface GroupDraft {
  tag: string;
  kind: GroupKind;
  explicitMembersText: string;
  filters: NodeFilterDraft[];
  defaultTag: string;
  emptyFallback: string;
  url: string;
  interval: string;
  toleranceText: string;
  idleTimeout: string;
  interruptExistConnections: boolean | null;
}

export interface DetourBindingDraft {
  id: string;
  targetSources: string[];
  targetTagsText: string;
  includeRegex: string;
  detour: string;
}

export interface ConditionRowDraft {
  key: string;
  valueText: string;
}

export interface PipelineRuleDraft {
  action: string;
  outbound: string;
  server: string;
  method: string;
  conditions: ConditionRowDraft[];
  newCondKey: string;
  newCondValue: string;
}

export interface ArrayPatchOpDraft {
  pointer: string;
  mode: ArrayPatchMode;
  itemsText: string;
}

export type ModulesPendingSwitch =
  | { type: "select_module"; mod: ModuleRecord }
  | { type: "switch_kind"; kind: ModuleKind }
  | { type: "open_new_form" };

export interface ModulesDraftSession {
  initialized: boolean;
  readonly activeKind: Signal<ModuleKind>;
  readonly selectedModuleId: Signal<string>;
  readonly editorMode: Signal<"structured" | "raw">;
  readonly showNewForm: Signal<boolean>;
  readonly openingEditor: Signal<boolean>;
  readonly pendingSwitch: Signal<ModulesPendingSwitch | null>;
  readonly rawCommentsWarning: Signal<string | null>;

  // Clean baseline tracking
  readonly cleanStructuredSig: Signal<string>;
  readonly cleanRawJsonc: Signal<string>;
  readonly rawLoadedForKey: Signal<string>;
  readonly rawOrigin: Signal<"clean" | "from_structured" | "user_raw">;
  readonly lastRawSyncedStructuredSig: Signal<string>;

  // New module form
  readonly newModId: Signal<string>;
  readonly newModName: Signal<string>;
  readonly newModNotes: Signal<string>;

  // Shared metadata drafts
  readonly draftName: Signal<string>;
  readonly draftNotes: Signal<string>;
  readonly editorError: Signal<string | null>;

  // Raw JSONC draft
  readonly rawJsonc: Signal<string>;
  readonly rawError: Signal<string | null>;

  // Quick check active profile feedback
  readonly checkingProfile: Signal<boolean>;
  readonly quickCheckResult: Signal<{
    profileId: string;
    check: CheckResultJs;
    origin: SourceOrigin | null;
  } | null>;

  // Ingress drafts
  readonly draftInbounds: Signal<Record<string, unknown>[]>;
  readonly draftProxyEnabled: Signal<boolean>;
  readonly draftProxyHost: Signal<string>;
  readonly draftProxyPort: Signal<string>;
  readonly draftProxyBypassText: Signal<string>;

  // Groups drafts
  readonly draftGroups: Signal<GroupDraft[]>;
  readonly draftDetours: Signal<DetourBindingDraft[]>;
  readonly draftExtraOutbounds: Signal<Record<string, unknown>[]>;
  readonly draftExtraEndpoints: Signal<Record<string, unknown>[]>;

  // Routing drafts
  readonly draftRouteRules: Signal<PipelineRuleDraft[]>;
  readonly draftRuleSets: Signal<Record<string, unknown>[]>;
  readonly draftFinalOutbound: Signal<string>;
  readonly draftRouteOptions: Signal<Record<string, unknown>>;
  readonly newRsTag: Signal<string>;
  readonly newRsType: Signal<"remote" | "local">;
  readonly newRsFormat: Signal<"binary" | "source">;
  readonly newRsLocation: Signal<string>;
  readonly newRsHttpClient: Signal<string>;

  // DNS drafts
  readonly draftDnsServers: Signal<Record<string, unknown>[]>;
  readonly draftDnsRules: Signal<PipelineRuleDraft[]>;
  readonly draftFinalServer: Signal<string>;
  readonly draftDnsOptions: Signal<Record<string, unknown>>;
  readonly newDnsTag: Signal<string>;
  readonly newDnsType: Signal<string>;
  readonly newDnsServer: Signal<string>;
  readonly newDnsDetour: Signal<string>;

  // Infra drafts
  readonly draftLogLevel: Signal<string>;
  readonly draftLogTimestamp: Signal<boolean>;
  readonly draftLogExtra: Signal<Record<string, unknown>>;
  readonly draftNtpEnabled: Signal<boolean>;
  readonly draftNtpServer: Signal<string>;
  readonly draftNtpPort: Signal<string>;
  readonly draftNtpExtra: Signal<Record<string, unknown>>;
  readonly draftCertStore: Signal<string>;
  readonly draftCertExtra: Signal<Record<string, unknown>>;
  readonly draftCacheEnabled: Signal<boolean>;
  readonly draftCachePath: Signal<string>;
  readonly draftCacheExtra: Signal<Record<string, unknown>>;
  readonly draftInfraCounts: Signal<{
    httpClients: Record<string, unknown>[];
    certProviders: Record<string, unknown>[];
    netNamespaces: Record<string, unknown>[];
    services: Record<string, unknown>[];
    experimentalExtra: Record<string, unknown>;
  }>;

  // Patch drafts
  readonly draftPatchMergeText: Signal<string>;
  readonly draftPatchOps: Signal<ArrayPatchOpDraft[]>;
}

const modulesSessions = new WeakMap<AppStore, ModulesDraftSession>();

export function getModulesDraftSession(store: AppStore): ModulesDraftSession {
  const existing = modulesSessions.get(store);
  if (existing) return existing;

  const created: ModulesDraftSession = {
    initialized: false,
    activeKind: signal<ModuleKind>("ingress"),
    selectedModuleId: signal<string>(""),
    editorMode: signal<"structured" | "raw">("structured"),
    showNewForm: signal(false),
    openingEditor: signal(false),
    pendingSwitch: signal<ModulesPendingSwitch | null>(null),
    rawCommentsWarning: signal<string | null>(null),

    cleanStructuredSig: signal(""),
    cleanRawJsonc: signal(""),
    rawLoadedForKey: signal(""),
    rawOrigin: signal<"clean" | "from_structured" | "user_raw">("clean"),
    lastRawSyncedStructuredSig: signal(""),

    newModId: signal(""),
    newModName: signal(""),
    newModNotes: signal(""),

    draftName: signal(""),
    draftNotes: signal(""),
    editorError: signal<string | null>(null),

    rawJsonc: signal(""),
    rawError: signal<string | null>(null),

    checkingProfile: signal(false),
    quickCheckResult: signal<{
      profileId: string;
      check: CheckResultJs;
      origin: SourceOrigin | null;
    } | null>(null),

    draftInbounds: signal<Record<string, unknown>[]>([]),
    draftProxyEnabled: signal(false),
    draftProxyHost: signal("127.0.0.1"),
    draftProxyPort: signal("7890"),
    draftProxyBypassText: signal("localhost, 127.0.0.1, ::1"),

    draftGroups: signal<GroupDraft[]>([]),
    draftDetours: signal<DetourBindingDraft[]>([]),
    draftExtraOutbounds: signal<Record<string, unknown>[]>([]),
    draftExtraEndpoints: signal<Record<string, unknown>[]>([]),

    draftRouteRules: signal<PipelineRuleDraft[]>([]),
    draftRuleSets: signal<Record<string, unknown>[]>([]),
    draftFinalOutbound: signal(""),
    draftRouteOptions: signal<Record<string, unknown>>({}),
    newRsTag: signal(""),
    newRsType: signal<"remote" | "local">("remote"),
    newRsFormat: signal<"binary" | "source">("binary"),
    newRsLocation: signal(""),
    newRsHttpClient: signal(""),

    draftDnsServers: signal<Record<string, unknown>[]>([]),
    draftDnsRules: signal<PipelineRuleDraft[]>([]),
    draftFinalServer: signal(""),
    draftDnsOptions: signal<Record<string, unknown>>({}),
    newDnsTag: signal(""),
    newDnsType: signal<string>("https"),
    newDnsServer: signal("1.1.1.1"),
    newDnsDetour: signal(""),

    draftLogLevel: signal("info"),
    draftLogTimestamp: signal(true),
    draftLogExtra: signal<Record<string, unknown>>({}),
    draftNtpEnabled: signal(false),
    draftNtpServer: signal("time.apple.com"),
    draftNtpPort: signal("123"),
    draftNtpExtra: signal<Record<string, unknown>>({}),
    draftCertStore: signal("system"),
    draftCertExtra: signal<Record<string, unknown>>({}),
    draftCacheEnabled: signal(true),
    draftCachePath: signal(""),
    draftCacheExtra: signal<Record<string, unknown>>({}),
    draftInfraCounts: signal({
      httpClients: [],
      certProviders: [],
      netNamespaces: [],
      services: [],
      experimentalExtra: {},
    }),

    draftPatchMergeText: signal("{}"),
    draftPatchOps: signal<ArrayPatchOpDraft[]>([]),
  };

  modulesSessions.set(store, created);
  return created;
}

export type ProfilesPendingSwitch =
  | { type: "select_profile"; profileId: string }
  | { type: "open_create_form"; mode: "composed" | "passthrough" };

export interface ProfilesDraftSession {
  initialized: boolean;
  readonly selectedId: Signal<string>;
  readonly createFormMode: Signal<"none" | "composed" | "passthrough">;
  readonly pendingSwitch: Signal<ProfilesPendingSwitch | null>;
  readonly cleanProfileSig: Signal<string>;
  readonly compiledDraftSig: Signal<string>;

  readonly newId: Signal<string>;
  readonly newName: Signal<string>;
  readonly newNotes: Signal<string>;

  readonly importId: Signal<string>;
  readonly importName: Signal<string>;
  readonly importRawJson: Signal<string>;

  readonly draftMode: Signal<"composed" | "passthrough">;
  readonly draftName: Signal<string>;
  readonly draftNotes: Signal<string>;
  readonly draftSources: Signal<string[]>;
  readonly draftModules: Signal<ModuleRef[]>;
  readonly draftOverlayModules: Signal<ModuleRef[]>;
  readonly draftPassthroughJson: Signal<string>;
  readonly editorError: Signal<string | null>;

  readonly compileResult: Signal<CompileResultJs | null>;
  readonly checkResult: Signal<CheckResultJs | null>;
  readonly attributedOrigin: Signal<SourceOrigin | null>;
  readonly previewTab: Signal<"json" | "diff">;
  readonly checking: Signal<boolean>;

  // Line-windowed virtual preview controls (F-9)
  readonly jsonWindowStart: Signal<number>;
  readonly jsonSearchQuery: Signal<string>;
  readonly diffWindowStart: Signal<number>;
}

const profilesSessions = new WeakMap<AppStore, ProfilesDraftSession>();

export function getProfilesDraftSession(store: AppStore): ProfilesDraftSession {
  const existing = profilesSessions.get(store);
  if (existing) return existing;

  const created: ProfilesDraftSession = {
    initialized: false,
    selectedId: signal<string>(""),
    createFormMode: signal<"none" | "composed" | "passthrough">("none"),
    pendingSwitch: signal<ProfilesPendingSwitch | null>(null),
    cleanProfileSig: signal(""),
    compiledDraftSig: signal(""),

    newId: signal(""),
    newName: signal(""),
    newNotes: signal(""),

    importId: signal(""),
    importName: signal(""),
    importRawJson: signal(""),

    draftMode: signal<"composed" | "passthrough">("composed"),
    draftName: signal(""),
    draftNotes: signal(""),
    draftSources: signal<string[]>([]),
    draftModules: signal<ModuleRef[]>([]),
    draftOverlayModules: signal<ModuleRef[]>([]),
    draftPassthroughJson: signal("{}"),
    editorError: signal<string | null>(null),

    compileResult: signal<CompileResultJs | null>(null),
    checkResult: signal<CheckResultJs | null>(null),
    attributedOrigin: signal<SourceOrigin | null>(null),
    previewTab: signal<"json" | "diff">("json"),
    checking: signal(false),

    jsonWindowStart: signal(0),
    jsonSearchQuery: signal(""),
    diffWindowStart: signal(0),
  };

  profilesSessions.set(store, created);
  return created;
}

export type SourcesPendingSwitch =
  | { type: "select_source"; sourceId: string }
  | { type: "new_source" };

export interface SourcesDraftSession {
  initialized: boolean;
  readonly selectedId: Signal<string>;
  readonly creatingNew: Signal<boolean>;
  readonly pendingSwitch: Signal<SourcesPendingSwitch | null>;
  readonly cleanSourceSig: Signal<string>;

  readonly draftId: Signal<string>;
  readonly draftName: Signal<string>;
  readonly draftKind: Signal<SourceRecord["kind"]>;
  readonly draftUrl: Signal<string>;
  readonly draftHttpClient: Signal<string>;
  readonly draftUpdateInterval: Signal<string>;
  readonly draftUseProxy: Signal<boolean>;
  readonly draftUserAgent: Signal<string>;
  readonly draftEnabled: Signal<boolean>;
  readonly draftNotes: Signal<string>;
  readonly formError: Signal<string | null>;

  readonly importText: Signal<string>;
  readonly lastImportResult: Signal<ImportResultJs | null>;
  readonly refreshingRemote: Signal<boolean>;

  // Lazy-loaded & paginated snapshot inspector state (F-9)
  readonly snapshot: Signal<SourceSnapshot | null>;
  readonly snapshotLoadedForId: Signal<string>;
  readonly inspectorExpanded: Signal<boolean>;
  readonly snapshotFilter: Signal<string>;
  readonly outboundPage: Signal<number>;
  readonly endpointPage: Signal<number>;
}

const sourcesSessions = new WeakMap<AppStore, SourcesDraftSession>();

export function getSourcesDraftSession(store: AppStore): SourcesDraftSession {
  const existing = sourcesSessions.get(store);
  if (existing) return existing;

  const created: SourcesDraftSession = {
    initialized: false,
    selectedId: signal<string>(""),
    creatingNew: signal<boolean>(false),
    pendingSwitch: signal<SourcesPendingSwitch | null>(null),
    cleanSourceSig: signal(""),

    draftId: signal(""),
    draftName: signal(""),
    draftKind: signal<SourceRecord["kind"]>("manual"),
    draftUrl: signal(""),
    draftHttpClient: signal(""),
    draftUpdateInterval: signal(""),
    draftUseProxy: signal(false),
    draftUserAgent: signal(""),
    draftEnabled: signal(true),
    draftNotes: signal(""),
    formError: signal<string | null>(null),

    importText: signal(""),
    lastImportResult: signal<ImportResultJs | null>(null),
    refreshingRemote: signal(false),

    snapshot: signal<SourceSnapshot | null>(null),
    snapshotLoadedForId: signal<string>(""),
    inspectorExpanded: signal<boolean>(false),
    snapshotFilter: signal(""),
    outboundPage: signal(0),
    endpointPage: signal(0),
  };

  sourcesSessions.set(store, created);
  return created;
}
