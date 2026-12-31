import { computed, List, signal, type Signal, Text, View, windowSize } from "nsh";
import {
  ActionButton,
  ChipButton,
  FieldInput,
  isTerminal,
  SectionCard,
  StatusBadge,
  type StatusTone,
} from "../components/Primitives";
import type { AppStore } from "../state";
import { splitNamespacedTag, type LiveGroup, type LiveGroupItem } from "../types";

export type GroupSortMode = "default" | "delay";

interface GroupsViewSession {
  query: Signal<string>;
  sortMode: Signal<GroupSortMode>;
  expandOverrides: Signal<Record<string, boolean>>;
}

const groupsViewSessions = new WeakMap<AppStore, GroupsViewSession>();

function getGroupsViewSession(store: AppStore): GroupsViewSession {
  let session = groupsViewSessions.get(store);
  if (!session) {
    session = {
      query: signal(""),
      sortMode: signal<GroupSortMode>("default"),
      expandOverrides: signal<Record<string, boolean>>({}),
    };
    groupsViewSessions.set(store, session);
  }
  return session;
}

export function delayTone(delayMs: number): "ok" | "warn" | "error" | "muted" {
  if (delayMs <= 0) return "muted";
  if (delayMs < 200) return "ok";
  if (delayMs < 500) return "warn";
  return "error";
}

/** Normalizes sing-box `urlTestTime` (Unix seconds or Unix milliseconds) to Unix milliseconds. */
export function normalizeTestTimeMs(raw: number): number {
  if (!Number.isFinite(raw) || raw <= 0) return 0;
  return raw < 1_000_000_000_000 ? Math.trunc(raw * 1000) : Math.trunc(raw);
}

function pad2(n: number): string {
  return n < 10 ? `0${n}` : String(n);
}

/** Formats a `urlTestTime` timestamp as local `HH:MM:SS` (or `MM-DD HH:MM` if not today). */
export function formatTestTime(raw: number, nowMs = Date.now()): string {
  const ms = normalizeTestTimeMs(raw);
  if (ms <= 0) return "";
  const dt = new Date(ms);
  const now = new Date(nowMs);
  const sameLocalDay =
    dt.getFullYear() === now.getFullYear() &&
    dt.getMonth() === now.getMonth() &&
    dt.getDate() === now.getDate();
  if (sameLocalDay) {
    return `${pad2(dt.getHours())}:${pad2(dt.getMinutes())}:${pad2(dt.getSeconds())}`;
  }
  return `${pad2(dt.getMonth() + 1)}-${pad2(dt.getDate())} ${pad2(dt.getHours())}:${pad2(dt.getMinutes())}`;
}

/** Sorts group items: `"default"` keeps config order without copying; `"delay"` puts reachable nodes first ascending. */
export function sortGroupItems(
  items: readonly LiveGroupItem[],
  mode: GroupSortMode,
): LiveGroupItem[] {
  if (mode === "default") {
    return items as LiveGroupItem[];
  }
  return [...items].sort((a, b) => {
    const aOk = a.urlTestDelay > 0;
    const bOk = b.urlTestDelay > 0;
    if (aOk && bOk) return a.urlTestDelay - b.urlTestDelay;
    if (aOk) return -1;
    if (bOk) return 1;
    return 0;
  });
}

export function latestGroupTestTimeMs(group: LiveGroup, fallbackTestedAtMs = 0): number {
  let latest = normalizeTestTimeMs(fallbackTestedAtMs);
  for (const item of group.items) {
    const t = normalizeTestTimeMs(item.urlTestTime);
    if (t > latest) latest = t;
  }
  return latest;
}

export function itemDelayBadge(
  item: LiveGroupItem,
  groupTested: boolean,
  groupTesting: boolean,
): { label: string; tone: StatusTone } {
  if (item.urlTestDelay > 0) {
    return { label: `${item.urlTestDelay}ms`, tone: delayTone(item.urlTestDelay) };
  }
  if (groupTesting) {
    return { label: "...", tone: "muted" };
  }
  if (item.urlTestTime > 0 || groupTested) {
    return { label: "Timeout", tone: "error" };
  }
  return { label: "—", tone: "muted" };
}

export function GroupsScreen(props: { store: AppStore }) {
  const store = props.store;
  const session = getGroupsViewSession(store);
  const { query, sortMode, expandOverrides } = session;
  const hasActiveQuery = computed(() => query().trim().length > 0);

  const filteredGroups = computed<LiveGroup[]>(() => {
    const q = query().trim().toLowerCase();
    const all = store.groups();
    if (!q) return all;

    const result: LiveGroup[] = [];
    for (const group of all) {
      if (group.tag.toLowerCase().includes(q)) {
        result.push(group);
        continue;
      }
      const matchingItems = group.items.filter(
        (item) =>
          item.tag.toLowerCase().includes(q) || item.type.toLowerCase().includes(q),
      );
      if (matchingItems.length > 0) {
        result.push({ ...group, items: matchingItems });
      }
    }
    return result;
  });

  const daemonAvailable = computed(() => store.targetStatus()?.daemonAvailable ?? false);
  const groupColumns = computed(() => {
    if (isTerminal()) return 1;
    const width = windowSize().width;
    if (width < 680) return 1;
    if (width < 980) return 2;
    return 3;
  });

  const totalVisibleNodes = computed(() =>
    filteredGroups().reduce((sum, g) => sum + g.items.length, 0),
  );
  const isTestingAny = computed(() => Object.keys(store.testingGroups()).length > 0);
  const allExpanded = computed(() => {
    const all = store.groups();
    if (all.length === 0) return false;
    const overrides = expandOverrides();
    return all.every((g) => (g.tag in overrides ? overrides[g.tag] : true));
  });

  const toggleAllExpanded = () => {
    const next = !allExpanded();
    const updated: Record<string, boolean> = { ...expandOverrides() };
    for (const g of store.groups()) {
      updated[g.tag] = next;
      void store.setGroupExpand(g.tag, next);
    }
    expandOverrides.set(updated);
  };

  return (
    <View
      class={isTerminal() ? "flex-col gap-2" : "flex-col gap-4"}
      style={{ minWidth: 0 }}
    >
      <SectionCard
        title="Outbound Groups"
        subtitle={
          store.groups().length > 0
            ? `${filteredGroups().length} of ${store.groups().length} groups · ${totalVisibleNodes()} nodes`
            : "0 of 0 groups"
        }
        actions={
          <If when={store.groups().length > 0}>
            <View
              class="flex-row flex-wrap items-center gap-1.5"
              style={{ minWidth: 0, maxWidth: "100%", flexShrink: 1 }}
            >
              <ActionButton
                label={allExpanded() ? "Collapse All" : "Expand All"}
                variant="ghost"
                onPress={toggleAllExpanded}
                testId="groups-toggle-expand-all"
              />
              <ActionButton
                label={isTestingAny() ? "Testing..." : "URLTest All"}
                variant="primary"
                disabled={isTestingAny()}
                onPress={() => {
                  void store.urlTestAll();
                }}
                testId="groups-urltest-all"
              />
            </View>
          </If>
        }
      >
        <View style={{ minWidth: 0 }}>
          <FieldInput
            label="Search Groups"
            value={query()}
            placeholder="Filter by group tag or outbound member tag..."
            onChange={(v) => query.set(v)}
            testId="groups-search"
          />
        </View>
        <If when={store.groups().length > 0}>
          <View
            class="flex-row flex-wrap items-center gap-1.5"
            style={{ minWidth: 0, maxWidth: "100%" }}
          >
            <Text
              class="text-xs text-muted-foreground"
              style={{ flexShrink: 1, minWidth: 0 }}
            >
              Sort:
            </Text>
            <ChipButton
              label="Default"
              active={sortMode() === "default"}
              onPress={() => sortMode.set("default")}
              testId="groups-sort-default"
            />
            <ChipButton
              label="Delay ↑"
              active={sortMode() === "delay"}
              onPress={() => sortMode.set("delay")}
              testId="groups-sort-delay"
            />
          </View>
        </If>
      </SectionCard>

      <If
        when={store.groups().length === 0}
        else={
          <If
            when={filteredGroups().length === 0}
            else={
              <Each of={filteredGroups()} key={(g) => g.tag}>
                {(group) => {
                  const selectedParts = computed(() =>
                    splitNamespacedTag(group().selected),
                  );
                  const selectedItem = computed<LiveGroupItem | undefined>(() =>
                    group().items.find((item) => item.tag === group().selected),
                  );
                  const isExpanded = computed(() => {
                    if (hasActiveQuery()) return true;
                    const overrides = expandOverrides();
                    const tag = group().tag;
                    // Default expanded so nodes and latencies are immediately visible.
                    return tag in overrides ? overrides[tag] : true;
                  });
                  const isTestingGroup = computed(
                    () => Boolean(store.testingGroups()[group().tag]),
                  );
                  const latestTestMs = computed(() =>
                    latestGroupTestTimeMs(group(), store.testedGroupsAt()[group().tag] ?? 0),
                  );
                  const groupTested = computed(() => latestTestMs() > 0);
                  const lastTestedLabel = computed(() => formatTestTime(latestTestMs()));
                  const reachableCount = computed(
                    () => group().items.filter((item) => item.urlTestDelay > 0).length,
                  );
                  const displayItems = computed(() =>
                    sortGroupItems(group().items, sortMode()),
                  );
                  const groupSubtitle = computed(() => {
                    const parts: string[] = [
                      group().type,
                      `${group().items.length} members`,
                    ];
                    if (reachableCount() > 0 || groupTested()) {
                      parts.push(`${reachableCount()}/${group().items.length} ok`);
                    }
                    parts.push(`selected: ${selectedParts().label || "—"}`);
                    const testedStr = lastTestedLabel();
                    if (testedStr) {
                      parts.push(`tested ${testedStr}`);
                    }
                    return parts.join(" · ");
                  });

                  const toggleExpanded = () => {
                    const tag = group().tag;
                    const next = !isExpanded();
                    expandOverrides.set({ ...expandOverrides(), [tag]: next });
                    void store.setGroupExpand(tag, next);
                  };

                  return (
                    <SectionCard
                      title={group().tag}
                      subtitle={groupSubtitle()}
                      actions={
                        <View
                          class="flex-row flex-wrap items-center gap-1.5"
                          style={{ minWidth: 0, maxWidth: "100%", flexShrink: 1 }}
                        >
                          <StatusBadge
                            label={group().type}
                            tone={group().selectable ? "accent" : "muted"}
                          />
                          <If when={selectedParts().source !== null}>
                            <StatusBadge
                              label={selectedParts().source ?? ""}
                              tone="ok"
                            />
                          </If>
                          <ActionButton
                            label={
                              isExpanded()
                                ? "Collapse"
                                : `Expand (${group().items.length})`
                            }
                            variant="ghost"
                            onPress={toggleExpanded}
                            testId={`group-toggle-expand-${group().tag}`}
                          />
                          <ActionButton
                            label={isTestingGroup() ? "Testing..." : "URLTest"}
                            variant="secondary"
                            disabled={isTestingGroup()}
                            onPress={() => {
                              void store.urlTest(group().tag);
                            }}
                            testId={`group-urltest-${group().tag}`}
                          />
                        </View>
                      }
                    >
                      <If
                        when={isExpanded()}
                        else={
                          <View
                            class={
                              isTerminal()
                                ? "flex-row flex-wrap items-center justify-between gap-2 rounded border border-border/60 bg-muted/20"
                                : "flex-row flex-wrap items-center justify-between gap-2 rounded border border-border/60 bg-muted/20 px-3 py-1.5"
                            }
                            style={{
                              minWidth: 0,
                              overflow: "hidden",
                              ...(isTerminal()
                                ? { paddingHorizontal: 6, paddingVertical: 4 }
                                : {}),
                            }}
                          >
                            <Text
                              class="text-xs text-muted-foreground"
                              style={{ flexShrink: 1, minWidth: 0 }}
                            >
                              {lastTestedLabel()
                                ? `Active: ${selectedParts().label || "—"} · ${group().items.length} members collapsed · tested ${lastTestedLabel()}`
                                : `Active: ${selectedParts().label || "—"} · ${group().items.length} members collapsed`}
                            </Text>
                            <If when={(selectedItem()?.urlTestDelay ?? 0) > 0}>
                              <StatusBadge
                                label={`${selectedItem()?.urlTestDelay ?? 0}ms`}
                                tone={delayTone(selectedItem()?.urlTestDelay ?? 0)}
                              />
                            </If>
                          </View>
                        }
                      >
                        <List
                          each={displayItems()}
                          viewport="parent"
                          numColumns={groupColumns()}
                          estimatedItemSize={isTerminal() ? 30 : 68}
                          keyExtractor={(item) => item.tag}
                          style={{ minWidth: 0, width: "100%", overflow: "hidden" }}
                          contentStyle={{
                            gap: isTerminal() ? 4 : 8,
                          }}
                          testID={`group-list-${group().tag}`}
                        >
                          {(item) => {
                            const parts = computed(() => splitNamespacedTag(item().tag));
                            const isSelected = computed(
                              () => group().selected === item().tag,
                            );
                            const badge = computed(() =>
                              itemDelayBadge(item(), groupTested(), isTestingGroup()),
                            );
                            const itemTestedLabel = computed(() =>
                              formatTestTime(item().urlTestTime),
                            );

                            return (
                              <View
                                class={
                                  isTerminal()
                                    ? `flex-row flex-wrap items-center justify-between gap-2 rounded border ${
                                        isSelected()
                                          ? "border-primary bg-primary/15"
                                          : "border-border bg-muted/30"
                                      }`
                                    : `flex-1 flex-col gap-1.5 rounded-md border px-3 py-2 ${
                                        isSelected()
                                          ? "border-primary bg-primary/15"
                                          : "border-border bg-muted/30"
                                      }`
                                }
                                style={{
                                  minWidth: 0,
                                  maxWidth: "100%",
                                  overflow: "hidden",
                                  ...(isTerminal()
                                    ? { paddingHorizontal: 6, paddingVertical: 4 }
                                    : {}),
                                }}
                                onPress={() => {
                                  if (group().selectable) {
                                    void store.selectOutbound(
                                      group().tag,
                                      item().tag,
                                    );
                                  }
                                }}
                                testID={`group-item-${group().tag}-${item().tag}`}
                              >
                                <View
                                  class="flex-row flex-wrap items-center justify-between gap-1.5"
                                  style={{
                                    flexShrink: 1,
                                    minWidth: 0,
                                    maxWidth: "100%",
                                  }}
                                >
                                  <View
                                    class="flex-row flex-wrap items-center gap-1.5"
                                    style={{
                                      flexShrink: 1,
                                      minWidth: 0,
                                      maxWidth: "100%",
                                    }}
                                  >
                                    <Text
                                      class={
                                        isSelected()
                                          ? "text-sm font-semibold text-primary"
                                          : "text-sm font-medium text-foreground"
                                      }
                                      style={{
                                        flexShrink: 1,
                                        minWidth: 0,
                                        numberOfLines: 1,
                                        textOverflow: "ellipsis",
                                      }}
                                    >
                                      {parts().label}
                                    </Text>
                                    <If when={parts().source !== null}>
                                      <StatusBadge
                                        label={parts().source ?? ""}
                                        tone="accent"
                                      />
                                    </If>
                                  </View>
                                  <StatusBadge
                                    label={badge().label}
                                    tone={badge().tone}
                                  />
                                </View>

                                <View
                                  class="flex-row flex-wrap items-center justify-between gap-1.5"
                                  style={{
                                    flexShrink: 1,
                                    minWidth: 0,
                                    maxWidth: "100%",
                                  }}
                                >
                                  <Text
                                    class="text-xs text-muted-foreground"
                                    style={{ flexShrink: 1, minWidth: 0 }}
                                  >
                                    {itemTestedLabel()
                                      ? `${item().type} · ${itemTestedLabel()}`
                                      : item().type}
                                  </Text>
                                  <If when={isSelected()}>
                                    <StatusBadge label="Selected" tone="ok" />
                                  </If>
                                </View>
                              </View>
                            );
                          }}
                        </List>
                      </If>
                    </SectionCard>
                  );
                }}
              </Each>
            }
          >
            <SectionCard
              title="No Matching Groups"
              subtitle={`No outbound groups or members matched "${query().trim()}".`}
            >
              <View class="flex-row flex-wrap gap-2" style={{ minWidth: 0 }}>
                <ActionButton
                  label="Clear Search"
                  variant="ghost"
                  onPress={() => query.set("")}
                />
              </View>
            </SectionCard>
          </If>
        }
      >
        <SectionCard
          title="No Live Groups Available"
          subtitle={
            store.instanceState().status === "running"
              ? "The running Instance did not expose any selector or urltest groups."
              : "Start a Profile to inspect outbound groups, switch members, and run latency checks."
          }
        >
          <View class="flex-row flex-wrap gap-2" style={{ minWidth: 0 }}>
            <If when={daemonAvailable() && store.profiles().length > 0}>
              <ActionButton
                label="Start Active Profile"
                variant="primary"
                disabled={store.busy()}
                onPress={() => {
                  void store.startActiveProfile();
                }}
                testId="groups-empty-start"
              />
            </If>
            <ActionButton
              label="Go to Dashboard"
              variant="secondary"
              onPress={() => store.screen.set("dashboard")}
              testId="groups-empty-dashboard"
            />
          </View>
        </SectionCard>
      </If>
    </View>
  );
}
