import { computed, List, signal, Text, View, windowSize } from "nsh";
import {
  ActionButton,
  FieldInput,
  isTerminal,
  SectionCard,
  StatusBadge,
} from "../components/Primitives";
import type { AppStore } from "../state";
import { splitNamespacedTag, type LiveGroup, type LiveGroupItem } from "../types";

function delayTone(delayMs: number): "ok" | "warn" | "error" | "muted" {
  if (delayMs <= 0) return "muted";
  if (delayMs < 200) return "ok";
  if (delayMs < 500) return "warn";
  return "error";
}


export function GroupsScreen(props: { store: AppStore }) {
  const store = props.store;
  const query = signal("");
  const expandOverrides = signal<Record<string, boolean>>({});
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

  return (
    <View
      class={isTerminal() ? "flex-col gap-2" : "flex-col gap-4"}
      style={{ minWidth: 0 }}
    >
      <SectionCard
        title="Outbound Groups"
        subtitle={`${filteredGroups().length} of ${store.groups().length} groups`}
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
                    return tag in overrides ? overrides[tag] : group().isExpand;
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
                      subtitle={`${group().type} · ${group().items.length} members · selected: ${selectedParts().label || "—"}`}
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
                            label="URLTest"
                            variant="secondary"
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
                              {`Active: ${selectedParts().label || "—"} · ${group().items.length} members collapsed`}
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
                          each={group().items}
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
                                    label={
                                      item().urlTestDelay > 0
                                        ? `${item().urlTestDelay}ms`
                                        : "—"
                                    }
                                    tone={delayTone(item().urlTestDelay)}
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
                                    {item().type}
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
