import { computed, Scroll, signal, Text, View } from "nsh";
import {
  ActionButton,
  FieldInput,
  isTerminal,
  SectionCard,
  StatusBadge,
} from "../components/Primitives";
import type { AppStore } from "../state";
import { formatBytes, type LiveConnection } from "../types";

function matchesConnection(conn: LiveConnection, q: string): boolean {
  if (conn.domain.toLowerCase().includes(q)) return true;
  if (conn.destination.toLowerCase().includes(q)) return true;
  if (conn.rule.toLowerCase().includes(q)) return true;
  if (conn.outbound.toLowerCase().includes(q)) return true;
  if (conn.chainList.join(" > ").toLowerCase().includes(q)) return true;
  if (conn.processPath && conn.processPath.toLowerCase().includes(q)) return true;
  return false;
}

export function ConnectionsScreen(props: { store: AppStore }) {
  const store = props.store;
  const filter = signal("");

  const filteredConnections = computed<LiveConnection[]>(() => {
    const q = filter().trim().toLowerCase();
    const list = store.connections();
    if (!q) return list;
    return list.filter((c) => matchesConnection(c, q));
  });

  const totalUp = computed(() =>
    filteredConnections().reduce((sum, c) => sum + c.uplinkTotal, 0),
  );
  const totalDown = computed(() =>
    filteredConnections().reduce((sum, c) => sum + c.downlinkTotal, 0),
  );

  return (
    <View
      class={isTerminal() ? "flex-col gap-2" : "flex-col gap-4"}
      style={{ minWidth: 0 }}
    >
      <SectionCard
        title="Active Connections"
        subtitle={`${filteredConnections().length} of ${store.connections().length} active · ↑ ${formatBytes(totalUp())} · ↓ ${formatBytes(totalDown())}`}
        actions={
          <ActionButton
            label="Close All"
            variant="danger"
            disabled={store.connections().length === 0}
            onPress={() => {
              void store.closeAllConnections();
            }}
            testId="connections-close-all"
          />
        }
      >
        <View class="flex-row flex-wrap items-end gap-2" style={{ minWidth: 0 }}>
          <View
            style={{
              flexGrow: 1,
              flexShrink: 1,
              flexBasis: 160,
              minWidth: 0,
              maxWidth: "100%",
            }}
          >
            <FieldInput
              label="Filter Connections"
              value={filter()}
              placeholder="Match domain, destination, rule, outbound, or process..."
              onChange={(v) => filter.set(v)}
              testId="connections-filter"
            />
          </View>
        </View>
      </SectionCard>

      <SectionCard
        title="Connection Stream"
        subtitle={
          filteredConnections().length === 0
            ? "No matching active connections"
            : `${filteredConnections().length} shown`
        }
      >
        <If
          when={filteredConnections().length === 0}
          else={
            <Scroll
              class="w-full"
              style={{
                minWidth: 0,
                minHeight: 0,
                maxHeight: isTerminal() ? 240 : 520,
              }}
              contentClass={isTerminal() ? "flex-col gap-1.5" : "flex-col gap-2"}
              contentStyle={{ minWidth: 0 }}
            >
              <Each of={filteredConnections()} key={(c) => c.id}>
                {(conn) => {
                  const targetHost = computed(
                    () => conn().domain || conn().destination || "—",
                  );
                  const routePath = computed(() => {
                    const chain =
                      conn().chainList.length > 0
                        ? conn().chainList.join(" > ")
                        : conn().outbound || "—";
                    return conn().rule ? `${conn().rule} -> ${chain}` : chain;
                  });

                  return (
                    <View
                      class={
                        isTerminal()
                          ? "flex-col gap-1 rounded border border-border bg-muted/30"
                          : "flex-col gap-1.5 rounded-md border border-border bg-muted/30 px-3 py-2"
                      }
                      style={{
                        minWidth: 0,
                        overflow: "hidden",
                        ...(isTerminal() ? { padding: 6 } : {}),
                      }}
                    >
                      <View
                        class="flex-row flex-wrap items-center justify-between gap-2"
                        style={{ minWidth: 0 }}
                      >
                        <View
                          class="flex-row flex-wrap items-center gap-1.5"
                          style={{
                            flexGrow: 1,
                            flexShrink: 1,
                            flexBasis: 180,
                            minWidth: 0,
                            maxWidth: "100%",
                          }}
                        >
                          <StatusBadge
                            label={(conn().network || "tcp").toUpperCase()}
                            tone="accent"
                          />
                          <If when={conn().protocol.length > 0}>
                            <StatusBadge label={conn().protocol} tone="muted" />
                          </If>
                          <Text
                            class="text-sm font-medium text-foreground"
                            style={{ flexShrink: 1, minWidth: 0 }}
                          >
                            {targetHost()}
                          </Text>
                        </View>

                        <View
                          class="flex-row flex-wrap items-center gap-2"
                          style={{ minWidth: 0, maxWidth: "100%", flexShrink: 1 }}
                        >
                          <Text
                            class="text-xs text-muted-foreground"
                            style={{
                              fontFamily: "monospace",
                              flexShrink: 1,
                              minWidth: 0,
                            }}
                          >
                            {`↑ ${formatBytes(conn().uplinkTotal)}  ↓ ${formatBytes(conn().downlinkTotal)}`}
                          </Text>
                          <ActionButton
                            label="Close"
                            variant="danger"
                            onPress={() => {
                              void store.closeConnection(conn().id);
                            }}
                            testId={`connection-close-${conn().id}`}
                          />
                        </View>
                      </View>

                      <View
                        class="flex-row flex-wrap items-center justify-between gap-2"
                        style={{ minWidth: 0 }}
                      >
                        <Text
                          class="text-xs text-muted-foreground"
                          style={{ flexShrink: 1, minWidth: 0 }}
                        >
                          {routePath()}
                        </Text>
                        <If
                          when={
                            conn().domain.length > 0 && conn().destination.length > 0
                          }
                        >
                          <Text
                            class="text-xs text-muted-foreground"
                            style={{
                              fontFamily: "monospace",
                              flexShrink: 1,
                              minWidth: 0,
                            }}
                          >
                            {conn().destination}
                          </Text>
                        </If>
                      </View>

                      <If when={Boolean(conn().processPath)}>
                        <Text
                          class="text-xs text-muted-foreground"
                          style={{
                            fontFamily: "monospace",
                            flexShrink: 1,
                            minWidth: 0,
                          }}
                        >
                          {`Process: ${conn().processPath ?? ""}`}
                        </Text>
                      </If>
                    </View>
                  );
                }}
              </Each>
            </Scroll>
          }
        >
          <Text
            class="text-xs text-muted-foreground"
            style={{ flexShrink: 1, minWidth: 0 }}
          >
            {store.connections().length === 0
              ? "No active connections reported by the Instance."
              : `No connections match "${filter().trim()}".`}
          </Text>
        </If>
      </SectionCard>
    </View>
  );
}
