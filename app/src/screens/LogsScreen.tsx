import { computed, Scroll, signal, Text, View } from "nsh";
import {
  ActionButton,
  ChipButton,
  FieldInput,
  isTerminal,
  SectionCard,
  StatusBadge,
} from "../components/Primitives";
import type { AppStore } from "../state";
import type { LiveLogEntry } from "../types";

type LogFilterLevel = "all" | "error" | "warn" | "info" | "debug" | "trace";

const LOG_LEVELS: readonly LogFilterLevel[] = [
  "all",
  "error",
  "warn",
  "info",
  "debug",
  "trace",
] as const;

function matchesLevel(level: LiveLogEntry["level"], selected: LogFilterLevel): boolean {
  if (selected === "all") return true;
  if (selected === "error") {
    return level === "error" || level === "fatal" || level === "panic";
  }
  return level === selected;
}

function levelTone(
  level: LiveLogEntry["level"],
): "ok" | "warn" | "error" | "accent" | "muted" {
  switch (level) {
    case "panic":
    case "fatal":
    case "error":
      return "error";
    case "warn":
      return "warn";
    case "info":
      return "accent";
    case "debug":
    case "trace":
      return "muted";
  }
}

export function LogsScreen(props: { store: AppStore }) {
  const store = props.store;
  const levelFilter = signal<LogFilterLevel>("all");
  const search = signal("");

  const filteredLogs = computed<LiveLogEntry[]>(() => {
    const selected = levelFilter();
    const q = search().trim().toLowerCase();
    return store.logs().filter((entry) => {
      if (!matchesLevel(entry.level, selected)) return false;
      if (!q) return true;
      return (
        entry.message.toLowerCase().includes(q) || entry.level.toLowerCase().includes(q)
      );
    });
  });

  return (
    <View class={isTerminal() ? "flex-col gap-2" : "flex-col gap-4"}>
      <SectionCard
        title="Instance Logs"
        subtitle={`${filteredLogs().length} of ${store.logs().length} entries`}
        actions={
          <View class="flex-row flex-wrap items-center gap-1.5">
            <StatusBadge
              label={store.logsPaused() ? "Paused" : "Live"}
              tone={store.logsPaused() ? "warn" : "ok"}
            />
            <ActionButton
              label={store.logsPaused() ? "Resume" : "Pause"}
              variant="secondary"
              onPress={() => store.logsPaused.set(!store.logsPaused())}
              testId="logs-toggle-pause"
            />
            <ActionButton
              label="Clear"
              variant="danger"
              onPress={() => {
                void store.clearLogs();
              }}
              testId="logs-clear"
            />
          </View>
        }
      >
        <View class="flex-row flex-wrap gap-1.5">
          <Each of={LOG_LEVELS}>
            {(lvl) => (
              <ChipButton
                label={lvl().toUpperCase()}
                active={levelFilter() === lvl()}
                onPress={() => levelFilter.set(lvl())}
                testId={`logs-level-${lvl()}`}
              />
            )}
          </Each>
        </View>

        <FieldInput
          label="Search Logs"
          value={search()}
          placeholder="Filter log messages..."
          onChange={(v) => search.set(v)}
          testId="logs-search"
        />
      </SectionCard>

      <SectionCard
        title="Log Stream"
        subtitle={store.logsPaused() ? "Stream paused" : "Streaming latest entries"}
      >
        <If
          when={filteredLogs().length === 0}
          else={
            <Scroll
              class="w-full"
              style={{ maxHeight: isTerminal() ? 240 : 520 }}
              contentClass="flex-col gap-1"
            >
              <Each of={filteredLogs()} key="index">
                {(entry) => (
                  <View
                    class={
                      isTerminal()
                        ? "flex-row items-start gap-1.5 border-b border-border/40 py-0.5"
                        : "flex-row items-start gap-2 rounded border border-border/50 bg-muted/20 px-2.5 py-1.5"
                    }
                  >
                    <StatusBadge
                      label={entry().level.toUpperCase()}
                      tone={levelTone(entry().level)}
                    />
                    <Text
                      class="flex-1 text-xs text-foreground"
                      style={{ fontFamily: "monospace" }}
                    >
                      {entry().message}
                    </Text>
                  </View>
                )}
              </Each>
            </Scroll>
          }
        >
          <Text class="text-xs text-muted-foreground">
            {store.logs().length === 0
              ? "No logs received yet. Start an Instance to stream logs."
              : "No log entries match the active filters."}
          </Text>
        </If>
      </SectionCard>
    </View>
  );
}
