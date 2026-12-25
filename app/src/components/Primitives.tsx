import { platform, Text, View, type JSX, type ViewStyle } from "nsh";
import { Button, Input, Switch } from "nsh/base";

export function isTerminal(): boolean {
  return platform.idiom === "terminal";
}

export interface SectionCardProps {
  title: string;
  subtitle?: string;
  actions?: JSX.Element;
  children?: JSX.Element;
  testId?: string;
}

export function SectionCard(props: SectionCardProps): JSX.Element {
  const terminal = isTerminal();

  return (
    <View
      testID={props.testId}
      class="bg-card border-border"
      style={{
        borderWidth: 1,
        borderRadius: terminal ? 0 : 8,
        paddingHorizontal: terminal ? 8 : 14,
        paddingVertical: terminal ? 0 : 14,
        gap: terminal ? 4 : 10,
        minWidth: 0,
        maxWidth: "100%",
        overflow: "hidden",
      }}
    >
      <View
        style={{
          flexDirection: "row",
          alignItems: "center",
          justifyContent: "space-between",
          flexWrap: "wrap",
          gap: 8,
          minWidth: 0,
        }}
      >
        <View
          style={{
            flexShrink: 1,
            minWidth: 0,
            maxWidth: "100%",
            gap: terminal ? 1 : 2,
          }}
        >
          <Text
            class="text-card-foreground"
            style={{
              fontSize: terminal ? 13 : 15,
              fontWeight: "bold",
              flexShrink: 1,
              minWidth: 0,
              maxWidth: "100%",
            }}
          >
            {props.title}
          </Text>
          <If when={props.subtitle}>
            {(subtitle) => (
              <Text
                class="text-muted-foreground"
                style={{
                  fontSize: terminal ? 11 : 12,
                  flexShrink: 1,
                  minWidth: 0,
                  maxWidth: "100%",
                }}
              >
                {subtitle()}
              </Text>
            )}
          </If>
        </View>
        <If when={props.actions !== undefined && props.actions !== null}>
          <View
            style={{
              flexDirection: "column",
              gap: terminal ? 4 : 6,
              flexShrink: 1,
              minWidth: 0,
              maxWidth: "100%",
            }}
          >
            {props.actions}
          </View>
        </If>
      </View>
      <View style={{ gap: terminal ? 4 : 8, minWidth: 0 }}>{props.children}</View>
    </View>
  );
}

export type StatusTone = "ok" | "warn" | "error" | "accent" | "muted";

export interface StatusBadgeProps {
  label: string;
  tone?: StatusTone;
  testId?: string;
}

function statusBadgeContainerClass(tone: StatusTone): string {
  switch (tone) {
    case "accent":
      return "bg-accent border-border";
    case "muted":
      return "bg-muted border-border";
    default:
      return "";
  }
}

function statusBadgeBoxStyle(tone: StatusTone, terminal: boolean): ViewStyle {
  const base: ViewStyle = {
    alignSelf: "flex-start",
    paddingHorizontal: 8,
    paddingVertical: terminal ? 0 : 2,
    borderRadius: terminal ? 0 : 999,
    borderWidth: terminal ? 0 : 1,
    flexShrink: 1,
    minWidth: 0,
    maxWidth: "100%",
    overflow: "hidden",
  };
  switch (tone) {
    case "ok":
      return { ...base, backgroundColor: "#15803d26", borderColor: "#22c55e" };
    case "warn":
      return { ...base, backgroundColor: "#b4530926", borderColor: "#f59e0b" };
    case "error":
      return { ...base, backgroundColor: "#b91c1c26", borderColor: "#ef4444" };
    default:
      return base;
  }
}

function statusBadgeTextClass(tone: StatusTone): string {
  switch (tone) {
    case "accent":
      return "text-accent-foreground";
    case "muted":
      return "text-muted-foreground";
    default:
      return "";
  }
}

function statusBadgeTextColor(tone: StatusTone): string | undefined {
  switch (tone) {
    case "ok":
      return "#22c55e";
    case "warn":
      return "#f59e0b";
    case "error":
      return "#ef4444";
    default:
      return undefined;
  }
}

export function StatusBadge(props: StatusBadgeProps): JSX.Element {
  const terminal = isTerminal();

  return (
    <View
      testID={props.testId}
      class={statusBadgeContainerClass(props.tone ?? "muted")}
      style={statusBadgeBoxStyle(props.tone ?? "muted", terminal)}
    >
      <Text
        class={statusBadgeTextClass(props.tone ?? "muted")}
        style={{
          fontSize: terminal ? 11 : 12,
          fontWeight: "600",
          color: statusBadgeTextColor(props.tone ?? "muted"),
          flexShrink: 1,
          minWidth: 0,
          maxWidth: "100%",
        }}
      >
        {props.label}
      </Text>
    </View>
  );
}

export type ActionButtonVariant = "primary" | "secondary" | "danger" | "ghost";

export interface ActionButtonProps {
  label: string;
  onPress: () => void;
  variant?: ActionButtonVariant;
  disabled?: boolean;
  testId?: string;
}

function actionButtonClass(variant: ActionButtonVariant): string {
  switch (variant) {
    case "primary":
      return "bg-primary border-primary";
    case "danger":
      return "bg-destructive border-destructive";
    case "ghost":
      return "border-transparent";
    case "secondary":
    default:
      return "bg-secondary border-border";
  }
}

function actionButtonTextClass(variant: ActionButtonVariant): string {
  switch (variant) {
    case "primary":
      return "text-primary-foreground";
    case "danger":
      return "";
    case "ghost":
      return "text-foreground";
    case "secondary":
    default:
      return "text-secondary-foreground";
  }
}

export function ActionButton(props: ActionButtonProps): JSX.Element {
  const terminal = isTerminal();

  return (
    <Button
      testID={props.testId}
      disabled={Boolean(props.disabled)}
      accessibilityLabel={props.label}
      onPress={() => {
        if (!props.disabled) {
          props.onPress();
        }
      }}
      class={actionButtonClass(props.variant ?? "secondary")}
      style={{
        paddingHorizontal: terminal ? 8 : 11,
        paddingVertical: terminal ? 0 : 6,
        borderRadius: terminal ? 0 : 6,
        borderWidth: terminal || (props.variant ?? "secondary") === "ghost" ? 0 : 1,
        alignItems: "center",
        justifyContent: "center",
        flexShrink: 1,
        minWidth: 0,
        maxWidth: "100%",
        overflow: "hidden",
        opacity: props.disabled ? 0.45 : 1,
      }}
    >
      <Text
        class={actionButtonTextClass(props.variant ?? "secondary")}
        style={{
          fontSize: terminal ? 12 : 13,
          fontWeight: (props.variant ?? "secondary") === "primary" ? "600" : "500",
          color: (props.variant ?? "secondary") === "danger" ? "#ffffff" : undefined,
          textAlign: "center",
          flexShrink: 1,
          minWidth: 0,
          maxWidth: "100%",
        }}
      >
        {props.label}
      </Text>
    </Button>
  );
}

export interface ChipButtonProps {
  label: string;
  active: boolean;
  onPress: () => void;
  disabled?: boolean;
  testId?: string;
}

export function ChipButton(props: ChipButtonProps): JSX.Element {
  const terminal = isTerminal();

  return (
    <Button
      testID={props.testId}
      selected={props.active}
      disabled={Boolean(props.disabled)}
      role="tab"
      accessibilityLabel={props.label}
      onPress={() => {
        if (!props.disabled) {
          props.onPress();
        }
      }}
      class={props.active ? "bg-primary border-primary" : "bg-secondary border-border"}
      style={{
        paddingHorizontal: terminal ? 8 : 10,
        paddingVertical: terminal ? 0 : 5,
        borderRadius: terminal ? 0 : 999,
        borderWidth: terminal ? 0 : 1,
        alignItems: "center",
        justifyContent: "center",
        flexShrink: 1,
        minWidth: 0,
        maxWidth: "100%",
        overflow: "hidden",
        opacity: props.disabled ? 0.45 : 1,
      }}
    >
      <Text
        class={props.active ? "text-primary-foreground" : "text-secondary-foreground"}
        style={{
          fontSize: terminal ? 12 : 12,
          fontWeight: props.active ? "bold" : "normal",
          textAlign: "center",
          flexShrink: 1,
          minWidth: 0,
          maxWidth: "100%",
        }}
      >
        {props.label}
      </Text>
    </Button>
  );
}

export interface KeyValueRowProps {
  label: string;
  value: string;
  mono?: boolean;
}

export function KeyValueRow(props: KeyValueRowProps): JSX.Element {
  const terminal = isTerminal();

  return (
    <View
      style={{
        flexDirection: "row",
        alignItems: "center",
        justifyContent: "space-between",
        flexWrap: "wrap",
        gap: terminal ? 8 : 12,
        paddingVertical: terminal ? 0 : 2,
        minWidth: 0,
        maxWidth: "100%",
        overflow: "hidden",
      }}
    >
      <Text
        class="text-muted-foreground"
        style={{
          fontSize: terminal ? 12 : 13,
          flexShrink: 1,
          minWidth: 0,
          maxWidth: "100%",
        }}
      >
        {props.label}
      </Text>
      <Text
        class="text-foreground"
        style={{
          fontSize: terminal ? 12 : 13,
          fontFamily: props.mono ? "monospace" : undefined,
          textAlign: "right",
          flexShrink: 1,
          minWidth: 0,
          maxWidth: "100%",
        }}
      >
        {props.value}
      </Text>
    </View>
  );
}

export interface FieldInputProps {
  label: string;
  value: string;
  placeholder?: string;
  onChange: (value: string) => void;
  multiline?: boolean;
  secure?: boolean;
  testId?: string;
}

export function FieldInput(props: FieldInputProps): JSX.Element {
  const terminal = isTerminal();

  return (
    <View style={{ gap: terminal ? 2 : 4, minWidth: 0, maxWidth: "100%" }}>
      <Text
        class="text-muted-foreground"
        style={{
          fontSize: terminal ? 11 : 12,
          fontWeight: "500",
          flexShrink: 1,
          minWidth: 0,
          maxWidth: "100%",
        }}
      >
        {props.label}
      </Text>
      <Input
        testID={props.testId}
        value={props.value}
        placeholder={props.placeholder}
        multiline={Boolean(props.multiline)}
        masked={Boolean(props.secure)}
        autoCorrect={false}
        autoCapitalize="none"
        onChange={(event) => props.onChange(event.value)}
        class="bg-background text-foreground border-input"
        style={{
          width: "100%",
          minWidth: 0,
          maxWidth: "100%",
          borderWidth: 1,
          borderRadius: terminal ? 0 : 6,
          paddingHorizontal: terminal ? 8 : 10,
          paddingVertical: terminal ? 2 : 7,
          fontSize: terminal ? 12 : 13,
          minHeight: props.multiline ? (terminal ? 54 : 96) : terminal ? 22 : 34,
          fontFamily: props.multiline ? "monospace" : undefined,
        }}
      />
    </View>
  );
}

export interface FieldSwitchProps {
  label: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
  description?: string;
  disabled?: boolean;
  testId?: string;
}

export function FieldSwitch(props: FieldSwitchProps): JSX.Element {
  const terminal = isTerminal();

  return (
    <View
      style={{
        gap: terminal ? 1 : 3,
        minWidth: 0,
        maxWidth: "100%",
        flexShrink: 1,
      }}
    >
      <Switch
        testID={props.testId}
        checked={props.checked}
        disabled={Boolean(props.disabled)}
        accessibilityLabel={props.label}
        onChange={(event) => props.onChange(event.checked)}
        class="flex-row items-center gap-2"
        trackClass="w-9 h-5 shrink-0 rounded-full bg-muted checked:bg-primary p-0.5"
        trackStyle={{ flexShrink: 0 }}
        thumbClass="w-4 h-4 rounded-full bg-background checked:translate-x-4"
        style={{
          flexDirection: "row",
          alignItems: "center",
          gap: 8,
          minWidth: 0,
          maxWidth: "100%",
          opacity: props.disabled ? 0.5 : 1,
        }}
      >
        <Text
          class="text-foreground"
          style={{
            fontSize: terminal ? 12 : 13,
            fontWeight: "500",
            flexShrink: 1,
            minWidth: 0,
          }}
        >
          {props.label}
        </Text>
      </Switch>
      <If when={props.description}>
        {(description) => (
          <Text
            class="text-muted-foreground"
            style={{
              fontSize: terminal ? 11 : 12,
              paddingLeft: terminal ? 0 : 44,
              flexShrink: 1,
              minWidth: 0,
              maxWidth: "100%",
            }}
          >
            {description()}
          </Text>
        )}
      </If>
    </View>
  );
}

export interface BannerBarProps {
  notice: string | null;
  error: string | null;
  onDismiss: () => void;
}

export function BannerBar(props: BannerBarProps): JSX.Element {
  const terminal = isTerminal();

  return (
    <If when={Boolean(props.error || props.notice)}>
      <View
        testID="banner-bar"
        style={{
          flexDirection: "row",
          alignItems: "center",
          justifyContent: "space-between",
          flexWrap: "wrap",
          gap: terminal ? 8 : 10,
          paddingHorizontal: terminal ? 8 : 14,
          paddingVertical: terminal ? 0 : 8,
          borderBottomWidth: 1,
          minWidth: 0,
          maxWidth: "100%",
          maxHeight: terminal ? 96 : 160,
          overflow: "hidden",
          backgroundColor: props.error ? "#b91c1c26" : "#15803d22",
          borderBottomColor: props.error ? "#ef4444" : "#22c55e",
        }}
      >
        <Text
          style={{
            flexGrow: 1,
            flexShrink: 1,
            flexBasis: terminal ? 120 : 180,
            minWidth: 0,
            maxWidth: "100%",
            fontSize: terminal ? 12 : 13,
            color: props.error ? "#ef4444" : "#22c55e",
            fontWeight: "500",
          }}
        >
          {props.error ? `Error: ${props.error}` : (props.notice ?? "")}
        </Text>
        <ActionButton
          label="Dismiss"
          variant="ghost"
          onPress={() => props.onDismiss()}
          testId="banner-dismiss"
        />
      </View>
    </If>
  );
}
