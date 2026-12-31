// Headless GUI + TUI integration tests for sbx (`nsh test app` and `nsh test app --target tui`).

import { expect, open, test, type App, type LayoutTreeNode } from "nsh/test";
import {
  formatTestTime,
  itemDelayBadge,
  latestGroupTestTimeMs,
  normalizeTestTimeMs,
  sortGroupItems,
} from "./src/screens/GroupsScreen";
import type { LiveGroup, LiveGroupItem } from "./src/types";

test("renders shell and navigates across all 8 Runtime and Authoring screens", async () => {
  const app = await open("./App.tsx");

  // Dashboard renders identically across GUI and TUI
  await app.waitFor("Runtime Status");
  expect(app.texts().join(" ")).toContain("sbx");

  // Profiles screen: seeded default profile + Compile Preview
  await app.press("id:nav-profiles");
  await app.waitFor("Compile Preview");

  // Sources screen
  await app.press("id:nav-sources");
  await app.waitFor("+ New Source");

  // Modules screen (6 orthogonal kinds + Raw JSONC + $EDITOR)
  await app.press("id:nav-modules");
  await app.waitFor("Ingress Modules");
  await app.waitFor("Raw JSONC");
  await app.waitFor("Open in $EDITOR");

  // Groups screen
  await app.press("id:nav-groups");
  await app.waitFor("Outbound Groups");

  // Connections screen
  await app.press("id:nav-connections");
  await app.waitFor("Active Connections");

  // Logs screen
  await app.press("id:nav-logs");
  await app.waitFor("Instance Logs");

  // Tools & System screen
  await app.press("id:nav-tools");
  await app.waitFor("Diagnostics");
});

test("compiles default Profile and validates with real sing-box check through UI", async () => {
  const app = await open("./App.tsx");
  await app.waitFor("Runtime Status");

  await app.press("id:nav-profiles");
  await app.waitFor("Compile Preview");
  await app.press("Compile Preview");
  await app.waitFor("SHA-256");

  await app.press("Run sing-box check");
  await app.waitFor("sing-box check passed");
});

const OVERFLOW_TOLERANCE_PT = 1.5;

const VERTICAL_ONLY_SCROLL_IDS: Readonly<Record<string, true>> = {
  "shell-main-scroll": true,
  "shell-sidebar-scroll": true,
  "shell-targets-scroll": true,
  "pending-import-scroll": true,
};

function isUnsupportedTestError(err: unknown): boolean {
  if (typeof err === "object" && err !== null && "code" in err) {
    if ((err as { code?: unknown }).code === "ERR_NSH_TEST_UNSUPPORTED") {
      return true;
    }
  }
  return String(err).includes("ERR_NSH_TEST_UNSUPPORTED");
}

function round1(value: number): number {
  return Math.round(value * 10) / 10;
}

function formatLayoutNode(node: LayoutTreeNode): string {
  const idSuffix = node.testID ? `#${node.testID}` : "";
  const { x, y, width, height } = node.frame;
  return `${node.type}${idSuffix} [${round1(x)},${round1(y)},${round1(width)},${round1(height)}]`;
}

/**
 * In NSH's TUI layout engine (`nsh-core/src/core/terminal_layout.rs`, `band_reach`),
 * a filled `Surface` inside a bordered `Frame` (such as a `bg-muted/40` sub-card
 * inside `SectionCard`) intentionally reaches symmetrically across 1 cell (`8pt`)
 * of the frame's horizontal padding through intermediate inset-less column wrappers
 * so its inner text starts on the same column as the frame's other content while
 * remaining strictly inside the frame's 1-cell border (`[frame.x + 8 .. frame.right - 8]`).
 */
function isTuiBandReachSurface(
  child: LayoutTreeNode,
  parent: LayoutTreeNode,
  ancestors: readonly LayoutTreeNode[],
  leftOverflow: number,
  rightOverflow: number,
): boolean {
  if (
    Math.abs(leftOverflow - 8) > OVERFLOW_TOLERANCE_PT ||
    Math.abs(rightOverflow - 8) > OVERFLOW_TOLERANCE_PT
  ) {
    return false;
  }

  for (let idx = ancestors.length - 1; idx >= 0; idx -= 1) {
    const ancestor = ancestors[idx]!;
    if (
      Math.abs(ancestor.frame.x - parent.frame.x) <= OVERFLOW_TOLERANCE_PT &&
      Math.abs(ancestor.frame.width - parent.frame.width) <= OVERFLOW_TOLERANCE_PT
    ) {
      continue;
    }
    return (
      ancestor.frame.x + 8 - OVERFLOW_TOLERANCE_PT <= child.frame.x &&
      child.frame.x + child.frame.width <=
        ancestor.frame.x + ancestor.frame.width - 8 + OVERFLOW_TOLERANCE_PT
    );
  }

  return false;
}

function checkNoLayoutOverflow(
  app: App,
  screenContext: string,
  allFailures: string[],
  expectedViewport?: { width: number; height: number },
): void {
  const roots = app.layoutTree();
  if (roots.length === 0) {
    allFailures.push(`[${screenContext}] Expected non-empty layoutTree()`);
    return;
  }

  const isTui = app.shows("id:tui-target-cycle");
  const violations: string[] = [];

  for (const root of roots) {
    if (root.hidden) continue;

    const vpWidth = expectedViewport?.width ?? root.frame.width;
    const vpHeight = expectedViewport?.height ?? root.frame.height;

    if (
      root.frame.x < -OVERFLOW_TOLERANCE_PT ||
      root.frame.y < -OVERFLOW_TOLERANCE_PT ||
      root.frame.x + root.frame.width > vpWidth + OVERFLOW_TOLERANCE_PT ||
      root.frame.y + root.frame.height > vpHeight + OVERFLOW_TOLERANCE_PT
    ) {
      violations.push(
        `Root exceeds viewport [${vpWidth}x${vpHeight}]: ${formatLayoutNode(root)}`,
      );
    }

    const walk = (
      node: LayoutTreeNode,
      ancestors: readonly LayoutTreeNode[],
    ): void => {
      if (node.hidden) return;

      const nextAncestors = [...ancestors, node];
      const isScrollContainer = node.type === "scroll";
      const enforceHorizontalOnScroll =
        isScrollContainer &&
        Boolean(node.testID && VERTICAL_ONLY_SCROLL_IDS[node.testID]);

      for (const child of node.children) {
        if (child.hidden) continue;

        const checkHorizontal = !isScrollContainer || enforceHorizontalOnScroll;
        const checkVertical = !isScrollContainer;

        if (checkHorizontal) {
          const leftOverflow = node.frame.x - child.frame.x;
          const rightOverflow =
            child.frame.x + child.frame.width - (node.frame.x + node.frame.width);

          const exemptBandReach =
            isTui &&
            isTuiBandReachSurface(
              child,
              node,
              ancestors,
              leftOverflow,
              rightOverflow,
            );

          if (
            !exemptBandReach &&
            (leftOverflow > OVERFLOW_TOLERANCE_PT ||
              rightOverflow > OVERFLOW_TOLERANCE_PT)
          ) {
            const chain = nextAncestors.map(formatLayoutNode).join(" -> ");
            violations.push(
              `Horizontal overflow (left=${round1(Math.max(0, leftOverflow))}pt, right=${round1(Math.max(0, rightOverflow))}pt):\n  child:  ${formatLayoutNode(child)}\n  parent: ${formatLayoutNode(node)}\n  chain:  ${chain}`,
            );
          }
        }

        if (checkVertical) {
          const topOverflow = node.frame.y - child.frame.y;
          const bottomOverflow =
            child.frame.y + child.frame.height - (node.frame.y + node.frame.height);

          if (
            topOverflow > OVERFLOW_TOLERANCE_PT ||
            bottomOverflow > OVERFLOW_TOLERANCE_PT
          ) {
            const chain = nextAncestors.map(formatLayoutNode).join(" -> ");
            violations.push(
              `Vertical overflow (top=${round1(Math.max(0, topOverflow))}pt, bottom=${round1(Math.max(0, bottomOverflow))}pt):\n  child:  ${formatLayoutNode(child)}\n  parent: ${formatLayoutNode(node)}\n  chain:  ${chain}`,
            );
          }
        }

        if (!child.clipped) {
          const vpRightOverflow = child.frame.x + child.frame.width - vpWidth;
          const vpBottomOverflow = child.frame.y + child.frame.height - vpHeight;
          if (
            child.frame.x < -OVERFLOW_TOLERANCE_PT ||
            child.frame.y < -OVERFLOW_TOLERANCE_PT ||
            vpRightOverflow > OVERFLOW_TOLERANCE_PT ||
            vpBottomOverflow > OVERFLOW_TOLERANCE_PT
          ) {
            const chain = nextAncestors.map(formatLayoutNode).join(" -> ");
            violations.push(
              `Unclipped descendant extends outside viewport [0,0,${round1(vpWidth)},${round1(vpHeight)}]:\n  child: ${formatLayoutNode(child)}\n  chain: ${chain}`,
            );
          }
        }

        walk(child, nextAncestors);
      }
    };

    walk(root, []);
  }

  if (violations.length > 0) {
    const maxPerScreen = 6;
    const preview = violations.slice(0, maxPerScreen).join("\n\n");
    const extra =
      violations.length > maxPerScreen
        ? `\n  (...and ${violations.length - maxPerScreen} more violation(s) on [${screenContext}])`
        : "";
    allFailures.push(
      `=== [${screenContext}] (${violations.length} violation(s)) ===\n${preview}${extra}`,
    );
  }
}

async function auditAllScreensLayout(
  app: App,
  viewportLabel: string,
  allFailures: string[],
  expectedViewport?: { width: number; height: number },
): Promise<void> {
  // 1. Dashboard
  await app.press("id:nav-dashboard");
  await app.waitFor("Runtime Status");
  checkNoLayoutOverflow(
    app,
    `${viewportLabel} / dashboard`,
    allFailures,
    expectedViewport,
  );

  // 2. Profiles (initial + after Compile Preview)
  await app.press("id:nav-profiles");
  await app.waitFor("Compile Preview");
  checkNoLayoutOverflow(
    app,
    `${viewportLabel} / profiles`,
    allFailures,
    expectedViewport,
  );

  await app.press("Compile Preview");
  await app.waitFor("SHA-256");
  checkNoLayoutOverflow(
    app,
    `${viewportLabel} / profiles (Compile Preview)`,
    allFailures,
    expectedViewport,
  );

  // 3. Sources
  await app.press("id:nav-sources");
  await app.waitFor("+ New Source");
  checkNoLayoutOverflow(
    app,
    `${viewportLabel} / sources`,
    allFailures,
    expectedViewport,
  );

  // 4. Modules (all 6 orthogonal Module kinds + Raw JSONC)
  await app.press("id:nav-modules");
  await app.waitFor("Ingress Modules");
  if (app.shows("id:mode-module-structured")) {
    await app.press("id:mode-module-structured");
  }

  const moduleKinds: ReadonlyArray<{ kind: string; heading: string }> = [
    { kind: "ingress", heading: "Ingress Modules" },
    { kind: "groups", heading: "Groups Modules" },
    { kind: "routing", heading: "Routing Modules" },
    { kind: "dns", heading: "DNS Modules" },
    { kind: "infra", heading: "Infra Modules" },
    { kind: "patch", heading: "Patch Modules" },
  ];

  for (const entry of moduleKinds) {
    await app.press(`id:tab-module-kind-${entry.kind}`);
    await app.waitFor(entry.heading);
    checkNoLayoutOverflow(
      app,
      `${viewportLabel} / modules:${entry.kind} (structured)`,
      allFailures,
      expectedViewport,
    );
  }

  await app.press("id:tab-module-kind-ingress");
  await app.waitFor("Ingress Modules");
  await app.press("id:mode-module-raw");
  await app.waitFor("id:input-module-raw-jsonc");
  checkNoLayoutOverflow(
    app,
    `${viewportLabel} / modules:ingress (Raw JSONC)`,
    allFailures,
    expectedViewport,
  );
  await app.press("id:mode-module-structured");

  // 5. Groups
  await app.press("id:nav-groups");
  await app.waitFor("Outbound Groups");
  checkNoLayoutOverflow(
    app,
    `${viewportLabel} / groups`,
    allFailures,
    expectedViewport,
  );

  // 6. Connections
  await app.press("id:nav-connections");
  await app.waitFor("Active Connections");
  checkNoLayoutOverflow(
    app,
    `${viewportLabel} / connections`,
    allFailures,
    expectedViewport,
  );

  // 7. Logs
  await app.press("id:nav-logs");
  await app.waitFor("Instance Logs");
  checkNoLayoutOverflow(
    app,
    `${viewportLabel} / logs`,
    allFailures,
    expectedViewport,
  );

  // 8. Tools & System (all 4 sub-tabs including Workspace Paths & Settings)
  await app.press("id:nav-tools");
  await app.waitFor("Diagnostics");
  checkNoLayoutOverflow(
    app,
    `${viewportLabel} / tools:diagnostics`,
    allFailures,
    expectedViewport,
  );

  await app.press("id:tools-tab-vpn");
  checkNoLayoutOverflow(
    app,
    `${viewportLabel} / tools:vpn`,
    allFailures,
    expectedViewport,
  );

  await app.press("id:tools-tab-binaries");
  checkNoLayoutOverflow(
    app,
    `${viewportLabel} / tools:binaries`,
    allFailures,
    expectedViewport,
  );

  await app.press("id:tools-tab-settings");
  await app.waitFor("Workspace Paths");
  checkNoLayoutOverflow(
    app,
    `${viewportLabel} / tools:settings`,
    allFailures,
    expectedViewport,
  );
  await app.press("id:tools-tab-diagnostics");
}

test(
  "verifies zero container-overflow violations in layoutTree across all 8 screens and desktop/TUI viewports",
  async () => {
    let app: App;
    let openedHeadlessDesktop = false;

    try {
      app = await open("./App.tsx", {
        platform: "linux",
        width: 1180,
        height: 780,
      });
      openedHeadlessDesktop = true;
    } catch (err: unknown) {
      if (isUnsupportedTestError(err)) {
        app = await open("./App.tsx");
      } else {
        throw err;
      }
    }

    await app.waitFor("Runtime Status");
    const isTui = app.shows("id:tui-target-cycle");
    if (isTui && openedHeadlessDesktop) {
      app.dispose();
      openedHeadlessDesktop = false;
      app = await open("./App.tsx");
      await app.waitFor("Runtime Status");
    }

    const allFailures: string[] = [];

    // 1. Audit initial viewport (1180x780 defaultSize in headless desktop, or native target/TUI viewport).
    await auditAllScreensLayout(
      app,
      openedHeadlessDesktop ? "desktop-1180x780" : isTui ? "tui-default" : "target-default",
      allFailures,
      openedHeadlessDesktop ? { width: 1180, height: 780 } : undefined,
    );

    // 2. When running in desktop mode and setViewport is supported, test 1180x780, 960x780 (half-screen snap), 890x660 (narrow split threshold), and 760x520 (minSize).
    if (!isTui) {
      const desktopViewports: ReadonlyArray<{
        label: string;
        width: number;
        height: number;
      }> = openedHeadlessDesktop
        ? [
            { label: "desktop-960x780", width: 960, height: 780 },
            { label: "desktop-890x660", width: 890, height: 660 },
            { label: "desktop-760x520", width: 760, height: 520 },
          ]
        : [
            { label: "desktop-1180x780", width: 1180, height: 780 },
            { label: "desktop-960x780", width: 960, height: 780 },
            { label: "desktop-890x660", width: 890, height: 660 },
            { label: "desktop-760x520", width: 760, height: 520 },
          ];

      for (const vp of desktopViewports) {
        try {
          await app.setViewport(vp.width, vp.height);
        } catch (err: unknown) {
          if (isUnsupportedTestError(err)) {
            break;
          }
          throw err;
        }
        await auditAllScreensLayout(app, vp.label, allFailures, {
          width: vp.width,
          height: vp.height,
        });
      }
    }

    if (allFailures.length > 0) {
      throw new Error(
        `Layout overflow violations detected across ${allFailures.length} screen/viewport state(s):\n\n${allFailures.join("\n\n")}`,
      );
    }
  },
  90_000,
);

const LONG_DEEPLINK_URL =
  "sing-box://import-remote-profile?url=https%3A%2F%2Fsub.example-very-long-domain-name.org%2Fapi%2Fv1%2Fclient%2Fsubscribe%3Ftoken%3D0123456789abcdef0123456789abcdef#Long_Remote_Profile_Tag";

const LONG_URI_LIST_PAYLOAD = [
  "vless://11111111-2222-3333-4444-555555555555@vless-edge-01.ultra-long-enterprise-backbone-gateway-region-us-west-2.example.org:443?encryption=none&security=tls&sni=vless-edge-01.ultra-long-enterprise-backbone-gateway-region-us-west-2.example.org&type=ws&path=%2Fapi%2Fv1%2Fwebsocket-stream-long-endpoint#VLESS_Outbound_Ultra_Long_Backbone_Gateway_Node_Tag_Region_US_West_02_Primary",
  "wg://cHJpdmF0ZS1rZXktMDAwMDAwMDAwMDAwMDAwMDAwMDA=@wg-edge-01.ultra-long-enterprise-backbone-gateway-region-ap-northeast-1.example.org:51820?publickey=cHVibGljLWtleS0wMDAwMDAwMDAwMDAwMDAwMDAwMDA%3D&address=10.66.0.2/32,fd00:66::2/128&mtu=1408#WG_Endpoint_Ultra_Long_Backbone_Gateway_Node_Tag_Region_AP_Northeast_01_Primary",
].join("\n");

async function fillInputText(
  app: App,
  selector: string,
  value: string,
): Promise<void> {
  await app.clear(selector);
  try {
    await app.paste(selector, { text: value });
    if ((app.value(selector) ?? "").trim().length > 0) {
      return;
    }
  } catch (err: unknown) {
    if (!isUnsupportedTestError(err)) {
      throw err;
    }
  }
  await app.type(selector, value);
}

async function switchModuleKindDiscardingDraft(
  app: App,
  kind: string,
  heading: string,
  viewportLabel: string,
  allFailures: string[],
  expectedViewport?: { width: number; height: number },
): Promise<void> {
  await app.press(`id:tab-module-kind-${kind}`);
  if (app.shows("id:btn-module-discard-switch")) {
    checkNoLayoutOverflow(
      app,
      `${viewportLabel} / modules (unsaved switch prompt)`,
      allFailures,
      expectedViewport,
    );
    await app.press("id:btn-module-discard-switch");
  }
  await app.waitFor(heading);
}

async function auditExpandedStatesLayout(
  app: App,
  viewportLabel: string,
  allFailures: string[],
  expectedViewport?: { width: number; height: number },
): Promise<void> {
  // 1. Dashboard (+ Add Remote Target form)
  await app.press("id:nav-dashboard");
  await app.waitFor("Runtime Status");
  if (app.shows("+ Add Remote")) {
    await app.press("+ Add Remote");
  }
  checkNoLayoutOverflow(
    app,
    `${viewportLabel} / dashboard (expanded)`,
    allFailures,
    expectedViewport,
  );

  // 2. Sources (populated with Last Import Result + 70+ char VLESS Outbound & WireGuard Endpoint cards)
  await app.press("id:nav-sources");
  await app.waitFor("Snapshot Inspector");
  checkNoLayoutOverflow(
    app,
    `${viewportLabel} / sources (populated VLESS + WireGuard snapshot)`,
    allFailures,
    expectedViewport,
  );

  // 3. Profiles (+ New Composed, + Import Passthrough, Compile Preview + Run sing-box check)
  await app.press("id:nav-profiles");
  await app.waitFor("Compile Preview");

  if (app.shows("id:btn-new-composed-profile")) {
    await app.press("id:btn-new-composed-profile");
    await app.waitFor("id:input-new-profile-id");
    checkNoLayoutOverflow(
      app,
      `${viewportLabel} / profiles (+ New Composed form)`,
      allFailures,
      expectedViewport,
    );
    await app.press("id:btn-new-composed-profile");
  }

  if (app.shows("id:btn-import-passthrough-profile")) {
    await app.press("id:btn-import-passthrough-profile");
    await app.waitFor("id:input-import-passthrough-id");
    checkNoLayoutOverflow(
      app,
      `${viewportLabel} / profiles (+ Import Passthrough form)`,
      allFailures,
      expectedViewport,
    );
    await app.press("id:btn-import-passthrough-profile");
  }

  await app.press("Compile Preview");
  await app.waitFor("SHA-256");
  await app.press("Run sing-box check");
  await app.waitFor("sing-box check passed");
  checkNoLayoutOverflow(
    app,
    `${viewportLabel} / profiles (Compile Preview + sing-box check)`,
    allFailures,
    expectedViewport,
  );
  if (app.shows("id:banner-dismiss")) {
    await app.press("id:banner-dismiss");
  }

  // 4. Modules (+ New Module & expanded structured editor cards across ingress/groups/routing/dns/infra/patch)
  await app.press("id:nav-modules");
  await app.waitFor("Ingress Modules");
  if (app.shows("id:mode-module-structured")) {
    await app.press("id:mode-module-structured");
  }

  await switchModuleKindDiscardingDraft(
    app,
    "ingress",
    "Ingress Modules",
    viewportLabel,
    allFailures,
    expectedViewport,
  );
  if (app.shows("id:btn-new-module")) {
    await app.press("id:btn-new-module");
    if (app.shows("id:input-new-module-id")) {
      checkNoLayoutOverflow(
        app,
        `${viewportLabel} / modules:ingress (+ New Module form)`,
        allFailures,
        expectedViewport,
      );
      await app.press("id:btn-new-module");
    }
  }
  if (app.shows("id:btn-preset-tun")) {
    await app.press("id:btn-preset-tun");
  }
  checkNoLayoutOverflow(
    app,
    `${viewportLabel} / modules:ingress (+ TUN expanded)`,
    allFailures,
    expectedViewport,
  );

  await switchModuleKindDiscardingDraft(
    app,
    "groups",
    "Groups Modules",
    viewportLabel,
    allFailures,
    expectedViewport,
  );
  if (app.shows("id:btn-add-group-spec")) {
    await app.press("id:btn-add-group-spec");
  }
  if (app.shows("id:btn-add-detour-binding")) {
    await app.press("id:btn-add-detour-binding");
  }
  checkNoLayoutOverflow(
    app,
    `${viewportLabel} / modules:groups (+ Group & Detour Binding)`,
    allFailures,
    expectedViewport,
  );

  await switchModuleKindDiscardingDraft(
    app,
    "routing",
    "Routing Modules",
    viewportLabel,
    allFailures,
    expectedViewport,
  );
  if (app.shows("id:btn-add-route-rule")) {
    await app.press("id:btn-add-route-rule");
  }
  checkNoLayoutOverflow(
    app,
    `${viewportLabel} / modules:routing (+ Rule)`,
    allFailures,
    expectedViewport,
  );

  await switchModuleKindDiscardingDraft(
    app,
    "dns",
    "DNS Modules",
    viewportLabel,
    allFailures,
    expectedViewport,
  );
  if (app.shows("id:btn-add-dns-rule")) {
    await app.press("id:btn-add-dns-rule");
  }
  checkNoLayoutOverflow(
    app,
    `${viewportLabel} / modules:dns (+ DNS Rule)`,
    allFailures,
    expectedViewport,
  );

  await switchModuleKindDiscardingDraft(
    app,
    "infra",
    "Infra Modules",
    viewportLabel,
    allFailures,
    expectedViewport,
  );
  if (app.shows("Enable NTP") && !app.shows("NTP Server")) {
    await app.press("Enable NTP");
  }
  checkNoLayoutOverflow(
    app,
    `${viewportLabel} / modules:infra (NTP & Cache expanded)`,
    allFailures,
    expectedViewport,
  );

  await switchModuleKindDiscardingDraft(
    app,
    "patch",
    "Patch Modules",
    viewportLabel,
    allFailures,
    expectedViewport,
  );
  if (app.shows("id:btn-add-array-patch-op")) {
    await app.press("id:btn-add-array-patch-op");
  }
  checkNoLayoutOverflow(
    app,
    `${viewportLabel} / modules:patch (+ Array Op)`,
    allFailures,
    expectedViewport,
  );

  await switchModuleKindDiscardingDraft(
    app,
    "ingress",
    "Ingress Modules",
    viewportLabel,
    allFailures,
    expectedViewport,
  );
}

test(
  "verifies zero container-overflow violations across populated and expanded UI states and tiled desktop/TUI viewports",
  async () => {
    let app: App;
    let openedHeadlessDesktop = false;

    try {
      app = await open("./App.tsx", {
        platform: "linux",
        width: 1180,
        height: 780,
      });
      openedHeadlessDesktop = true;
    } catch (err: unknown) {
      if (isUnsupportedTestError(err)) {
        app = await open("./App.tsx");
      } else {
        throw err;
      }
    }

    await app.waitFor("Runtime Status");
    const isTui = app.shows("id:tui-target-cycle");
    if (isTui && openedHeadlessDesktop) {
      app.dispose();
      openedHeadlessDesktop = false;
      app = await open("./App.tsx");
      await app.waitFor("Runtime Status");
    }

    const allFailures: string[] = [];

    // 1. Deep-link confirmation modal across desktop viewports (when openWithUrl is supported in headless mode).
    try {
      await app.openWithUrl(LONG_DEEPLINK_URL);
      if (app.shows("id:pending-import-card")) {
        checkNoLayoutOverflow(
          app,
          openedHeadlessDesktop ? "desktop-1180x780 / deeplink-modal" : "default / deeplink-modal",
          allFailures,
          openedHeadlessDesktop ? { width: 1180, height: 780 } : undefined,
        );

        if (!isTui) {
          for (const vp of [
            { label: "desktop-960x780", width: 960, height: 780 },
            { label: "desktop-890x660", width: 890, height: 660 },
            { label: "desktop-760x520", width: 760, height: 520 },
          ]) {
            try {
              await app.setViewport(vp.width, vp.height);
              checkNoLayoutOverflow(
                app,
                `${vp.label} / deeplink-modal`,
                allFailures,
                { width: vp.width, height: vp.height },
              );
            } catch (err: unknown) {
              if (isUnsupportedTestError(err)) break;
              throw err;
            }
          }
          if (openedHeadlessDesktop) {
            await app.setViewport(1180, 780);
          }
        }

        await app.press("id:pending-import-cancel");
      }
    } catch (err: unknown) {
      if (!isUnsupportedTestError(err)) {
        throw err;
      }
    }

    // 2. Create a Source and import 70+ char VLESS + WireGuard URIs so Snapshot Inspector & Import Result are populated.
    await app.press("id:nav-sources");
    await app.waitFor("+ New Source");
    if (app.shows("id:btn-delete-source-long-edge-source")) {
      await app.press("id:btn-delete-source-long-edge-source");
    }
    if (!app.shows("id:input-source-id")) {
      await app.press("id:btn-new-source");
      if (app.shows("id:btn-source-discard-switch")) {
        await app.press("id:btn-source-discard-switch");
      }
      await app.waitFor("id:input-source-id");
    }

    try {
      if (app.shows("id:chip-source-kind-remote_json")) {
        await app.press("id:chip-source-kind-remote_json");
        await app.waitFor("id:input-source-url");
        checkNoLayoutOverflow(
          app,
          openedHeadlessDesktop
            ? "desktop-1180x780 / sources (new remote_json form)"
            : "default / sources (new remote_json form)",
          allFailures,
          openedHeadlessDesktop ? { width: 1180, height: 780 } : undefined,
        );
        await app.press("id:chip-source-kind-manual");
      }

      await fillInputText(app, "id:input-source-id", "long-edge-source");
      await fillInputText(
        app,
        "id:input-source-name",
        "Enterprise_Multi_Region_VLESS_And_WireGuard_Edge_Nodes",
      );
      await app.press("id:btn-save-source");
      await app.waitFor("id:input-import-nodes");
      await fillInputText(app, "id:input-import-nodes", LONG_URI_LIST_PAYLOAD);
      await app.press("id:btn-import-nodes");
      await app.waitFor("1 Outbounds");
      await app.waitFor("Snapshot Inspector");

      // 3. Audit all expanded/populated states across initial viewport and tiled/narrow desktop viewports.
      await auditExpandedStatesLayout(
        app,
        openedHeadlessDesktop ? "desktop-1180x780" : isTui ? "tui-default" : "target-default",
        allFailures,
        openedHeadlessDesktop ? { width: 1180, height: 780 } : undefined,
      );

      if (!isTui) {
        const viewports: ReadonlyArray<{
          label: string;
          width: number;
          height: number;
        }> = openedHeadlessDesktop
          ? [
              { label: "desktop-960x780", width: 960, height: 780 },
              { label: "desktop-890x660", width: 890, height: 660 },
              { label: "desktop-760x520", width: 760, height: 520 },
            ]
          : [
              { label: "desktop-1180x780", width: 1180, height: 780 },
              { label: "desktop-960x780", width: 960, height: 780 },
              { label: "desktop-890x660", width: 890, height: 660 },
              { label: "desktop-760x520", width: 760, height: 520 },
            ];

        for (const vp of viewports) {
          try {
            await app.setViewport(vp.width, vp.height);
          } catch (err: unknown) {
            if (isUnsupportedTestError(err)) {
              break;
            }
            throw err;
          }
          await auditExpandedStatesLayout(app, vp.label, allFailures, {
            width: vp.width,
            height: vp.height,
          });
        }
      }
    } finally {
      try {
        await app.press("id:nav-sources");
        if (app.shows("id:btn-delete-source-long-edge-source")) {
          await app.press("id:btn-delete-source-long-edge-source");
        }
      } catch {
        // Best-effort test fixture cleanup.
      }
    }

    if (allFailures.length > 0) {
      throw new Error(
        `Expanded-state layout overflow violations detected across ${allFailures.length} screen/viewport state(s):\n\n${allFailures.join("\n\n")}`,
      );
    }
  },
  90_000,
);

test("GroupsScreen helpers sort by delay, format timestamps, and distinguish timeout vs untested", () => {
  const items: LiveGroupItem[] = [
    { tag: "sub/untested-a", type: "anytls", urlTestTime: 0, urlTestDelay: 0 },
    { tag: "sub/slow", type: "anytls", urlTestTime: 1_767_182_400, urlTestDelay: 620 },
    { tag: "sub/fast", type: "vless", urlTestTime: 1_767_182_405_000, urlTestDelay: 85 },
    { tag: "sub/untested-b", type: "anytls", urlTestTime: 0, urlTestDelay: 0 },
    { tag: "sub/mid", type: "anytls", urlTestTime: 1_767_182_402, urlTestDelay: 250 },
  ];

  // Default mode preserves exact original order without reallocating.
  expect(sortGroupItems(items, "default")).toBe(items);

  // Delay mode puts reachable nodes first ascending, then unreachable/untested in original order.
  const sorted = sortGroupItems(items, "delay");
  expect(sorted.map((i) => i.tag)).toEqual([
    "sub/fast",
    "sub/mid",
    "sub/slow",
    "sub/untested-a",
    "sub/untested-b",
  ]);

  // Timestamp normalization accepts both Unix seconds and Unix milliseconds.
  expect(normalizeTestTimeMs(0)).toBe(0);
  expect(normalizeTestTimeMs(1_767_182_400)).toBe(1_767_182_400_000);
  expect(normalizeTestTimeMs(1_767_182_405_000)).toBe(1_767_182_405_000);

  const sameDayNow = new Date(2026, 11, 31, 14, 30, 0).getTime();
  const sameDaySample = new Date(2026, 11, 31, 9, 5, 7).getTime();
  expect(formatTestTime(sameDaySample, sameDayNow)).toBe("09:05:07");
  expect(formatTestTime(Math.floor(sameDaySample / 1000), sameDayNow)).toBe("09:05:07");

  const priorDaySample = new Date(2026, 11, 30, 23, 45, 12).getTime();
  expect(formatTestTime(priorDaySample, sameDayNow)).toBe("12-30 23:45");
  expect(formatTestTime(0, sameDayNow)).toBe("");

  const group: LiveGroup = {
    tag: "PROXY",
    type: "selector",
    selectable: true,
    selected: "sub/fast",
    isExpand: false,
    items,
  };
  expect(latestGroupTestTimeMs(group)).toBe(1_767_182_405_000);
  expect(latestGroupTestTimeMs(group, 1_767_182_500_000)).toBe(1_767_182_500_000);

  // Status badge differentiates untested, in-flight testing, timeout, and delay tiers.
  expect(itemDelayBadge(items[0]!, false, false)).toEqual({ label: "—", tone: "muted" });
  expect(itemDelayBadge(items[0]!, false, true)).toEqual({ label: "...", tone: "muted" });
  expect(itemDelayBadge(items[0]!, true, false)).toEqual({ label: "Timeout", tone: "error" });
  expect(itemDelayBadge(items[2]!, true, false)).toEqual({ label: "85ms", tone: "ok" });
  expect(itemDelayBadge(items[4]!, true, false)).toEqual({ label: "250ms", tone: "warn" });
  expect(itemDelayBadge(items[1]!, true, false)).toEqual({ label: "620ms", tone: "error" });
});

test("supports Clash YAML import, TUN mode toggle, and Elevated Service controls in GUI & TUI", async () => {
  const tmpBase = (process.env.TMPDIR || process.env.TEMP || "/tmp").replace(/\/+$/, "");
  const tmpRoot = `${tmpBase}/sbx-p0-ui-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
  const prevCfg = process.env.SBX_CONFIG_DIR;
  const prevState = process.env.SBX_STATE_DIR;
  process.env.SBX_CONFIG_DIR = `${tmpRoot}/config`;
  process.env.SBX_STATE_DIR = `${tmpRoot}/state`;

  try {
    const app = await open("./App.tsx");
    await app.waitFor("Runtime Status");

    // 1. Dashboard TUN Mode switch persists tun_override when Instance is stopped
    await app.waitFor("TUN Mode");
    await app.press("id:dashboard-tun-switch");
    await app.waitFor("TUN mode enabled (will apply when Instance starts)");
    await app.press("id:dashboard-tun-switch");
    await app.waitFor("TUN mode disabled (will apply when Instance starts)");

    // 2. Sources screen exposes Remote Clash YAML, Custom User-Agent, Fetch via Proxy, and imports Clash YAML
    await app.press("id:nav-sources");
    await app.waitFor("+ New Source");
    await app.press("id:btn-new-source");
    await app.press("id:chip-source-kind-remote_clash_yaml");
    await app.waitFor("Custom User-Agent (optional)");
    await app.waitFor("Fetch via Active Local Proxy");

    await app.type("id:input-source-id", "clash-sub-test");
    await app.type("id:input-source-name", "Clash Sub");
    await app.type("id:input-source-url", "https://example.com/clash.yaml");
    await app.type("id:input-source-user-agent", "clash-verge/v2.0");
    await app.press("id:btn-save-source");
    await app.waitFor("clash-sub-test");

    // Import Clash YAML payload directly into the created Source
    const clashYaml = [
      "proxies:",
      "  - name: Tokyo-Hy2",
      "    type: hysteria2",
      "    server: jp.example.com",
      "    port: 443",
      "    password: secret",
      "    sni: jp.example.com",
    ].join("\n");
    await app.type("id:input-import-nodes", clashYaml);
    await app.press("id:btn-import-nodes");
    await app.waitFor("Detected format: clash-yaml");
    await app.waitFor("Tokyo-Hy2");

    // 3. Tools -> Settings exposes Elevated Service installation controls and Auto-Reload toggle
    await app.press("id:nav-tools");
    await app.waitFor("Diagnostics");
    await app.press("id:tools-tab-settings");
    await app.waitFor("Auto-Reload on Source Update");
    await app.waitFor("Elevated Daemon Integration:");
  } finally {
    if (prevCfg === undefined) {
      delete process.env.SBX_CONFIG_DIR;
    } else {
      process.env.SBX_CONFIG_DIR = prevCfg;
    }
    if (prevState === undefined) {
      delete process.env.SBX_STATE_DIR;
    } else {
      process.env.SBX_STATE_DIR = prevState;
    }
  }
});
