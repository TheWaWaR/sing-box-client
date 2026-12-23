// sbx — cross-platform sing-box >= 1.14 GUI & TUI client (NSH v0.11+ mixed mode).
// One shared TSX UI renders natively on macOS/Windows/Linux desktops and ratatui TUI.

import { cleanup, mount, platform } from "nsh";
import { Window } from "nsh/desktop";
import { installDesktopIntegration } from "./src/components/DesktopIntegration";
import { AppShell } from "./src/components/Shell";
import { createAppStore } from "./src/state";
import { ConnectionsScreen } from "./src/screens/ConnectionsScreen";
import { DashboardScreen } from "./src/screens/DashboardScreen";
import { GroupsScreen } from "./src/screens/GroupsScreen";
import { LogsScreen } from "./src/screens/LogsScreen";
import { ModulesScreen } from "./src/screens/ModulesScreen";
import { ProfilesScreen } from "./src/screens/ProfilesScreen";
import { SourcesScreen } from "./src/screens/SourcesScreen";
import { ToolsScreen } from "./src/screens/ToolsScreen";
import type { ScreenId } from "./src/types";

function SbxRoot() {
  // Optional env overrides allow isolated testing & custom workspace directories.
  const configDir = process.env.SBX_CONFIG_DIR ?? null;
  const stateDir = process.env.SBX_STATE_DIR ?? null;
  const skipAutoBootstrap = process.env.SBX_SKIP_AUTOBOOTSTRAP === "1";

  const store = createAppStore(configDir, stateDir);
  const stopDesktop = installDesktopIntegration(store);

  if (!skipAutoBootstrap) {
    void store.bootstrapRuntime();
  }

  cleanup(() => {
    stopDesktop();
    store.dispose();
  });

  function renderScreen(id: ScreenId) {
    switch (id) {
      case "dashboard":
        return <DashboardScreen store={store} />;
      case "groups":
        return <GroupsScreen store={store} />;
      case "connections":
        return <ConnectionsScreen store={store} />;
      case "logs":
        return <LogsScreen store={store} />;
      case "profiles":
        return <ProfilesScreen store={store} />;
      case "sources":
        return <SourcesScreen store={store} />;
      case "modules":
        return <ModulesScreen store={store} />;
      case "tools":
        return <ToolsScreen store={store} />;
    }
  }

  return <AppShell store={store} renderScreen={renderScreen} />;
}

mount(() => {
  if (platform.idiom === "terminal") {
    return <SbxRoot />;
  }
  return (
    <Window
      id="main"
      title="sbx — sing-box client"
      defaultSize={{ width: 1180, height: 780 }}
      minSize={{ width: 760, height: 520 }}
      restoreBounds={true}
    >
      <SbxRoot />
    </Window>
  );
});
