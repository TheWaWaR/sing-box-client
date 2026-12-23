// Headless GUI + TUI integration tests for sbx (`nsh test app` and `nsh test app --target tui`).

import { expect, open, test } from "nsh/test";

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
