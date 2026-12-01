import { expect, test } from "@playwright/test";

const ready = {
  status: "ready",
  database: "available",
  tools: { docker: false, forge: true, solc: false },
};

// Intercept API traffic before it can reach any developer service or provider.
test.beforeEach(async ({ context, baseURL }) => {
  await context.route("**/*", (route) =>
    new URL(route.request().url()).origin === baseURL
      ? route.continue()
      : route.abort(),
  );
});

test("readiness refresh distinguishes database, optional binaries and transport failure", async ({ page }) => {
  let failRequest = false;
  await page.route("**/ready", (route) =>
    failRequest ? route.abort() : route.fulfill({ json: ready }),
  );
  await page.goto("/readiness");
  await expect(page.getByText("Database connection verified")).toBeVisible();
  await expect(page.getByText("forge", { exact: true }).locator("..")).toContainText("Found on PATH");
  await expect(page.getByText("docker", { exact: true }).locator("..")).toContainText("Missing from PATH");
  failRequest = true;
  await page.getByRole("button", { name: "Refresh" }).click();
  await expect(page.getByRole("main").getByRole("alert")).toContainText("Could not reach the readiness endpoint");
  await expect(page.getByText("Database connection verified")).toHaveCount(0);
});

test("503 with a valid body identifies database failure", async ({ page }) => {
  await page.route("**/ready", (route) =>
    route.fulfill({ status: 503, json: { ...ready, status: "unavailable", database: "unavailable" } }),
  );
  await page.goto("/readiness");
  await expect(page.getByText("Database unavailable")).toBeVisible();
  await expect(page.getByText("forge", { exact: true })).toBeVisible();
});

test("incomplete and contradictory readiness data never render positive status", async ({ page }) => {
  let reply: unknown = { ...ready, database: "unavailable" };
  await page.route("**/ready", (route) => route.fulfill({ json: reply }));
  await page.goto("/readiness");
  await expect(page.getByRole("main").getByRole("alert")).toContainText("Invalid readiness response");
  reply = { ...ready, tools: { docker: false, forge: true } };
  await page.getByRole("button", { name: "Refresh" }).click();
  await expect(page.getByRole("main").getByRole("alert")).toContainText("Invalid readiness response");
  await expect(page.getByText("Database connection verified")).toHaveCount(0);
});

test("project count appears only after a successful list response", async ({ page }) => {
  let answer!: () => void;
  const pending = new Promise<void>((resolve) => { answer = resolve; });
  await page.route("**/api/v1/projects?**", async (route) => {
    await pending;
    await route.fulfill({ status: 503, json: { detail: "Service unavailable" } });
  });
  await page.goto("/projects");
  await expect(page.getByLabel("Loading")).toBeVisible();
  await expect(page.getByText("0 projects")).toHaveCount(0);
  answer();
  await expect(page.getByText(/Failed to load projects/)).toBeVisible();
  await expect(page.getByText("0 projects")).toHaveCount(0);
  await page.route("**/api/v1/projects?**", (route) =>
    route.fulfill({ json: { items: [], total: 0, offset: 0, limit: 50 } }),
  );
  await page.reload();
  await expect(page.getByText("0 projects")).toBeVisible();
  await expect(page.getByText("No projects yet.")).toBeVisible();
});

test("failed provider refresh clears the previous reachable result", async ({ page }) => {
  let failRequest = false;
  await page.route("**/api/v1/ai/status", (route) =>
    failRequest ? route.abort() : route.fulfill({ json: {
      provider: "mock", model: "offline-fixture", is_local: true, reachable: true,
      configured: true, model_available: null, error: null, capabilities: [],
    } }),
  );
  await page.goto("/ai");
  await expect(page.getByText("offline-fixture")).toBeVisible();
  failRequest = true;
  await page.getByRole("button", { name: "Refresh Status" }).click();
  await expect(page.getByText(/Network error/)).toBeVisible();
  await expect(page.getByText("offline-fixture")).toHaveCount(0);
});

test("provider diagnostic keeps the per-request operator credential out of browser storage", async ({ page }) => {
  await page.route("**/api/v1/ai/status", (route) => route.fulfill({ json: {
    provider: "local", model: "offline-fixture", is_local: true, reachable: true,
    configured: true, model_available: true, error: null, capabilities: [],
  } }));
  let receivedToken: string | undefined;
  await page.route("**/api/v1/ai/test", (route) => {
    receivedToken = route.request().headers()["x-bugforge-operator-token"];
    return route.fulfill({ json: { response: "diagnostic complete", duration_seconds: 0, error: null } });
  });
  await page.goto("/ai");
  const tokenInput = page.getByLabel("Operator token for this test", { exact: false });
  await tokenInput.fill("synthetic-operator");
  await page.getByRole("button", { name: "Send" }).click();
  await expect(page.getByText("diagnostic complete")).toBeVisible();
  expect(receivedToken).toBe("synthetic-operator");
  await expect(tokenInput).toHaveValue("");
  const stored = await page.evaluate(() => [localStorage, sessionStorage].map((store) => store.length));
  expect(stored).toEqual([0, 0]);
});
