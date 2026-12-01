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

test("fresh-tab project creation prompts on 401 and succeeds with per-request operator token", async ({ page }) => {
  const seenTokens: Array<string | undefined> = [];
  await page.route("**/api/v1/projects", async (route) => {
    if (route.request().method() !== "POST") {
      return route.fulfill({ json: { items: [], total: 0, offset: 0, limit: 50 } });
    }
    const token = route.request().headers()["x-bugforge-operator-token"];
    seenTokens.push(token);
    if (token !== "synthetic-operator") {
      return route.fulfill({ status: 401, json: { detail: "Invalid or missing local operator token" } });
    }
    return route.fulfill({
      status: 201,
      json: {
        id: "proj-123",
        name: "Fixture Repo",
        repository_path: "/tmp/fixture-repo",
        description: null,
        created_at: "2026-12-01T00:00:00Z",
        updated_at: "2026-12-01T00:00:00Z",
      },
    });
  });
  await page.route("**/api/v1/projects/proj-123**", (route) =>
    route.fulfill({
      json: {
        id: "proj-123",
        name: "Fixture Repo",
        repository_path: "/tmp/fixture-repo",
        description: null,
        created_at: "2026-12-01T00:00:00Z",
        updated_at: "2026-12-01T00:00:00Z",
      },
    }),
  );

  await page.goto("/projects/new");
  await page.getByLabel("Project name").fill("Fixture Repo");
  await page.getByLabel("Repository path").fill("/tmp/fixture-repo");
  await page.getByRole("button", { name: "Create Project" }).click();

  await expect(page.getByRole("main").getByRole("alert")).toContainText(
    "Operator authentication required (HTTP 401)",
  );
  expect(seenTokens).toEqual([undefined]);

  await page.getByLabel("Operator token").fill("synthetic-operator");
  await page.getByRole("button", { name: "Create Project" }).click();

  await expect(page).toHaveURL(/\/projects\/proj-123$/);
  expect(seenTokens).toEqual([undefined, "synthetic-operator"]);
  const stored = await page.evaluate(() => [localStorage, sessionStorage].map((store) => store.length));
  expect(stored).toEqual([0, 0]);
});
