import { defineConfig } from "@playwright/test";

const baseURL = "http://127.0.0.1:39161";

export default defineConfig({
  testDir: "./tests",
  workers: 1,
  outputDir: "test-results/artifacts",
  reporter: [["list"], ["junit", { outputFile: "test-results/junit.xml" }]],
  use: {
    baseURL,
    serviceWorkers: "block",
    launchOptions: {
      executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH || undefined,
    },
  },
  webServer: {
    command: "node .next/standalone/server.js",
    url: baseURL,
    reuseExistingServer: false,
    env: { NEXT_TELEMETRY_DISABLED: "1", HOSTNAME: "127.0.0.1", PORT: "39161" },
  },
});
