import { defineConfig, devices } from "@playwright/test";

// E2E against the real thing: `erk serve` built with `--features web`, so the embedded assets,
// headers (CSP, caching), /api and /ws are all exercised. ERK_BIN points at that binary.
const port = Number(process.env["ERK_E2E_PORT"] ?? 18090);
const erk = process.env["ERK_BIN"] ?? "../target/release/erk";

export default defineConfig({
	testDir: "e2e",
	fullyParallel: true,
	forbidOnly: Boolean(process.env["CI"]),
	retries: process.env["CI"] ? 1 : 0,
	reporter: process.env["CI"] ? [["list"], ["html", { open: "never" }]] : "list",
	use: { baseURL: `http://127.0.0.1:${port}`, trace: "retain-on-failure" },
	projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
	webServer: {
		command: `${erk} serve --addr 127.0.0.1:${port}`,
		url: `http://127.0.0.1:${port}/healthz`,
		reuseExistingServer: false,
		timeout: 30_000,
	},
});
