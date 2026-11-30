import { defineConfig, devices } from "@playwright/test";
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";

/** Load git-ignored local test env (never committed — AGENTS.md §4). */
function loadEnvFile(path: string): Record<string, string> {
  try {
    return Object.fromEntries(
      readFileSync(path, "utf8")
        .split("\n")
        .filter((line) => line.includes("=") && !line.trimStart().startsWith("#"))
        .map((line) => {
          const index = line.indexOf("=");
          let value = line.slice(index + 1).trim();
          // `supabase status -o env` quotes values; strip surrounding quotes so
          // process.env gets a bare URL/key (quotes would break createClient).
          if (
            (value.startsWith('"') && value.endsWith('"')) ||
            (value.startsWith("'") && value.endsWith("'"))
          ) {
            value = value.slice(1, -1);
          }
          return [line.slice(0, index).trim(), value];
        }),
    );
  } catch {
    return {};
  }
}

const localEnv = loadEnvFile(".env.test");

// Make the local test env available to specs too (session minting + DB setup),
// not just the web/API servers. Values are git-ignored placeholders for the local stack.
for (const [key, value] of Object.entries(localEnv)) {
  if (value && !process.env[key]) process.env[key] = value;
}

const supabaseUrl =
  process.env.NEXT_PUBLIC_SUPABASE_URL ??
  localEnv.NEXT_PUBLIC_SUPABASE_URL ??
  "http://127.0.0.1:54321";
const databaseUrl =
  process.env.DATABASE_URL ??
  localEnv.DATABASE_URL ??
  "postgresql://postgres:postgres@127.0.0.1:54322/postgres";
const testEncryptionKey =
  process.env.ENCRYPTION_KEY || randomBytes(32).toString("hex");
const apiPort = process.env.PLAYWRIGHT_API_PORT ?? "8000";
const webPort = process.env.PLAYWRIGHT_WEB_PORT ?? "3000";
const webBaseUrl = `http://127.0.0.1:${webPort}`;
const apiBaseUrl = `http://127.0.0.1:${apiPort}/api/v1`;
const webCommand =
  process.env.PLAYWRIGHT_WEB_COMMAND ??
  `npm run dev --workspace apps/web -- --port ${webPort}`;

export default defineConfig({
  testDir: "./tests/e2e",
  fullyParallel: false,
  workers: 1,
  timeout: 45_000,
  expect: { timeout: 10_000 },
  reporter: [["list"], ["html", { open: "never" }]],
  use: {
    baseURL: webBaseUrl,
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: [
    {
      command: `uv run --directory services/api --no-sync uvicorn app.main:app --host 127.0.0.1 --port ${apiPort}`,
      url: `http://127.0.0.1:${apiPort}/health`,
      reuseExistingServer: !process.env.CI,
      timeout: 60_000,
      env: {
        APP_ENV: "development",
        DATABASE_URL: databaseUrl,
        SUPABASE_URL: supabaseUrl,
        SUPABASE_JWKS_URL: `${supabaseUrl}/auth/v1/.well-known/jwks.json`,
        ENCRYPTION_KEY: testEncryptionKey,
      },
    },
    {
      command: webCommand,
      url: `${webBaseUrl}/sign-in`,
      reuseExistingServer: !process.env.CI,
      timeout: 120_000,
      env: {
        ...localEnv,
        NEXT_PUBLIC_SUPABASE_URL: supabaseUrl,
        NEXT_PUBLIC_API_BASE_URL:
          process.env.NEXT_PUBLIC_API_BASE_URL ?? apiBaseUrl,
        API_BASE_URL: apiBaseUrl,
      },
    },
  ],
});
