import { bindings, defineConfig, triggers } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

export default defineConfig({
  accountId: "71dc3968083b6823af6948ec00ea4b41",
  worker: {
    name: "andclient-platform",
    entrypoint,
    compatibilityDate: "2026-12-27",
    compatibilityFlags: ["nodejs_compat"],
    domains: ["aaclient.cc.cd", "api.aaclient.cc.cd"],
    triggers: [triggers.scheduled({ schedule: "*/30 * * * *" })],
    observability: {
      enabled: true,
      logs: {
        enabled: true,
        headSamplingRate: 1,
      },
      traces: {
        enabled: true,
        headSamplingRate: 0.1,
      },
    },
    env: {
      DB: bindings.d1({ id: "973a180a-00f0-49f5-b2f1-8dc1058b3ad0", name: "andclient-platform-db" }),
      ARTIFACTS: bindings.r2({ name: "andclient-artifacts" }),
      ADMIN_EMAIL: bindings.text("dropmail.amit@gmail.com"),
      GITHUB_ORG: bindings.text("andclient"),
      GITHUB_CRASH_REPO: bindings.text("andclient/andclient"),
      AUTO_CREATE_CRASH_ISSUES: bindings.text("false"),
      SITE_ORIGIN: bindings.text("https://aaclient.cc.cd"),
      ADMIN_PASSWORD_HASH: bindings.secret(),
      ADMIN_PASSWORD_SALT: bindings.secret(),
      ADMIN_PASSWORD_ITERATIONS: bindings.secret(),
      SESSION_SIGNING_SECRET: bindings.secret(),
      MARKETPLACE_PUBLISH_TOKEN: bindings.secret(),
    },
  },
});
