import assert from "node:assert/strict";
import test from "node:test";
import worker from "../src/index.ts";

function makeMockEnv() {
  const tables = {
    packages: new Map(),
    package_releases: [],
    app_releases: [],
    crashes: [],
    telemetry_events: [],
    sessions: new Map(),
    api_tokens: new Map(),
    audit_logs: [],
  };
  return {
    ADMIN_EMAIL: "dropmail.amit@gmail.com",
    GITHUB_ORG: "andclient",
    GITHUB_CRASH_REPO: "andclient/andclient",
    AUTO_CREATE_CRASH_ISSUES: "false",
    SITE_ORIGIN: "https://aaclient.cc.cd",
    ADMIN_PASSWORD_HASH: "",
    ADMIN_PASSWORD_SALT: "",
    ADMIN_PASSWORD_ITERATIONS: "100000",
    SESSION_SIGNING_SECRET: "test-signing-secret",
    MARKETPLACE_PUBLISH_TOKEN: "test-publish-token",
    ARTIFACTS: {
      async get() { return null; },
      async put() {},
    },
    DB: {
      prepare(sql) {
        return {
          bind(...args) { this._args = args; return this; },
          async first() {
            if (sql.includes("COUNT(*)")) return { total: 0, count: 0, reports: 0, groups: 0 };
            return null;
          },
          async all() { return { results: [] }; },
          async run() {
            if (sql.includes("INSERT INTO crashes")) tables.crashes.push(this._args);
            return { success: true };
          },
        };
      },
    },
  };
}

const mockCtx = {
  waitUntil(p) { Promise.resolve(p).catch(() => {}); },
  passThroughOnException() {},
};

test("health and static pages respond correctly", async () => {
  const env = makeMockEnv();
  const h = await worker.fetch(new Request("https://aaclient.cc.cd/api/v1/health"), env, mockCtx);
  assert.equal(h.status, 200);
  const hj = await h.json();
  assert.equal(hj.status, "ok");

  const home = await worker.fetch(new Request("https://aaclient.cc.cd/"), env, mockCtx);
  assert.equal(home.status, 200);
  assert.match(await home.text(), /andclient/);

  const mp = await worker.fetch(new Request("https://aaclient.cc.cd/marketplace"), env, mockCtx);
  assert.equal(mp.status, 200);

  const crashes = await worker.fetch(new Request("https://aaclient.cc.cd/crashes"), env, mockCtx);
  assert.equal(crashes.status, 200);
});

test("admin crash endpoint rejects anonymous access", async () => {
  const env = makeMockEnv();
  const res = await worker.fetch(new Request("https://aaclient.cc.cd/api/v1/crashes"), env, mockCtx);
  assert.equal(res.status, 401);

  const summary = await worker.fetch(new Request("https://aaclient.cc.cd/api/v1/crashes/summary"), env, mockCtx);
  assert.equal(summary.status, 200);
});

test("publish endpoint rejects unauthorized callers and accepts CI token", async () => {
  const env = makeMockEnv();
  const unauth = await worker.fetch(
    new Request("https://aaclient.cc.cd/api/v1/marketplace/publish", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id: "driver-test", kind: "driver", name: "Test", description: "Test", version: "0.1.0" }),
    }),
    env,
    mockCtx,
  );
  assert.equal(unauth.status, 401);

  const auth = await worker.fetch(
    new Request("https://aaclient.cc.cd/api/v1/marketplace/publish", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer test-publish-token",
      },
      body: JSON.stringify({
        id: "driver-test",
        kind: "driver",
        name: "Test Driver",
        description: "Test description",
        version: "0.1.0",
        repo_url: "https://github.com/andclient/driver-test",
      }),
    }),
    env,
    mockCtx,
  );
  assert.equal(auth.status, 201);
});

test("crash intake stores report without leaking client IP", async () => {
  const env = makeMockEnv();
  const res = await worker.fetch(
    new Request("https://aaclient.cc.cd/api/v1/crashes", {
      method: "POST",
      headers: { "Content-Type": "application/json", "cf-connecting-ip": "203.0.113.7" },
      body: JSON.stringify({
        app_version: "0.1.0",
        os: "macos",
        arch: "aarch64",
        summary: "Test panic in grid selection",
        stacktrace: "0: ac_grid::select\n1: ac_app::main",
      }),
    }),
    env,
    mockCtx,
  );
  assert.equal(res.status, 201);
  const body = await res.json();
  assert.ok(body.id.startsWith("cr_"));
  assert.equal(body.client_ip, undefined);
  assert.ok(!JSON.stringify(body).includes("203.0.113.7"));
});
