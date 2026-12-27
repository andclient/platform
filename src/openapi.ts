export function buildOpenApiSpec(origin: string) {
  return {
    openapi: "3.1.0",
    info: {
      title: "andclient Platform API",
      version: "1.0.0",
      description:
        "Marketplace, release feed, crash reporting, telemetry, artifact storage, and admin API for andclient.",
    },
    servers: [{ url: origin }],
    components: {
      securitySchemes: {
        bearerAuth: { type: "http", scheme: "bearer" },
        sessionCookie: { type: "apiKey", in: "cookie", name: "ac_session" },
      },
    },
    paths: {
      "/api/v1/health": { get: { summary: "Service health status" } },
      "/api/v1/stats": { get: { summary: "Public aggregate platform statistics" } },
      "/api/v1/marketplace": { get: { summary: "Search and filter marketplace packages" } },
      "/api/v1/marketplace/registry.json": { get: { summary: "Full machine-readable registry index" } },
      "/api/v1/marketplace/publish": {
        post: {
          summary: "Publish or update a package manifest and release",
          security: [{ bearerAuth: [] }, { sessionCookie: [] }],
        },
      },
      "/api/v1/marketplace/{id}": { get: { summary: "Get package details and release history" } },
      "/api/v1/marketplace/{id}/download": { post: { summary: "Record a package download event" } },
      "/api/v1/releases": { get: { summary: "List desktop app releases" } },
      "/api/v1/releases/latest": { get: { summary: "Get latest release for a channel" } },
      "/api/v1/releases/publish": {
        post: {
          summary: "Publish a desktop app release",
          security: [{ bearerAuth: [] }, { sessionCookie: [] }],
        },
      },
      "/api/v1/crashes": {
        post: { summary: "Submit an opt-in crash diagnostic report" },
        get: {
          summary: "List full crash reports including IP and host metadata (admin only)",
          security: [{ sessionCookie: [] }, { bearerAuth: [] }],
        },
      },
      "/api/v1/crashes/summary": { get: { summary: "Public redacted crash summary groups" } },
      "/api/v1/crashes/{id}": {
        get: { summary: "Get full crash report details (admin only)" },
        patch: { summary: "Update crash report triage status (admin only)" },
      },
      "/api/v1/crashes/{id}/github-issue": {
        post: { summary: "Publish crash report to GitHub Issues (admin only)" },
      },
      "/api/v1/telemetry": {
        post: { summary: "Submit an opt-in telemetry event" },
        get: { summary: "List raw telemetry events (admin only)" },
      },
      "/api/v1/telemetry/summary": { get: { summary: "Public aggregated telemetry summary" } },
      "/api/v1/auth/login": { post: { summary: "Authenticate admin session" } },
      "/api/v1/auth/logout": { post: { summary: "Invalidate current admin session" } },
      "/api/v1/auth/me": { get: { summary: "Inspect current authentication state" } },
      "/api/v1/admin/tokens": {
        get: { summary: "List scoped API tokens (admin only)" },
        post: { summary: "Create a scoped API token (admin only)" },
      },
      "/api/v1/admin/tokens/{id}": { delete: { summary: "Revoke a scoped API token (admin only)" } },
      "/api/v1/admin/packages/{id}/verify": {
        post: { summary: "Toggle verified badge on a marketplace package (admin only)" },
      },
      "/api/v1/admin/packages/{id}": {
        delete: { summary: "Remove a marketplace package (admin only)" },
      },
      "/api/v1/admin/audit": { get: { summary: "List admin audit logs (admin only)" } },
      "/api/v1/artifacts/{key}": {
        put: { summary: "Upload artifact to object storage (authenticated)" },
        get: { summary: "Download artifact from object storage" },
      },
    },
  };
}
