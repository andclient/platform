import {
  clearSessionCookie,
  createSession,
  getClientIp,
  hasScope,
  logAudit,
  resolveAuth,
  verifyAdminCredentials,
} from "./auth.ts";
import { STATIC_ASSETS } from "./assets.ts";
import { crashFingerprint, idWithPrefix, randomToken, sha256Hex } from "./crypto.ts";
import { buildOpenApiSpec } from "./openapi.ts";
import type { AuthContext, Env } from "./types.ts";

const MAX_JSON_BODY_BYTES = 512 * 1024; // 512 KB cap for JSON API bodies
const MAX_ARTIFACT_BYTES = 100 * 1024 * 1024; // 100 MB stream cap for R2 artifacts
const ALLOWED_KINDS = new Set(["driver", "extension", "theme", "keymap", "language", "mcp-pack"]);
const ALLOWED_CRASH_STATUSES = new Set(["open", "triaged", "resolved", "ignored"]);
const ALLOWED_CHANNELS = new Set(["stable", "dev"]);

const PAGE_ROUTES: Record<string, string> = {
  "/": "/index.html",
  "/marketplace": "/marketplace.html",
  "/downloads": "/downloads.html",
  "/docs": "/docs.html",
  "/crashes": "/crashes.html",
  "/admin": "/admin.html",
};

function securityHeaders(extra: Record<string, string> = {}): Record<string, string> {
  return {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "X-Frame-Options": "DENY",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    ...extra,
  };
}

function corsHeaders(request: Request, siteOrigin: string): Record<string, string> {
  const origin = request.headers.get("origin");
  if (!origin) return {};
  const allowed =
    origin === siteOrigin ||
    origin === "https://api.aaclient.cc.cd" ||
    origin.startsWith("http://localhost:") ||
    origin.startsWith("http://127.0.0.1:");
  if (!allowed) return {};
  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Allow-Credentials": "true",
    Vary: "Origin",
  };
}

function json(
  data: unknown,
  status = 200,
  request?: Request,
  siteOrigin = "https://aaclient.cc.cd",
  extraHeaders: Record<string, string> = {},
): Response {
  const headers: Record<string, string> = {
    "Content-Type": "application/json; charset=utf-8",
    ...securityHeaders(),
    ...(request ? corsHeaders(request, siteOrigin) : {}),
    ...extraHeaders,
  };
  return new Response(JSON.stringify(data), { status, headers });
}

function err(
  message: string,
  status = 400,
  request?: Request,
  siteOrigin = "https://aaclient.cc.cd",
): Response {
  return json({ error: message }, status, request, siteOrigin);
}

async function readJsonLimited<T>(request: Request, maxBytes = MAX_JSON_BODY_BYTES): Promise<T> {
  const contentLength = request.headers.get("content-length");
  if (contentLength && Number(contentLength) > maxBytes) {
    throw new HttpError("Payload too large", 413);
  }
  const text = await request.text();
  if (text.length > maxBytes) {
    throw new HttpError("Payload too large", 413);
  }
  if (!text.trim()) {
    throw new HttpError("Empty request body", 400);
  }
  try {
    return JSON.parse(text) as T;
  } catch {
    throw new HttpError("Invalid JSON body", 400);
  }
}

class HttpError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

function safeJsonParse<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function cleanStr(value: unknown, maxLen: number): string {
  if (typeof value !== "string") return "";
  return value.trim().slice(0, maxLen);
}

function sanitizePackageRow(row: Record<string, unknown>, manifestRaw?: string | null) {
  const manifest = safeJsonParse<Record<string, unknown>>(manifestRaw, {});
  return {
    id: row.id,
    kind: row.kind,
    name: row.name,
    description: row.description,
    author: row.author,
    repo_url: row.repo_url,
    homepage: row.homepage,
    license: row.license,
    latest_version: row.latest_version,
    categories: safeJsonParse<string[]>(row.categories_json as string, []),
    capabilities: safeJsonParse<string[]>(row.capabilities_json as string, []),
    icon_svg: row.icon_svg,
    requires_extension: typeof manifest.requires_extension === "string" ? manifest.requires_extension : null,
    provides_driver_slot: typeof manifest.provides_driver_slot === "string" ? manifest.provides_driver_slot : null,
    installed_by_default: Boolean(manifest.installed_by_default),
    icon: typeof manifest.icon === "string" ? manifest.icon : "",
    manifest: Object.keys(manifest).length ? manifest : null,
    downloads: Number(row.downloads || 0),
    verified: Boolean(row.verified),
    featured: Boolean(row.featured),
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

async function syncFromGithub(env: Env): Promise<{ releases_synced: number; packages_synced: number; errors: string[] }> {
  const org = env.GITHUB_ORG || "andclient";
  const headers = {
    Accept: "application/vnd.github+json",
    "User-Agent": "andclient-platform-sync/0.2.0",
  };
  const errors: string[] = [];
  let releasesSynced = 0;
  let packagesSynced = 0;
  const now = new Date().toISOString();

  // 1. Sync GitHub Releases for the desktop app
  try {
    const relRes = await fetch(`https://api.github.com/repos/${org}/andclient/releases?per_page=10`, { headers });
    if (relRes.ok) {
      const releases = (await relRes.json()) as Array<{
        tag_name: string;
        prerelease: boolean;
        draft: boolean;
        body?: string;
        published_at?: string;
        target_commitish?: string;
        assets: Array<{ name: string; browser_download_url: string; digest?: string }>;
      }>;
      for (const rel of releases) {
        if (rel.draft) continue;
        const version = rel.tag_name.replace(/^v/, "");
        const channel = rel.prerelease ? "dev" : "stable";
        const assets: Record<string, string> = {};
        const checksums: Record<string, string> = {};
        for (const a of rel.assets || []) {
          const shortKey = a.name
            .replace(`andclient-${version}-`, "")
            .replace(`andclient-cli-${version}-`, "cli-");
          assets[shortKey] = a.browser_download_url;
          if (a.digest && a.digest.startsWith("sha256:") && !a.name.endsWith("SHA256SUMS.txt")) {
            checksums[a.name] = a.digest.replace(/^sha256:/, "");
          }
        }
        await env.DB.prepare(
          `INSERT INTO app_releases (id, channel, version, notes, assets_json, checksums_json, commit_sha, published_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(channel, version) DO UPDATE SET
             notes = excluded.notes,
             assets_json = excluded.assets_json,
             checksums_json = excluded.checksums_json,
             published_at = excluded.published_at`,
        )
          .bind(
            idWithPrefix("rel"),
            channel,
            version,
            cleanStr(rel.body || `Release ${rel.tag_name}`, 8000),
            JSON.stringify(assets),
            JSON.stringify(checksums),
            cleanStr(rel.target_commitish || "", 64) || null,
            rel.published_at || now,
          )
          .run();
        releasesSynced++;
      }
    } else {
      errors.push(`GitHub releases HTTP ${relRes.status}`);
    }
  } catch (e) {
    errors.push(`releases sync failed: ${e instanceof Error ? e.message : String(e)}`);
  }

  // 2. Sync v2 manifests from marketplace repository
  try {
    const treeRes = await fetch(`https://api.github.com/repos/${org}/marketplace/git/trees/main?recursive=1`, { headers });
    if (treeRes.ok) {
      const treeData = (await treeRes.json()) as { tree?: Array<{ path: string; type: string }> };
      const manifestPaths = (treeData.tree || [])
        .filter((item) => item.type === "blob" && /^registry\/.+\/manifest\.json$/.test(item.path))
        .map((item) => item.path)
        .slice(0, 120);
      for (const mp of manifestPaths) {
        const rawRes = await fetch(`https://raw.githubusercontent.com/${org}/marketplace/main/${mp}`, {
          headers: { "User-Agent": "andclient-platform-sync/0.2.0" },
        });
        if (!rawRes.ok) {
          errors.push(`${mp}: HTTP ${rawRes.status}`);
          continue;
        }
        const m = (await rawRes.json()) as Record<string, unknown>;
        const id = cleanStr(m.id, 96).toLowerCase();
        const kind = cleanStr(m.kind, 32) || "extension";
        const name = cleanStr(m.name, 120);
        const description = cleanStr(m.description, 600);
        const version = cleanStr(m.version, 48) || "0.2.0";
        if (!id || !name || !ALLOWED_KINDS.has(kind)) continue;
        const repoUrl = cleanStr(m.repo_url, 300);
        const verified = repoUrl.startsWith(`https://github.com/${org}/`) ? 1 : 0;
        const featured = m.installed_by_default === true ? 1 : 0;
        await env.DB.prepare(
          `INSERT INTO packages (
            id, kind, name, description, author, repo_url, homepage, license, latest_version,
            categories_json, capabilities_json, icon_svg, verified, featured, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(id) DO UPDATE SET
            kind = excluded.kind,
            name = excluded.name,
            description = excluded.description,
            author = excluded.author,
            repo_url = excluded.repo_url,
            homepage = excluded.homepage,
            license = excluded.license,
            latest_version = excluded.latest_version,
            categories_json = excluded.categories_json,
            capabilities_json = excluded.capabilities_json,
            verified = MAX(packages.verified, excluded.verified),
            featured = excluded.featured,
            updated_at = excluded.updated_at`,
        )
          .bind(
            id,
            kind,
            name,
            description,
            cleanStr(m.author, 120) || "Unstring",
            repoUrl,
            cleanStr(m.homepage, 300) || repoUrl,
            cleanStr(m.license, 64) || "MIT OR Apache-2.0",
            version,
            JSON.stringify(Array.isArray(m.categories) ? m.categories : []),
            JSON.stringify(Array.isArray(m.capabilities) ? m.capabilities : []),
            "",
            verified,
            featured,
            now,
            now,
          )
          .run();
        await env.DB.prepare(
          `INSERT INTO package_releases (
            id, package_id, version, min_app_version, changelog, assets_json, checksums_json,
            manifest_json, pr_number, commit_sha, published_by, published_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, 'github-sync', ?)
          ON CONFLICT(package_id, version) DO UPDATE SET
            manifest_json = excluded.manifest_json,
            published_at = excluded.published_at`,
        )
          .bind(
            idWithPrefix("prel"),
            id,
            version,
            cleanStr(m.min_app_version, 48) || "0.2.0",
            "",
            "{}",
            "{}",
            JSON.stringify(m),
            now,
          )
          .run();
        packagesSynced++;
      }
    } else {
      errors.push(`Marketplace tree HTTP ${treeRes.status}`);
    }
  } catch (e) {
    errors.push(`marketplace sync failed: ${e instanceof Error ? e.message : String(e)}`);
  }

  return { releases_synced: releasesSynced, packages_synced: packagesSynced, errors };
}

function sanitizeReleaseRow(row: Record<string, unknown>) {
  return {
    id: row.id,
    package_id: row.package_id,
    version: row.version,
    min_app_version: row.min_app_version,
    changelog: row.changelog,
    assets: safeJsonParse<Record<string, string>>(row.assets_json as string, {}),
    checksums: safeJsonParse<Record<string, string>>(row.checksums_json as string, {}),
    manifest: safeJsonParse<Record<string, unknown>>(row.manifest_json as string, {}),
    pr_number: row.pr_number,
    commit_sha: row.commit_sha,
    published_by: row.published_by,
    published_at: row.published_at,
  };
}

async function createGithubIssueForCrash(
  env: Env,
  crash: {
    id: string;
    fingerprint: string;
    app_version: string;
    os: string;
    os_version: string;
    arch: string;
    kind: string;
    summary: string;
    stacktrace: string;
    active_extensions: string[];
  },
): Promise<{ url: string; number: number } | { error: string }> {
  const token = env.GITHUB_ISSUE_TOKEN?.trim();
  if (!token) {
    return {
      error:
        "GITHUB_ISSUE_TOKEN secret is not configured on this Worker. Set it to enable automatic GitHub issue creation.",
    };
  }
  const repo = env.GITHUB_CRASH_REPO || "andclient/andclient";
  // Notice: intentionally excludes IP address and PII from public GitHub issues.
  const body = [
    `### Automated Crash Group Report`,
    ``,
    `- **Report ID:** \`${crash.id}\``,
    `- **Fingerprint:** \`${crash.fingerprint}\``,
    `- **Kind:** \`${crash.kind}\``,
    `- **App Version:** \`${crash.app_version}\``,
    `- **Platform:** \`${crash.os} ${crash.os_version} (${crash.arch})\``,
    `- **Active Extensions:** ${crash.active_extensions.length ? crash.active_extensions.map((e) => `\`${e}\``).join(", ") : "none"}`,
    ``,
    `#### Summary`,
    ``,
    "```text",
    crash.summary.slice(0, 1200),
    "```",
    ``,
    `#### Stacktrace (redacted, no IP or user paths)`,
    ``,
    "```text",
    (crash.stacktrace || "(no stacktrace provided)").slice(0, 6000),
    "```",
    ``,
    `_View full private diagnostics in the admin console at ${env.SITE_ORIGIN || "https://aaclient.cc.cd"}/admin._`,
  ].join("\n");

  const res = await fetch(`https://api.github.com/repos/${repo}/issues`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: "application/vnd.github+json",
      "Content-Type": "application/json",
      "User-Agent": "andclient-platform",
    },
    body: JSON.stringify({
      title: `[crash] ${crash.summary.slice(0, 96)} (${crash.fingerprint})`,
      body,
      labels: ["crash", "bug"],
    }),
  });

  if (!res.ok) {
    const text = await res.text();
    return { error: `GitHub API returned ${res.status}: ${text.slice(0, 300)}` };
  }

  const issue = (await res.json()) as { html_url: string; number: number };
  await env.DB.prepare(
    `UPDATE crashes SET github_issue_url = ?, github_issue_number = ?, updated_at = ? WHERE id = ?`,
  )
    .bind(issue.html_url, issue.number, new Date().toISOString(), crash.id)
    .run();

  return { url: issue.html_url, number: issue.number };
}

function serveStatic(pathname: string, request: Request): Response | null {
  const mapped = PAGE_ROUTES[pathname] || pathname;
  const asset = STATIC_ASSETS[mapped];
  if (!asset) return null;

  if (request.headers.get("if-none-match") === asset.etag) {
    return new Response(null, {
      status: 304,
      headers: securityHeaders({
        ETag: asset.etag,
        "Cache-Control": asset.cacheControl,
      }),
    });
  }

  const body =
    asset.encoding === "base64"
      ? Uint8Array.from(atob(asset.body), (c) => c.charCodeAt(0))
      : asset.body;

  return new Response(body, {
    status: 200,
    headers: securityHeaders({
      "Content-Type": asset.contentType,
      ETag: asset.etag,
      "Cache-Control": asset.cacheControl,
    }),
  });
}

async function handleApi(
  request: Request,
  url: URL,
  env: Env,
  ctx: ExecutionContext,
): Promise<Response> {
  const siteOrigin = env.SITE_ORIGIN || "https://aaclient.cc.cd";
  const path = url.pathname;
  const method = request.method.toUpperCase();
  const clientIp = getClientIp(request);

  if (method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: {
        ...securityHeaders(),
        ...corsHeaders(request, siteOrigin),
      },
    });
  }

  if (path === "/api/v1/health" && method === "GET") {
    return json({ status: "ok", service: "andclient-platform", time: new Date().toISOString() }, 200, request, siteOrigin);
  }

  if ((path === "/release-manifest.json" || path === "/api/v1/release-manifest.json") && method === "GET") {
    const row = await env.DB.prepare(
      `SELECT * FROM app_releases WHERE channel = 'stable' ORDER BY published_at DESC LIMIT 1`,
    ).first<Record<string, unknown>>();
    if (!row) {
      return json({ version: "0.0.0", tag_name: "v0.0.0", assets: {}, checksums: {} }, 200, request, siteOrigin);
    }
    return json(
      {
        version: row.version,
        tag_name: `v${row.version}`,
        notes: row.notes,
        published_at: row.published_at,
        assets: safeJsonParse(row.assets_json as string, {}),
        checksums: safeJsonParse(row.checksums_json as string, {}),
      },
      200,
      request,
      siteOrigin,
      { "Cache-Control": "public, max-age=120" },
    );
  }

  if (path === "/api/v1/openapi.json" && method === "GET") {
    return json(buildOpenApiSpec(url.origin), 200, request, siteOrigin);
  }

  if (path === "/api/v1/stats" && method === "GET") {
    const [pkgCounts, dlSum, relCount, crashGroups, telCount] = await Promise.all([
      env.DB.prepare(`SELECT kind, COUNT(*) AS count FROM packages GROUP BY kind`).all(),
      env.DB.prepare(`SELECT COALESCE(SUM(downloads), 0) AS total FROM packages`).first<{ total: number }>(),
      env.DB.prepare(`SELECT COUNT(*) AS count FROM app_releases`).first<{ count: number }>(),
      env.DB.prepare(`SELECT COUNT(DISTINCT fingerprint) AS count FROM crashes WHERE status != 'resolved'`).first<{ count: number }>(),
      env.DB.prepare(`SELECT COUNT(*) AS count FROM telemetry_events`).first<{ count: number }>(),
    ]);
    const byKind: Record<string, number> = {};
    let totalPackages = 0;
    for (const row of (pkgCounts.results || []) as Array<{ kind: string; count: number }>) {
      byKind[row.kind] = Number(row.count);
      totalPackages += Number(row.count);
    }
    return json(
      {
        packages_total: totalPackages,
        packages_by_kind: byKind,
        downloads_total: Number(dlSum?.total || 0),
        app_releases_total: Number(relCount?.count || 0),
        open_crash_groups: Number(crashGroups?.count || 0),
        telemetry_events_total: Number(telCount?.count || 0),
      },
      200,
      request,
      siteOrigin,
    );
  }

  // ---- Auth ----
  if (path === "/api/v1/auth/login" && method === "POST") {
    const body = await readJsonLimited<{ email?: string; password?: string }>(request, 16 * 1024);
    const email = cleanStr(body.email, 254);
    const password = typeof body.password === "string" ? body.password : "";
    if (!email || !password) {
      return err("Email and password are required", 400, request, siteOrigin);
    }
    const valid = await verifyAdminCredentials(env, email, password);
    if (!valid) {
      console.log(JSON.stringify({ event: "auth_login_failed", email, ip: clientIp }));
      return err("Invalid credentials", 401, request, siteOrigin);
    }
    const session = await createSession(env, env.ADMIN_EMAIL, clientIp);
    const authCtx: AuthContext = {
      authenticated: true,
      actor: env.ADMIN_EMAIL,
      role: "admin",
      scopes: ["*"],
    };
    ctx.waitUntil(logAudit(env, authCtx, "auth.login", "session", env.ADMIN_EMAIL, clientIp));
    return json(
      {
        authenticated: true,
        email: env.ADMIN_EMAIL,
        role: "admin",
        token: session.token,
        expires_at: session.expiresAt,
      },
      200,
      request,
      siteOrigin,
      { "Set-Cookie": session.cookie },
    );
  }

  if (path === "/api/v1/auth/logout" && method === "POST") {
    const auth = await resolveAuth(request, env);
    if (auth.sessionId) {
      await env.DB.prepare(`DELETE FROM sessions WHERE id = ?`).bind(auth.sessionId).run();
    }
    return json({ ok: true }, 200, request, siteOrigin, { "Set-Cookie": clearSessionCookie() });
  }

  if (path === "/api/v1/auth/me" && method === "GET") {
    const auth = await resolveAuth(request, env);
    return json(
      {
        authenticated: auth.authenticated,
        actor: auth.actor,
        role: auth.role,
        scopes: auth.scopes,
      },
      200,
      request,
      siteOrigin,
    );
  }

  // ---- Marketplace ----
  if (path === "/api/v1/marketplace/registry.json" && method === "GET") {
    const pkgs = await env.DB.prepare(
      `SELECT * FROM packages ORDER BY featured DESC, downloads DESC, name ASC`,
    ).all();
    const rels = await env.DB.prepare(
      `SELECT * FROM package_releases ORDER BY published_at DESC`,
    ).all();
    const relMap = new Map<string, ReturnType<typeof sanitizeReleaseRow>[]>();
    for (const raw of (rels.results || []) as Record<string, unknown>[]) {
      const clean = sanitizeReleaseRow(raw);
      const list = relMap.get(String(clean.package_id)) || [];
      list.push(clean);
      relMap.set(String(clean.package_id), list);
    }
    return json(
      {
        schema_version: 1,
        generated_at: new Date().toISOString(),
        origin: siteOrigin,
        packages: ((pkgs.results || []) as Record<string, unknown>[]).map((row) => ({
          ...sanitizePackageRow(row),
          releases: relMap.get(String(row.id)) || [],
        })),
      },
      200,
      request,
      siteOrigin,
      { "Cache-Control": "public, max-age=60" },
    );
  }

  if (path === "/api/v1/marketplace" && method === "GET") {
    const kind = cleanStr(url.searchParams.get("kind"), 32);
    const q = cleanStr(url.searchParams.get("q"), 128).toLowerCase();
    const sort = cleanStr(url.searchParams.get("sort"), 32) || "popular";
    const limit = Math.min(Math.max(Number(url.searchParams.get("limit") || "60"), 1), 200);
    const offset = Math.max(Number(url.searchParams.get("offset") || "0"), 0);

    const clauses: string[] = [];
    const params: unknown[] = [];
    if (kind && kind !== "all" && ALLOWED_KINDS.has(kind)) {
      clauses.push("kind = ?");
      params.push(kind);
    }
    if (q) {
      clauses.push("(LOWER(id) LIKE ? OR LOWER(name) LIKE ? OR LOWER(description) LIKE ? OR LOWER(categories_json) LIKE ?)");
      const like = `%${q}%`;
      params.push(like, like, like, like);
    }
    const where = clauses.length ? `WHERE ${clauses.join(" AND ")}` : "";
    const orderBy =
      sort === "recent"
        ? "updated_at DESC"
        : sort === "name"
          ? "name ASC"
          : "featured DESC, downloads DESC, name ASC";

    const rows = await env.DB.prepare(
      `SELECT p.*, (
         SELECT pr.manifest_json FROM package_releases pr
         WHERE pr.package_id = p.id
         ORDER BY pr.published_at DESC LIMIT 1
       ) AS latest_manifest_json
       FROM packages p ${where} ORDER BY ${orderBy} LIMIT ? OFFSET ?`,
    )
      .bind(...params, limit, offset)
      .all();

    return json(
      {
        items: ((rows.results || []) as Record<string, unknown>[]).map((row) =>
          sanitizePackageRow(row, row.latest_manifest_json as string | null),
        ),
        limit,
        offset,
      },
      200,
      request,
      siteOrigin,
    );
  }

  if (path === "/api/v1/marketplace/publish" && method === "POST") {
    const auth = await resolveAuth(request, env);
    if (!hasScope(auth, "marketplace:publish")) {
      return err("Unauthorized: marketplace:publish scope required", 401, request, siteOrigin);
    }
    const body = await readJsonLimited<Record<string, unknown>>(request);
    const id = cleanStr(body.id, 96).toLowerCase();
    const kind = cleanStr(body.kind, 32) || "extension";
    const name = cleanStr(body.name, 120);
    const description = cleanStr(body.description, 600);
    const author = cleanStr(body.author, 120) || "Unstring";
    const repoUrl = cleanStr(body.repo_url || body.repository, 300);
    const homepage = cleanStr(body.homepage, 300) || repoUrl;
    const license = cleanStr(body.license, 64) || "MIT OR Apache-2.0";
    const version = cleanStr(body.version || body.latest_version, 48);
    const minAppVersion = cleanStr(body.min_app_version, 48) || "0.1.0";
    const changelog = cleanStr(body.changelog, 4000);
    const categories = Array.isArray(body.categories) ? body.categories.slice(0, 12).map(String) : [];
    const capabilities = Array.isArray(body.capabilities) ? body.capabilities.slice(0, 24).map(String) : [];
    const iconSvg = cleanStr(body.icon_svg, 8000);
    const assets = typeof body.assets === "object" && body.assets !== null ? body.assets : {};
    const checksums = typeof body.checksums === "object" && body.checksums !== null ? body.checksums : {};
    const prNumber = typeof body.pr_number === "number" ? body.pr_number : null;
    const commitSha = cleanStr(body.commit_sha, 64) || null;
    const verified = body.verified === true && auth.role === "admin" ? 1 : repoUrl.startsWith("https://github.com/andclient/") ? 1 : 0;
    const featured = body.featured === true && auth.role === "admin" ? 1 : 0;

    if (!/^[a-z0-9][a-z0-9._-]{1,95}$/.test(id)) {
      return err("Invalid package id (lowercase alphanumeric, dots, hyphens, underscores)", 400, request, siteOrigin);
    }
    if (!ALLOWED_KINDS.has(kind)) {
      return err("Invalid package kind", 400, request, siteOrigin);
    }
    if (!name || !description || !version) {
      return err("name, description, and version are required", 400, request, siteOrigin);
    }

    const now = new Date().toISOString();
    await env.DB.prepare(
      `INSERT INTO packages (
        id, kind, name, description, author, repo_url, homepage, license, latest_version,
        categories_json, capabilities_json, icon_svg, verified, featured, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        kind = excluded.kind,
        name = excluded.name,
        description = excluded.description,
        author = excluded.author,
        repo_url = excluded.repo_url,
        homepage = excluded.homepage,
        license = excluded.license,
        latest_version = excluded.latest_version,
        categories_json = excluded.categories_json,
        capabilities_json = excluded.capabilities_json,
        icon_svg = CASE WHEN excluded.icon_svg != '' THEN excluded.icon_svg ELSE packages.icon_svg END,
        verified = MAX(packages.verified, excluded.verified),
        featured = MAX(packages.featured, excluded.featured),
        updated_at = excluded.updated_at`,
    )
      .bind(
        id,
        kind,
        name,
        description,
        author,
        repoUrl,
        homepage,
        license,
        version,
        JSON.stringify(categories),
        JSON.stringify(capabilities),
        iconSvg,
        verified,
        featured,
        now,
        now,
      )
      .run();

    const relId = idWithPrefix("prel");
    await env.DB.prepare(
      `INSERT INTO package_releases (
        id, package_id, version, min_app_version, changelog, assets_json, checksums_json,
        manifest_json, pr_number, commit_sha, published_by, published_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(package_id, version) DO UPDATE SET
        min_app_version = excluded.min_app_version,
        changelog = excluded.changelog,
        assets_json = excluded.assets_json,
        checksums_json = excluded.checksums_json,
        manifest_json = excluded.manifest_json,
        pr_number = excluded.pr_number,
        commit_sha = excluded.commit_sha,
        published_by = excluded.published_by,
        published_at = excluded.published_at`,
    )
      .bind(
        relId,
        id,
        version,
        minAppVersion,
        changelog,
        JSON.stringify(assets),
        JSON.stringify(checksums),
        JSON.stringify(body),
        prNumber,
        commitSha,
        auth.actor,
        now,
      )
      .run();

    ctx.waitUntil(
      logAudit(env, auth, "marketplace.publish", "package", `${id}@${version}`, clientIp, {
        kind,
        pr_number: prNumber,
        commit_sha: commitSha,
      }),
    );

    return json({ ok: true, id, version, kind, published_at: now }, 201, request, siteOrigin);
  }

  const pkgDownloadMatch = /^\/api\/v1\/marketplace\/([a-z0-9._-]+)\/download$/.exec(path);
  if (pkgDownloadMatch && method === "POST") {
    const id = pkgDownloadMatch[1];
    await env.DB.prepare(`UPDATE packages SET downloads = downloads + 1 WHERE id = ?`).bind(id).run();
    const pkg = await env.DB.prepare(`SELECT id, downloads FROM packages WHERE id = ?`).bind(id).first();
    if (!pkg) return err("Package not found", 404, request, siteOrigin);
    return json(pkg, 200, request, siteOrigin);
  }

  const pkgDetailMatch = /^\/api\/v1\/marketplace\/([a-z0-9._-]+)$/.exec(path);
  if (pkgDetailMatch && method === "GET") {
    const id = pkgDetailMatch[1];
    const pkg = await env.DB.prepare(`SELECT * FROM packages WHERE id = ? LIMIT 1`).bind(id).first<Record<string, unknown>>();
    if (!pkg) return err("Package not found", 404, request, siteOrigin);
    const releases = await env.DB.prepare(
      `SELECT * FROM package_releases WHERE package_id = ? ORDER BY published_at DESC`,
    )
      .bind(id)
      .all();
    const releaseList = ((releases.results || []) as Record<string, unknown>[]).map(sanitizeReleaseRow);
    const latestManifestRaw = (releases.results?.[0] as Record<string, unknown> | undefined)?.manifest_json as string | null | undefined;
    return json(
      {
        ...sanitizePackageRow(pkg, latestManifestRaw),
        releases: releaseList,
      },
      200,
      request,
      siteOrigin,
    );
  }

  // ---- App Releases ----
  if (path === "/api/v1/releases" && method === "GET") {
    const channel = cleanStr(url.searchParams.get("channel"), 16);
    const rows = channel && ALLOWED_CHANNELS.has(channel)
      ? await env.DB.prepare(`SELECT * FROM app_releases WHERE channel = ? ORDER BY published_at DESC LIMIT 50`).bind(channel).all()
      : await env.DB.prepare(`SELECT * FROM app_releases ORDER BY published_at DESC LIMIT 50`).all();
    return json(
      {
        items: ((rows.results || []) as Record<string, unknown>[]).map((r) => ({
          id: r.id,
          channel: r.channel,
          version: r.version,
          notes: r.notes,
          assets: safeJsonParse(r.assets_json as string, {}),
          checksums: safeJsonParse(r.checksums_json as string, {}),
          commit_sha: r.commit_sha,
          published_at: r.published_at,
        })),
      },
      200,
      request,
      siteOrigin,
    );
  }

  if (path === "/api/v1/releases/latest" && method === "GET") {
    const channel = cleanStr(url.searchParams.get("channel"), 16) || "stable";
    const row = await env.DB.prepare(
      `SELECT * FROM app_releases WHERE channel = ? ORDER BY published_at DESC LIMIT 1`,
    )
      .bind(channel)
      .first<Record<string, unknown>>();
    if (!row) return json({ channel, release: null }, 200, request, siteOrigin);
    return json(
      {
        channel,
        release: {
          id: row.id,
          channel: row.channel,
          version: row.version,
          notes: row.notes,
          assets: safeJsonParse(row.assets_json as string, {}),
          checksums: safeJsonParse(row.checksums_json as string, {}),
          commit_sha: row.commit_sha,
          published_at: row.published_at,
        },
      },
      200,
      request,
      siteOrigin,
    );
  }

  if (path === "/api/v1/releases/publish" && method === "POST") {
    const auth = await resolveAuth(request, env);
    if (!hasScope(auth, "releases:publish")) {
      return err("Unauthorized: releases:publish scope required", 401, request, siteOrigin);
    }
    const body = await readJsonLimited<Record<string, unknown>>(request);
    const channel = cleanStr(body.channel, 16) || "stable";
    const version = cleanStr(body.version, 48);
    if (!ALLOWED_CHANNELS.has(channel) || !version) {
      return err("Valid channel (stable|dev) and version are required", 400, request, siteOrigin);
    }
    const now = new Date().toISOString();
    const id = idWithPrefix("rel");
    await env.DB.prepare(
      `INSERT INTO app_releases (id, channel, version, notes, assets_json, checksums_json, commit_sha, published_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(channel, version) DO UPDATE SET
         notes = excluded.notes,
         assets_json = excluded.assets_json,
         checksums_json = excluded.checksums_json,
         commit_sha = excluded.commit_sha,
         published_at = excluded.published_at`,
    )
      .bind(
        id,
        channel,
        version,
        cleanStr(body.notes, 8000),
        JSON.stringify(body.assets && typeof body.assets === "object" ? body.assets : {}),
        JSON.stringify(body.checksums && typeof body.checksums === "object" ? body.checksums : {}),
        cleanStr(body.commit_sha, 64) || null,
        now,
      )
      .run();
    ctx.waitUntil(logAudit(env, auth, "releases.publish", "app_release", `${channel}@${version}`, clientIp));
    return json({ ok: true, id, channel, version, published_at: now }, 201, request, siteOrigin);
  }

  // ---- Crash Reports ----
  if (path === "/api/v1/crashes" && method === "POST") {
    const body = await readJsonLimited<Record<string, unknown>>(request, 256 * 1024);
    const appVersion = cleanStr(body.app_version, 48) || "0.1.0";
    const os = cleanStr(body.os, 48) || "unknown";
    const osVersion = cleanStr(body.os_version, 80);
    const arch = cleanStr(body.arch, 32);
    const cpu = cleanStr(body.cpu, 160);
    const ramMb = Math.max(0, Math.round(Number(body.ram_mb || 0)));
    const processRssMb = Math.max(0, Number(body.process_rss_mb || 0));
    const kind = cleanStr(body.kind, 32) || "panic";
    const summary = cleanStr(body.summary, 600);
    const stacktrace = cleanStr(body.stacktrace, 32000);
    const breadcrumbs = Array.isArray(body.breadcrumbs) ? body.breadcrumbs.slice(-50) : [];
    const activeExtensions = Array.isArray(body.active_extensions)
      ? body.active_extensions.slice(0, 64).map(String)
      : [];
    if (!summary) {
      return err("summary is required", 400, request, siteOrigin);
    }
    const cfInfo = (request as Request & { cf?: Record<string, unknown> }).cf || {};
    const country = cleanStr(cfInfo.country, 12);
    const region = cleanStr(cfInfo.region, 80);
    const city = cleanStr(cfInfo.city, 80);
    const asn = cfInfo.asn ? String(cfInfo.asn) : "";
    const ua = cleanStr(request.headers.get("user-agent"), 300);
    const fingerprint = await crashFingerprint(summary, stacktrace, kind);
    const id = idWithPrefix("cr");
    const now = new Date().toISOString();

    await env.DB.prepare(
      `INSERT INTO crashes (
        id, fingerprint, app_version, os, os_version, arch, cpu, ram_mb, process_rss_mb,
        kind, summary, stacktrace, breadcrumbs_json, active_extensions_json,
        client_ip, user_agent, country, region, city, asn, status, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?)`,
    )
      .bind(
        id,
        fingerprint,
        appVersion,
        os,
        osVersion,
        arch,
        cpu,
        ramMb,
        processRssMb,
        kind,
        summary,
        stacktrace,
        JSON.stringify(breadcrumbs),
        JSON.stringify(activeExtensions),
        clientIp,
        ua,
        country,
        region,
        city,
        asn,
        now,
        now,
      )
      .run();

    if (env.AUTO_CREATE_CRASH_ISSUES === "true" && env.GITHUB_ISSUE_TOKEN) {
      ctx.waitUntil(
        createGithubIssueForCrash(env, {
          id,
          fingerprint,
          app_version: appVersion,
          os,
          os_version: osVersion,
          arch,
          kind,
          summary,
          stacktrace,
          active_extensions: activeExtensions,
        }),
      );
    }

    // Never echo back IP/geo to anonymous callers.
    return json({ ok: true, id, fingerprint, status: "open", created_at: now }, 201, request, siteOrigin);
  }

  if (path === "/api/v1/crashes/summary" && method === "GET") {
    // Public redacted summary: NO IP, NO user-agent, NO stacktrace, NO breadcrumbs.
    const groups = await env.DB.prepare(
      `SELECT
        fingerprint,
        MAX(summary) AS summary,
        MAX(kind) AS kind,
        MAX(status) AS status,
        COUNT(*) AS occurrences,
        MAX(app_version) AS latest_version,
        GROUP_CONCAT(DISTINCT os) AS platforms,
        MIN(created_at) AS first_seen,
        MAX(created_at) AS last_seen,
        MAX(github_issue_url) AS github_issue_url
      FROM crashes
      GROUP BY fingerprint
      ORDER BY last_seen DESC
      LIMIT 100`,
    ).all();
    const osBreakdown = await env.DB.prepare(
      `SELECT os, COUNT(*) AS count FROM crashes GROUP BY os ORDER BY count DESC`,
    ).all();
    const totals = await env.DB.prepare(
      `SELECT COUNT(*) AS reports, COUNT(DISTINCT fingerprint) AS groups FROM crashes`,
    ).first<{ reports: number; groups: number }>();

    return json(
      {
        totals: {
          reports: Number(totals?.reports || 0),
          groups: Number(totals?.groups || 0),
        },
        by_os: osBreakdown.results || [],
        groups: ((groups.results || []) as Record<string, unknown>[]).map((g) => ({
          fingerprint: g.fingerprint,
          summary: String(g.summary || "").slice(0, 180),
          kind: g.kind,
          status: g.status,
          occurrences: Number(g.occurrences || 0),
          latest_version: g.latest_version,
          platforms: String(g.platforms || "")
            .split(",")
            .filter(Boolean),
          first_seen: g.first_seen,
          last_seen: g.last_seen,
          github_issue_url: g.github_issue_url || null,
        })),
      },
      200,
      request,
      siteOrigin,
    );
  }

  if (path === "/api/v1/crashes" && method === "GET") {
    const auth = await resolveAuth(request, env);
    if (!hasScope(auth, "crashes:read")) {
      return err("Admin authentication required for full crash details", 401, request, siteOrigin);
    }
    const status = cleanStr(url.searchParams.get("status"), 24);
    const limit = Math.min(Math.max(Number(url.searchParams.get("limit") || "100"), 1), 500);
    const rows = status && ALLOWED_CRASH_STATUSES.has(status)
      ? await env.DB.prepare(`SELECT * FROM crashes WHERE status = ? ORDER BY created_at DESC LIMIT ?`).bind(status, limit).all()
      : await env.DB.prepare(`SELECT * FROM crashes ORDER BY created_at DESC LIMIT ?`).bind(limit).all();

    return json(
      {
        items: ((rows.results || []) as Record<string, unknown>[]).map((r) => ({
          ...r,
          breadcrumbs: safeJsonParse(r.breadcrumbs_json as string, []),
          active_extensions: safeJsonParse(r.active_extensions_json as string, []),
        })),
      },
      200,
      request,
      siteOrigin,
    );
  }

  const crashIssueMatch = /^\/api\/v1\/crashes\/(cr_[a-z0-9]+)\/github-issue$/.exec(path);
  if (crashIssueMatch && method === "POST") {
    const auth = await resolveAuth(request, env);
    if (auth.role !== "admin") {
      return err("Admin authentication required", 401, request, siteOrigin);
    }
    const id = crashIssueMatch[1];
    const row = await env.DB.prepare(`SELECT * FROM crashes WHERE id = ? LIMIT 1`).bind(id).first<Record<string, unknown>>();
    if (!row) return err("Crash report not found", 404, request, siteOrigin);
    const result = await createGithubIssueForCrash(env, {
      id: String(row.id),
      fingerprint: String(row.fingerprint),
      app_version: String(row.app_version),
      os: String(row.os),
      os_version: String(row.os_version),
      arch: String(row.arch),
      kind: String(row.kind),
      summary: String(row.summary),
      stacktrace: String(row.stacktrace),
      active_extensions: safeJsonParse<string[]>(row.active_extensions_json as string, []),
    });
    if ("error" in result) {
      return json({ ok: false, error: result.error }, 409, request, siteOrigin);
    }
    ctx.waitUntil(logAudit(env, auth, "crash.github_issue", "crash", id, clientIp, result));
    return json({ ok: true, ...result }, 200, request, siteOrigin);
  }

  const crashDetailMatch = /^\/api\/v1\/crashes\/(cr_[a-z0-9]+)$/.exec(path);
  if (crashDetailMatch && method === "GET") {
    const auth = await resolveAuth(request, env);
    if (auth.role !== "admin") return err("Admin authentication required", 401, request, siteOrigin);
    const row = await env.DB.prepare(`SELECT * FROM crashes WHERE id = ? LIMIT 1`).bind(crashDetailMatch[1]).first<Record<string, unknown>>();
    if (!row) return err("Crash report not found", 404, request, siteOrigin);
    return json(
      {
        ...row,
        breadcrumbs: safeJsonParse(row.breadcrumbs_json as string, []),
        active_extensions: safeJsonParse(row.active_extensions_json as string, []),
      },
      200,
      request,
      siteOrigin,
    );
  }

  if (crashDetailMatch && method === "PATCH") {
    const auth = await resolveAuth(request, env);
    if (auth.role !== "admin") return err("Admin authentication required", 401, request, siteOrigin);
    const body = await readJsonLimited<{ status?: string }>(request, 4096);
    const status = cleanStr(body.status, 24);
    if (!ALLOWED_CRASH_STATUSES.has(status)) {
      return err("Invalid crash status", 400, request, siteOrigin);
    }
    await env.DB.prepare(`UPDATE crashes SET status = ?, updated_at = ? WHERE id = ?`)
      .bind(status, new Date().toISOString(), crashDetailMatch[1])
      .run();
    ctx.waitUntil(logAudit(env, auth, "crash.status", "crash", crashDetailMatch[1], clientIp, { status }));
    return json({ ok: true, id: crashDetailMatch[1], status }, 200, request, siteOrigin);
  }

  // ---- Telemetry ----
  if (path === "/api/v1/telemetry" && method === "POST") {
    const body = await readJsonLimited<Record<string, unknown>>(request, 64 * 1024);
    const eventType = cleanStr(body.event_type, 80);
    if (!eventType) return err("event_type is required", 400, request, siteOrigin);
    const cfInfo = (request as Request & { cf?: Record<string, unknown> }).cf || {};
    const id = idWithPrefix("tel");
    const now = new Date().toISOString();
    await env.DB.prepare(
      `INSERT INTO telemetry_events (id, event_type, app_version, os, arch, install_id_hash, payload_json, client_ip, country, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind(
        id,
        eventType,
        cleanStr(body.app_version, 48) || "0.1.0",
        cleanStr(body.os, 48),
        cleanStr(body.arch, 32),
        cleanStr(body.install_id_hash, 128),
        JSON.stringify(body.payload && typeof body.payload === "object" ? body.payload : {}),
        clientIp,
        cleanStr(cfInfo.country, 12),
        now,
      )
      .run();
    return json({ ok: true, id }, 202, request, siteOrigin);
  }

  if (path === "/api/v1/telemetry/summary" && method === "GET") {
    const [byType, byOs, total] = await Promise.all([
      env.DB.prepare(`SELECT event_type, COUNT(*) AS count FROM telemetry_events GROUP BY event_type ORDER BY count DESC LIMIT 30`).all(),
      env.DB.prepare(`SELECT os, COUNT(*) AS count FROM telemetry_events WHERE os != '' GROUP BY os ORDER BY count DESC LIMIT 20`).all(),
      env.DB.prepare(`SELECT COUNT(*) AS count FROM telemetry_events`).first<{ count: number }>(),
    ]);
    return json(
      {
        total_events: Number(total?.count || 0),
        by_event_type: byType.results || [],
        by_os: byOs.results || [],
      },
      200,
      request,
      siteOrigin,
    );
  }

  if (path === "/api/v1/telemetry" && method === "GET") {
    const auth = await resolveAuth(request, env);
    if (auth.role !== "admin") return err("Admin authentication required", 401, request, siteOrigin);
    const limit = Math.min(Math.max(Number(url.searchParams.get("limit") || "100"), 1), 500);
    const rows = await env.DB.prepare(`SELECT * FROM telemetry_events ORDER BY created_at DESC LIMIT ?`).bind(limit).all();
    return json(
      {
        items: ((rows.results || []) as Record<string, unknown>[]).map((r) => ({
          ...r,
          payload: safeJsonParse(r.payload_json as string, {}),
        })),
      },
      200,
      request,
      siteOrigin,
    );
  }

  // ---- Admin management ----
  const verifyMatch = /^\/api\/v1\/admin\/packages\/([a-z0-9._-]+)\/verify$/.exec(path);
  if (verifyMatch && method === "POST") {
    const auth = await resolveAuth(request, env);
    if (auth.role !== "admin") return err("Admin authentication required", 401, request, siteOrigin);
    const body = await readJsonLimited<{ verified?: boolean }>(request, 4096);
    const verified = body.verified ? 1 : 0;
    await env.DB.prepare(`UPDATE packages SET verified = ?, updated_at = ? WHERE id = ?`)
      .bind(verified, new Date().toISOString(), verifyMatch[1])
      .run();
    ctx.waitUntil(logAudit(env, auth, "package.verify", "package", verifyMatch[1], clientIp, { verified: Boolean(verified) }));
    return json({ ok: true, id: verifyMatch[1], verified: Boolean(verified) }, 200, request, siteOrigin);
  }

  const delPkgMatch = /^\/api\/v1\/admin\/packages\/([a-z0-9._-]+)$/.exec(path);
  if (delPkgMatch && method === "DELETE") {
    const auth = await resolveAuth(request, env);
    if (auth.role !== "admin") return err("Admin authentication required", 401, request, siteOrigin);
    await env.DB.prepare(`DELETE FROM packages WHERE id = ?`).bind(delPkgMatch[1]).run();
    ctx.waitUntil(logAudit(env, auth, "package.delete", "package", delPkgMatch[1], clientIp));
    return json({ ok: true, id: delPkgMatch[1] }, 200, request, siteOrigin);
  }

  if (path === "/api/v1/admin/tokens" && method === "GET") {
    const auth = await resolveAuth(request, env);
    if (auth.role !== "admin") return err("Admin authentication required", 401, request, siteOrigin);
    const rows = await env.DB.prepare(
      `SELECT id, name, scope, token_prefix, created_by, created_at, last_used_at, revoked_at FROM api_tokens ORDER BY created_at DESC`,
    ).all();
    return json({ items: rows.results || [] }, 200, request, siteOrigin);
  }

  if (path === "/api/v1/admin/tokens" && method === "POST") {
    const auth = await resolveAuth(request, env);
    if (auth.role !== "admin") return err("Admin authentication required", 401, request, siteOrigin);
    const body = await readJsonLimited<{ name?: string; scope?: string }>(request, 4096);
    const name = cleanStr(body.name, 80);
    const scope = cleanStr(body.scope, 200) || "marketplace:publish";
    if (!name) return err("name is required", 400, request, siteOrigin);
    const raw = `ac_${randomToken(24)}`;
    const hash = await sha256Hex(raw);
    const id = idWithPrefix("tok");
    const now = new Date().toISOString();
    await env.DB.prepare(
      `INSERT INTO api_tokens (id, name, scope, token_prefix, token_hash, created_by, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind(id, name, scope, raw.slice(0, 10), hash, auth.actor, now)
      .run();
    ctx.waitUntil(logAudit(env, auth, "token.create", "api_token", id, clientIp, { name, scope }));
    return json({ ok: true, id, name, scope, token: raw, created_at: now }, 201, request, siteOrigin);
  }

  const revokeMatch = /^\/api\/v1\/admin\/tokens\/(tok_[a-z0-9]+)$/.exec(path);
  if (revokeMatch && method === "DELETE") {
    const auth = await resolveAuth(request, env);
    if (auth.role !== "admin") return err("Admin authentication required", 401, request, siteOrigin);
    await env.DB.prepare(`UPDATE api_tokens SET revoked_at = ? WHERE id = ?`)
      .bind(new Date().toISOString(), revokeMatch[1])
      .run();
    ctx.waitUntil(logAudit(env, auth, "token.revoke", "api_token", revokeMatch[1], clientIp));
    return json({ ok: true, id: revokeMatch[1] }, 200, request, siteOrigin);
  }

  if (path === "/api/v1/admin/sync-github" && method === "POST") {
    const auth = await resolveAuth(request, env);
    if (!hasScope(auth, "marketplace:publish") && !hasScope(auth, "releases:publish") && auth.role !== "admin") {
      return err("Unauthorized: admin or publish token required", 401, request, siteOrigin);
    }
    const result = await syncFromGithub(env);
    ctx.waitUntil(logAudit(env, auth, "github.sync", "platform", "all", clientIp, result));
    return json({ ok: true, ...result }, 200, request, siteOrigin);
  }

  if (path === "/api/v1/admin/audit" && method === "GET") {
    const auth = await resolveAuth(request, env);
    if (auth.role !== "admin") return err("Admin authentication required", 401, request, siteOrigin);
    const rows = await env.DB.prepare(`SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 200`).all();
    return json({ items: rows.results || [] }, 200, request, siteOrigin);
  }

  // ---- Artifacts (R2) ----
  const artifactMatch = /^\/api\/v1\/artifacts\/(.+)$/.exec(path);
  if (artifactMatch) {
    const key = decodeURIComponent(artifactMatch[1]).replace(/^\/+/, "");
    if (!key || key.includes("..") || key.length > 256) {
      return err("Invalid artifact key", 400, request, siteOrigin);
    }
    if (method === "PUT") {
      const auth = await resolveAuth(request, env);
      if (!hasScope(auth, "artifacts:write")) {
        return err("Unauthorized: artifacts:write scope required", 401, request, siteOrigin);
      }
      const cl = Number(request.headers.get("content-length") || "0");
      if (cl > MAX_ARTIFACT_BYTES) {
        return err("Artifact exceeds size limit", 413, request, siteOrigin);
      }
      if (!request.body) {
        return err("Missing artifact body", 400, request, siteOrigin);
      }
      await env.ARTIFACTS.put(key, request.body, {
        httpMetadata: {
          contentType: request.headers.get("content-type") || "application/octet-stream",
        },
      });
      ctx.waitUntil(logAudit(env, auth, "artifact.upload", "artifact", key, clientIp));
      return json({ ok: true, key, url: `${siteOrigin}/api/v1/artifacts/${encodeURIComponent(key)}` }, 201, request, siteOrigin);
    }
    if (method === "GET") {
      const obj = await env.ARTIFACTS.get(key);
      if (!obj) return err("Artifact not found", 404, request, siteOrigin);
      const headers = new Headers(securityHeaders());
      obj.writeHttpMetadata(headers);
      headers.set("etag", obj.httpEtag);
      headers.set("Cache-Control", "public, max-age=86400, immutable");
      return new Response(obj.body, { status: 200, headers });
    }
  }

  return err("Not found", 404, request, siteOrigin);
}

export default {
  async scheduled(_controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    ctx.waitUntil(
      syncFromGithub(env).then((res) => {
        console.log(JSON.stringify({ event: "scheduled_github_sync", ...res }));
      }),
    );
  },

  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);
    const siteOrigin = env.SITE_ORIGIN || "https://aaclient.cc.cd";
    try {
      if (url.pathname.startsWith("/api/") || url.pathname === "/release-manifest.json" || url.hostname === "api.aaclient.cc.cd") {
        return await handleApi(request, url, env, ctx);
      }
      const assetResponse = serveStatic(url.pathname, request);
      if (assetResponse) return assetResponse;
      if (url.pathname.endsWith("/")) {
        const trimmed = url.pathname.slice(0, -1) || "/";
        const fallback = serveStatic(trimmed, request);
        if (fallback) return fallback;
      }
      const notFound = serveStatic("/index.html", request);
      return new Response(notFound ? notFound.body : "Not found", {
        status: 404,
        headers: securityHeaders({ "Content-Type": "text/html; charset=utf-8" }),
      });
    } catch (error) {
      if (error instanceof HttpError) {
        return err(error.message, error.status, request, siteOrigin);
      }
      console.error(
        JSON.stringify({
          event: "unhandled_error",
          path: url.pathname,
          method: request.method,
          error: error instanceof Error ? error.message : String(error),
        }),
      );
      return err("Internal server error", 500, request, siteOrigin);
    }
  },
} satisfies ExportedHandler<Env>;
