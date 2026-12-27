import { idWithPrefix, pbkdf2Sha256Hex, randomToken, sha256Hex, timingSafeEqualString } from "./crypto.ts";
import type { AuthContext, Env } from "./types.ts";

export const SESSION_COOKIE_NAME = "ac_session";
const SESSION_TTL_MS = 1000 * 60 * 60 * 24 * 7; // 7 days

export function parseCookie(header: string | null, name: string): string | null {
  if (!header) return null;
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    if (key === name) {
      return decodeURIComponent(part.slice(idx + 1).trim());
    }
  }
  return null;
}

export function extractBearer(request: Request): string | null {
  const auth = request.headers.get("authorization");
  if (!auth) return null;
  const match = /^Bearer\s+(.+)$/i.exec(auth.trim());
  return match ? match[1].trim() : null;
}

export function getClientIp(request: Request): string {
  return (
    request.headers.get("cf-connecting-ip") ||
    request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ||
    ""
  );
}

export async function verifyAdminCredentials(
  env: Env,
  email: string,
  password: string,
): Promise<boolean> {
  const expectedEmail = (env.ADMIN_EMAIL || "").trim().toLowerCase();
  const providedEmail = email.trim().toLowerCase();
  if (!expectedEmail || !env.ADMIN_PASSWORD_HASH || !env.ADMIN_PASSWORD_SALT) {
    return false;
  }
  const emailOk = await timingSafeEqualString(providedEmail, expectedEmail);
  const iterations = Math.min(Math.max(Number(env.ADMIN_PASSWORD_ITERATIONS || "100000"), 10000), 100000);
  const computedHash = await pbkdf2Sha256Hex(password, env.ADMIN_PASSWORD_SALT, iterations);
  const passOk = await timingSafeEqualString(computedHash, env.ADMIN_PASSWORD_HASH.trim().toLowerCase());
  return emailOk && passOk;
}

export async function createSession(
  env: Env,
  email: string,
  clientIp: string,
): Promise<{ token: string; expiresAt: string; cookie: string }> {
  const token = randomToken(32);
  const tokenHash = await sha256Hex(token);
  const ipHash = clientIp ? await sha256Hex(`${clientIp}|${env.SESSION_SIGNING_SECRET}`) : "";
  const id = idWithPrefix("sess");
  const now = new Date();
  const expires = new Date(now.getTime() + SESSION_TTL_MS);

  await env.DB.prepare(
    `INSERT INTO sessions (id, email, role, token_hash, ip_hash, expires_at, created_at)
     VALUES (?, ?, 'admin', ?, ?, ?, ?)`,
  )
    .bind(id, email, tokenHash, ipHash, expires.toISOString(), now.toISOString())
    .run();

  const maxAge = Math.floor(SESSION_TTL_MS / 1000);
  const cookie = `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
  return { token, expiresAt: expires.toISOString(), cookie };
}

export function clearSessionCookie(): string {
  return `${SESSION_COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0`;
}

export async function resolveAuth(request: Request, env: Env): Promise<AuthContext> {
  const bearer = extractBearer(request);
  const cookieToken = parseCookie(request.headers.get("cookie"), SESSION_COOKIE_NAME);
  const rawToken = bearer || cookieToken;

  if (!rawToken) {
    return { authenticated: false, actor: "anonymous", role: "anonymous", scopes: [] };
  }

  // Check static CI publish token secret first (scoped to publish/releases/artifacts).
  if (bearer && env.MARKETPLACE_PUBLISH_TOKEN) {
    const matchesPublish = await timingSafeEqualString(bearer, env.MARKETPLACE_PUBLISH_TOKEN);
    if (matchesPublish) {
      return {
        authenticated: true,
        actor: "ci-publisher",
        role: "token",
        scopes: ["marketplace:publish", "releases:publish", "artifacts:write"],
      };
    }
  }

  const tokenHash = await sha256Hex(rawToken);
  const nowIso = new Date().toISOString();

  // Check admin session table.
  const session = await env.DB.prepare(
    `SELECT id, email, role, expires_at FROM sessions WHERE token_hash = ? LIMIT 1`,
  )
    .bind(tokenHash)
    .first<{ id: string; email: string; role: string; expires_at: string }>();

  if (session && session.expires_at > nowIso) {
    return {
      authenticated: true,
      actor: session.email,
      role: "admin",
      scopes: ["*"],
      sessionId: session.id,
    };
  }

  // Check scoped API tokens table.
  const apiToken = await env.DB.prepare(
    `SELECT id, name, scope, revoked_at FROM api_tokens WHERE token_hash = ? LIMIT 1`,
  )
    .bind(tokenHash)
    .first<{ id: string; name: string; scope: string; revoked_at: string | null }>();

  if (apiToken && !apiToken.revoked_at) {
    return {
      authenticated: true,
      actor: `token:${apiToken.name}`,
      role: "token",
      scopes: apiToken.scope
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean),
      tokenId: apiToken.id,
    };
  }

  return { authenticated: false, actor: "anonymous", role: "anonymous", scopes: [] };
}

export function hasScope(auth: AuthContext, required: string): boolean {
  if (!auth.authenticated) return false;
  if (auth.role === "admin" || auth.scopes.includes("*")) return true;
  return auth.scopes.includes(required);
}

export async function logAudit(
  env: Env,
  auth: AuthContext,
  action: string,
  targetType: string,
  targetId: string,
  clientIp: string,
  metadata: Record<string, unknown> = {},
): Promise<void> {
  await env.DB.prepare(
    `INSERT INTO audit_logs (id, actor, action, target_type, target_id, metadata_json, client_ip, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
  )
    .bind(
      idWithPrefix("aud"),
      auth.actor,
      action,
      targetType,
      targetId,
      JSON.stringify(metadata),
      clientIp,
      new Date().toISOString(),
    )
    .run();
}
