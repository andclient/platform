export interface Env {
  DB: D1Database;
  ARTIFACTS: R2Bucket;
  ADMIN_EMAIL: string;
  GITHUB_ORG: string;
  GITHUB_CRASH_REPO: string;
  AUTO_CREATE_CRASH_ISSUES: string;
  SITE_ORIGIN: string;
  ADMIN_PASSWORD_HASH: string;
  ADMIN_PASSWORD_SALT: string;
  ADMIN_PASSWORD_ITERATIONS: string;
  SESSION_SIGNING_SECRET: string;
  MARKETPLACE_PUBLISH_TOKEN: string;
  GITHUB_ISSUE_TOKEN?: string;
}

export interface AuthContext {
  authenticated: boolean;
  actor: string;
  role: "admin" | "token" | "anonymous";
  scopes: string[];
  sessionId?: string;
  tokenId?: string;
}
