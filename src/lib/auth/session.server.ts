/**
 * Server-side OIDC session (backend-for-frontend) against Keycloak.
 *
 * - The browser never sees a token. After login, the server keeps the user's claims
 *   and refresh token in an encrypted, HttpOnly, SameSite=Lax cookie.
 * - Access tokens live 15 minutes (realm setting). When the cookie's access window
 *   passes, the server refreshes against Keycloak, which re-checks that the user and
 *   their SSO session are still valid and picks up role changes.
 * - Roles come from the verified access token (`realm_access.roles`).
 */
import * as oidc from "openid-client";
import { EncryptJWT, createRemoteJWKSet, jwtDecrypt, jwtVerify, type JWTPayload } from "jose";
import { knownRoles, type SessionUser } from "@/lib/auth/roles";

export const SESSION_COOKIE = "vsoc_session";
export const LOGIN_COOKIE = "vsoc_oidc";
const LOGIN_TTL_SECONDS = 600;

// ---------------------------------------------------------------- config

type AuthConfig = {
  issuer: string;
  clientId: string;
  clientSecret: string;
  audience: string;
  baseUrl: URL;
  secret: string;
};

function required(name: string): string {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`Missing auth environment variable: ${name}`);
  return value;
}

export function authConfig(): AuthConfig {
  const secret = required("SESSION_SECRET");
  if (secret.length < 32) throw new Error("SESSION_SECRET must be at least 32 characters");
  return {
    issuer: required("OIDC_ISSUER").replace(/\/+$/, ""),
    clientId: required("OIDC_CLIENT_ID"),
    clientSecret: required("OIDC_CLIENT_SECRET"),
    audience: process.env["OIDC_AUDIENCE"]?.trim() || "vsoc-api",
    baseUrl: new URL(required("APP_BASE_URL")),
    secret,
  };
}

export const callbackUrl = (cfg: AuthConfig) =>
  new URL("/api/auth/callback", cfg.baseUrl).toString();

const isSecure = (cfg: AuthConfig) => cfg.baseUrl.protocol === "https:";

/** Plain HTTP is allowed only for a local Keycloak during development. */
function isLocalHttp(url: string): boolean {
  const u = new URL(url);
  return u.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname);
}

let discovered: Promise<oidc.Configuration> | null = null;

export function oidcClient(cfg = authConfig()): Promise<oidc.Configuration> {
  discovered ??= oidc
    .discovery(
      new URL(cfg.issuer),
      cfg.clientId,
      cfg.clientSecret,
      undefined,
      isLocalHttp(cfg.issuer) ? { execute: [oidc.allowInsecureRequests] } : undefined,
    )
    .catch((err: unknown) => {
      discovered = null; // retry discovery on the next request
      throw err;
    });
  return discovered;
}

let jwks: { uri: string; set: ReturnType<typeof createRemoteJWKSet> } | null = null;

function jwksFor(config: oidc.Configuration) {
  const uri = config.serverMetadata().jwks_uri;
  if (!uri) throw new Error("Identity provider publishes no jwks_uri");
  if (jwks?.uri !== uri) jwks = { uri, set: createRemoteJWKSet(new URL(uri)) };
  return jwks.set;
}

// ---------------------------------------------------------------- cookie crypto

const keyCache = new Map<string, Promise<Uint8Array>>();

/** Derive a 256-bit encryption key from SESSION_SECRET with HKDF-SHA256. */
function encryptionKey(secret: string, purpose: string): Promise<Uint8Array> {
  const id = `${purpose}:${secret}`;
  let key = keyCache.get(id);
  if (!key) {
    key = (async () => {
      const enc = new TextEncoder();
      const base = await crypto.subtle.importKey("raw", enc.encode(secret), "HKDF", false, [
        "deriveBits",
      ]);
      const bits = await crypto.subtle.deriveBits(
        {
          name: "HKDF",
          hash: "SHA-256",
          salt: enc.encode("vsoc-session-v1"),
          info: enc.encode(purpose),
        },
        base,
        256,
      );
      return new Uint8Array(bits);
    })();
    keyCache.set(id, key);
  }
  return key;
}

export async function seal(
  payload: JWTPayload,
  ttlSeconds: number,
  secret: string,
  purpose: string,
) {
  return new EncryptJWT(payload)
    .setProtectedHeader({ alg: "dir", enc: "A256GCM" })
    .setIssuedAt()
    .setExpirationTime(`${Math.max(1, Math.floor(ttlSeconds))}s`)
    .encrypt(await encryptionKey(secret, purpose));
}

export async function unseal<T>(
  token: string | undefined,
  secret: string,
  purpose: string,
): Promise<T | null> {
  if (!token) return null;
  try {
    const { payload } = await jwtDecrypt(token, await encryptionKey(secret, purpose));
    return payload as T;
  } catch {
    return null; // tampered, expired or sealed with a rotated secret
  }
}

export function cookieOptions(cfg: AuthConfig, maxAge: number, path = "/") {
  return { httpOnly: true, secure: isSecure(cfg), sameSite: "lax" as const, path, maxAge };
}

// ---------------------------------------------------------------- login state

export type LoginState = { state: string; nonce: string; verifier: string; returnTo: string };

/** Only same-site relative paths are allowed as post-login destinations. */
export function safeReturnTo(raw: string | null | undefined): string {
  if (!raw || !raw.startsWith("/") || raw.startsWith("//") || raw.startsWith("/\\")) return "/";
  if (raw.startsWith("/api/auth/") || raw.startsWith("/auth")) return "/";
  return raw;
}

export async function beginLogin(returnTo: string) {
  const cfg = authConfig();
  const config = await oidcClient(cfg);
  const login: LoginState = {
    state: oidc.randomState(),
    nonce: oidc.randomNonce(),
    verifier: oidc.randomPKCECodeVerifier(),
    returnTo: safeReturnTo(returnTo),
  };
  const url = oidc.buildAuthorizationUrl(config, {
    redirect_uri: callbackUrl(cfg),
    scope: "openid profile email",
    response_type: "code",
    code_challenge: await oidc.calculatePKCECodeChallenge(login.verifier),
    code_challenge_method: "S256",
    state: login.state,
    nonce: login.nonce,
  });
  const cookie = await seal(login, LOGIN_TTL_SECONDS, cfg.secret, "login");
  return { url, cookie, cookieOptions: cookieOptions(cfg, LOGIN_TTL_SECONDS, "/api/auth") };
}

// ---------------------------------------------------------------- session

type SessionPayload = {
  sub: string;
  email: string | null;
  name: string | null;
  roles: string[];
  rt: string;
  /** Epoch seconds when the access token (and so this snapshot of claims) expires. */
  accessExp: number;
};

type AccessClaims = JWTPayload & {
  email?: string;
  name?: string;
  preferred_username?: string;
  realm_access?: { roles?: unknown[] };
};

async function verifyAccessToken(config: oidc.Configuration, cfg: AuthConfig, token: string) {
  const { payload } = await jwtVerify<AccessClaims>(token, jwksFor(config), {
    issuer: config.serverMetadata().issuer,
    audience: cfg.audience,
    algorithms: ["RS256", "ES256", "PS256"],
  });
  if (!payload.sub) throw new Error("Access token has no subject");
  return payload;
}

/** Turn a token response into a sealed session cookie plus the user it describes. */
async function sessionFromTokens(
  config: oidc.Configuration,
  cfg: AuthConfig,
  tokens: oidc.TokenEndpointResponse,
) {
  if (!tokens.refresh_token) throw new Error("Identity provider returned no refresh token");
  const claims = await verifyAccessToken(config, cfg, tokens.access_token);
  const user: SessionUser = {
    id: claims.sub!,
    email: claims.email ?? null,
    name: claims.name ?? claims.preferred_username ?? null,
    roles: knownRoles(claims.realm_access?.roles),
  };
  const now = Math.floor(Date.now() / 1000);
  const accessExp = claims.exp ?? now + (tokens.expires_in ?? 300);
  // Keycloak reports the refresh token lifetime; the cookie never outlives the SSO session.
  const refreshTtl = Number((tokens as { refresh_expires_in?: number }).refresh_expires_in) || 1800;
  const payload: SessionPayload = {
    sub: user.id,
    email: user.email,
    name: user.name,
    roles: user.roles,
    rt: tokens.refresh_token,
    accessExp,
  };
  return {
    user,
    cookie: await seal(payload, refreshTtl, cfg.secret, "session"),
    maxAge: refreshTtl,
  };
}

export async function completeLogin(currentUrl: URL, loginCookie: string | undefined) {
  const cfg = authConfig();
  const login = await unseal<LoginState>(loginCookie, cfg.secret, "login");
  if (!login) throw new Error("Login session expired. Please sign in again.");
  const config = await oidcClient(cfg);
  // The callback is matched against the configured base URL, not the Host header.
  const callback = new URL(callbackUrl(cfg));
  callback.search = currentUrl.search;
  const tokens = await oidc.authorizationCodeGrant(config, callback, {
    pkceCodeVerifier: login.verifier,
    expectedState: login.state,
    expectedNonce: login.nonce,
    idTokenExpected: true,
  });
  const session = await sessionFromTokens(config, cfg, tokens);
  return {
    ...session,
    returnTo: login.returnTo,
    cookieOptions: cookieOptions(cfg, session.maxAge),
  };
}

/** De-duplicates concurrent refreshes of the same session within one server instance. */
const refreshing = new Map<string, ReturnType<typeof refreshSession>>();

async function refreshSession(cfg: AuthConfig, refreshToken: string) {
  const config = await oidcClient(cfg);
  const tokens = await oidc.refreshTokenGrant(config, refreshToken);
  return sessionFromTokens(config, cfg, tokens);
}

export type ResolvedSession =
  | { user: SessionUser; setCookie?: { value: string; options: ReturnType<typeof cookieOptions> } }
  | { user: null; clearCookie: boolean };

/** Read the session cookie, refreshing it through Keycloak when the access window has passed. */
export async function resolveSession(cookie: string | undefined): Promise<ResolvedSession> {
  if (!cookie) return { user: null, clearCookie: false };
  const cfg = authConfig();
  const payload = await unseal<SessionPayload>(cookie, cfg.secret, "session");
  if (!payload) return { user: null, clearCookie: true };

  const now = Math.floor(Date.now() / 1000);
  if (payload.accessExp > now + 10) {
    return {
      user: {
        id: payload.sub,
        email: payload.email,
        name: payload.name,
        roles: knownRoles(payload.roles),
      },
    };
  }

  let pending = refreshing.get(payload.rt);
  if (!pending) {
    pending = refreshSession(cfg, payload.rt).finally(() =>
      setTimeout(() => refreshing.delete(payload.rt), 5_000),
    );
    refreshing.set(payload.rt, pending);
  }
  try {
    const next = await pending;
    return {
      user: next.user,
      setCookie: { value: next.cookie, options: cookieOptions(cfg, next.maxAge) },
    };
  } catch {
    // Session ended in Keycloak (logout, idle timeout, user disabled): sign out here too.
    return { user: null, clearCookie: true };
  }
}

/** End the Keycloak SSO session for this cookie (back-channel; no browser redirect). */
export async function endSession(cookie: string | undefined): Promise<void> {
  const cfg = authConfig();
  const payload = await unseal<SessionPayload>(cookie, cfg.secret, "session");
  if (!payload) return;
  const config = await oidcClient(cfg);
  const endpoint = config.serverMetadata().end_session_endpoint;
  if (!endpoint) return;
  const res = await fetch(endpoint, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: cfg.clientId,
      client_secret: cfg.clientSecret,
      refresh_token: payload.rt,
    }),
  });
  if (!res.ok && res.status !== 400)
    console.error(`[auth] Keycloak logout failed: HTTP ${res.status}`);
}
