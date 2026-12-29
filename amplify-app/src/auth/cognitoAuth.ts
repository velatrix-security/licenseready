/**
 * Amazon Cognito OAuth 2.0 Authorization Code + PKCE (S256) client for LicenseReady.
 * - Uses public SPA client (no client secret).
 * - Stores tokens in sessionStorage (not localStorage) to reduce persistent XSS exposure.
 * - Extracts email and cognito:groups (LicenseAdmins / LicenseViewers) for UI RBAC.
 */

export interface AuthSession {
  idToken: string;
  accessToken: string;
  expiresAt: number;
  email: string;
  groups: string[];
  isAdmin: boolean;
}

const COGNITO_DOMAIN = (import.meta.env.VITE_COGNITO_DOMAIN || "").replace(/\/$/, "");
const COGNITO_CLIENT_ID = import.meta.env.VITE_COGNITO_CLIENT_ID || "";
const COGNITO_REDIRECT_URI =
  import.meta.env.VITE_COGNITO_REDIRECT_URI || `${window.location.origin}/`;

const SESSION_KEY = "licenseready_cognito_session_v1";
const VERIFIER_KEY = "licenseready_pkce_verifier_v1";
const STATE_KEY = "licenseready_oauth_state_v1";

export function isCognitoConfigured(): boolean {
  return Boolean(COGNITO_DOMAIN && COGNITO_DOMAIN.startsWith("https://") && COGNITO_CLIENT_ID);
}

function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  bytes.forEach((b) => {
    binary += String.fromCharCode(b);
  });
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function randomVerifier(length = 64): string {
  const arr = new Uint8Array(length);
  crypto.getRandomValues(arr);
  return base64UrlEncode(arr);
}

async function sha256Challenge(verifier: string): Promise<string> {
  const data = new TextEncoder().encode(verifier);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return base64UrlEncode(new Uint8Array(digest));
}

function decodeJwtPayload(token: string): Record<string, unknown> {
  try {
    const parts = token.split(".");
    if (parts.length < 2) return {};
    const b64 = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
    return JSON.parse(atob(padded));
  } catch {
    return {};
  }
}

export function getStoredSession(): AuthSession | null {
  try {
    const raw = sessionStorage.getItem(SESSION_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as AuthSession;
    if (!parsed.expiresAt || Date.now() >= parsed.expiresAt) {
      sessionStorage.removeItem(SESSION_KEY);
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export async function startCognitoLogin(): Promise<void> {
  if (!isCognitoConfigured()) return;
  const verifier = randomVerifier(48);
  const challenge = await sha256Challenge(verifier);
  const state = randomVerifier(24);
  sessionStorage.setItem(VERIFIER_KEY, verifier);
  sessionStorage.setItem(STATE_KEY, state);

  const params = new URLSearchParams({
    response_type: "code",
    client_id: COGNITO_CLIENT_ID,
    redirect_uri: COGNITO_REDIRECT_URI,
    scope: "openid email profile",
    code_challenge_method: "S256",
    code_challenge: challenge,
    state,
  });
  window.location.assign(`${COGNITO_DOMAIN}/oauth2/authorize?${params.toString()}`);
}

export async function completeCognitoCallbackIfPresent(): Promise<AuthSession | null> {
  if (!isCognitoConfigured()) return null;
  const url = new URL(window.location.href);
  const code = url.searchParams.get("code");
  const returnedState = url.searchParams.get("state");
  if (!code) return getStoredSession();

  const expectedState = sessionStorage.getItem(STATE_KEY);
  const verifier = sessionStorage.getItem(VERIFIER_KEY);
  sessionStorage.removeItem(STATE_KEY);
  sessionStorage.removeItem(VERIFIER_KEY);

  if (!verifier || !expectedState || returnedState !== expectedState) {
    throw new Error("OAuth state or PKCE verifier validation failed. Please sign in again.");
  }

  const body = new URLSearchParams({
    grant_type: "authorization_code",
    client_id: COGNITO_CLIENT_ID,
    code,
    redirect_uri: COGNITO_REDIRECT_URI,
    code_verifier: verifier,
  });

  const resp = await fetch(`${COGNITO_DOMAIN}/oauth2/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: body.toString(),
  });
  if (!resp.ok) {
    throw new Error(`Cognito token exchange failed (${resp.status}).`);
  }
  const tokenData = (await resp.json()) as {
    id_token: string;
    access_token: string;
    expires_in: number;
  };
  const payload = decodeJwtPayload(tokenData.id_token);
  const groups = Array.isArray(payload["cognito:groups"])
    ? (payload["cognito:groups"] as string[])
    : [];
  const email = typeof payload.email === "string" ? payload.email : "authenticated-user";
  const session: AuthSession = {
    idToken: tokenData.id_token,
    accessToken: tokenData.access_token,
    expiresAt: Date.now() + (tokenData.expires_in || 3600) * 1000,
    email,
    groups,
    isAdmin: groups.includes("LicenseAdmins"),
  };
  sessionStorage.setItem(SESSION_KEY, JSON.stringify(session));
  window.history.replaceState({}, document.title, window.location.pathname);
  return session;
}

export function signOutCognito(): void {
  sessionStorage.removeItem(SESSION_KEY);
  sessionStorage.removeItem(VERIFIER_KEY);
  sessionStorage.removeItem(STATE_KEY);
  if (!isCognitoConfigured()) {
    window.location.reload();
    return;
  }
  const params = new URLSearchParams({
    client_id: COGNITO_CLIENT_ID,
    logout_uri: COGNITO_REDIRECT_URI,
  });
  window.location.assign(`${COGNITO_DOMAIN}/logout?${params.toString()}`);
}
