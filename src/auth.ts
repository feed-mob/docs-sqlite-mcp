import crypto, { randomUUID } from "node:crypto";
import { IncomingMessage, ServerResponse } from "node:http";

type Json = Record<string, unknown>;

type Client = {
  client_id: string;
  client_secret?: string;
  redirect_uris: string[];
  grant_types: string[];
  token_endpoint_auth_method: "none" | "client_secret_post";
};

type AuthRequest = {
  clientId: string;
  redirectUri: string;
  state?: string;
  codeChallenge: string;
  scope: string;
};

type PendingDevice = {
  clientId: string;
  deviceCode: string;
  userCode: string;
  scope: string;
  expiresAt: number;
  approvedEmail?: string;
  denied?: boolean;
};

type AuthCode = {
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  scope: string;
  email: string;
  expiresAt: number;
};

const clients = new Map<string, Client>();
const authRequests = new Map<string, AuthRequest>();
const authCodes = new Map<string, AuthCode>();
const devices = new Map<string, PendingDevice>();

const ACCESS_TOKEN_TTL_SECONDS = 24 * 60 * 60;
const REFRESH_TOKEN_TTL_SECONDS = 60 * 24 * 60 * 60;
const DEVICE_TTL_SECONDS = 10 * 60;

export function authEnabled(): boolean {
  return process.env.AUTH_MODE === "oauth";
}

export function baseUrl(req?: IncomingMessage): string {
  if (process.env.BASE_URL) {
    return process.env.BASE_URL.replace(/\/$/, "");
  }
  const host = req?.headers.host ?? `localhost:${process.env.PORT ?? "3000"}`;
  const scheme = host.startsWith("localhost") || host.startsWith("127.0.0.1") ? "http" : "https";
  return `${scheme}://${host}`;
}

function tokenSecret(): string {
  const secret = process.env.TOKEN_SECRET;
  if (!secret && authEnabled()) {
    throw new Error("TOKEN_SECRET is required when AUTH_MODE=oauth");
  }
  return secret ?? "dev-only-token-secret";
}

function googleClientId(): string {
  const value = process.env.GOOGLE_CLIENT_ID;
  if (!value) {
    throw new Error("GOOGLE_CLIENT_ID is required when AUTH_MODE=oauth");
  }
  return value;
}

function googleClientSecret(): string {
  const value = process.env.GOOGLE_CLIENT_SECRET;
  if (!value) {
    throw new Error("GOOGLE_CLIENT_SECRET is required when AUTH_MODE=oauth");
  }
  return value;
}

function allowedDomain(): string {
  return process.env.ALLOWED_DOMAIN ?? "feedmob.com";
}

function b64url(input: Buffer | string): string {
  return Buffer.from(input).toString("base64url");
}

function sha256(input: string): string {
  return b64url(crypto.createHash("sha256").update(input).digest());
}

function hmac(input: string): string {
  return b64url(crypto.createHmac("sha256", tokenSecret()).update(input).digest());
}

function randomCode(bytes = 32): string {
  return crypto.randomBytes(bytes).toString("base64url");
}

function signToken(kind: "access" | "refresh", payload: Json, ttlSeconds: number): string {
  const now = Math.floor(Date.now() / 1000);
  const body = b64url(
    JSON.stringify({
      ...payload,
      typ: kind,
      iat: now,
      exp: now + ttlSeconds,
      jti: randomUUID()
    })
  );
  return `${body}.${hmac(body)}`;
}

function verifyToken(token: string, expectedKind?: "access" | "refresh"): Json | null {
  const [body, sig] = token.split(".");
  if (!body || !sig || hmac(body) !== sig) {
    return null;
  }
  const payload = JSON.parse(Buffer.from(body, "base64url").toString("utf8")) as Json;
  if (expectedKind && payload.typ !== expectedKind) {
    return null;
  }
  if (typeof payload.exp !== "number" || payload.exp < Math.floor(Date.now() / 1000)) {
    return null;
  }
  return payload;
}

function tokensFor(email: string, clientId: string, scope: string): Json {
  return {
    token_type: "Bearer",
    access_token: signToken("access", { sub: email, email, client_id: clientId, scope }, ACCESS_TOKEN_TTL_SECONDS),
    expires_in: ACCESS_TOKEN_TTL_SECONDS,
    refresh_token: signToken("refresh", { sub: email, email, client_id: clientId, scope }, REFRESH_TOKEN_TTL_SECONDS),
    scope
  };
}

function sendJson(res: ServerResponse, status: number, body: Json): void {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
}

function sendHtml(res: ServerResponse, body: string): void {
  res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
  res.end(body);
}

function redirect(res: ServerResponse, url: string): void {
  res.writeHead(302, { location: url });
  res.end("Found");
}

function notFound(res: ServerResponse): void {
  sendJson(res, 404, { error: "not_found" });
}

function badRequest(res: ServerResponse, error: string, description?: string): void {
  sendJson(res, 400, { error, error_description: description ?? error });
}

export async function readBody(req: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  const raw = Buffer.concat(chunks).toString("utf8");
  if (!raw) {
    return undefined;
  }
  const contentType = req.headers["content-type"] ?? "";
  if (contentType.includes("application/x-www-form-urlencoded")) {
    return Object.fromEntries(new URLSearchParams(raw));
  }
  return JSON.parse(raw);
}

function formValue(body: unknown, key: string): string | undefined {
  if (!body || typeof body !== "object") {
    return undefined;
  }
  const value = (body as Record<string, unknown>)[key];
  return typeof value === "string" ? value : undefined;
}

function ensureClient(clientId: string, redirectUri?: string): Client {
  let client = clients.get(clientId);
  if (!client) {
    client = {
      client_id: clientId,
      redirect_uris: redirectUri ? [redirectUri] : [],
      grant_types: ["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:device_code"],
      token_endpoint_auth_method: "none"
    };
    clients.set(clientId, client);
  }
  return client;
}

function cookie(req: IncomingMessage, name: string): string | undefined {
  const header = req.headers.cookie ?? "";
  for (const part of header.split(";")) {
    const [key, ...rest] = part.trim().split("=");
    if (key === name) {
      return decodeURIComponent(rest.join("="));
    }
  }
  return undefined;
}

export function authenticateRequest(req: IncomingMessage): { ok: true; email: string } | { ok: false } {
  if (!authEnabled()) {
    return { ok: true, email: "anonymous" };
  }
  const auth = req.headers.authorization;
  const token = auth?.startsWith("Bearer ") ? auth.slice("Bearer ".length) : cookie(req, "docs_mcp_access");
  if (!token) {
    return { ok: false };
  }
  const payload = verifyToken(token, "access");
  if (!payload || typeof payload.email !== "string") {
    return { ok: false };
  }
  return { ok: true, email: payload.email };
}

function authDiscovery(req: IncomingMessage): Json {
  const issuer = baseUrl(req);
  return {
    issuer,
    authorization_endpoint: `${issuer}/authorize`,
    token_endpoint: `${issuer}/token`,
    registration_endpoint: `${issuer}/register`,
    device_authorization_endpoint: `${issuer}/device/code`,
    grant_types_supported: ["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:device_code"],
    response_types_supported: ["code"],
    token_endpoint_auth_methods_supported: ["none", "client_secret_post"],
    code_challenge_methods_supported: ["S256"],
    scopes_supported: ["openid", "email", "profile"],
    service_documentation: `${issuer}/login`
  };
}

function loginPage(req: IncomingMessage): string {
  const root = baseUrl(req);
  return `<!doctype html>
<html><head><meta charset="utf-8"><title>Docs MCP Login</title></head>
<body>
  <main>
    <h1>Docs MCP Login</h1>
    <p>Choose the login method that matches your client environment.</p>
    <section>
      <h2>Browser client</h2>
      <p>Use Authorization Code with PKCE when the client can open a browser and receive a redirect callback.</p>
    </section>
    <section>
      <h2>Headless client</h2>
      <form method="post" action="${root}/device/start">
        <label>User code <input name="user_code" autocomplete="one-time-code"></label>
        <button type="submit">Continue with device code</button>
      </form>
    </section>
  </main>
</body></html>`;
}

function googleUrl(flow: "auth" | "device", stateId: string, req: IncomingMessage): string {
  const params = new URLSearchParams({
    client_id: googleClientId(),
    redirect_uri: `${baseUrl(req)}/auth/google/callback`,
    response_type: "code",
    scope: "openid email profile",
    state: `${flow}:${stateId}`,
    access_type: "offline",
    prompt: "select_account",
    hd: allowedDomain()
  });
  return `https://accounts.google.com/o/oauth2/v2/auth?${params}`;
}

async function verifyGoogleUser(code: string, req: IncomingMessage): Promise<string> {
  const body = new URLSearchParams({
    client_id: googleClientId(),
    client_secret: googleClientSecret(),
    code,
    grant_type: "authorization_code",
    redirect_uri: `${baseUrl(req)}/auth/google/callback`
  });
  const response = await fetch("https://oauth2.googleapis.com/token", { method: "POST", body });
  if (!response.ok) {
    throw new Error(`google token exchange failed: ${response.status}`);
  }
  const token = (await response.json()) as { id_token?: string };
  if (!token.id_token) {
    throw new Error("google id_token missing");
  }
  const [, payload] = token.id_token.split(".");
  const claims = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as { email?: string; hd?: string };
  const email = claims.email ?? "";
  if (!email.endsWith(`@${allowedDomain()}`) && claims.hd !== allowedDomain()) {
    throw new Error(`email domain is not allowed: ${email}`);
  }
  return email;
}

async function handleAuthorize(req: IncomingMessage, res: ServerResponse, url: URL): Promise<void> {
  const clientId = url.searchParams.get("client_id") ?? "";
  const redirectUri = url.searchParams.get("redirect_uri") ?? "";
  const codeChallenge = url.searchParams.get("code_challenge") ?? "";
  const method = url.searchParams.get("code_challenge_method") ?? "";
  if (url.searchParams.get("response_type") !== "code" || !clientId || !redirectUri || !codeChallenge || method !== "S256") {
    badRequest(res, "invalid_request", "authorization_code requires response_type=code and PKCE S256");
    return;
  }
  const client = ensureClient(clientId, redirectUri);
  if (client.redirect_uris.length && !client.redirect_uris.includes(redirectUri)) {
    badRequest(res, "invalid_client", "redirect_uri is not registered");
    return;
  }

  const stateId = randomCode();
  authRequests.set(stateId, {
    clientId,
    redirectUri,
    state: url.searchParams.get("state") ?? undefined,
    codeChallenge,
    scope: url.searchParams.get("scope") ?? "openid email"
  });
  redirect(res, googleUrl("auth", stateId, req));
}

async function handleGoogleCallback(req: IncomingMessage, res: ServerResponse, url: URL): Promise<void> {
  const state = url.searchParams.get("state") ?? "";
  const code = url.searchParams.get("code") ?? "";
  const [flow, stateId] = state.split(":");
  if (!code || !flow || !stateId) {
    badRequest(res, "invalid_request");
    return;
  }
  const email = await verifyGoogleUser(code, req);

  if (flow === "device") {
    const device = devices.get(stateId);
    if (!device || device.expiresAt < Date.now()) {
      badRequest(res, "expired_token");
      return;
    }
    device.approvedEmail = email;
    sendHtml(res, "<!doctype html><html><body><h1>Device login complete</h1><p>You can return to your CLI.</p></body></html>");
    return;
  }

  const authRequest = authRequests.get(stateId);
  if (!authRequest) {
    badRequest(res, "invalid_request");
    return;
  }
  authRequests.delete(stateId);
  const authCode = randomCode();
  authCodes.set(authCode, { ...authRequest, email, expiresAt: Date.now() + 5 * 60 * 1000 });
  const redirectUrl = new URL(authRequest.redirectUri);
  redirectUrl.searchParams.set("code", authCode);
  if (authRequest.state) {
    redirectUrl.searchParams.set("state", authRequest.state);
  }

  const tokens = tokensFor(email, authRequest.clientId, authRequest.scope);
  res.setHeader("set-cookie", [
    `docs_mcp_access=${encodeURIComponent(tokens.access_token as string)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${ACCESS_TOKEN_TTL_SECONDS}`,
    `docs_mcp_refresh=${encodeURIComponent(tokens.refresh_token as string)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${REFRESH_TOKEN_TTL_SECONDS}`
  ]);
  redirect(res, redirectUrl.toString());
}

async function handleRegister(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const body = (await readBody(req)) as {
    redirect_uris?: string[];
    grant_types?: string[];
    token_endpoint_auth_method?: "none" | "client_secret_post";
    client_name?: string;
  };
  const clientId = `client_${randomCode(18)}`;
  const client: Client = {
    client_id: clientId,
    redirect_uris: Array.isArray(body?.redirect_uris) ? body.redirect_uris : [],
    grant_types: body?.grant_types ?? ["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:device_code"],
    token_endpoint_auth_method: body?.token_endpoint_auth_method ?? "none"
  };
  if (client.token_endpoint_auth_method === "client_secret_post") {
    client.client_secret = randomCode(32);
  }
  clients.set(clientId, client);
  sendJson(res, 201, {
    client_id: client.client_id,
    client_secret: client.client_secret,
    client_id_issued_at: Math.floor(Date.now() / 1000),
    redirect_uris: client.redirect_uris,
    grant_types: client.grant_types,
    token_endpoint_auth_method: client.token_endpoint_auth_method
  });
}

async function handleDeviceCode(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const body = await readBody(req);
  const clientId = formValue(body, "client_id");
  if (!clientId) {
    badRequest(res, "invalid_client");
    return;
  }
  ensureClient(clientId);
  const deviceCode = randomCode();
  const userCode = crypto.randomBytes(5).toString("hex").toUpperCase();
  const device: PendingDevice = {
    clientId,
    deviceCode,
    userCode,
    scope: formValue(body, "scope") ?? "openid email",
    expiresAt: Date.now() + DEVICE_TTL_SECONDS * 1000
  };
  devices.set(deviceCode, device);
  const verification = `${baseUrl(req)}/device`;
  sendJson(res, 200, {
    device_code: deviceCode,
    user_code: userCode,
    verification_uri: verification,
    verification_uri_complete: `${verification}?user_code=${encodeURIComponent(userCode)}`,
    expires_in: DEVICE_TTL_SECONDS,
    interval: 5
  });
}

async function handleDeviceStart(req: IncomingMessage, res: ServerResponse, url: URL): Promise<void> {
  const body = req.method === "POST" ? await readBody(req) : undefined;
  const userCode = (formValue(body, "user_code") ?? url.searchParams.get("user_code") ?? "").toUpperCase();
  const device = [...devices.values()].find((candidate) => candidate.userCode === userCode);
  if (!device || device.expiresAt < Date.now()) {
    sendHtml(res, "<!doctype html><html><body><h1>Invalid or expired device code</h1></body></html>");
    return;
  }
  redirect(res, googleUrl("device", device.deviceCode, req));
}

async function handleToken(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const body = await readBody(req);
  const grantType = formValue(body, "grant_type");
  const clientId = formValue(body, "client_id") ?? "";

  if (grantType === "authorization_code") {
    const code = formValue(body, "code") ?? "";
    const verifier = formValue(body, "code_verifier") ?? "";
    const authCode = authCodes.get(code);
    if (!authCode || authCode.expiresAt < Date.now() || authCode.clientId !== clientId || sha256(verifier) !== authCode.codeChallenge) {
      badRequest(res, "invalid_grant");
      return;
    }
    authCodes.delete(code);
    sendJson(res, 200, tokensFor(authCode.email, authCode.clientId, authCode.scope));
    return;
  }

  if (grantType === "urn:ietf:params:oauth:grant-type:device_code") {
    const deviceCode = formValue(body, "device_code") ?? "";
    const device = devices.get(deviceCode);
    if (!device || device.expiresAt < Date.now()) {
      badRequest(res, "expired_token");
      return;
    }
    if (device.clientId !== clientId) {
      badRequest(res, "invalid_grant");
      return;
    }
    if (!device.approvedEmail) {
      badRequest(res, "authorization_pending");
      return;
    }
    devices.delete(deviceCode);
    sendJson(res, 200, tokensFor(device.approvedEmail, device.clientId, device.scope));
    return;
  }

  if (grantType === "refresh_token") {
    const refresh = formValue(body, "refresh_token") ?? "";
    const payload = verifyToken(refresh, "refresh");
    if (!payload || typeof payload.email !== "string" || typeof payload.client_id !== "string") {
      badRequest(res, "invalid_grant");
      return;
    }
    sendJson(res, 200, tokensFor(payload.email, payload.client_id, typeof payload.scope === "string" ? payload.scope : "openid email"));
    return;
  }

  badRequest(res, "unsupported_grant_type");
}

export async function handleAuthRoute(req: IncomingMessage, res: ServerResponse): Promise<boolean> {
  const url = new URL(req.url ?? "/", baseUrl(req));
  if (req.method === "GET" && (url.pathname === "/.well-known/oauth-authorization-server" || url.pathname === "/.well-known/openid-configuration")) {
    sendJson(res, 200, authDiscovery(req));
    return true;
  }
  if (req.method === "GET" && url.pathname === "/login") {
    sendHtml(res, loginPage(req));
    return true;
  }
  if (req.method === "GET" && url.pathname === "/authorize") {
    await handleAuthorize(req, res, url);
    return true;
  }
  if (req.method === "GET" && url.pathname === "/auth/google/callback") {
    await handleGoogleCallback(req, res, url);
    return true;
  }
  if (req.method === "POST" && url.pathname === "/register") {
    await handleRegister(req, res);
    return true;
  }
  if (req.method === "POST" && url.pathname === "/device/code") {
    await handleDeviceCode(req, res);
    return true;
  }
  if ((req.method === "GET" || req.method === "POST") && (url.pathname === "/device" || url.pathname === "/device/start")) {
    await handleDeviceStart(req, res, url);
    return true;
  }
  if (req.method === "POST" && url.pathname === "/token") {
    await handleToken(req, res);
    return true;
  }
  if (url.pathname.startsWith("/auth/") || url.pathname.startsWith("/device") || url.pathname === "/token" || url.pathname === "/register") {
    notFound(res);
    return true;
  }
  return false;
}

