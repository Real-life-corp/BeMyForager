// Holds Bubble Games' RLRPG client secret. Nothing here depends on Supabase.
//
// The app never names a user: /exchange signs who RLRPG said signed in, and
// /grant pays only that user a fixed amount. Anyone can call this, so nothing
// in a request may choose the user, the skill or the amount.

const CALLBACK = "http://127.0.0.1:43823/callback";
const SKILL = "gaming";
const EXP_PER_RUN = 10;
const MAX_BODY = 8192;
const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;

type Env = (name: string) => string | undefined;

interface Target {
  name: string;
  authUrl: string;
  apiUrl: string;
  headers: Record<string, string>;
  signingKey: string;
}

const fail = (status: number, name: string) =>
  Response.json({ name }, { status });

export async function handle(req: Request, env: Env): Promise<Response> {
  if (req.method !== "POST") return fail(405, "post_required");
  const [name, action] = new URL(req.url).pathname
    .split("/").filter(Boolean).slice(-2);
  if (name !== "prod" && name !== "preprod") return fail(404, "no_route");
  const target = targetFor(name, env);
  if (!target) return fail(503, "not_configured");

  let body: Record<string, unknown>;
  try {
    const raw = await req.text();
    if (raw.length > MAX_BODY) return fail(413, "too_large");
    body = JSON.parse(raw);
    if (typeof body !== "object" || body === null) throw new Error();
  } catch {
    return fail(400, "invalid_body");
  }

  try {
    if (action === "exchange") return await exchange(target, body);
    if (action === "grant") return await grant(target, body);
    if (action === "revoke") return await revoke(target, body);
  } catch {
    return fail(502, "rlrpg_unreachable");
  }
  return fail(404, "no_route");
}

function targetFor(name: string, env: Env): Target | null {
  const prefix = `RLRPG_${name.toUpperCase()}_`;
  const authUrl = env(`${prefix}AUTH_URL`);
  const apiUrl = env(`${prefix}API_URL`);
  const secret = env(`${prefix}CLIENT_SECRET`);
  const signingKey = env("RLRPG_BRIDGE_SIGNING_KEY");
  if (!authUrl || !apiUrl || !secret || !signingKey) return null;
  const accessKey = env(`${prefix}ACCESS_KEY`);
  return {
    name,
    authUrl,
    apiUrl,
    signingKey,
    headers: {
      "X-Client-Id": env(`${prefix}CLIENT_ID`) || "bubble-games",
      "X-Client-Secret": secret,
      ...(accessKey ? { "X-Preprod-Key": accessKey } : {}),
    },
  };
}

async function exchange(target: Target, body: Record<string, unknown>) {
  const { code, codeVerifier } = body;
  if (typeof code !== "string" || typeof codeVerifier !== "string") {
    return fail(400, "invalid_body");
  }
  const res = await post(
    `${target.authUrl}/oauth/token`,
    target.headers,
    new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: CALLBACK,
      code_verifier: codeVerifier,
    }),
  );
  if (!res.ok) return fail(res.status >= 500 ? 502 : 400, "sign_in_refused");
  const tokens = await res.json();
  const userId = tokens?.user?.id;
  if (typeof userId !== "string" || !userId) return fail(502, "no_account");
  return Response.json({
    userId,
    username: tokens.user.username ?? "",
    refreshToken: tokens.refresh_token,
    bridgeToken: await sign(target, userId),
  }, { headers: { "Cache-Control": "no-store" } });
}

async function grant(target: Target, body: Record<string, unknown>) {
  const { bridgeToken, requestId } = body;
  if (typeof requestId !== "string" || !UUID.test(requestId)) {
    return fail(400, "invalid_request_id");
  }
  const userId = await verify(target, bridgeToken);
  if (!userId) return fail(401, "invalid_session");
  const res = await post(
    `${target.apiUrl}/skill/exp`,
    { ...target.headers, "Content-Type": "application/json" },
    JSON.stringify({
      userId,
      skill: SKILL,
      exp: EXP_PER_RUN,
      requestId: await requestIdOf(userId, requestId),
    }),
  );
  // A wrong client secret is the bridge's fault, not the phone's.
  if (res.status === 401) return fail(502, "bridge_refused");
  return new Response(await res.text(), {
    status: res.status,
    headers: { "Content-Type": "application/json" },
  });
}

async function revoke(target: Target, body: Record<string, unknown>) {
  const { refreshToken } = body;
  if (typeof refreshToken !== "string") return fail(400, "invalid_body");
  await post(
    `${target.authUrl}/oauth/revoke`,
    target.headers,
    new URLSearchParams({ token: refreshToken }),
  );
  return Response.json({});
}

const post = (
  url: string,
  headers: Record<string, string>,
  body: URLSearchParams | string,
) =>
  fetch(url, {
    method: "POST",
    headers,
    body,
    signal: AbortSignal.timeout(10_000),
  });

const hmacKey = (target: Target) =>
  crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(target.signingKey),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"],
  );

// The environment is signed too: a preprod session is worth nothing on prod.
const signedBytes = (target: Target, userId: string) =>
  new TextEncoder().encode(`rlrpg-bridge:${target.name}:${userId}`);

async function sign(target: Target, userId: string) {
  const mac = await crypto.subtle.sign(
    "HMAC",
    await hmacKey(target),
    signedBytes(target, userId),
  );
  return `${userId}.${hex(new Uint8Array(mac))}`;
}

async function verify(target: Target, token: unknown) {
  if (typeof token !== "string") return null;
  const dot = token.lastIndexOf(".");
  const userId = token.slice(0, dot);
  const mac = token.slice(dot + 1);
  if (dot < 1 || !/^[0-9a-f]{64}$/.test(mac)) return null;
  const bytes = new Uint8Array(
    mac.match(/../g)!.map((pair) => parseInt(pair, 16)),
  );
  const genuine = await crypto.subtle.verify(
    "HMAC",
    await hmacKey(target),
    bytes,
    signedBytes(target, userId),
  );
  return genuine ? userId : null;
}

// RLRPG's request ids are shared by all users: scoping them here stops a
// player from using up someone else's.
async function requestIdOf(userId: string, requestId: string) {
  const hash = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(`${userId}:${requestId.toLowerCase()}`),
  );
  const b = new Uint8Array(hash).slice(0, 16);
  b[6] = (b[6] & 0x0f) | 0x80;
  b[8] = (b[8] & 0x3f) | 0x80;
  const h = hex(b);
  return [
    h.slice(0, 8),
    h.slice(8, 12),
    h.slice(12, 16),
    h.slice(16, 20),
    h.slice(20),
  ].join("-");
}

const hex = (bytes: Uint8Array) =>
  [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
