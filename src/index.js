/*
 * Cloudflare Worker: admin auth + Stratum-over-WebSocket relay.
 *
 * Browsers cannot open raw TCP sockets, and Stratum is a TCP protocol. This
 * Worker opens an outbound TCP connection (cloudflare:sockets) to a fixed,
 * allow-listed mining pool and shuttles newline-delimited JSON between that
 * socket and a browser WebSocket.
 *
 * The relay is private. /auth/login checks the admin credentials held in
 * Worker secrets and issues a short-lived HMAC token. /ws rejects any request
 * that does not carry a valid token.
 *
 * It is intentionally NOT a general-purpose TCP proxy: only the host:port
 * pairs listed in ALLOWED_POOLS may be reached.
 */

import { connect } from 'cloudflare:sockets';

const DEFAULT_POOLS = 'eu.litecoinpool.org:3333,us.litecoinpool.org:3333,us2.litecoinpool.org:3333,www.mining-dutch.nl:3421';
const DEFAULT_AUTH_ORIGINS = 'https://comradeonboard.github.io,https://ltcminer.comradeonboard.workers.dev,http://localhost:8080,http://127.0.0.1:8080';
const TOKEN_TTL_SECONDS = 2 * 60 * 60;
const IDLE_TIMEOUT_MS = 5 * 60 * 1000;
const MAX_UPSTREAM_MSG = 64 * 1024;
const MAX_CLIENT_MSG = 8 * 1024;
const MAX_LOGIN_BODY = 2048;
const LOGIN_WINDOW_MS = 10 * 60 * 1000;
const LOGIN_MAX_FAILURES = 5;
const LOGIN_LOCK_MS = 15 * 60 * 1000;

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const loginAttempts = new Map();

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (url.pathname === '/ws') {
      return handleRelay(request, env, ctx);
    }
    if (url.pathname === '/auth/login' || url.pathname === '/auth/session') {
      return handleAuth(request, env, url.pathname);
    }
    if (url.pathname === '/healthz') {
      return new Response('ok\n', { headers: { 'content-type': 'text/plain; charset=utf-8' } });
    }
    if (env.ASSETS) return env.ASSETS.fetch(request);
    return new Response('Not found\n', { status: 404 });
  },
};

/* ------------------------------------------------------------------ */
/* Auth helpers                                                        */
/* ------------------------------------------------------------------ */

function authOrigins(env) {
  return (env.AUTH_ORIGINS || DEFAULT_AUTH_ORIGINS)
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function corsHeaders(request, env) {
  const origin = request.headers.get('Origin') || '';
  const headers = {
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Max-Age': '600',
    Vary: 'Origin',
  };
  if (origin && authOrigins(env).includes(origin)) {
    headers['Access-Control-Allow-Origin'] = origin;
  }
  return headers;
}

function jsonResponse(body, status, headers) {
  return new Response(JSON.stringify(body) + '\n', {
    status,
    headers: { ...headers, 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
  });
}

function bytesToBase64Url(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64UrlToBytes(value) {
  const padded = value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (value.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

async function hmacKey(secret) {
  return crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify'],
  );
}

async function signToken(env, username) {
  const now = Math.floor(Date.now() / 1000);
  const payload = { u: username, iat: now, exp: now + TOKEN_TTL_SECONDS };
  const body = bytesToBase64Url(encoder.encode(JSON.stringify(payload)));
  const signature = await crypto.subtle.sign('HMAC', await hmacKey(env.SESSION_SECRET), encoder.encode(body));
  return body + '.' + bytesToBase64Url(new Uint8Array(signature));
}

async function verifyToken(env, token) {
  if (!env.SESSION_SECRET || !token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [body, signature] = parts;
  try {
    const ok = await crypto.subtle.verify(
      'HMAC',
      await hmacKey(env.SESSION_SECRET),
      base64UrlToBytes(signature),
      encoder.encode(body),
    );
    if (!ok) return null;
    const payload = JSON.parse(decoder.decode(base64UrlToBytes(body)));
    if (!payload || typeof payload.exp !== 'number' || payload.exp <= Math.floor(Date.now() / 1000)) return null;
    if (payload.u !== (env.ADMIN_USER || 'comradeonboard')) return null;
    return payload;
  } catch {
    return null;
  }
}

async function safeEqual(a, b) {
  const left = new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(String(a))));
  const right = new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(String(b))));
  let diff = 0;
  for (let i = 0; i < left.length; i++) diff |= left[i] ^ right[i];
  return diff === 0;
}

function loginKey(request) {
  return request.headers.get('CF-Connecting-IP') || 'unknown';
}

function loginLockSeconds(key) {
  const entry = loginAttempts.get(key);
  if (!entry) return 0;
  const now = Date.now();
  if (entry.until && entry.until > now) return Math.ceil((entry.until - now) / 1000);
  if (now - entry.first > LOGIN_WINDOW_MS) {
    loginAttempts.delete(key);
    return 0;
  }
  return 0;
}

function recordLoginFailure(key) {
  const now = Date.now();
  const entry = loginAttempts.get(key);
  if (!entry || now - entry.first > LOGIN_WINDOW_MS) {
    loginAttempts.set(key, { first: now, count: 1, until: 0 });
    return;
  }
  entry.count += 1;
  if (entry.count >= LOGIN_MAX_FAILURES) entry.until = now + LOGIN_LOCK_MS;
}

async function handleAuth(request, env, path) {
  const cors = corsHeaders(request, env);
  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: cors });
  }

  if (path === '/auth/session') {
    if (request.method !== 'GET') return jsonResponse({ error: 'method not allowed' }, 405, cors);
    const authorization = request.headers.get('Authorization') || '';
    const bearer = authorization.startsWith('Bearer ') ? authorization.slice(7).trim() : '';
    const token = bearer || new URL(request.url).searchParams.get('token') || '';
    const payload = await verifyToken(env, token);
    if (!payload) return jsonResponse({ error: 'invalid or expired session' }, 401, cors);
    return jsonResponse({ ok: true, user: payload.u, exp: payload.exp }, 200, cors);
  }

  if (request.method !== 'POST') return jsonResponse({ error: 'method not allowed' }, 405, cors);

  if (!env.ADMIN_USER || !env.ADMIN_PASSWORD || !env.SESSION_SECRET) {
    return jsonResponse({ error: 'admin login is not configured' }, 503, cors);
  }

  const key = loginKey(request);
  const lockedFor = loginLockSeconds(key);
  if (lockedFor > 0) {
    return jsonResponse({ error: `too many attempts, try again in ${lockedFor}s` }, 429, cors);
  }

  const raw = await request.text();
  if (raw.length > MAX_LOGIN_BODY) return jsonResponse({ error: 'request too large' }, 413, cors);

  let body;
  try {
    body = JSON.parse(raw || '{}');
  } catch {
    return jsonResponse({ error: 'bad request' }, 400, cors);
  }

  const username = typeof body.username === 'string' ? body.username : '';
  const password = typeof body.password === 'string' ? body.password : '';
  if (!username || !password) {
    recordLoginFailure(key);
    return jsonResponse({ error: 'invalid username or password' }, 401, cors);
  }

  const userOk = await safeEqual(username, env.ADMIN_USER);
  const passOk = await safeEqual(password, env.ADMIN_PASSWORD);
  if (!userOk || !passOk) {
    recordLoginFailure(key);
    return jsonResponse({ error: 'invalid username or password' }, 401, cors);
  }

  loginAttempts.delete(key);
  const token = await signToken(env, username);
  return jsonResponse({ token, expiresIn: TOKEN_TTL_SECONDS, user: username }, 200, cors);
}

/* ------------------------------------------------------------------ */
/* Relay                                                               */
/* ------------------------------------------------------------------ */

function poolAllowlist(env) {
  return (env.ALLOWED_POOLS || DEFAULT_POOLS)
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

async function handleRelay(request, env, ctx) {
  if ((request.headers.get('Upgrade') || '').toLowerCase() !== 'websocket') {
    return new Response('Expected a WebSocket upgrade\n', { status: 426 });
  }

  const url = new URL(request.url);
  const token = url.searchParams.get('token') || '';
  if (!(await verifyToken(env, token))) {
    return new Response('Unauthorized\n', { status: 401, headers: { 'WWW-Authenticate': 'Bearer' } });
  }

  // Optional origin pinning: set ALLOWED_ORIGINS to a comma-separated list.
  const allowedOrigins = (env.ALLOWED_ORIGINS || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  if (allowedOrigins.length) {
    const origin = request.headers.get('Origin') || '';
    if (!allowedOrigins.includes(origin)) {
      return new Response('Origin not allowed\n', { status: 403 });
    }
  }

  const pool = (url.searchParams.get('pool') || env.DEFAULT_POOL || 'eu.litecoinpool.org:3333').trim();
  if (!poolAllowlist(env).includes(pool)) {
    return new Response(`Pool not allowed: ${pool}\n`, { status: 403 });
  }

  const separator = pool.lastIndexOf(':');
  const hostname = pool.slice(0, separator);
  const port = Number(pool.slice(separator + 1));
  if (!hostname || !Number.isInteger(port) || port <= 0 || port > 65535) {
    return new Response('Bad pool address\n', { status: 400 });
  }

  let socket;
  try {
    socket = connect({ hostname, port });
  } catch (err) {
    return new Response(`Upstream connect failed: ${err.message}\n`, { status: 502 });
  }

  const pair = new WebSocketPair();
  const [client, server] = Object.values(pair);
  server.accept();

  let closed = false;
  let idleTimer = null;
  let writer;
  let writeChain = Promise.resolve();

  const shutdown = (code, reason) => {
    if (closed) return;
    closed = true;
    clearTimeout(idleTimer);
    try { server.close(code, reason); } catch {}
    try { writer && writer.close().catch(() => {}); } catch {}
    try { socket.close().catch(() => {}); } catch {}
  };

  const touchIdle = () => {
    clearTimeout(idleTimer);
    idleTimer = setTimeout(() => shutdown(1000, 'idle timeout'), IDLE_TIMEOUT_MS);
  };
  touchIdle();

  try {
    writer = socket.writable.getWriter();
  } catch (err) {
    shutdown(1011, 'upstream not writable');
    return new Response(null, { status: 101, webSocket: client });
  }

  server.addEventListener('message', (event) => {
    const data = event.data;
    let bytes;
    if (typeof data === 'string') {
      if (data.length > MAX_CLIENT_MSG) return shutdown(1009, 'message too large');
      bytes = encoder.encode(data);
    } else if (data instanceof ArrayBuffer) {
      if (data.byteLength > MAX_CLIENT_MSG) return shutdown(1009, 'message too large');
      bytes = new Uint8Array(data);
    } else {
      return shutdown(1003, 'unsupported frame');
    }
    touchIdle();
    writeChain = writeChain
      .then(() => writer.write(bytes))
      .catch(() => shutdown(1011, 'upstream write failed'));
  });

  server.addEventListener('close', () => shutdown(1000, 'client closed'));
  server.addEventListener('error', () => shutdown(1011, 'client error'));

  const pump = (async () => {
    const reader = socket.readable.getReader();
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        if (value.byteLength > MAX_UPSTREAM_MSG) {
          shutdown(1009, 'upstream message too large');
          break;
        }
        touchIdle();
        // Stratum is ASCII JSON. Decode so the browser receives text frames.
        try { server.send(decoder.decode(value)); } catch { break; }
      }
    } catch {
      // fall through to close
    } finally {
      try { reader.releaseLock(); } catch {}
      shutdown(1011, 'pool closed');
    }
  })();

  // Keep reading from the pool for the lifetime of the WebSocket. The pending
  // read keeps the isolate alive; no waitUntil() needed (and its 30s cap would
  // cut long sessions short).
  pump.catch(() => {});
  return new Response(null, { status: 101, webSocket: client });
}
