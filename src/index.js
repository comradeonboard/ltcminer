/*
 * Cloudflare Worker: static site + Stratum-over-WebSocket relay.
 *
 * Browsers cannot open raw TCP sockets, and Stratum is a TCP protocol. This
 * Worker opens an outbound TCP connection (cloudflare:sockets) to a fixed,
 * allow-listed mining pool and shuttles newline-delimited JSON between that
 * socket and a browser WebSocket.
 *
 * It is intentionally NOT a general-purpose TCP proxy: only the host:port
 * pairs listed in ALLOWED_POOLS may be reached.
 */

import { connect } from 'cloudflare:sockets';

const DEFAULT_POOLS = 'eu.litecoinpool.org:3333,us.litecoinpool.org:3333,us2.litecoinpool.org:3333,www.mining-dutch.nl:3421';
const IDLE_TIMEOUT_MS = 5 * 60 * 1000;
const MAX_UPSTREAM_MSG = 64 * 1024;
const MAX_CLIENT_MSG = 8 * 1024;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (url.pathname === '/ws') {
      return handleRelay(request, env, ctx);
    }
    if (url.pathname === '/healthz') {
      return new Response('ok\n', { headers: { 'content-type': 'text/plain; charset=utf-8' } });
    }
    if (env.ASSETS) return env.ASSETS.fetch(request);
    return new Response('Not found\n', { status: 404 });
  },
};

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

  const url = new URL(request.url);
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
