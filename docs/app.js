/*
 * LTC Miner - real scrypt Stratum client.
 *
 * There is no simulator here. The only way this page produces a share is by
 * running Litecoin's scrypt proof of work in Web Workers and handing the
 * result to a real pool through the Cloudflare Worker relay.
 */

import {
  sha256d,
  hexToBytes,
  bytesToHex,
  difficultyFromDisplayHex,
  targetFromDifficulty,
} from './scrypt.js';
import { bootAuth, getToken, requireToken } from './auth.js';

const $ = (sel) => document.querySelector(sel);

const MAX_NONCE = 0x100000000;
const STORAGE_KEY = 'ltcminer.settings';
const COIN = 'LTC';

const state = {
  running: false,
  workers: [],
  threadCount: Math.min(4, navigator.hardwareConcurrency || 2),
  startedAt: 0,
  totalHashes: 0,
  accepted: 0,
  rejected: 0,
  submitted: 0,
  bestShare: 0,
  rate: 0,
  samples: [],
  nonce: 0,
  header: null,
  lastDispatch: null,
  shares: [],
  workerName: '1',
  pool: {
    en1: null,
    en2Size: 4,
    en2Counter: 0,
    difficulty: 1,
    lastNotify: null,
  },
};

const pool = state.pool;
const shareById = new Map();
let stratum = null;

/* ------------------------------------------------------------------ */
/* Header construction                                                 */
/* ------------------------------------------------------------------ */

/** Write 4 bytes of an 8-char big-endian hex word in little-endian order. */
function writeWordLE(out, offset, hex) {
  for (let i = 0; i < 4; i++) {
    out[offset + i] = parseInt(hex.substr(2 * (3 - i), 2), 16);
  }
}

/** Reverse the bytes of each 4-byte word (stratum prevhash -> header order). */
function prevhashToHeader(hex) {
  const src = hexToBytes(hex);
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i += 4) {
    out[i] = src[i + 3];
    out[i + 1] = src[i + 2];
    out[i + 2] = src[i + 1];
    out[i + 3] = src[i];
  }
  return out;
}

/**
 * Litecoin's merkle tree (and coinbase transaction id) still uses double
 * SHA-256. Only the final block hash switches to scrypt.
 */
function merkleRoot(coinbaseHex, branches) {
  let root = sha256d(hexToBytes(coinbaseHex));
  for (const branch of branches) {
    const joined = new Uint8Array(64);
    joined.set(root, 0);
    joined.set(hexToBytes(branch), 32);
    root = sha256d(joined);
  }
  return root;
}

/* ------------------------------------------------------------------ */
/* Workers                                                             */
/* ------------------------------------------------------------------ */

function stopWorkers() {
  for (const w of state.workers) {
    try { w.postMessage({ type: 'stop' }); } catch {}
    w.terminate();
  }
  state.workers = [];
}

function spawnWorkers(count) {
  stopWorkers();
  for (let i = 0; i < count; i++) {
    const worker = new Worker(new URL('./miner-worker.js', import.meta.url), { type: 'module' });
    worker.onmessage = onWorkerMessage;
    worker.onerror = (e) => log(`worker error: ${e.message || 'unknown'}`, 'err');
    state.workers.push(worker);
  }
  state.threadCount = count;
}

function onWorkerMessage(ev) {
  const msg = ev.data || {};

  if (msg.type === 'hashrate') {
    const now = performance.now();
    state.totalHashes += msg.hashes;
    state.nonce = msg.nonce;
    state.samples.push({ t: now, total: state.totalHashes });
    while (state.samples.length > 2 && now - state.samples[0].t > 6000) state.samples.shift();
    return;
  }

  if (msg.type === 'share') {
    handleShare(msg);
    return;
  }

  if (msg.type === 'exhausted') {
    const now = Date.now();
    if (now - (state.lastExhaust || 0) < 1500) return;
    state.lastExhaust = now;

    if (pool.lastNotify) {
      if (pool.en2Size > 0) {
        const max = 256 ** pool.en2Size;
        pool.en2Counter = (pool.en2Counter + 1) % max;
      }
      buildPoolJob(pool.lastNotify);
      log('nonce space swept - rolling extranonce2', 'info');
    }
  }
}

/* ------------------------------------------------------------------ */
/* Job dispatch                                                        */
/* ------------------------------------------------------------------ */

function dispatchJob({ header, target, jobId, extranonce2, ntime, difficulty }) {
  state.header = header.slice();
  state.lastDispatch = null;
  state.nonce = 0;

  // scrypt hashes the whole header, so the worker receives all 80 bytes.
  const header80 = Array.from(header);
  header80[76] = header80[77] = header80[78] = header80[79] = 0;

  const message = {
    type: 'job',
    header: header80,
    target: target.toString(),
    jobId,
    extranonce2,
    ntime,
    difficulty,
  };

  state.lastDispatch = message;
  sendJobs();
  renderHeader();
}

/**
 * Give every worker a disjoint slice of the 32-bit nonce space, otherwise all
 * threads would grind the exact same nonces.
 */
function sendJobs() {
  const payload = state.lastDispatch;
  if (!payload) return;
  const count = state.workers.length || 1;
  const span = Math.floor(MAX_NONCE / count);
  state.workers.forEach((worker, index) => {
    const start = index * span;
    const end = index === count - 1 ? MAX_NONCE : start + span;
    worker.postMessage({ ...payload, workerIndex: index, nonceStart: start, nonceEnd: end });
  });
}

function buildPoolJob(notify) {
  const [, prevhash, coinb1, coinb2, branches, version, nbits, ntime] = notify;
  if (pool.en1 === null || pool.en1 === undefined) return;

  const en2 = pool.en2Counter.toString(16).padStart(pool.en2Size * 2, '0');
  const coinbase = coinb1 + pool.en1 + en2 + coinb2;
  const root = merkleRoot(coinbase, branches);

  const header = new Uint8Array(80);
  writeWordLE(header, 0, version);
  header.set(prevhashToHeader(prevhash), 4);
  header.set(root, 36);
  writeWordLE(header, 68, ntime);
  writeWordLE(header, 72, nbits);

  dispatchJob({
    header,
    target: targetFromDifficulty(pool.difficulty),
    jobId: notify[0],
    extranonce2: en2,
    ntime,
    difficulty: pool.difficulty,
  });
}

/* ------------------------------------------------------------------ */
/* Share handling                                                      */
/* ------------------------------------------------------------------ */

function handleShare(msg) {
  const diff = difficultyFromDisplayHex(msg.hash);
  if (diff > state.bestShare) state.bestShare = diff;

  const share = {
    id: null,
    status: 'pending',
    hash: msg.hash,
    nonce: msg.nonce,
    difficulty: diff,
    time: Date.now(),
    error: null,
  };

  state.shares.unshift(share);
  if (state.shares.length > 40) state.shares.length = 40;
  state.submitted++;

  if (stratum) {
    const id = stratum.submit(msg);
    if (id !== null) {
      share.id = id;
      shareById.set(id, share);
    }
  }

  log(`share submitted · diff ${fmtDiff(diff)} · ${msg.hash.slice(0, 24)}…`, 'share');
  renderShares();
}

function onShareResult(id, ok, error) {
  const share = shareById.get(id);
  shareById.delete(id);
  if (!share) return;

  if (ok) {
    share.status = 'accepted';
    state.accepted++;
    log('share accepted ✓', 'ok');
  } else {
    share.status = 'rejected';
    share.error = error ? JSON.stringify(error) : 'rejected';
    state.rejected++;
    log(`share rejected: ${share.error}`, 'err');
  }
  renderShares();
}

/* ------------------------------------------------------------------ */
/* Stratum client                                                      */
/* ------------------------------------------------------------------ */

class Stratum {
  constructor({ url, username, password, fallbackUsername }) {
    this.url = url;
    this.username = username;
    this.password = password || 'x';
    this.fallbackUsername = fallbackUsername || '';
    this.ws = null;
    this.buffer = '';
    this.nextId = 1;
    this.pending = new Map();
    this.retries = 0;
    this.retryTimer = null;
    this.alive = false;
    this.ready = false;
    this.onShareResult = null;
  }

  connect() {
    this.alive = true;
    this.ready = false;
    pool.en1 = null;
    pool.lastNotify = null;
    pool.en2Counter = 0;
    setStatus('connecting', 'warn');
    let safeUrl = this.url;
    try {
      const parsed = new URL(this.url);
      parsed.searchParams.delete('token');
      safeUrl = parsed.toString();
    } catch {}
    log(`connecting to relay ${safeUrl}`, 'info');

    let ws;
    try {
      ws = new WebSocket(this.url);
    } catch (e) {
      log(`websocket error: ${e.message}`, 'err');
      this.retry();
      return;
    }
    this.ws = ws;
    ws.binaryType = 'arraybuffer';

    ws.onopen = () => {
      this.retries = 0;
      log('relay connected, subscribing…', 'ok');
      this.request('mining.subscribe', [`ltcminer/1.0`]);
    };

    ws.onmessage = (ev) => this.onData(ev.data);

    ws.onerror = () => log('relay socket error', 'err');

    ws.onclose = (ev) => {
      this.ready = false;
      log(`relay closed (${ev.code}${ev.reason ? ' ' + ev.reason : ''})`, 'warn');
      if (this.alive && !getToken()) {
        log('session expired, stopping miner', 'err');
        stop();
        requireToken();
        return;
      }
      if (state.running) setStatus('disconnected', 'err');
      if (this.alive) this.retry();
    };
  }

  retry() {
    if (!this.alive) return;
    this.retries += 1;
    const delay = Math.min(30000, 1000 * 2 ** Math.min(this.retries, 5));
    log(`reconnecting in ${(delay / 1000).toFixed(0)}s…`, 'warn');
    clearTimeout(this.retryTimer);
    this.retryTimer = setTimeout(() => this.connect(), delay);
  }

  close() {
    this.alive = false;
    this.ready = false;
    clearTimeout(this.retryTimer);
    if (this.ws) {
      try { this.ws.close(); } catch {}
      this.ws = null;
    }
  }

  request(method, params) {
    const id = this.nextId++;
    this.pending.set(id, method);
    this.send({ id, method, params });
    return id;
  }

  send(obj) {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
    this.ws.send(JSON.stringify(obj) + '\n');
  }

  onData(data) {
    if (typeof data !== 'string') {
      try {
        data = new TextDecoder().decode(data instanceof ArrayBuffer ? data : new Uint8Array(data));
      } catch {
        return;
      }
    }
    this.buffer += data;
    let idx;
    while ((idx = this.buffer.indexOf('\n')) >= 0) {
      const line = this.buffer.slice(0, idx).trim();
      this.buffer = this.buffer.slice(idx + 1);
      if (!line) continue;
      let msg;
      try { msg = JSON.parse(line); } catch { log(`bad pool JSON: ${line.slice(0, 80)}`, 'err'); continue; }
      this.handle(msg);
    }
  }

  handle(msg) {
    // Responses carry an id and no method; pool-initiated requests carry both.
    if (msg.id !== undefined && msg.id !== null && !msg.method) {
      const method = this.pending.get(msg.id);
      this.pending.delete(msg.id);

      if (method === 'mining.subscribe') {
        this.onSubscribe(msg);
      } else if (method === 'mining.authorize') {
        if (msg.result === true || msg.result === 'true' || (msg.result === null && !msg.error)) {
          this.authorized();
        } else if (this.fallbackUsername && this.username !== this.fallbackUsername) {
          this.username = this.fallbackUsername;
          this.fallbackUsername = '';
          log('device worker was not accepted, retrying with worker 1', 'warn');
          this.request('mining.authorize', [this.username, this.password]);
        } else {
          log(`authorize rejected: ${JSON.stringify(msg.error)}`, 'err');
          setStatus('authorize failed', 'err');
        }
      } else if (method === 'mining.submit') {
        const ok = !msg.error;
        if (this.onShareResult) this.onShareResult(msg.id, ok, msg.error);
      } else if (msg.error) {
        log(`${method} error: ${JSON.stringify(msg.error)}`, 'err');
      }
      return;
    }

    if (!msg.method) return;
    const params = msg.params || [];

    switch (msg.method) {
      case 'mining.set_difficulty':
        pool.difficulty = Number(params[0]) || 1;
        log(`pool difficulty set to ${fmtDiff(pool.difficulty)}`, 'info');
        if (pool.lastNotify) buildPoolJob(pool.lastNotify);
        break;
      case 'mining.notify':
        pool.lastNotify = params;
        if (pool.en1 === null) log('job arrived before subscribe completed', 'warn');
        buildPoolJob(params);
        break;
      case 'mining.set_extranonce':
        pool.en1 = params[0];
        pool.en2Size = Number(params[1]) || 4;
        pool.en2Counter = 0;
        log(`extranonce1 = ${pool.en1} (${pool.en2Size} byte extranonce2)`, 'info');
        if (pool.lastNotify) buildPoolJob(pool.lastNotify);
        break;
      case 'client.get_version':
        if (msg.id !== undefined) this.send({ id: msg.id, result: 'ltcminer/1.0', error: null });
        break;
      case 'client.show_message':
        log(`pool: ${params[0]}`, 'info');
        break;
      case 'mining.ping':
        if (msg.id !== undefined && msg.id !== null) this.send({ id: msg.id, result: 'pong', error: null });
        break;
      default:
        // Answer unknown requests so the pool does not stall the session.
        if (msg.id !== undefined && msg.id !== null) this.send({ id: msg.id, result: null, error: null });
        break;
    }
  }

  onSubscribe(msg) {
    if (msg.error) {
      log(`subscribe failed: ${JSON.stringify(msg.error)}`, 'err');
      setStatus('subscribe failed', 'err');
      return;
    }
    const r = msg.result || [];
    let en1 = null;
    let size = 4;
    if (typeof r[1] === 'string') {
      en1 = r[1];
      size = Number(r[2]) || 4;
    } else if (typeof r[0] === 'string') {
      en1 = r[0];
      size = Number(r[1]) || 4;
    }
    if (en1 === null) {
      log(`unexpected subscribe result: ${JSON.stringify(r)}`, 'err');
      return;
    }
    pool.en1 = en1;
    pool.en2Size = size;
    pool.en2Counter = 0;
    log(`subscribed · extranonce1 ${en1} · extranonce2 ${size} bytes`, 'ok');
    if (pool.lastNotify) buildPoolJob(pool.lastNotify);
    this.request('mining.authorize', [this.username, this.password]);
  }

  authorized() {
    this.ready = true;
    setStatus('mining', 'ok');
    log(`authorized as ${this.username}`, 'ok');
  }

  submit(share) {
    if (!this.ready) return null;
    return this.request('mining.submit', [
      this.username,
      share.jobId,
      share.extranonce2,
      share.ntime,
      (share.nonce >>> 0).toString(16).padStart(8, '0'),
    ]);
  }
}

/* ------------------------------------------------------------------ */
/* Start / stop                                                        */
/* ------------------------------------------------------------------ */

function start() {
  if (state.running) return;
  if (!requireToken()) return;

  const cfg = poolConfig();
  if (!cfg) return;

  state.running = true;
  state.startedAt = Date.now();
  state.samples = [];
  state.totalHashes = 0;
  state.bestShare = 0;
  state.accepted = 0;
  state.rejected = 0;
  state.submitted = 0;
  state.rate = 0;
  state.nonce = 0;
  shareById.clear();

  spawnWorkers(state.threadCount);
  log(`starting ${state.threadCount} scrypt thread${state.threadCount > 1 ? 's' : ''}`, 'info');

  stratum = new Stratum(cfg);
  stratum.onShareResult = onShareResult;
  stratum.connect();

  renderControls();
}

function stop() {
  state.running = false;
  stopWorkers();
  if (stratum) {
    stratum.close();
    stratum = null;
  }
  for (const share of state.shares) {
    if (share.status === 'pending') share.status = 'unconfirmed';
  }
  shareById.clear();
  setStatus('idle', 'muted');
  renderControls();
  renderShares();
  log('stopped', 'info');
}

function toggle() {
  state.running ? stop() : start();
}

/* ------------------------------------------------------------------ */
/* Rendering                                                           */
/* ------------------------------------------------------------------ */

const fmtInt = (n) => Math.round(n).toLocaleString('en-US');
const fmtDiff = (d) => {
  if (!isFinite(d)) return '∞';
  if (d >= 1e6) return d.toExponential(2);
  if (d >= 1) return d.toFixed(2);
  if (d >= 0.001) return d.toFixed(4);
  return d.toExponential(2);
};
const fmtRate = (r) => {
  if (r >= 1e9) return [ (r / 1e9).toFixed(2), 'GH/s' ];
  if (r >= 1e6) return [ (r / 1e6).toFixed(2), 'MH/s' ];
  if (r >= 1e3) return [ (r / 1e3).toFixed(2), 'kH/s' ];
  return [ r.toFixed(1), 'H/s' ];
};

function setStatus(text, tone) {
  const el = $('#status');
  if (!el) return;
  el.textContent = text;
  const dot = $('#dot');
  if (dot) dot.className = 'dot ' + (tone || 'muted');
}

function log(text, kind = 'info') {
  const box = $('#log');
  if (!box) return;
  const line = document.createElement('div');
  line.className = 'line ' + kind;
  const t = new Date().toLocaleTimeString('en-GB', { hour12: false });
  line.innerHTML = `<span class="t">${t}</span> <span class="m">${escapeHtml(text)}</span>`;
  box.prepend(line);
  while (box.childElementCount > 160) box.lastElementChild.remove();
}

function escapeHtml(s) {
  return s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function renderHeader() {
  const h = state.header;
  if (!h) return;
  const fields = [
    ['version', 0, 4],
    ['prev', 4, 32],
    ['merkle', 36, 32],
    ['time', 68, 4],
    ['bits', 72, 4],
    ['nonce', 76, 4],
  ];
  for (const [name, off, len] of fields) {
    const el = $(`#f-${name}`);
    if (!el) continue;
    let bytes = h.slice(off, off + len);
    if (name === 'nonce') {
      const n = state.nonce >>> 0;
      bytes = new Uint8Array([n & 255, (n >>> 8) & 255, (n >>> 16) & 255, (n >>> 24) & 255]);
    }
    el.textContent = bytesToHex(bytes);
  }
  if (state.lastDispatch) {
    const target = BigInt(state.lastDispatch.target);
    const hex = target.toString(16).padStart(64, '0');
    $('#target-hex').textContent = hex.slice(0, 16) + '…' + hex.slice(-16);
    const bits = target.toString(2).length;
    const lz = Math.max(0, 256 - bits);
    $('#bar-fill').style.width = `${(lz / 256) * 100}%`;
    $('#bar-note').textContent = `${lz} leading zero bits`;
    $('#target-bits').textContent = `2^${bits}`;
  }
}

function renderStats() {
  if (!$('#hashrate')) return;
  const [rate, unit] = fmtRate(state.running ? state.rate : 0);
  $('#hashrate').textContent = rate;
  $('#hashrate-unit').textContent = unit;

  $('#total-hashes').textContent = state.totalHashes >= 1e6
    ? state.totalHashes.toExponential(3)
    : fmtInt(state.totalHashes);

  const pending = state.shares.filter((s) => s.status === 'pending').length;
  $('#shares-count').textContent =
    fmtInt(state.accepted) +
    (state.rejected ? ` (${state.rejected} rej)` : '') +
    (pending ? ` · ${pending} pending` : '');

  $('#best-share').textContent = state.bestShare ? fmtDiff(state.bestShare) : '-';

  const secs = state.running ? Math.floor((Date.now() - state.startedAt) / 1000) : 0;
  $('#uptime').textContent = [Math.floor(secs / 3600), Math.floor(secs / 60) % 60, secs % 60]
    .map((v) => String(v).padStart(2, '0')).join(':');
}

function renderShares() {
  const box = $('#shares');
  if (!box) return;
  if (!state.shares.length) {
    box.innerHTML = '<p class="empty">No shares yet. Start mining - scrypt is slow, so the first share can take a while.</p>';
    return;
  }
  box.innerHTML = state.shares.map((s) => `
    <article class="block ${s.status}">
      <div class="bh">
        <span class="height">${statusLabel(s.status)}</span>
        <span class="reward">diff ${fmtDiff(s.difficulty)}</span>
      </div>
      <code class="hash">${s.hash}</code>
      <div class="meta">nonce ${s.nonce} · ${new Date(s.time).toLocaleTimeString('en-GB')}${s.error ? ' · ' + escapeHtml(s.error) : ''}</div>
    </article>`).join('');
}

function statusLabel(status) {
  return {
    pending: 'pending…',
    accepted: 'accepted ✓',
    rejected: 'rejected ✕',
    unconfirmed: 'unconfirmed',
  }[status] || status;
}

function renderControls() {
  const btn = $('#toggle');
  if (!btn) return;
  btn.textContent = state.running ? '■ Stop' : '▶ Start mining';
  btn.classList.toggle('stop', state.running);
}

/* ------------------------------------------------------------------ */
/* Live market, expected earnings, withdrawal planner                  */
/* ------------------------------------------------------------------ */

const LTC_API = 'https://www.litecoinpool.org/api';
const LTC_BLOCK_REWARD = 6.25;
const PLAN_KEY = 'ltcminer.plan.v1';

const market = {
  data: null,
  fetchedAt: 0,
  error: '',
};

function fmtHashRate(hps) {
  if (!isFinite(hps) || hps <= 0) return '0 H/s';
  const units = [
    [1e15, 'PH/s'],
    [1e12, 'TH/s'],
    [1e9, 'GH/s'],
    [1e6, 'MH/s'],
    [1e3, 'kH/s'],
    [1, 'H/s'],
  ];
  for (const [scale, unit] of units) {
    if (hps >= scale) return `${(hps / scale).toFixed(2)} ${unit}`;
  }
  return `${hps.toFixed(1)} H/s`;
}

function fmtLtcAmount(n) {
  if (!isFinite(n)) return '-';
  if (n === 0) return '0';
  const abs = Math.abs(n);
  if (abs < 1e-6) return n.toExponential(2);
  if (abs < 1) return n.toFixed(8);
  return n.toFixed(4);
}

function fmtUsdAmount(n) {
  if (!isFinite(n)) return '-';
  if (n === 0) return '$0.00';
  if (Math.abs(n) < 0.01) return '< $0.01';
  return '$' + n.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
}

function fmtPct(n) {
  if (!isFinite(n)) return '-';
  if (n === 0) return '0%';
  if (Math.abs(n) < 0.0001) return n.toExponential(2) + '%';
  return n.toFixed(4) + '%';
}

async function refreshMarket() {
  const stamp = $('#market-updated');
  try {
    const res = await fetch(LTC_API, { cache: 'no-store' });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const data = await res.json();
    market.data = data;
    market.fetchedAt = Date.now();
    market.error = '';
    renderMarket();
    renderEarnings();
  } catch (err) {
    market.error = err.message || 'fetch failed';
    if (stamp) stamp.textContent = 'unavailable, retrying…';
  }
}

function renderMarket() {
  const d = market.data;
  if (!d) return;
  const pool = d.pool || {};
  const net = d.network || {};
  const mkt = d.market || {};
  const netH = Number(net.hash_rate) * 1000;
  const poolH = Number(pool.hash_rate) * 1000;

  $('#m-price').textContent = mkt.ltc_usd
    ? '$' + Number(mkt.ltc_usd).toLocaleString('en-US', { maximumFractionDigits: 2 })
    : '-';
  $('#m-network').textContent = fmtHashRate(netH);
  $('#m-pool').textContent = fmtHashRate(poolH);
  $('#m-diff').textContent = net.difficulty ? fmtDiff(Number(net.difficulty)) : '-';
  $('#m-block').textContent = net.block_number ? fmtInt(Number(net.block_number)) : '-';
  $('#m-blocktime').textContent = net.time_per_block ? fmtInt(Number(net.time_per_block)) + ' s' : '-';
  $('#m-users').textContent = pool.active_users ? fmtInt(Number(pool.active_users)) : '-';
  $('#m-workers').textContent = pool.active_workers ? fmtInt(Number(pool.active_workers)) : '-';

  const stamp = $('#market-updated');
  if (stamp) {
    stamp.textContent = 'updated ' + new Date(market.fetchedAt).toLocaleTimeString('en-GB', { hour12: false });
  }
}

function renderEarnings() {
  const rateInput = $('#calc-rate');
  if (!rateInput) return;
  const unit = Number($('#calc-unit').value) || 1;
  const hps = Math.max(0, Number(rateInput.value) || 0) * unit;
  const d = market.data;
  const net = d && d.network ? d.network : null;
  const price = d && d.market ? Number(d.market.ltc_usd) || 0 : 0;

  if (!net || !net.hash_rate || !net.time_per_block || hps <= 0) {
    for (const id of ['calc-ltc-day', 'calc-usd-day', 'calc-ltc-month', 'calc-share']) {
      $('#' + id).textContent = '-';
    }
    return;
  }

  const networkH = Number(net.hash_rate) * 1000;
  const blockTime = Number(net.time_per_block) || 150;
  const blocksPerDay = 86400 / blockTime;
  const dailyLtc = (hps / networkH) * LTC_BLOCK_REWARD * blocksPerDay;
  const monthlyLtc = dailyLtc * 30.4375;
  const dailyUsd = dailyLtc * price;
  const share = (hps / networkH) * 100;

  $('#calc-ltc-day').textContent = fmtLtcAmount(dailyLtc);
  $('#calc-usd-day').textContent = fmtUsdAmount(dailyUsd);
  $('#calc-ltc-month').textContent = fmtLtcAmount(monthlyLtc);
  $('#calc-share').textContent = fmtPct(share);
}

function setCalcRate(hps) {
  if (!isFinite(hps) || hps <= 0) return false;
  const units = [
    [1e15, '1000000000000000'],
    [1e12, '1000000000000'],
    [1e9, '1000000000'],
    [1e6, '1000000'],
    [1e3, '1000'],
    [1, '1'],
  ];
  for (const [scale, value] of units) {
    if (hps >= scale) {
      $('#calc-rate').value = (hps / scale).toFixed(2);
      $('#calc-unit').value = value;
      renderEarnings();
      return true;
    }
  }
  return false;
}

const plan = {
  b0: 0,
  current: 0,
  withdrawPct: 50,
  floorPct: 10,
  ceilingPct: 30,
  state: 'idle',
  log: [],
};

function clamp(n, lo, hi) {
  return Math.min(hi, Math.max(lo, n));
}

function planNumbers() {
  return {
    b0: Math.max(0, Number($('#plan-b0').value) || 0),
    current: Math.max(0, Number($('#plan-current').value) || 0),
    withdrawPct: clamp(Number($('#plan-withdraw').value) || 50, 1, 100),
    floorPct: clamp(Number($('#plan-floor').value) || 10, 1, 99),
    ceilingPct: clamp(Number($('#plan-ceiling').value) || 30, 1, 100),
  };
}

function syncPlanFromInputs() {
  const n = planNumbers();
  plan.b0 = n.b0;
  plan.current = n.current;
  plan.withdrawPct = n.withdrawPct;
  plan.floorPct = n.floorPct;
  plan.ceilingPct = n.ceilingPct;
}

function evaluatePlan() {
  if (!(plan.b0 > 0)) {
    plan.state = 'idle';
    return { action: 'idle', amount: 0 };
  }

  const floor = plan.b0 * (plan.floorPct / 100);
  const ceiling = plan.b0 * (plan.ceilingPct / 100);
  if (plan.state === 'idle') plan.state = 'armed';

  if (plan.state === 'paused') {
    if (plan.current >= ceiling) {
      plan.state = 'armed';
      return { action: 'withdraw', amount: plan.current * (plan.withdrawPct / 100), resumed: true };
    }
    return { action: 'wait', amount: 0, target: ceiling };
  }

  if (plan.current <= floor) {
    plan.state = 'paused';
    return { action: 'pause', amount: 0, target: ceiling };
  }

  return { action: 'withdraw', amount: plan.current * (plan.withdrawPct / 100) };
}

function trimNum(n) {
  if (!isFinite(n)) return '0';
  return String(Number(n.toFixed(8)));
}

function renderPlan() {
  const status = $('#plan-status');
  if (!status) return;
  evaluatePlan();
  status.className = 'stat ' + plan.state;

  const floor = plan.b0 * (plan.floorPct / 100);
  const ceiling = plan.b0 * (plan.ceilingPct / 100);

  if (plan.state === 'idle') {
    status.textContent = 'idle';
    $('#plan-message').textContent = 'Enter your current balance, then press Start plan.';
  } else if (plan.state === 'paused') {
    status.textContent = 'PAUSED';
    $('#plan-message').textContent =
      `Balance ${fmtLtcAmount(plan.current)} is at or below the pause floor ${fmtLtcAmount(floor)}. ` +
      `Wait until it reaches ${fmtLtcAmount(ceiling)} before withdrawing again.`;
  } else {
    status.textContent = 'WITHDRAW NOW';
    const amount = plan.current * (plan.withdrawPct / 100);
    $('#plan-message').textContent =
      `Balance ${fmtLtcAmount(plan.current)} is above the pause floor ${fmtLtcAmount(floor)}. ` +
      `Withdraw ${plan.withdrawPct}% = ${fmtLtcAmount(amount)}, then press Record withdrawal.`;
  }

  if (document.activeElement !== $('#plan-b0')) $('#plan-b0').value = trimNum(plan.b0);
  if (document.activeElement !== $('#plan-current')) $('#plan-current').value = trimNum(plan.current);
  if (document.activeElement !== $('#plan-withdraw')) $('#plan-withdraw').value = String(plan.withdrawPct);
  if (document.activeElement !== $('#plan-floor')) $('#plan-floor').value = String(plan.floorPct);
  if (document.activeElement !== $('#plan-ceiling')) $('#plan-ceiling').value = String(plan.ceilingPct);

  renderPlanLog();
}

function renderPlanLog() {
  const box = $('#plan-log');
  if (!box) return;
  if (!plan.log.length) {
    box.innerHTML = '';
    return;
  }
  box.innerHTML = plan.log.map((e) => {
    const when = new Date(e.t).toLocaleTimeString('en-GB', { hour12: false });
    if (e.type === 'wd') {
      return `<div class="entry wd"><span class="when">${when}</span><span>withdrew ${fmtLtcAmount(e.amount)} · ${fmtLtcAmount(e.before)} to ${fmtLtcAmount(e.after)}</span></div>`;
    }
    if (e.type === 'pause') {
      return `<div class="entry pause"><span class="when">${when}</span><span>paused · ${escapeHtml(e.note || '')}</span></div>`;
    }
    if (e.type === 'resume') {
      return `<div class="entry resume"><span class="when">${when}</span><span>resumed · ${escapeHtml(e.note || '')}</span></div>`;
    }
    return '';
  }).join('');
}

function savePlan() {
  try {
    localStorage.setItem(PLAN_KEY, JSON.stringify({
      b0: plan.b0,
      current: plan.current,
      withdrawPct: plan.withdrawPct,
      floorPct: plan.floorPct,
      ceilingPct: plan.ceilingPct,
      state: plan.state,
      log: plan.log.slice(0, 30),
    }));
  } catch {}
}

function loadPlan() {
  try {
    const s = JSON.parse(localStorage.getItem(PLAN_KEY) || 'null');
    if (!s) return;
    plan.b0 = Number(s.b0) || 0;
    plan.current = Number(s.current) || 0;
    plan.withdrawPct = Number(s.withdrawPct) || 50;
    plan.floorPct = Number(s.floorPct) || 10;
    plan.ceilingPct = Number(s.ceilingPct) || 30;
    plan.state = ['idle', 'armed', 'paused'].includes(s.state) ? s.state : 'idle';
    plan.log = Array.isArray(s.log) ? s.log.slice(0, 30) : [];
  } catch {}
}

function startPlan() {
  syncPlanFromInputs();
  if (!(plan.current > 0)) {
    $('#plan-message').textContent = 'Enter a current balance greater than zero first.';
    return;
  }
  plan.b0 = plan.current;
  plan.state = 'armed';
  plan.log = [];
  evaluatePlan();
  savePlan();
  renderPlan();
  log(`planner: started at ${fmtLtcAmount(plan.b0)} LTC`, 'info');
}

function updatePlan() {
  syncPlanFromInputs();
  const before = plan.state;
  evaluatePlan();
  if (before === 'paused' && plan.state === 'armed') {
    plan.log.unshift({
      t: Date.now(),
      type: 'resume',
      note: `balance ${fmtLtcAmount(plan.current)} reached ${fmtLtcAmount(plan.b0 * (plan.ceilingPct / 100))}`,
    });
    plan.log = plan.log.slice(0, 30);
  }
  savePlan();
  renderPlan();
}

function recordWithdrawal() {
  syncPlanFromInputs();
  if (!(plan.b0 > 0)) {
    $('#plan-message').textContent = 'Press Start plan first.';
    return;
  }
  const action = evaluatePlan().action;
  if (action !== 'withdraw') {
    renderPlan();
    return;
  }
  const before = plan.current;
  const amount = before * (plan.withdrawPct / 100);
  const after = before - amount;
  plan.current = after;
  plan.log.unshift({ t: Date.now(), type: 'wd', amount, before, after });
  plan.log = plan.log.slice(0, 30);
  evaluatePlan();
  if (plan.state === 'paused') {
    plan.log.unshift({
      t: Date.now(),
      type: 'pause',
      note: `balance ${fmtLtcAmount(after)} at or below ${fmtLtcAmount(plan.b0 * (plan.floorPct / 100))}`,
    });
    plan.log = plan.log.slice(0, 30);
  }
  savePlan();
  renderPlan();
  log(`planner: withdrew ${fmtLtcAmount(amount)} LTC, balance ${fmtLtcAmount(after)}`, 'info');
}

function resetPlan() {
  plan.b0 = 0;
  plan.current = 0;
  plan.state = 'idle';
  plan.log = [];
  savePlan();
  renderPlan();
  $('#plan-message').textContent = 'Reset. Enter a balance and press Start plan.';
}

function setupMarket() {
  refreshMarket();
  setInterval(refreshMarket, 60000);

  $('#calc-rate').addEventListener('input', renderEarnings);
  $('#calc-unit').addEventListener('change', renderEarnings);
  $('#calc-use-miner').addEventListener('click', () => {
    const ok = setCalcRate(state.rate);
    if (!ok) {
      $('#calc-rate').value = '1';
      $('#calc-unit').value = '1000';
      renderEarnings();
      log('start the miner first, or type a hashrate by hand', 'warn');
    }
  });
  renderEarnings();
}

function setupPlan() {
  loadPlan();
  for (const id of ['plan-b0', 'plan-current', 'plan-withdraw', 'plan-floor', 'plan-ceiling']) {
    $('#' + id).addEventListener('change', () => {
      updatePlan();
    });
  }
  $('#plan-start').addEventListener('click', startPlan);
  $('#plan-record').addEventListener('click', recordWithdrawal);
  $('#plan-update').addEventListener('click', updatePlan);
  $('#plan-reset').addEventListener('click', resetPlan);
  renderPlan();
}

function updateRate() {
  const s = state.samples;
  if (s.length < 2) return;
  const now = performance.now();
  const first = s[0];
  const dt = (now - first.t) / 1000;
  if (dt <= 0) return;
  const total = s[s.length - 1].total - first.total;
  const inst = total / dt;
  state.rate = state.rate ? state.rate * 0.6 + inst * 0.4 : inst;
}

/* ------------------------------------------------------------------ */
/* Pool settings                                                       */
/* ------------------------------------------------------------------ */

/*
 * The relay Worker is already deployed for this site, so there is no URL for
 * the user to copy. If the page is served by the Worker itself, use the same
 * origin; otherwise use the published Worker endpoint.
 */
const RELAY_URL = 'wss://ltcminer.comradeonboard.workers.dev/ws';

function relayUrl() {
  if (/\.workers\.dev$/i.test(location.hostname)) {
    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    return `${proto}//${location.host}/ws`;
  }
  return RELAY_URL;
}

const POOL_ADDRESS = 'eu.litecoinpool.org:3333';
const WORKER_PASSWORD = '1';

/*
 * Detect a human-readable device label. Android exposes the model through
 * User-Agent Client Hints and sometimes through the legacy User-Agent. iOS
 * exposes only the family, and a laptop exposes the operating system. The
 * label is sanitized because pool worker names are limited to simple ASCII.
 */
function sanitizeWorkerName(value) {
  const cleaned = String(value || '')
    .replace(/[^A-Za-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 24);
  return cleaned || 'device';
}

async function detectDeviceName() {
  let model = '';
  let platform = '';

  try {
    if (navigator.userAgentData && navigator.userAgentData.getHighEntropyValues) {
      const data = await navigator.userAgentData.getHighEntropyValues(['model', 'platform', 'platformVersion']);
      model = data.model || '';
      platform = data.platform || navigator.userAgentData.platform || '';
    }
  } catch {}

  const ua = navigator.userAgent || '';
  if (!model) {
    const android = ua.match(/Android [^;]+;\s*([^;)]+?)(?:\s+Build\/|\))/i);
    if (android && android[1]) model = android[1].trim();
  }
  if (!model && /iPhone/i.test(ua)) model = 'iPhone';
  if (!model && /iPad/i.test(ua)) model = 'iPad';
  if (!model && /iPod/i.test(ua)) model = 'iPod';

  if (!platform) {
    if (/Windows/i.test(ua)) platform = 'Windows';
    else if (/Macintosh|Mac OS X/i.test(ua)) platform = 'macOS';
    else if (/CrOS/i.test(ua)) platform = 'ChromeOS';
    else if (/Android/i.test(ua)) platform = 'Android';
    else if (/Linux/i.test(ua)) platform = 'Linux';
    else if (/iPhone|iPad|iPod/i.test(ua)) platform = 'iOS';
  }

  return sanitizeWorkerName(model || platform || 'device');
}

async function initDeviceName() {
  const name = await detectDeviceName();
  state.workerName = name;
  const field = $('#device');
  if (field) field.value = name;
}

function poolConfig() {
  const rawAccount = $('#address').value.trim();
  const token = getToken();

  if (!rawAccount) {
    log('paste your LTC receiving address or pool account name to start', 'err');
    return null;
  }
  if (!token) {
    log('locked: sign in with the admin account first', 'err');
    return null;
  }

  // Accept "account" or a full "account.worker" and rebuild the username from
  // the detected device. Litecoin addresses do not contain a dot.
  const account = rawAccount.split('.')[0];
  const worker = state.workerName || '1';
  const username = `${account}.${worker}`;

  const url = new URL(relayUrl());
  url.searchParams.set('pool', POOL_ADDRESS);
  url.searchParams.set('token', token);
  return {
    url: url.toString(),
    username,
    password: WORKER_PASSWORD,
    fallbackUsername: `${account}.1`,
  };
}

function saveSettings() {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify({
      address: $('#address').value,
      threads: $('#threads').value,
    }));
  } catch {}
}

function loadSettings() {
  let s = null;
  try { s = JSON.parse(localStorage.getItem(STORAGE_KEY) || 'null'); } catch {}
  if (s) {
    if (s.address) $('#address').value = s.address;
    if (s.threads) {
      const n = Math.max(1, Math.min(8, Number(s.threads) || state.threadCount));
      $('#threads').value = n;
      state.threadCount = n;
    }
  }
}

/* ------------------------------------------------------------------ */
/* Wiring                                                              */
/* ------------------------------------------------------------------ */

function init() {
  loadSettings();
  $('#threads-out').textContent = state.threadCount;
  $('#threads').value = state.threadCount;

  $('#toggle').addEventListener('click', toggle);
  $('#pool-form').addEventListener('submit', (e) => e.preventDefault());

  $('#threads').addEventListener('input', (e) => {
    const n = Number(e.target.value);
    $('#threads-out').textContent = n;
    state.threadCount = n;
    saveSettings();
    if (state.running) {
      spawnWorkers(n);
      sendJobs();
    }
  });

  $('#address').addEventListener('change', saveSettings);

  $('#clear-log').addEventListener('click', () => { $('#log').innerHTML = ''; });
  $('#clear-shares').addEventListener('click', () => {
    if (state.running) return log('stop before clearing shares', 'warn');
    state.shares = [];
    renderShares();
  });

  renderStats();
  renderShares();
  renderControls();
  setupMarket();
  setupPlan();

  setInterval(() => { updateRate(); renderStats(); }, 250);
  setInterval(renderHeader, 500);

  log(`ready · ${COIN} scrypt · real pool mode only`, 'info');
  log(`relay ready at ${relayUrl()}`, 'ok');
  log(`device worker name: ${state.workerName}`, 'info');
}

let appStarted = false;

async function startApp() {
  if (appStarted) return;
  appStarted = true;
  await initDeviceName();
  init();
}

bootAuth({
  onUnlock: () => {
    startApp().catch((err) => log(`startup error: ${err.message}`, 'err'));
  },
  onLock: () => {
    if (state.running) stop();
    setStatus('locked', 'muted');
  },
});
