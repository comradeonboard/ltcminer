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
  constructor({ url, username, password }) {
    this.url = url;
    this.username = username;
    this.password = password || 'x';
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
    log(`connecting to relay ${this.url}`, 'info');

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

function sameOriginRelay() {
  const host = location.hostname;
  if (!/\.workers\.dev$/i.test(host)) return '';
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${proto}//${location.host}/ws`;
}

function poolConfig() {
  const relay = $('#relay').value.trim();
  const account = $('#address').value.trim();
  const worker = $('#worker').value.trim() || 'phone';
  const password = $('#password').value.trim() || 'x';
  const poolName = $('#pool').value.trim() || 'eu.litecoinpool.org:3333';

  if (!/^wss?:\/\/.+/i.test(relay)) {
    log('set a valid relay WebSocket URL (wss://…)', 'err');
    return null;
  }
  if (!account) {
    log('set your pool account name or LTC address', 'err');
    return null;
  }

  const url = new URL(relay);
  url.searchParams.set('pool', poolName);
  return { url: url.toString(), username: `${account}.${worker}`, password };
}

function saveSettings() {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify({
      relay: $('#relay').value,
      address: $('#address').value,
      worker: $('#worker').value,
      password: $('#password').value,
      pool: $('#pool').value,
      threads: $('#threads').value,
    }));
  } catch {}
}

function loadSettings() {
  let s = null;
  try { s = JSON.parse(localStorage.getItem(STORAGE_KEY) || 'null'); } catch {}
  if (s) {
    if (s.relay) $('#relay').value = s.relay;
    if (s.address) $('#address').value = s.address;
    if (s.worker) $('#worker').value = s.worker;
    if (s.password) $('#password').value = s.password;
    if (s.pool) $('#pool').value = s.pool;
    if (s.threads) {
      const n = Math.max(1, Math.min(8, Number(s.threads) || state.threadCount));
      $('#threads').value = n;
      state.threadCount = n;
    }
  }
  if (!$('#relay').value) {
    const local = sameOriginRelay();
    if (local) $('#relay').value = local;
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

  for (const id of ['relay', 'address', 'worker', 'password', 'pool']) {
    $('#' + id).addEventListener('change', saveSettings);
  }

  $('#clear-log').addEventListener('click', () => { $('#log').innerHTML = ''; });
  $('#clear-shares').addEventListener('click', () => {
    if (state.running) return log('stop before clearing shares', 'warn');
    state.shares = [];
    renderShares();
  });

  renderStats();
  renderShares();
  renderControls();

  setInterval(() => { updateRate(); renderStats(); }, 250);
  setInterval(renderHeader, 500);

  log(`ready · ${COIN} scrypt · real pool mode only`, 'info');
  if (location.protocol === 'https:' && !$('#relay').value) {
    log('no relay configured - add your Cloudflare Worker URL to start', 'warn');
  }
  if (sameOriginRelay() && $('#relay').value === sameOriginRelay()) {
    log('running on the Worker itself - relay is same-origin', 'ok');
  }
}

init();
