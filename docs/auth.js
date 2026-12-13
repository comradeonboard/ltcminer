/*
 * Admin session handling for the static page.
 *
 * The page is served by GitHub Pages, which cannot enforce access. The real
 * gate is the Cloudflare Worker: /auth/login checks the admin password held
 * in Worker secrets, and /ws rejects any WebSocket without a valid token.
 * This module only drives the lock screen and keeps the short-lived token in
 * sessionStorage. The password is never stored in the page or in storage.
 */

const TOKEN_KEY = 'ltcminer.session.v1';
const AUTH_BASE = /\.workers\.dev$/i.test(location.hostname)
  ? location.origin
  : 'https://ltcminer.comradeonboard.workers.dev';

let token = '';
let onUnlock = null;
let onLock = null;
let booted = false;

const $ = (sel) => document.querySelector(sel);

function setMessage(text, tone) {
  const el = $('#login-message');
  if (!el) return;
  el.textContent = text || '';
  el.className = 'note ' + (tone || '');
}

function showLock(message) {
  document.body.classList.add('locked');
  if (message) setMessage(message, 'danger');
  const pass = $('#login-pass');
  if (pass) pass.value = '';
  const logout = $('#logout');
  if (logout) logout.classList.add('hidden');
}

function showApp() {
  document.body.classList.remove('locked');
  setMessage('', '');
  const pass = $('#login-pass');
  if (pass) pass.value = '';
  const logout = $('#logout');
  if (logout) logout.classList.remove('hidden');
}

function storedToken() {
  try { return sessionStorage.getItem(TOKEN_KEY) || ''; } catch { return ''; }
}

function saveToken(value) {
  token = value || '';
  try {
    if (token) sessionStorage.setItem(TOKEN_KEY, token);
    else sessionStorage.removeItem(TOKEN_KEY);
  } catch {}
}

function tokenPayload(value) {
  try {
    const body = value.split('.')[0].replace(/-/g, '+').replace(/_/g, '/');
    const padded = body + '='.repeat((4 - (body.length % 4)) % 4);
    return JSON.parse(atob(padded));
  } catch {
    return null;
  }
}

function tokenExpired(value) {
  const payload = tokenPayload(value);
  if (!payload || typeof payload.exp !== 'number') return true;
  return payload.exp <= Math.floor(Date.now() / 1000) + 15;
}

async function postLogin(username, password) {
  const res = await fetch(AUTH_BASE + '/auth/login', {
    method: 'POST',
    cache: 'no-store',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ username, password }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'login failed');
  if (!data.token) throw new Error('login failed');
  return data;
}

async function verifyToken(value) {
  const res = await fetch(AUTH_BASE + '/auth/session', {
    method: 'GET',
    cache: 'no-store',
    headers: { Authorization: 'Bearer ' + value },
  });
  if (!res.ok) throw new Error('session expired');
  return res.json();
}

export function getToken() {
  if (token && !tokenExpired(token)) return token;
  const saved = storedToken();
  if (saved && !tokenExpired(saved)) return saved;
  return '';
}

export function requireToken() {
  const value = getToken();
  if (!value) {
    showLock('Session expired. Sign in again.');
    return '';
  }
  return value;
}

export async function bootAuth(handlers) {
  onUnlock = handlers && handlers.onUnlock;
  onLock = handlers && handlers.onLock;
  if (booted) return;
  booted = true;

  const form = $('#login-form');
  if (form) {
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      const user = ($('#login-user').value || '').trim();
      const pass = $('#login-pass').value || '';
      const button = $('#login-submit');
      if (!user || !pass) {
        setMessage('Enter the username and password.', 'danger');
        return;
      }
      if (button) button.disabled = true;
      setMessage('checking...', 'muted');
      try {
        const data = await postLogin(user, pass);
        saveToken(data.token);
        showApp();
        if (onUnlock) onUnlock();
      } catch (err) {
        saveToken('');
        document.body.classList.add('locked');
        setMessage(err.message || 'login failed', 'danger');
        const field = $('#login-pass');
        if (field) {
          field.value = '';
          field.focus();
        }
      } finally {
        const field = $('#login-pass');
        if (field) field.value = '';
        if (button) button.disabled = false;
      }
    });
  }

  const logout = $('#logout');
  if (logout) {
    logout.addEventListener('click', () => {
      saveToken('');
      if (onLock) onLock();
      showLock('Locked.');
    });
  }

  window.addEventListener('pagehide', () => {
    const pass = $('#login-pass');
    if (pass) pass.value = '';
  });

  const saved = storedToken();
  if (!saved || tokenExpired(saved)) {
    saveToken('');
    showLock(saved ? 'Session expired. Sign in again.' : '');
    return;
  }

  setMessage('restoring session...', 'muted');
  try {
    await verifyToken(saved);
    saveToken(saved);
    showApp();
    if (onUnlock) onUnlock();
  } catch {
    saveToken('');
    showLock('Session expired. Sign in again.');
  }
}
