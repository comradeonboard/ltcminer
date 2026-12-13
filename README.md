# ltcminer

A real Litecoin miner that runs in your browser.

It does actual scrypt work in Web Workers and submits actual shares to an
actual Stratum pool. There is no simulated chain, no fake blocks, and no
pretend rewards. If the pool accepts a share, the pool accepted a hash your
phone computed.

- Live site: https://comradeonboard.github.io/ltcminer/
- Process notes page: https://comradeonboard.github.io/ltcminer/process.html
- Relay (Cloudflare Worker): https://ltcminer.comradeonboard.workers.dev

## What this is, and what it is not

**Is:** a working, readable implementation of pooled Litecoin mining, from the
80-byte block header, through the merkle root, all the way through Litecoin's
scrypt proof of work (`N=1024, r=1, p=1`) and the Stratum `mining.submit` call.

**Is not:** an income. scrypt is deliberately memory-hard, which is why a phone
manages a few thousand hashes per second here while Litecoin ASICs do tens of
gigahashes. The expected payout is effectively zero, and it is far below the
cost of the electricity. Run it because you want to understand and watch real
mining, not because it will pay.

**Is not:** cloud mining. The site does not sell hashrate, custody funds, or
promise a growing balance. The live stats and withdrawal planner are read-only
tools. There is no account API and no wallet on this site.

Only run this on hardware you own, with the owner's consent. Mining on other
people's devices without permission is abuse.

## Architecture

```
browser (Web Workers, scrypt)
   |  POST /auth/login  -> short-lived HMAC session token
   |  WebSocket /ws?pool=...&token=...  (token required)
   v
Cloudflare Worker  /auth + /ws   <--- this is the part you have to deploy
   |  outbound TCP, cloudflare:sockets
   v
Litecoin Stratum pool (eu.litecoinpool.org:3333, ...)
```

Browsers cannot open raw TCP sockets, and Stratum is a TCP protocol. The Worker
in `src/index.js` opens one outbound TCP connection to a fixed, allow-listed
pool and shuttles bytes between it and a browser WebSocket. It is deliberately
not a general TCP proxy: only the host:port pairs in `ALLOWED_POOLS` work.

The relay is admin-only. The Worker checks the login password held in Worker
secrets, issues a two-hour HMAC token, and rejects any `/ws` upgrade without a
valid token. The page never auto-starts, and mining begins only when you press
**Start mining** after unlocking.

## The scrypt part

Litecoin has two different 256-bit values per block, and mixing them up is the
classic scrypt-port bug:

```
block id (explorers, next block's prevhash) = SHA256d(header)
proof of work (share target)                = scrypt(header, header, N=1024, r=1, p=1)
```

The genesis **block id** is `12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2`,
which is `SHA256d` of the genesis header. The genesis **scrypt proof of work**
is a different value, `0000050c34a64b415b6b15b37f2216634b5b1669cb9a2e38d76f7213b0671e00`
in display order, and it is the one that satisfies nbits `0x1e0ffff0`.

`docs/scrypt.js` implements SHA-256, HMAC-SHA256, PBKDF2-SHA256, Salsa20/8,
BlockMix and ROMix from scratch with typed arrays. The unit tests check:

- the RFC 7914 scrypt vector (`N=16, r=1, p=1`);
- all five official Litecoin scrypt vectors from
  `litecoin-project/litecoin/src/test/scrypt_tests.cpp`;
- that raw scrypt output matches `node:crypto` byte for byte;
- that display order is the full 32-byte reversal, because `uint256::ToString()`
  reverses every byte, not just 32-bit words;
- that the genesis block id is SHA-256d while its proof of work is scrypt.

The display-order detail matters. Reversing only 4-byte words computes the
right scrypt value but displays the wrong hash, so every share looks invalid.
That bug was found and fixed by comparing against the official vectors.

Scrypt pools define difficulty 1 as `0x0000ffff0000...`, 2^16 times easier than
Bitcoin's diff-1 target, because early cgminer could not handle fractional
difficulties. That constant is `LTC_DIFF1` in `docs/scrypt.js`.

## Repository layout

| Path | Purpose |
| --- | --- |
| `docs/index.html` | page markup and the admin lock screen |
| `docs/app.js` | UI, job assembly, Stratum client, nonce ranges |
| `docs/auth.js` | login, session restore, logout |
| `docs/miner-worker.js` | scrypt nonce grinding loop |
| `docs/scrypt.js` | SHA-256, HMAC, PBKDF2, scrypt, target math |
| `docs/process.html` | the build and deploy process, readable on the site |
| `src/index.js` | Worker: static assets + `/ws` Stratum relay |
| `wrangler.jsonc` | Worker config and pool allowlist |
| `test/scrypt.test.mjs` | official Litecoin scrypt vectors and genesis tests |
| `test/crosscheck.test.mjs` | independent `node:crypto` cross-check |
| `.github/workflows/deploy.yml` | test job + guarded Cloudflare deploy |

`docs/` is plain HTML, CSS and ES modules. There is no build step. The same
directory is served by GitHub Pages and is uploaded as the Worker's static
assets, so the Worker URL can serve the page and relay at once.

## Mining flow

1. **Unlock.** The page sends the admin password to `POST /auth/login`. The
   Worker compares it with `ADMIN_PASSWORD` in its secrets and returns a
   two-hour HMAC token signed with `SESSION_SECRET`.
2. **Subscribe.** The page opens
   `wss://<worker>/ws?pool=<host:port>&token=<token>`. The Worker verifies the
   token, opens TCP to that pool, and forwards `mining.subscribe` and
   `mining.authorize`.
3. **Assemble 80 bytes.** `version` (4) + previous block hash (32) + merkle
   root (32) + `ntime` (4) + `nbits` (4) + `nonce` (4). The merkle root uses
   SHA-256d. Prevhash words are byte-reversed per 4-byte word as Stratum
   requires.
4. **Run scrypt.** `scrypt(header, header, N=1024, r=1, p=1)` gives 32 raw
   bytes. The display hash is the full byte reversal of those bytes.
5. **Compare and submit.** Below the pool share target, the nonce is sent as 8
   hex characters, big-endian, with `mining.submit`. The pool replies with
   `true` (accepted) or an error, which the page shows.

## Live stats, earnings, and the withdrawal planner

The LTC page has three read-only tools. None of them uses an account, an API key,
or a wallet.

- **Live Litecoin network** reads the free public API at
  `https://www.litecoinpool.org/api` directly from the browser (CORS is `*`).
  It shows LTC price, network hashrate, pool hashrate, difficulty, block height,
  block time, and pool users/workers. It refreshes every 60 seconds while the
  page is open.
- **Expected earnings** applies the real formula:
  `(hashrate / network hashrate) * 6.25 LTC * (86400 / block time)`. It ignores
  pool fees, orphan blocks, electricity, and hardware cost. A phone CPU is
  thousands of times too slow, so the result is effectively zero. The
  **Use my miner rate** button fills the field with the measured rate.
- **Withdrawal planner** is manual and never connects to an exchange, pool, or
  cloud-mining account. It stores only your own numbers in `localStorage` and
  applies the rule: withdraw 50% of the current balance, pause when the balance
  is at or below 10% of the starting balance, and resume when it reaches 30%.
  Press **Record withdrawal** after you actually withdraw on the source site.

The planner is not custody, not an API, and not a promise of earnings. It cannot
move funds. If a cloud-mining account offers an official withdrawal API, that is
a separate Phase 2 integration and requires that provider's written permission.

## Deploy the relay to Cloudflare

### Option A: GitHub Actions (recommended)

1. Create a free account at https://dash.cloudflare.com
2. Open **Workers & Pages** and note your `workers.dev` subdomain and
   **Account ID**.
3. Create an API token at **My Profile -> API Tokens -> Create Token**.
   The **Edit Cloudflare Workers** template is enough. A custom token needs:
   - Account -> Workers Scripts -> Edit
   - Account -> Account Settings -> Read
   - User -> User Details -> Read (optional)
   - Account resources: include the account that owns the Worker
   - No zone, DNS, Pages, R2, KV or D1 permissions
4. In this repo: **Settings -> Secrets and variables -> Actions** and add:
   - `CLOUDFLARE_API_TOKEN`
   - `CLOUDFLARE_ACCOUNT_ID`
5. Add the four Worker secrets once. These are not GitHub Actions secrets and
   are not in the repository:
   - `ADMIN_USER` = the admin username
   - `ADMIN_PASSWORD` = the admin password (a long random value is best)
   - `SESSION_SECRET` = 32 random bytes as hex
   - `CF_API_TOKEN` = a Cloudflare token with Workers Scripts edit, used only
     by `/auth/reset` to write a new `ADMIN_PASSWORD`
   With Wrangler:
   `npx wrangler secret put ADMIN_USER`, then `ADMIN_PASSWORD`,
   `SESSION_SECRET`, and `CF_API_TOKEN`. The Worker also needs plain-text
   `CF_ACCOUNT_ID` and `WORKER_NAME` bindings; both are in `wrangler.jsonc`.
   If a secret is missing, login returns 503 and `/ws` stays closed.
6. Run **Actions -> build-and-deploy -> Run workflow**. The test job must pass;
   the deploy job is skipped automatically when the token secret is empty.
7. Check `https://ltcminer.YOUR-SUBDOMAIN.workers.dev/healthz`. It should
   return `ok`.

### Option B: direct API call

The deploy script used during development is a small `curl` wrapper around:

```
PUT https://api.cloudflare.com/client/v4/accounts/<account>/workers/scripts/ltcminer
  metadata = {"main_module":"index.js","compatibility_date":"...",
              "bindings":[{"type":"plain_text","name":"DEFAULT_POOL",...},
                          {"type":"plain_text","name":"ALLOWED_POOLS",...},
                          {"type":"plain_text","name":"AUTH_ORIGINS",...},
                          {"type":"plain_text","name":"ALLOWED_ORIGINS",...}]}
  index.js = <src/index.js>
PUT .../workers/scripts/ltcminer/secrets   {"name":"ADMIN_USER",...}
PUT .../workers/scripts/ltcminer/secrets   {"name":"ADMIN_PASSWORD",...}
PUT .../workers/scripts/ltcminer/secrets   {"name":"SESSION_SECRET",...}
POST .../workers/scripts/ltcminer/subdomain   {"enabled":true}
```

The script upload is a multipart form. This keeps the Worker in sync without a
local Node or Wrangler install. Secrets are separate from the script upload and
are never written into the repository.

### Get a pool account

Some Litecoin pools accept a plain LTC address as the username. Others,
including litecoinpool.org, require an account name plus a worker:

- https://www.litecoinpool.org/register (pools: `eu`, `us`, `us2`)
- https://www.mining-dutch.nl/ (pool: `www.mining-dutch.nl:3421`)

litecoinpool.org wants the username as `account.worker` and the worker password
as the Stratum password. Its defaults are worker `1` and password `1`. The page
builds `account.worker` automatically: the pool is fixed to
`eu.litecoinpool.org:3333`, the worker password is `1`, and the worker name is
the detected device label. The field is read-only and labelled **Device**. If
that worker does not exist on the account, the miner retries once as worker
`1` so the session still works. Never use your account login password as a
worker password.

On https://comradeonboard.github.io/ltcminer/ the relay is already built in
(`wss://ltcminer.comradeonboard.workers.dev/ws`), so there is no URL to copy and
no server to start. Just:

- Unlock with the admin username and password.
- **LTC receiving address or pool account**: your address, or the account name
  the pool issued.
- **Device**: filled automatically from the phone model or laptop operating
  system. It is sent as the worker name.

The pool and the worker password are hidden and fixed. Press **Start mining**.
The log shows `subscribed`, `authorized as ...`, and eventually
`share accepted` or `share rejected`.

Forking the repo? Change `RELAY_URL` near the "Pool settings" block in
`docs/app.js` to your own Worker URL. When the page is served by the Worker
itself, it uses the same origin automatically.

## GitHub Pages

Pages is enabled with **legacy** build type, branch `main`, folder `/docs`.
That means a push to `main` republishes the site directly, with no separate
Pages workflow and no build artifacts.

If Pages ever needs to be re-enabled through the API:

```
POST /repos/comradeonboard/ltcminer/pages
{"build_type":"legacy","source":{"branch":"main","path":"/docs"}}
```

## Local development

```sh
npm install
npm run check     # syntax check
npm test          # scrypt and genesis unit tests
npm run dev       # wrangler dev, serves docs/ and /ws locally
```

The CI runner is GitHub Actions; no test runner is expected on the phone.

## Credentials and rotating them

- Secrets live outside the repo, in a local `.env` with mode `600`, and are
  also stored as GitHub encrypted secrets for Actions where needed.
- The admin login is enforced by the Worker. `ADMIN_USER`, `ADMIN_PASSWORD` and
  `SESSION_SECRET` are Cloudflare Worker secrets, never repository files.
- The page never stores the password in `localStorage`, `sessionStorage`, a
  cookie, or the DOM after login. It keeps only the short-lived HMAC session
  token in `sessionStorage`.
- Browsers cannot set an `Authorization` header on a WebSocket, so the session
  token is passed in the `/ws` query string. It expires after two hours and is
  not the password. Do not log it or share it. The page removes it from the
  relay URL before writing the URL to the log.
- `.env`, `.wrangler/`, `node_modules/` and `dist/` are listed in `.gitignore`.
- Never commit a token or a password, and never paste one into the page source.

A token cannot be duplicated. To replace an exposed one:

1. Create a new token with the same permissions.
2. Update the local `.env` and the GitHub repository secret.
3. Delete the old token in the provider dashboard.
4. Re-run the deploy workflow to confirm the new token works.

GitHub tokens: **Settings -> Developer settings -> Personal access tokens**.
Cloudflare tokens: **My Profile -> API Tokens**.

To rotate the admin password, update `ADMIN_PASSWORD` with
`npx wrangler secret put ADMIN_PASSWORD` and in the local `.env`. Existing
sessions stay valid until they expire. To invalidate every session immediately,
also rotate `SESSION_SECRET`.

### Reset the admin password from the page

The lock screen has a **Reset password** button. It asks for the current
password and a new one, then calls `POST /auth/reset`. The Worker checks the
current password, rate limits failures, and writes the new value to the
`ADMIN_PASSWORD` Worker secret through the Cloudflare API.

`CF_API_TOKEN` must have Workers Scripts edit on this account. After a reset,
allow a few seconds for the new secret to reach every Worker isolate, then sign
in again. The local `.env` is not updated by the page, so update it yourself if
you keep a copy.

## Pages

The site is one document with page URLs and a menu button: `#/miner`,
`#/network`, `#/earnings`, `#/planner`, `#/header`, `#/shares`, `#/log`, and
`#/about`. Switching pages shows a different section but does not stop mining
or clear the log and shares.

## Verifying a deployment

```sh
curl https://ltcminer.YOUR-SUBDOMAIN.workers.dev/healthz
# ok

read -r -s ADMIN_PASSWORD
TOKEN=$(curl -sS -X POST \
  -H 'content-type: application/json' \
  --data "{\"username\":\"comradeonboard\",\"password\":\"$ADMIN_PASSWORD\"}" \
  https://ltcminer.YOUR-SUBDOMAIN.workers.dev/auth/login \
  | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')

curl -i -H "Connection: Upgrade" -H "Upgrade: websocket" \
  -H "Sec-WebSocket-Version: 13" \
  -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" \
  "https://ltcminer.YOUR-SUBDOMAIN.workers.dev/ws?pool=eu.litecoinpool.org:3333&token=$TOKEN"
# HTTP/1.1 101 Switching Protocols, then Stratum lines
```

A `101` plus a pool `mining.set_difficulty` or `mining.notify` line means the
outbound TCP socket works. The same request without `token` must return `401`.
A `502` or `530` means the Worker cannot reach the pool from that Cloudflare
location.

## Troubleshooting

- **Login returns 503**: `ADMIN_USER`, `ADMIN_PASSWORD` or `SESSION_SECRET` is
  missing from the Worker secrets.
- **Login returns 429**: five failed attempts from the same IP in ten minutes.
  Wait fifteen minutes. The counter is best-effort and lives in Worker memory.
- **`/ws` returns 401**: the session token is missing, expired, or signed with a
  different `SESSION_SECRET`. Unlock again.
- **`/ws` returns 502 or hangs without data**: the pool is down, blocking the
  Cloudflare egress IP, or the pool name is not in `ALLOWED_POOLS`.
- **Pool sends `mining.notify` but no shares**: normal at phone hashrates. A
  scrypt share can take a very long time.
- **`share rejected` with "low difficulty"**: the share target is stricter than
  what the phone is producing quickly. Lower the pool difficulty if the pool
  allows it, or just wait.
- **Every share rejected after a code change**: check display byte order. Raw
  scrypt is little-endian; the pool hash is the full 32-byte reversal.
- **Authorize rejected, then retries as worker 1**: the detected device worker
  does not exist on the litecoinpool account. Create it on the account page with
  password `1`, or ignore the retry and keep using worker `1`.
- **GitHub Pages 404**: Pages source must be branch `main`, folder `/docs`.

## License

MIT. See `LICENSE`.
