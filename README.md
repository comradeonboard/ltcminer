# ltcminer

A real Litecoin miner that runs in your browser.

It does actual scrypt work in Web Workers and submits actual shares to an
actual Stratum pool. There is no simulated chain, no fake blocks, and no
pretend rewards. If the pool accepts a share, the pool accepted a hash your
phone computed.

- Live preview: https://comradeonboard.github.io/ltcminer/

## What this is, and what it is not

**Is:** a working, readable implementation of pooled Litecoin mining, from the
80-byte block header, through the merkle root, all the way through Litecoin's
scrypt proof of work (`N=1024, r=1, p=1`) and the Stratum `mining.submit` call.

**Is not:** an income. scrypt is deliberately memory-hard, which is why a phone
manages a few thousand hashes per second here while Litecoin ASICs do tens of
gigahashes. The expected payout is effectively zero, and it is far below the
cost of the electricity. Run it because you want to understand and watch real
mining, not because it will pay.

Only run this on hardware you own, with the owner's consent. Mining on other
people's devices without permission is abuse.

## How it works

```
browser (Web Workers, scrypt)
   |  WebSocket, newline-delimited Stratum JSON
   v
Cloudflare Worker  /ws   <--- this is the part you have to deploy
   |  outbound TCP, cloudflare:sockets
   v
Litecoin Stratum pool (eu.litecoinpool.org:3333, ...)
```

Browsers cannot open raw TCP sockets, and Stratum is a TCP protocol. The Worker
in `src/index.js` opens one outbound TCP connection to a fixed, allow-listed
pool and shuttles bytes between it and a browser WebSocket. It is deliberately
not a general TCP proxy: only the host:port pairs in `ALLOWED_POOLS` work.

The page never auto-starts. Mining begins only when you press **Start mining**.

## The scrypt part

Litecoin's block hash is not SHA-256d:

```
block_hash = scrypt(password = header, salt = header, N = 1024, r = 1, p = 1, dkLen = 32)
```

`docs/scrypt.js` implements SHA-256, HMAC-SHA256, PBKDF2-SHA256, Salsa20/8,
BlockMix and ROMix from scratch with typed arrays. The unit tests check it
against the RFC 7914 scrypt vector and against the Litecoin genesis block, so a
green run means the implementation reproduces a real Litecoin block hash
(`12a765e3...bfe2`).

One subtlety worth knowing: scrypt pools define difficulty 1 as
`0x0000ffff0000...` (2^16 times easier than Bitcoin's diff-1 target), because
early cgminer could not handle fractional difficulties. That constant is in
`LTC_DIFF1` in `docs/scrypt.js`.

## Quick start

### 1. Deploy the relay to Cloudflare (about 5 minutes)

1. Create a free account at https://dash.cloudflare.com
2. Open **Workers & Pages** and pick a `workers.dev` subdomain.
3. Copy your **Account ID** from the Workers & Pages overview.
4. Create an API token: **My Profile -> API Tokens -> Create Token ->
   Edit Cloudflare Workers**.
5. In this GitHub repo: **Settings -> Secrets and variables -> Actions**, add
   - `CLOUDFLARE_API_TOKEN`
   - `CLOUDFLARE_ACCOUNT_ID`
6. Run the **build-and-deploy** workflow (Actions tab -> Run workflow).
7. Check `https://ltcminer.YOUR-SUBDOMAIN.workers.dev/healthz`. It should say `ok`.

The Worker serves these same static files at `/` and the relay at `/ws`, so on
the Worker URL the site configures itself automatically.

### 2. Get a pool account

Litecoin pools generally want an account name and a worker, not just an
address. Create a free account first:

- https://www.litecoinpool.org/register (pools: `eu`, `us`, `us2`)
- https://www.mining-dutch.nl/ (pool: `www.mining-dutch.nl:3421`)

Then configure the page:

- **Relay WebSocket URL**: `wss://ltcminer.YOUR-SUBDOMAIN.workers.dev/ws`
- **Pool**: `eu.litecoinpool.org:3333` or another entry from the list
- **Pool account / LTC address**: your pool account name
- **Worker name**: the worker you created, for example `phone`
- **Pool password**: the worker password, or `x` where the pool ignores it

Press **Start mining**. The log will show `subscribed`, `authorized as ...`, and
eventually `share accepted` or `share rejected`.

## Local development

```sh
npm install
npm run check     # syntax check
npm test          # scrypt and genesis unit tests
npm run dev       # wrangler dev, serves docs/ + /ws locally
```

There is no build step. `docs/` is plain HTML, CSS and ES modules, and is also
served directly by GitHub Pages.

## Files

| Path | Purpose |
| --- | --- |
| `docs/index.html` | page markup |
| `docs/app.js` | UI, job assembly, Stratum client, nonce ranges |
| `docs/miner-worker.js` | scrypt nonce grinding loop |
| `docs/scrypt.js` | SHA-256, HMAC, PBKDF2, scrypt, target math |
| `src/index.js` | Worker: static assets + `/ws` Stratum relay |
| `wrangler.jsonc` | Worker config, pool allowlist |
| `test/scrypt.test.mjs` | RFC 7914 and Litecoin genesis tests |

## License

MIT. See `LICENSE`.
