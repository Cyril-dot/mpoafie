# mpoafie

Authenticated pass-through proxy. Requests pass through mpoafie and exit
from **one egress IP**, so payment providers whitelist that one IP once
instead of every gateway host.

Zero dependencies, Node built-ins only. One service, one port.

## Two modes

### 1. Forward proxy (main)

Standard HTTP proxy. Plain HTTP is forwarded; HTTPS tunnels via
`CONNECT`. Point your gateway's HTTP client at it:

```bash
HTTPS_PROXY=http://USERNAME:PASSWORD@your-mpoafie-host:PORT
HTTP_PROXY=http://USERNAME:PASSWORD@your-mpoafie-host:PORT
```

Node (undici / built-in fetch):

```js
import { ProxyAgent, setGlobalDispatcher } from 'undici';

setGlobalDispatcher(new ProxyAgent(process.env.HTTPS_PROXY));
// every fetch() now exits through mpoafie
const res = await fetch('https://api.paystack.co/transaction/verify/REF', {
  headers: { Authorization: `Bearer ${process.env.PAYSTACK_SECRET_KEY}` },
});
```

axios:

```js
import axios from 'axios';
import { HttpsProxyAgent } from 'https-proxy-agent';

const agent = new HttpsProxyAgent(process.env.HTTPS_PROXY);
await axios.get('https://api.paystack.co/transaction/verify/REF', { httpsAgent: agent });
```

### 2. Reverse pass-through

For clients that cannot set a proxy. Prefix the full target URL:

```
https://your-mpoafie-host/proxy/https://api.paystack.co/transaction/verify/REF
```

Method, headers, body and query pass through; the provider's status and
body stream back. Authenticate with the bearer token (or the same Basic
proxy credentials):

```js
await fetch('https://your-mpoafie-host/proxy/https://api.paystack.co/charge', {
  method: 'POST',
  headers: {
    Authorization: `Bearer ${process.env.MPOAFIE_TOKEN}`,
    'Content-Type': 'application/json',
    // provider auth goes in its own header if the provider allows it,
    // otherwise use forward-proxy mode for that provider
  },
  body: JSON.stringify(payload),
});
```

Note: in reverse mode the `Authorization` header carries the mpoafie
token and is stripped before forwarding, so providers that need their
own `Authorization` header should use forward-proxy mode (where provider
headers pass through untouched inside the tunnel).

## Endpoints

| Path | Auth | What |
| --- | --- | --- |
| `GET /` | none | Branded status page, no secrets |
| `GET /health` | none | Liveness only |
| `GET /egress-ip` | Bearer token or Basic | The outbound IP providers will see (cached 5 min) |
| `GET/POST/... /proxy/<https://host/path>` | Bearer token or Basic | Reverse pass-through |
| absolute-form / `CONNECT` | `Proxy-Authorization: Basic ...` | Forward proxy |

## Security — never an open relay

- **Auth required** on every proxy path. No credentials configured =
  forward proxy refuses everything (407). Wrong credentials = 407/401.
- **Host allowlist** (`ALLOWLIST`, comma-separated, `*.domain` wildcards).
  Default is a starter list of payment-provider domains — verify each
  provider's real API domain and set your own list. Empty allowlist =
  deny all. `*` is ignored on purpose.
- **SSRF guard**: localhost, private ranges, link-local and the cloud
  metadata IP `169.254.169.254` are blocked in both modes, including
  hostnames that resolve to them. mpoafie connects to the validated IP
  (Host/SNI preserved), closing the DNS-rebinding gap.
- **Rate limit** per client IP (`RATE_LIMIT_PER_MIN`, default 600) → 429.
- **Body limit** (`MAX_BODY_MB`, default 10) and upstream timeout
  (`TIMEOUT_MS`, default 30000). Hop-by-hop headers stripped; mpoafie
  auth headers never leak upstream.
- **Logs**: one `[MPOAFIE]` line per request — mode, method, host, path
  with query values masked, status, ms, bytes in/out. Never auth
  headers, tokens or bodies.

## Env — paste once, fill values

```
PROXY_USERNAME=
PROXY_PASSWORD=
PROXY_TOKEN=
ALLOWLIST=paystack.co,*.paystack.co,payaza.com,*.payaza.com
RATE_LIMIT_PER_MIN=600
MAX_BODY_MB=10
TIMEOUT_MS=30000
```

Generate long random values for `PROXY_PASSWORD` and `PROXY_TOKEN`.
`PORT` is set by the hosting platform. `ALLOW_PRIVATE_TARGETS` exists
for local tests only — never set it in production.

## Deploy — one service

### Railway

1. New Project → Deploy from GitHub repo (or upload this folder).
2. Railway detects the `Dockerfile` / `railway.json` automatically.
3. Variables → paste the env block above, fill values.
4. Settings → Networking → Generate Domain.
5. Open `https://your-domain/health` — should return `{"status":"ok",...}`.

### Render

1. New → Blueprint (uses `render.yaml`) or Web Service → Docker.
2. Paste the env block, fill values.
3. Deploy, then check `/health` on the service URL.
4. Use a paid always-on instance for real money traffic — free instances
   sleep and the first request after sleep is slow.

## Whitelist flow

1. Deploy mpoafie, set env, confirm `/health`.
2. `curl -H "Authorization: Bearer YOUR_TOKEN" https://your-mpoafie-host/egress-ip`
3. Give that `egress_ip` to the provider for whitelisting.
4. Point the gateway at mpoafie (`HTTPS_PROXY` or reverse mode).
5. Run one small real request and confirm in the provider dashboard /
   mpoafie logs (`[MPOAFIE] connect api.paystack.co:443 -> 200 ...`).

## Honest limit — egress IP stability

Railway/Render egress IPs **can change** on redeploy, region change or
platform maintenance. If a provider hard-whitelists one IP and it
changes, calls fail until you re-whitelist the new `/egress-ip` value.
For a truly static IP you need the platform's static-egress add-on
(where offered) or a small VPS with a fixed IP running this same
service. mpoafie makes the IP easy to check and re-whitelist; it cannot
make a dynamic platform IP static.

## Local run + tests

```bash
PROXY_USERNAME=mpoafie PROXY_PASSWORD=change-me PROXY_TOKEN=change-me-too npm start
npm test
```

14 tests: health/status, 407 unauthenticated + wrong password, forward
HTTP with body/headers and no auth leak, CONNECT tunnel end-to-end,
unauthenticated CONNECT 407, reverse pass-through + 401, allowlist
blocks both modes, SSRF blocks private/metadata, empty allowlist denies
all, rate-limit 429, egress-ip auth + shape + cache.
