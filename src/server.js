'use strict';
/**
 * mpoafie — authenticated pass-through proxy.
 *
 * Two modes, one service, one egress IP:
 *  1. Forward proxy: standard HTTP proxy. Plain HTTP is forwarded,
 *     HTTPS goes through a CONNECT tunnel. Point HTTPS_PROXY /
 *     HTTP_PROXY at it and gateway HTTP calls exit from this host.
 *  2. Reverse proxy: /proxy/<https://host/path> pass-through for
 *     clients that cannot set a proxy.
 *
 * Never an open relay: auth is required, target hosts must be on the
 * allowlist, and private/internal IPs are blocked (SSRF guard).
 * Zero dependencies — Node built-ins only.
 */
const http = require('http');
const https = require('https');
const net = require('net');
const dns = require('dns').promises;
const crypto = require('crypto');

const SERVICE = 'mpoafie';

// Starter allowlist: payment-provider domains. Override with ALLOWLIST.
// Verify each provider's real API domain and extend via env — an entry
// that does not match a real domain simply never matches.
const DEFAULT_ALLOWLIST = [
  'paystack.co', '*.paystack.co',
  'payaza.com', '*.payaza.com',
  'uniwavepay.com', '*.uniwavepay.com',
  'bachs.com', '*.bachs.com',
  'yebeck.com', '*.yebeck.com',
  'blupay.com', '*.blupay.com',
  'mojopay.com', '*.mojopay.com',
  'akwapay.com', '*.akwapay.com',
  'velora.com', '*.velora.com',
  'duosend.com', '*.duosend.com',
  'megapay.com', '*.megapay.com',
  'opustack.com', '*.opustack.com',
];

const HOP_BY_HOP = new Set([
  'connection', 'keep-alive', 'proxy-connection', 'te', 'trailer',
  'transfer-encoding', 'upgrade', 'proxy-authorization',
  'proxy-authenticate',
]);

function parseAllowlist(raw) {
  if (raw === undefined || raw === null) return [...DEFAULT_ALLOWLIST];
  const trimmed = String(raw).trim();
  if (trimmed === '' || trimmed.toLowerCase() === 'none') return [];
  return trimmed.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
}

function configFromEnv(env = process.env) {
  return {
    port: Number(env.PORT || 8080),
    host: env.HOST || '0.0.0.0',
    username: env.PROXY_USERNAME || '',
    password: env.PROXY_PASSWORD || '',
    token: env.PROXY_TOKEN || '',
    allowlist: parseAllowlist(env.ALLOWLIST),
    rateLimitPerMin: Number(env.RATE_LIMIT_PER_MIN || 600),
    maxBodyBytes: Number(env.MAX_BODY_MB || 10) * 1024 * 1024,
    timeoutMs: Number(env.TIMEOUT_MS || 30000),
    // Dev/test only. Default false; never enable in production.
    allowPrivateTargets: env.ALLOW_PRIVATE_TARGETS === 'true',
    egressIpUrl: env.EGRESS_IP_URL || 'https://api.ipify.org?format=json',
  };
}

function log(line) {
  console.log(`[MPOAFIE] ${line}`);
}

function maskPath(pathname, search) {
  if (!search) return pathname;
  const params = new URLSearchParams(search);
  const masked = [...params.keys()].map((k) => `${k}=***`).join('&');
  return masked ? `${pathname}?${masked}` : pathname;
}

function timingSafeEqual(a, b) {
  const ba = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function checkBasicAuth(headerValue, config) {
  if (!config.username || !config.password) return false;
  if (!headerValue || !/^basic\s+/i.test(headerValue)) return false;
  let decoded;
  try {
    decoded = Buffer.from(headerValue.replace(/^basic\s+/i, ''), 'base64').toString('utf8');
  } catch {
    return false;
  }
  const idx = decoded.indexOf(':');
  if (idx < 0) return false;
  const user = decoded.slice(0, idx);
  const pass = decoded.slice(idx + 1);
  return timingSafeEqual(user, config.username) && timingSafeEqual(pass, config.password);
}

function checkBearer(headerValue, config) {
  if (!config.token) return false;
  if (!headerValue || !/^bearer\s+/i.test(headerValue)) return false;
  return timingSafeEqual(headerValue.replace(/^bearer\s+/i, '').trim(), config.token);
}

function isHostAllowed(hostname, allowlist) {
  const host = String(hostname || '').toLowerCase().replace(/\.$/, '');
  if (!host) return false;
  for (const pattern of allowlist) {
    if (pattern === '*') continue; // never allow-all, even if configured
    if (pattern.startsWith('*.')) {
      const suffix = pattern.slice(1); // ".paystack.co"
      if (host.endsWith(suffix) && host.length > suffix.length) return true;
    } else if (host === pattern) {
      return true;
    }
  }
  return false;
}

function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    if (a === 10) return true;
    if (a === 127) return true;
    if (a === 0) return true;
    if (a === 169 && b === 254) return true; // link-local incl. cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 192 && b === 0) return true;
    if (a === 198 && (b === 18 || b === 19)) return true;
    if (a >= 224) return true; // multicast / reserved
    return false;
  }
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    if (lower === '::1' || lower === '::') return true;
    if (lower.startsWith('fe8') || lower.startsWith('fe9') ||
        lower.startsWith('fea') || lower.startsWith('feb')) return true; // fe80::/10
    if (lower.startsWith('fc') || lower.startsWith('fd')) return true; // fc00::/7
    if (lower.startsWith('::ffff:')) return isPrivateIp(lower.slice(7));
    return false;
  }
  return true; // unparseable = block
}

/**
 * Resolve hostname, validate every answer against the SSRF guard, and
 * return one validated IP to connect to directly. Connecting to the
 * validated IP (with Host header / TLS SNI set to the hostname) closes
 * the DNS-rebinding gap between check and connect.
 */
async function resolveValidated(hostname, config) {
  if (net.isIP(hostname)) {
    if (isPrivateIp(hostname) && !config.allowPrivateTargets) {
      const err = new Error(`blocked private/internal target ${hostname}`);
      err.code = 'MPOAFIE_SSRF';
      throw err;
    }
    return hostname;
  }
  let answers;
  try {
    answers = await dns.lookup(hostname, { all: true, verbatim: true });
  } catch (e) {
    const err = new Error(`DNS lookup failed for ${hostname}: ${e.code || e.message}`);
    err.code = 'MPOAFIE_DNS';
    throw err;
  }
  if (!answers.length) {
    const err = new Error(`DNS lookup returned no addresses for ${hostname}`);
    err.code = 'MPOAFIE_DNS';
    throw err;
  }
  for (const { address } of answers) {
    if (isPrivateIp(address) && !config.allowPrivateTargets) {
      const err = new Error(`blocked ${hostname} resolving to private/internal ${address}`);
      err.code = 'MPOAFIE_SSRF';
      throw err;
    }
  }
  return answers[0].address;
}

function cleanHeaders(headers, targetHostHeader) {
  const out = {};
  // Headers named by Connection are also hop-by-hop.
  const connectionNamed = new Set(
    String(headers.connection || '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean),
  );
  for (const [key, value] of Object.entries(headers)) {
    const lower = key.toLowerCase();
    if (HOP_BY_HOP.has(lower) || connectionNamed.has(lower)) continue;
    out[key] = value;
  }
  if (targetHostHeader) out.host = targetHostHeader;
  return out;
}

class RateLimiter {
  constructor(perMin) {
    this.perMin = perMin;
    this.hits = new Map(); // key -> timestamps[]
  }
  allow(key, now = Date.now()) {
    if (!this.perMin || this.perMin <= 0) return true;
    const windowStart = now - 60000;
    const arr = (this.hits.get(key) || []).filter((t) => t > windowStart);
    if (arr.length >= this.perMin) {
      this.hits.set(key, arr);
      return false;
    }
    arr.push(now);
    this.hits.set(key, arr);
    if (this.hits.size > 10000) this.prune(now);
    return true;
  }
  prune(now = Date.now()) {
    const windowStart = now - 60000;
    for (const [key, arr] of this.hits) {
      const kept = arr.filter((t) => t > windowStart);
      if (kept.length) this.hits.set(key, kept);
      else this.hits.delete(key);
    }
  }
}

function fetchEgressIp(url, timeoutMs) {
  return new Promise((resolve, reject) => {
    const req = https.get(url, { timeout: timeoutMs }, (res) => {
      let body = '';
      res.on('data', (c) => { body += c; if (body.length > 4096) req.destroy(); });
      res.on('end', () => {
        try {
          const parsed = JSON.parse(body);
          if (parsed && typeof parsed.ip === 'string') return resolve(parsed.ip);
        } catch { /* fall through */ }
        const text = body.trim();
        if (net.isIP(text)) return resolve(text);
        reject(new Error('egress echo returned no IP'));
      });
    });
    req.on('timeout', () => req.destroy(new Error('egress echo timed out')));
    req.on('error', reject);
  });
}

function createProxyServer(config) {
  const limiter = new RateLimiter(config.rateLimitPerMin);
  const startedAt = Date.now();
  let egressCache = null; // { ip, at }

  if (!config.username || !config.password) {
    log('WARNING: PROXY_USERNAME/PROXY_PASSWORD not set — forward proxy will refuse all requests (407).');
  }
  if (config.allowlist.length === 0) {
    log('WARNING: ALLOWLIST is empty — all proxy targets will be denied. Set ALLOWLIST to provider domains.');
  }
  if (config.allowlist.includes('*')) {
    log('WARNING: ALLOWLIST contains "*" — ignored. mpoafie never runs as an open relay; list provider domains.');
  }
  if (config.allowPrivateTargets) {
    log('WARNING: ALLOW_PRIVATE_TARGETS=true — SSRF guard relaxed. Dev/test only, never production.');
  }

  function clientKey(req) {
    return req.socket.remoteAddress || 'unknown';
  }

  function sendJson(res, status, obj, extraHeaders = {}) {
    const body = JSON.stringify(obj);
    res.writeHead(status, {
      'content-type': 'application/json',
      'content-length': Buffer.byteLength(body),
      'x-content-type-options': 'nosniff',
      ...extraHeaders,
    });
    res.end(body);
  }

  function denyProxyAuth(res) {
    sendJson(res, 407, { error: 'proxy authentication required' }, {
      'proxy-authenticate': 'Basic realm="mpoafie"',
    });
  }

  /**
   * Shared upstream pass-through for forward-HTTP and reverse modes.
   * Connects to the validated IP; Host header + TLS SNI keep the
   * original hostname. Streams both ways, counts bytes, enforces
   * body limit + timeout, logs one [MPOAFIE] line.
   */
  async function passThrough(req, res, target, mode) {
    const started = Date.now();
    let bytesIn = 0;
    let bytesOut = 0;
    let logged = false;
    const done = (status) => {
      if (logged) return;
      logged = true;
      log(`${mode} ${req.method} ${target.host} ${maskPath(target.pathname, target.search)} -> ${status} ${Date.now() - started}ms in=${bytesIn} out=${bytesOut}`);
    };

    let ip;
    try {
      ip = await resolveValidated(target.hostname, config);
    } catch (e) {
      const status = e.code === 'MPOAFIE_SSRF' ? 403 : 502;
      sendJson(res, status, { error: e.message });
      return done(status);
    }

    const isHttps = target.protocol === 'https:';
    const port = Number(target.port || (isHttps ? 443 : 80));
    const headers = cleanHeaders(req.headers, target.host);
    delete headers.authorization; // mpoafie auth never leaks upstream
    headers.via = `1.1 ${SERVICE}`;
    headers['x-forwarded-for'] = clientKey(req);
    headers['x-forwarded-proto'] = isHttps ? 'https' : 'http';

    const transport = isHttps ? https : http;
    const upstream = transport.request({
      host: ip,
      port,
      method: req.method,
      path: target.pathname + target.search,
      headers,
      servername: isHttps && !net.isIP(target.hostname) ? target.hostname : undefined,
      timeout: config.timeoutMs,
    }, (upRes) => {
      const resHeaders = cleanHeaders(upRes.headers);
      res.writeHead(upRes.statusCode || 502, resHeaders);
      upRes.on('data', (chunk) => { bytesOut += chunk.length; });
      upRes.pipe(res);
      upRes.on('end', () => done(upRes.statusCode || 502));
      upRes.on('error', () => { res.destroy(); done(502); });
    });

    upstream.on('timeout', () => upstream.destroy(new Error('upstream timeout')));
    upstream.on('error', (e) => {
      if (!res.headersSent) {
        const status = e.message === 'upstream timeout' ? 504 : 502;
        sendJson(res, status, { error: `upstream request failed: ${e.code || e.message}` });
        done(status);
      } else {
        res.destroy();
        done(502);
      }
    });

    req.on('data', (chunk) => {
      bytesIn += chunk.length;
      if (bytesIn > config.maxBodyBytes) {
        upstream.destroy(new Error('request body too large'));
        if (!res.headersSent) sendJson(res, 413, { error: 'request body too large' });
        done(413);
        req.destroy();
      }
    });
    req.on('aborted', () => upstream.destroy());
    req.pipe(upstream);
  }

  async function handleForward(req, res, target) {
    if (!checkBasicAuth(req.headers['proxy-authorization'], config)) {
      log(`forward ${req.method} ${target.host} -> 407 (no/bad proxy auth)`);
      return denyProxyAuth(res);
    }
    if (!limiter.allow(clientKey(req))) {
      log(`forward ${req.method} ${target.host} -> 429 (rate limit)`);
      return sendJson(res, 429, { error: 'rate limit exceeded' }, { 'retry-after': '60' });
    }
    if (!isHostAllowed(target.hostname, config.allowlist)) {
      log(`forward ${req.method} ${target.host} -> 403 (host not on allowlist)`);
      return sendJson(res, 403, { error: `host ${target.hostname} is not on the mpoafie allowlist` });
    }
    return passThrough(req, res, target, 'forward');
  }

  async function handleReverse(req, res, url) {
    const authed = checkBearer(req.headers.authorization, config) ||
      checkBasicAuth(req.headers.authorization, config) ||
      checkBasicAuth(req.headers['proxy-authorization'], config);
    if (!authed) {
      log(`reverse ${req.method} -> 401 (no/bad auth)`);
      return sendJson(res, 401, { error: 'authentication required (Bearer PROXY_TOKEN or Basic proxy credentials)' }, {
        'www-authenticate': 'Bearer realm="mpoafie"',
      });
    }
    if (!limiter.allow(clientKey(req))) {
      return sendJson(res, 429, { error: 'rate limit exceeded' }, { 'retry-after': '60' });
    }
    // Remainder after /proxy/ is the full target URL, plain or encoded.
    let remainder = url.pathname.slice('/proxy/'.length);
    if (/^https%3a/i.test(remainder)) {
      try { remainder = decodeURIComponent(remainder); } catch { /* keep raw */ }
    }
    let target;
    try {
      target = new URL(remainder);
    } catch {
      return sendJson(res, 400, { error: 'bad target: use /proxy/https://host/path' });
    }
    if (target.protocol !== 'http:' && target.protocol !== 'https:') {
      return sendJson(res, 400, { error: 'target protocol must be http or https' });
    }
    // Incoming query string merges onto the target.
    if (url.search) {
      const merged = new URLSearchParams(target.search);
      for (const [k, v] of new URLSearchParams(url.search)) merged.append(k, v);
      target.search = merged.toString();
    }
    if (!isHostAllowed(target.hostname, config.allowlist)) {
      log(`reverse ${req.method} ${target.host} -> 403 (host not on allowlist)`);
      return sendJson(res, 403, { error: `host ${target.hostname} is not on the mpoafie allowlist` });
    }
    return passThrough(req, res, target, 'reverse');
  }

  async function handleEgressIp(req, res) {
    const authed = checkBearer(req.headers.authorization, config) ||
      checkBasicAuth(req.headers.authorization, config) ||
      checkBasicAuth(req.headers['proxy-authorization'], config);
    if (!authed) {
      return sendJson(res, 401, { error: 'authentication required' });
    }
    const now = Date.now();
    if (egressCache && now - egressCache.at < 5 * 60 * 1000) {
      return sendJson(res, 200, {
        egress_ip: egressCache.ip,
        checked_at: new Date(egressCache.at).toISOString(),
        cached: true,
      });
    }
    try {
      const fetcher = config.egressFetcher || (() => fetchEgressIp(config.egressIpUrl, config.timeoutMs));
      const ip = await fetcher();
      egressCache = { ip, at: now };
      log(`egress-ip -> ${ip}`);
      return sendJson(res, 200, {
        egress_ip: ip,
        checked_at: new Date(now).toISOString(),
        cached: false,
      });
    } catch (e) {
      log(`egress-ip -> 502 (${e.message})`);
      return sendJson(res, 502, { error: `could not determine egress IP: ${e.message}` });
    }
  }

  function statusPage(res) {
    const html = `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>mpoafie</title>
<style>
  body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#052E22;color:#fff;
       display:flex;min-height:100vh;align-items:center;justify-content:center;padding:24px;box-sizing:border-box}
  main{max-width:520px;width:100%}
  .mark{display:inline-block;background:#D92D20;color:#fff;font-weight:800;border-radius:10px;
        padding:6px 12px;letter-spacing:.04em}
  h1{font-size:40px;margin:16px 0 8px;letter-spacing:-.02em}
  p{color:#CDEBDD;line-height:1.55;margin:8px 0}
  code{background:rgba(255,255,255,.12);padding:2px 6px;border-radius:6px;font-size:13px}
  .ok{color:#3DDC84;font-weight:700}
</style></head><body><main>
  <span class="mark">MPOAFIE</span>
  <h1>Requests pass through here.</h1>
  <p class="ok">● Service up</p>
  <p>Authenticated forward proxy (HTTP + CONNECT) and reverse pass-through
     at <code>/proxy/&lt;https://host/path&gt;</code>, so gateway traffic
     exits from one egress IP that providers can whitelist.</p>
  <p>Auth required. Allowlisted hosts only. Not an open relay.</p>
</main></body></html>`;
    res.writeHead(200, {
      'content-type': 'text/html; charset=utf-8',
      'content-length': Buffer.byteLength(html),
      'x-content-type-options': 'nosniff',
      'x-frame-options': 'DENY',
      'referrer-policy': 'no-referrer',
    });
    res.end(html);
  }

  const server = http.createServer((req, res) => {
    // Absolute-form URL = forward proxy request.
    if (/^https?:\/\//i.test(req.url || '')) {
      let target;
      try {
        target = new URL(req.url);
      } catch {
        return sendJson(res, 400, { error: 'bad proxy target URL' });
      }
      if (target.protocol === 'https:') {
        // HTTPS must tunnel via CONNECT; absolute-form https is not proxied.
        return sendJson(res, 400, { error: 'use CONNECT for https targets' });
      }
      return handleForward(req, res, target).catch((e) => {
        log(`forward error: ${e.message}`);
        if (!res.headersSent) sendJson(res, 500, { error: 'proxy error' });
      });
    }

    let url;
    try {
      url = new URL(req.url || '/', 'http://mpoafie.internal');
    } catch {
      return sendJson(res, 400, { error: 'bad request URL' });
    }

    if (url.pathname === '/health') {
      return sendJson(res, 200, {
        status: 'ok',
        service: SERVICE,
        uptime_seconds: Math.floor((Date.now() - startedAt) / 1000),
      });
    }
    if (url.pathname === '/') return statusPage(res);
    if (url.pathname === '/egress-ip') {
      return handleEgressIp(req, res).catch((e) => {
        if (!res.headersSent) sendJson(res, 500, { error: 'proxy error' });
        log(`egress-ip error: ${e.message}`);
      });
    }
    if (url.pathname.startsWith('/proxy/')) {
      return handleReverse(req, res, url).catch((e) => {
        log(`reverse error: ${e.message}`);
        if (!res.headersSent) sendJson(res, 500, { error: 'proxy error' });
      });
    }
    return sendJson(res, 404, { error: 'not found' });
  });

  // CONNECT tunnel for HTTPS forward-proxy traffic.
  server.on('connect', async (req, clientSocket, head) => {
    const started = Date.now();
    const authority = req.url || '';
    const [hostname, portRaw] = authority.split(':');
    const port = Number(portRaw || 443);
    const fail = (status, message) => {
      log(`connect ${authority} -> ${status} (${message})`);
      const extra = status === 407 ? 'Proxy-Authenticate: Basic realm="mpoafie"\r\n' : '';
      clientSocket.end(
        `HTTP/1.1 ${status} ${message}\r\n${extra}Content-Length: 0\r\nConnection: close\r\n\r\n`,
      );
    };

    if (!checkBasicAuth(req.headers['proxy-authorization'], config)) {
      return fail(407, 'Proxy Authentication Required');
    }
    if (!limiter.allow(clientSocket.remoteAddress || 'unknown')) {
      return fail(429, 'Too Many Requests');
    }
    if (!hostname || !Number.isInteger(port) || port < 1 || port > 65535) {
      return fail(400, 'Bad Request');
    }
    if (!isHostAllowed(hostname, config.allowlist)) {
      return fail(403, 'Forbidden');
    }

    let ip;
    try {
      ip = await resolveValidated(hostname, config);
    } catch (e) {
      return fail(e.code === 'MPOAFIE_SSRF' ? 403 : 502, e.code === 'MPOAFIE_SSRF' ? 'Forbidden' : 'Bad Gateway');
    }

    const upstream = net.connect({ host: ip, port }, () => {
      clientSocket.write('HTTP/1.1 200 Connection Established\r\nProxy-Agent: mpoafie\r\n\r\n');
      if (head && head.length) upstream.write(head);
      let bytesIn = 0;
      let bytesOut = 0;
      clientSocket.on('data', (c) => { bytesIn += c.length; });
      upstream.on('data', (c) => { bytesOut += c.length; });
      upstream.pipe(clientSocket);
      clientSocket.pipe(upstream);
      const done = () => log(
        `connect ${hostname}:${port} -> 200 ${Date.now() - started}ms in=${bytesIn} out=${bytesOut}`,
      );
      upstream.on('close', done);
    });
    upstream.setTimeout(config.timeoutMs, () => upstream.destroy());
    clientSocket.setTimeout(config.timeoutMs, () => clientSocket.destroy());
    upstream.on('error', (e) => {
      log(`connect ${hostname}:${port} upstream error: ${e.code || e.message}`);
      clientSocket.destroy();
    });
    clientSocket.on('error', () => upstream.destroy());
  });

  server.headersTimeout = 60000;
  server.requestTimeout = 0; // pass-through duration governed by upstream timeout
  return server;
}

function main() {
  const config = configFromEnv();
  const server = createProxyServer(config);
  server.listen(config.port, config.host, () => {
    log(`listening on ${config.host}:${config.port} — forward proxy (HTTP+CONNECT), reverse /proxy/<url>, /egress-ip, /health`);
    log(`allowlist: ${config.allowlist.length} pattern(s); rate limit ${config.rateLimitPerMin}/min per client`);
  });

  let shuttingDown = false;
  const shutdown = (signal) => {
    if (shuttingDown) return;
    shuttingDown = true;
    log(`${signal} received — draining`);
    server.close(() => {
      log('closed cleanly');
      process.exit(0);
    });
    setTimeout(() => {
      log('drain timeout — forcing exit');
      process.exit(1);
    }, 10000).unref();
  };
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

if (require.main === module) main();

module.exports = {
  createProxyServer,
  configFromEnv,
  parseAllowlist,
  isHostAllowed,
  isPrivateIp,
  DEFAULT_ALLOWLIST,
};
