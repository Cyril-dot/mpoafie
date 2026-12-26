'use strict';
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const http = require('http');
const net = require('net');
const { createProxyServer, isHostAllowed, isPrivateIp } = require('../src/server');

const USER = 'mpoafie';
const PASS = 'test-password-123';
const TOKEN = 'test-token-abc';
const basic = 'Basic ' + Buffer.from(`${USER}:${PASS}`).toString('base64');

function baseConfig(overrides = {}) {
  return {
    port: 0,
    host: '127.0.0.1',
    username: USER,
    password: PASS,
    token: TOKEN,
    allowlist: ['127.0.0.1', 'localhost'],
    rateLimitPerMin: 600,
    maxBodyBytes: 1024 * 1024,
    timeoutMs: 5000,
    allowPrivateTargets: true, // local test targets only
    egressIpUrl: 'https://api.ipify.org?format=json',
    egressFetcher: async () => '203.0.113.7',
    ...overrides,
  };
}

function listen(server) {
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve(server.address().port));
  });
}

function request({ port, method = 'GET', path = '/', headers = {}, body = null }) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method, path, headers }, (res) => {
      let data = '';
      res.on('data', (c) => { data += c; });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: data }));
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

let target;
let targetPort;
let proxy;
let proxyPort;

before(async () => {
  target = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      res.writeHead(req.method === 'POST' ? 201 : 200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({
        method: req.method,
        url: req.url,
        body,
        custom: req.headers['x-custom'] || null,
        leakedAuth: req.headers.authorization || null,
        leakedProxyAuth: req.headers['proxy-authorization'] || null,
      }));
    });
  });
  targetPort = await listen(target);
  proxy = createProxyServer(baseConfig());
  proxyPort = await listen(proxy);
});

after(async () => {
  await new Promise((r) => proxy.close(r));
  await new Promise((r) => target.close(r));
});

test('health is open, status page is branded', async () => {
  const health = await request({ port: proxyPort, path: '/health' });
  assert.equal(health.status, 200);
  assert.equal(JSON.parse(health.body).service, 'mpoafie');

  const home = await request({ port: proxyPort, path: '/' });
  assert.equal(home.status, 200);
  assert.match(home.body, /mpoafie/i);
  assert.doesNotMatch(home.body, new RegExp(PASS));
});

test('unauthenticated forward request gets 407', async () => {
  const res = await request({
    port: proxyPort,
    path: `http://127.0.0.1:${targetPort}/hello`,
  });
  assert.equal(res.status, 407);
  assert.match(res.headers['proxy-authenticate'], /Basic/);
});

test('wrong password gets 407', async () => {
  const bad = 'Basic ' + Buffer.from(`${USER}:wrong`).toString('base64');
  const res = await request({
    port: proxyPort,
    path: `http://127.0.0.1:${targetPort}/hello`,
    headers: { 'proxy-authorization': bad },
  });
  assert.equal(res.status, 407);
});

test('authenticated HTTP forward works, auth never leaks upstream', async () => {
  const res = await request({
    port: proxyPort,
    method: 'POST',
    path: `http://127.0.0.1:${targetPort}/charge?ref=abc`,
    headers: {
      'proxy-authorization': basic,
      'content-type': 'application/json',
      'x-custom': 'yes',
    },
    body: JSON.stringify({ amount: 100 }),
  });
  assert.equal(res.status, 201);
  const parsed = JSON.parse(res.body);
  assert.equal(parsed.method, 'POST');
  assert.equal(parsed.url, '/charge?ref=abc');
  assert.equal(parsed.body, JSON.stringify({ amount: 100 }));
  assert.equal(parsed.custom, 'yes');
  assert.equal(parsed.leakedProxyAuth, null);
});

test('CONNECT tunnel reaches target and returns its response', async () => {
  const raw = await new Promise((resolve, reject) => {
    const socket = net.connect(proxyPort, '127.0.0.1', () => {
      socket.write(
        `CONNECT 127.0.0.1:${targetPort} HTTP/1.1\r\n` +
        `Host: 127.0.0.1:${targetPort}\r\n` +
        `Proxy-Authorization: ${basic}\r\n\r\n`,
      );
    });
    let data = '';
    let sentGet = false;
    socket.on('data', (chunk) => {
      data += chunk.toString();
      if (!sentGet && data.includes('200 Connection Established')) {
        sentGet = true;
        socket.write(`GET /via-tunnel HTTP/1.1\r\nHost: 127.0.0.1:${targetPort}\r\nConnection: close\r\n\r\n`);
      }
    });
    socket.on('end', () => resolve(data));
    socket.on('error', reject);
    setTimeout(() => { socket.destroy(); resolve(data); }, 4000);
  });
  assert.match(raw, /200 Connection Established/);
  assert.match(raw, /via-tunnel/);
});

test('unauthenticated CONNECT gets 407', async () => {
  const raw = await new Promise((resolve, reject) => {
    const socket = net.connect(proxyPort, '127.0.0.1', () => {
      socket.write(`CONNECT 127.0.0.1:${targetPort} HTTP/1.1\r\nHost: x\r\n\r\n`);
    });
    let data = '';
    socket.on('data', (c) => { data += c.toString(); });
    socket.on('end', () => resolve(data));
    socket.on('error', reject);
  });
  assert.match(raw, /407/);
});

test('reverse mode forwards method/body/headers, strips mpoafie auth', async () => {
  const res = await request({
    port: proxyPort,
    method: 'POST',
    path: `/proxy/http://127.0.0.1:${targetPort}/verify?ref=xyz`,
    headers: {
      authorization: `Bearer ${TOKEN}`,
      'content-type': 'application/json',
      'x-custom': 'reverse-yes',
    },
    body: JSON.stringify({ ok: true }),
  });
  assert.equal(res.status, 201);
  const parsed = JSON.parse(res.body);
  assert.equal(parsed.url, '/verify?ref=xyz');
  assert.equal(parsed.custom, 'reverse-yes');
  assert.equal(parsed.leakedAuth, null);
});

test('reverse mode without auth gets 401', async () => {
  const res = await request({
    port: proxyPort,
    path: `/proxy/http://127.0.0.1:${targetPort}/verify`,
  });
  assert.equal(res.status, 401);
});

test('allowlist blocks non-listed host in both modes', async () => {
  const fwd = await request({
    port: proxyPort,
    path: 'http://example.com/steal',
    headers: { 'proxy-authorization': basic },
  });
  assert.equal(fwd.status, 403);

  const rev = await request({
    port: proxyPort,
    path: '/proxy/https://example.com/steal',
    headers: { authorization: `Bearer ${TOKEN}` },
  });
  assert.equal(rev.status, 403);
});

test('SSRF guard blocks private + metadata targets when not in dev mode', async () => {
  const strict = createProxyServer(baseConfig({
    allowPrivateTargets: false,
    allowlist: ['127.0.0.1', '169.254.169.254', '10.0.0.5'],
  }));
  const strictPort = await listen(strict);
  try {
    for (const host of ['127.0.0.1', '169.254.169.254', '10.0.0.5']) {
      const res = await request({
        port: strictPort,
        path: `http://${host}/latest/meta-data/`,
        headers: { 'proxy-authorization': basic },
      });
      assert.equal(res.status, 403, `${host} must be blocked`);
    }
  } finally {
    await new Promise((r) => strict.close(r));
  }
});

test('empty allowlist denies everything', async () => {
  const denyAll = createProxyServer(baseConfig({ allowlist: [] }));
  const denyPort = await listen(denyAll);
  try {
    const res = await request({
      port: denyPort,
      path: `http://127.0.0.1:${targetPort}/hello`,
      headers: { 'proxy-authorization': basic },
    });
    assert.equal(res.status, 403);
  } finally {
    await new Promise((r) => denyAll.close(r));
  }
});

test('rate limit returns 429 after the cap', async () => {
  const limited = createProxyServer(baseConfig({ rateLimitPerMin: 3 }));
  const limitedPort = await listen(limited);
  try {
    const statuses = [];
    for (let i = 0; i < 5; i += 1) {
      const res = await request({
        port: limitedPort,
        path: `http://127.0.0.1:${targetPort}/hello`,
        headers: { 'proxy-authorization': basic },
      });
      statuses.push(res.status);
    }
    assert.deepEqual(statuses, [200, 200, 200, 429, 429]);
  } finally {
    await new Promise((r) => limited.close(r));
  }
});

test('egress-ip requires auth and returns IP shape', async () => {
  const unauthed = await request({ port: proxyPort, path: '/egress-ip' });
  assert.equal(unauthed.status, 401);

  const res = await request({
    port: proxyPort,
    path: '/egress-ip',
    headers: { authorization: `Bearer ${TOKEN}` },
  });
  assert.equal(res.status, 200);
  const parsed = JSON.parse(res.body);
  assert.equal(parsed.egress_ip, '203.0.113.7');
  assert.ok(parsed.checked_at);
  assert.equal(parsed.cached, false);

  const again = await request({
    port: proxyPort,
    path: '/egress-ip',
    headers: { authorization: `Bearer ${TOKEN}` },
  });
  assert.equal(JSON.parse(again.body).cached, true);
});

test('allowlist + private-IP helpers', () => {
  assert.equal(isHostAllowed('api.paystack.co', ['*.paystack.co']), true);
  assert.equal(isHostAllowed('paystack.co', ['*.paystack.co']), false);
  assert.equal(isHostAllowed('paystack.co', ['paystack.co']), true);
  assert.equal(isHostAllowed('evilpaystack.co', ['*.paystack.co']), false);
  assert.equal(isHostAllowed('anything.com', ['*']), false);
  assert.equal(isPrivateIp('169.254.169.254'), true);
  assert.equal(isPrivateIp('8.8.8.8'), false);
  assert.equal(isPrivateIp('::1'), true);
  assert.equal(isPrivateIp('fd00::1'), true);
});
