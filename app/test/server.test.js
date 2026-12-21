'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const net = require('node:net');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { performance } = require('node:perf_hooks');
const { createServer } = require('../server');

const SERVER_PATH = path.resolve(__dirname, '../server.js');
// Inline ESM --import hook avoids node --test treating a helper file under test/ as a test suite.
const signalObserver = `
  server.once('listening', () => {
    for (const signal of ['SIGTERM', 'SIGINT']) {
      process.on(signal, () => process.send({ type: 'signal', signal }));
    }
  });
  let closeCalls = 0;
  const originalClose = server.close;
  server.close = function (...args) {
    process.send({ type: 'server_close', count: ++closeCalls });
    return originalClose.apply(this, args);
  };
`;
function bodyHook(observeSignals) {
  return `
import http from 'node:http';
const originalCreateServer = http.createServer;
http.createServer = function patchedCreateServer(...args) {
  const server = originalCreateServer.apply(this, args);
${observeSignals ? signalObserver : ''}
  server.on('request', (req) => {
    if (req.method !== 'POST' || req.url !== '/api/items') return;
    const contentLength = Number(req.headers['content-length']);
    let bytes = 0;
    let notified = false;
    const onData = (chunk) => {
      bytes += chunk.length;
      if (!notified && bytes > 0 && Number.isFinite(contentLength) && bytes < contentLength) {
        notified = true;
        req.removeListener('data', onData);
        if (typeof process.send === 'function') {
          process.send({ type: 'partial_body', path: req.url, bytes, contentLength });
        }
      }
    };
    req.on('data', onData);
  });
  return server;
};
`;
}
const IPC_HOOK_SOURCE = bodyHook(true);
const IPC_HOOK_URL = `data:text/javascript;base64,${Buffer.from(IPC_HOOK_SOURCE, 'utf8').toString('base64')}`;

const TEST_TOKEN = 'test-secret-token-0123456789abcdef';
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function assertSecurityHeaders(res) {
  assert.equal(res.headers.get('content-type'), 'application/json; charset=utf-8');
  assert.equal(res.headers.get('cache-control'), 'no-store');
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(res.headers.get('x-powered-by'), null);
  assert.equal(res.headers.get('server'), null);
}

function assertNoTokenLeak(text, res) {
  assert.equal(text.includes(TEST_TOKEN), false, 'response body must not leak token');
  for (const [, value] of res.headers.entries()) {
    assert.equal(value.includes(TEST_TOKEN), false, 'response headers must not leak token');
  }
}

async function withServer(options, fn) {
  const server = createServer(options);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  const baseUrl = `http://127.0.0.1:${address.port}`;
  try {
    await fn({ baseUrl, server, port: address.port });
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

test('GET /api/health returns 200 with security headers and generated UUID', async () => {
  await withServer({ token: TEST_TOKEN, trustProxy: true }, async ({ baseUrl }) => {
    const res = await fetch(`${baseUrl}/api/health`);
    const text = await res.text();
    const body = JSON.parse(text);

    assert.equal(res.status, 200);
    assertSecurityHeaders(res);
    assertNoTokenLeak(text, res);
    assert.equal(body.status, 'ok');
    assert.equal(typeof body.uptime, 'number');
    assert.match(body.requestId, UUID_RE);
    assert.equal(res.headers.get('x-request-id'), body.requestId);
  });
});

test('GET /api/health preserves valid X-Request-ID and replaces invalid one', async () => {
  await withServer({ token: TEST_TOKEN, trustProxy: true }, async ({ baseUrl }) => {
    const resValid = await fetch(`${baseUrl}/api/health`, {
      headers: { 'X-Request-ID': 'edge-req-001' },
    });
    const bodyValid = await resValid.json();
    assert.equal(bodyValid.requestId, 'edge-req-001');
    assert.equal(resValid.headers.get('x-request-id'), 'edge-req-001');

    const resInvalid = await fetch(`${baseUrl}/api/health`, {
      headers: { 'X-Request-ID': 'bad id with spaces!' },
    });
    const bodyInvalid = await resInvalid.json();
    assert.match(bodyInvalid.requestId, UUID_RE);
  });
});

test('GET /api/items returns seeded in-memory items', async () => {
  await withServer({ token: TEST_TOKEN, trustProxy: true }, async ({ baseUrl }) => {
    const res = await fetch(`${baseUrl}/api/items`);
    const body = await res.json();

    assert.equal(res.status, 200);
    assertSecurityHeaders(res);
    assert.ok(Array.isArray(body.items));
    assert.ok(body.items.length >= 1);
    assert.equal(typeof body.items[0].title, 'string');
  });
});

test('POST /api/items rejects missing, malformed, and wrong-length bearer tokens with 401', async () => {
  await withServer({ token: TEST_TOKEN, trustProxy: true }, async ({ baseUrl }) => {
    const authHeaders = [
      {},
      { Authorization: 'Basic dXNlcjpwYXNz' },
      { Authorization: 'Bearer ' },
      { Authorization: 'Bearer short' },
      { Authorization: `Bearer ${TEST_TOKEN}-extra` },
      { Authorization: `Bearer ${TEST_TOKEN.slice(0, -1)}X` },
    ];

    for (const headers of authHeaders) {
      const res = await fetch(`${baseUrl}/api/items`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...headers },
        body: JSON.stringify({ title: 'unauthorized item' }),
      });
      const text = await res.text();
      assert.equal(res.status, 401);
      assertSecurityHeaders(res);
      assertNoTokenLeak(text, res);
      assert.deepEqual(JSON.parse(text), { error: 'unauthorized' });
    }
  });
});

test('POST /api/items fails closed when server token is empty', async () => {
  await withServer({ token: '', trustProxy: true }, async ({ baseUrl }) => {
    const res = await fetch(`${baseUrl}/api/items`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer any-token',
      },
      body: JSON.stringify({ title: 'should fail' }),
    });
    assert.equal(res.status, 401);
    assertSecurityHeaders(res);
  });
});

test('POST /api/items creates item with valid token and persists in memory', async () => {
  await withServer({ token: TEST_TOKEN, trustProxy: true }, async ({ baseUrl }) => {
    const createRes = await fetch(`${baseUrl}/api/items`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${TEST_TOKEN}`,
      },
      body: JSON.stringify({ title: '  hardened header check  ' }),
    });
    const createText = await createRes.text();
    const created = JSON.parse(createText);

    assert.equal(createRes.status, 201);
    assertSecurityHeaders(createRes);
    assertNoTokenLeak(createText, createRes);
    assert.equal(created.item.title, 'hardened header check');
    assert.equal(typeof created.item.id, 'number');
    assert.equal(typeof created.item.createdAt, 'string');

    const listRes = await fetch(`${baseUrl}/api/items`);
    const listBody = await listRes.json();
    assert.ok(listBody.items.some((item) => item.id === created.item.id));
  });
});

test('POST /api/items returns 400 for invalid JSON, non-object JSON, invalid title, and unknown fields', async () => {
  await withServer({ token: TEST_TOKEN, trustProxy: true }, async ({ baseUrl }) => {
    const cases = [
      { raw: '{not-json', expectedError: 'invalid_json' },
      { raw: '[]', expectedError: 'invalid_json' },
      { raw: 'null', expectedError: 'invalid_json' },
      { raw: JSON.stringify({}), expectedError: 'invalid_title' },
      { raw: JSON.stringify({ title: 123 }), expectedError: 'invalid_title' },
      { raw: JSON.stringify({ title: '   ' }), expectedError: 'invalid_title' },
      { raw: JSON.stringify({ title: 'a'.repeat(121) }), expectedError: 'invalid_title' },
      { raw: JSON.stringify({ title: 'ok', extra: true }), expectedError: 'unknown_field' },
      { raw: '{"title":"ok","__proto__":{"polluted":true}}', expectedError: 'unknown_field' },
    ];

    for (const tc of cases) {
      const res = await fetch(`${baseUrl}/api/items`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${TEST_TOKEN}`,
        },
        body: tc.raw,
      });
      const text = await res.text();
      assert.equal(res.status, 400, `expected 400 for payload ${tc.raw}`);
      assertSecurityHeaders(res);
      assertNoTokenLeak(text, res);
      assert.deepEqual(JSON.parse(text), { error: tc.expectedError });
    }
  });
});

test('POST /api/items returns 413 when body exceeds 4 KiB (Content-Length and chunked)', async () => {
  await withServer({ token: TEST_TOKEN, trustProxy: true }, async ({ baseUrl, port }) => {
    const hugeBody = JSON.stringify({ title: 'x'.repeat(4200) });
    const res = await fetch(`${baseUrl}/api/items`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${TEST_TOKEN}`,
      },
      body: hugeBody,
    });
    const text = await res.text();
    assert.equal(res.status, 413);
    assertSecurityHeaders(res);
    assert.deepEqual(JSON.parse(text), { error: 'payload_too_large' });

    const chunkedResult = await new Promise((resolve, reject) => {
      const req = http.request({
        hostname: '127.0.0.1',
        port,
        path: '/api/items',
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Transfer-Encoding': 'chunked',
          Authorization: `Bearer ${TEST_TOKEN}`,
        },
      });
      req.on('response', (incoming) => {
        let data = '';
        incoming.on('data', (chunk) => {
          data += chunk.toString('utf8');
        });
        incoming.on('end', () => {
          resolve({ status: incoming.statusCode, headers: incoming.headers, body: data });
        });
      });
      req.on('error', reject);
      req.write('{"title":"');
      req.write('y'.repeat(4096));
      req.end('"}');
    });

    assert.equal(chunkedResult.status, 413);
    assert.equal(chunkedResult.headers['x-powered-by'], undefined);
    assert.equal(chunkedResult.headers['server'], undefined);
    assert.deepEqual(JSON.parse(chunkedResult.body), { error: 'payload_too_large' });
  });
});

test('GET /api/whoami uses first X-Forwarded-For IP when trustProxy is true', async () => {
  await withServer({ token: TEST_TOKEN, trustProxy: true }, async ({ baseUrl }) => {
    const res = await fetch(`${baseUrl}/api/whoami`, {
      headers: {
        'X-Forwarded-For': '203.0.113.10, 10.0.0.2',
        'X-Request-ID': 'proxy-check-1',
      },
    });
    const body = await res.json();

    assert.equal(res.status, 200);
    assertSecurityHeaders(res);
    assert.deepEqual(body, {
      clientIp: '203.0.113.10',
      requestId: 'proxy-check-1',
      forwardedFor: '203.0.113.10, 10.0.0.2',
    });
  });
});

test('GET /api/whoami ignores X-Forwarded-For when trustProxy is false', async () => {
  await withServer({ token: TEST_TOKEN, trustProxy: false }, async ({ baseUrl }) => {
    const res = await fetch(`${baseUrl}/api/whoami`, {
      headers: { 'X-Forwarded-For': '203.0.113.10, 10.0.0.2' },
    });
    const body = await res.json();

    assert.equal(res.status, 200);
    assertSecurityHeaders(res);
    assert.equal(body.clientIp, '127.0.0.1');
    assert.equal(body.forwardedFor, '203.0.113.10, 10.0.0.2');
    assert.match(body.requestId, UUID_RE);
  });
});

test('unknown routes return JSON 404 and wrong methods return JSON 405 with Allow', async () => {
  await withServer({ token: TEST_TOKEN, trustProxy: true }, async ({ baseUrl }) => {
    for (const path of ['/', '/nope', '/api/unknown']) {
      const res = await fetch(`${baseUrl}${path}`);
      assert.equal(res.status, 404);
      assertSecurityHeaders(res);
      assert.deepEqual(await res.json(), { error: 'not_found' });
    }

    const resHealthPost = await fetch(`${baseUrl}/api/health`, { method: 'POST' });
    assert.equal(resHealthPost.status, 405);
    assert.equal(resHealthPost.headers.get('allow'), 'GET');
    assertSecurityHeaders(resHealthPost);
    assert.deepEqual(await resHealthPost.json(), { error: 'method_not_allowed' });

    const resItemsDelete = await fetch(`${baseUrl}/api/items`, { method: 'DELETE' });
    assert.equal(resItemsDelete.status, 405);
    assert.equal(resItemsDelete.headers.get('allow'), 'GET, POST');
    assertSecurityHeaders(resItemsDelete);
    assert.deepEqual(await resItemsDelete.json(), { error: 'method_not_allowed' });

    const resWhoamiPost = await fetch(`${baseUrl}/api/whoami`, { method: 'POST' });
    assert.equal(resWhoamiPost.status, 405);
    assert.equal(resWhoamiPost.headers.get('allow'), 'GET');
    assertSecurityHeaders(resWhoamiPost);
    assert.deepEqual(await resWhoamiPost.json(), { error: 'method_not_allowed' });
  });
});

test('server configures required HTTP timeouts', async () => {
  await withServer({ token: TEST_TOKEN, trustProxy: true }, async ({ server }) => {
    assert.equal(server.headersTimeout, 10_000);
    assert.equal(server.requestTimeout, 15_000);
    assert.equal(server.keepAliveTimeout, 5_000);
  });
});

test('R2/T10: aborted authenticated POST after first chunk leaves state clean and health 200', { timeout: 3000 }, async () => {
  const logged = [];
  const origError = console.error;
  console.error = (...args) => logged.push(args.join(' '));
  try {
    await withServer({ token: TEST_TOKEN, trustProxy: true }, async ({ baseUrl, port, server }) => {
      const before = await (await fetch(`${baseUrl}/api/items`)).json();

      let intentionalAbort = false;
      let serverSawChunkResolve;
      let serverClosedResolve;
      const serverSawChunk = new Promise((resolve) => {
        serverSawChunkResolve = resolve;
      });
      const serverRequestClosed = new Promise((resolve) => {
        serverClosedResolve = resolve;
      });

      const onRequest = (req) => {
        if (req.method === 'POST' && req.url === '/api/items') {
          req.once('data', () => serverSawChunkResolve());
          req.once('close', () => serverClosedResolve());
        }
      };
      server.on('request', onRequest);

      try {
        await new Promise((resolve, reject) => {
          const req = http.request({
            hostname: '127.0.0.1',
            port,
            path: '/api/items',
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              'Content-Length': '100',
              Authorization: `Bearer ${TEST_TOKEN}`,
            },
          });
          req.on('error', (err) => {
            if (!intentionalAbort) {
              reject(new Error(`unexpected client error before abort: ${err.message}`));
              return;
            }
            resolve();
          });
          req.write('{"title":"par');

          serverSawChunk.then(() => {
            intentionalAbort = true;
            req.destroy(new Error('client abort'));
          });
        });

        await serverRequestClosed;
        // Let any pending catch block microtasks settle before inspecting logs.
        await new Promise((resolve) => setImmediate(resolve));
      } finally {
        server.removeListener('request', onRequest);
      }

      const after = await (await fetch(`${baseUrl}/api/items`)).json();
      assert.deepEqual(after.items, before.items);

      const health = await fetch(`${baseUrl}/api/health`);
      assert.equal(health.status, 200);
      assert.equal(logged.length, 0, `unexpected error logs: ${logged.join('; ')}`);

      const validRes = await fetch(`${baseUrl}/api/items`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${TEST_TOKEN}`,
        },
        body: JSON.stringify({ title: 'after abort' }),
      });
      const validBody = await validRes.json();
      assert.equal(validRes.status, 201);
      assert.equal(validBody.item.id, 3);
    });
  } finally {
    console.error = origError;
  }
});

test('R3: invalid UTF-8 bytes return 400 invalid_json and valid Vietnamese title returns 201', async () => {
  await withServer({ token: TEST_TOKEN, trustProxy: true }, async ({ baseUrl, port }) => {
    const before = await (await fetch(`${baseUrl}/api/items`)).json();
    const badUtf8Body = Buffer.concat([
      Buffer.from('{"title":"bad ', 'utf8'),
      Buffer.from([0xff]),
      Buffer.from('"}', 'utf8'),
    ]);

    const badResult = await new Promise((resolve, reject) => {
      const req = http.request({
        hostname: '127.0.0.1',
        port,
        path: '/api/items',
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': badUtf8Body.length,
          Authorization: `Bearer ${TEST_TOKEN}`,
        },
      });
      req.on('response', (incoming) => {
        let data = '';
        incoming.on('data', (chunk) => {
          data += chunk.toString('utf8');
        });
        incoming.on('end', () => resolve({ status: incoming.statusCode, body: data }));
      });
      req.on('error', reject);
      req.end(badUtf8Body);
    });

    assert.equal(badResult.status, 400);
    assert.deepEqual(JSON.parse(badResult.body), { error: 'invalid_json' });

    const mid = await (await fetch(`${baseUrl}/api/items`)).json();
    assert.deepEqual(mid.items, before.items);

    const viTitle = 'Ki\u1ec3m tra ti\u1ebfng Vi\u1ec7t c\u00f3 d\u1ea5u: \u0110\u0103k L\u0103k';
    const viRes = await fetch(`${baseUrl}/api/items`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${TEST_TOKEN}`,
      },
      body: JSON.stringify({ title: viTitle }),
    });
    const viBody = await viRes.json();
    assert.equal(viRes.status, 201);
    assert.equal(viBody.item.id, 3);
    assert.equal(viBody.item.title, viTitle);
  });
});

test('R4: title length counts Unicode code points before trim', async () => {
  await withServer({ token: TEST_TOKEN, trustProxy: true }, async ({ baseUrl }) => {
    const emoji = '\u{1F600}';
    const accepted = [
      emoji.repeat(61),
      emoji.repeat(120),
      'a'.repeat(120),
    ];
    for (const title of accepted) {
      const res = await fetch(`${baseUrl}/api/items`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${TEST_TOKEN}`,
        },
        body: JSON.stringify({ title }),
      });
      const body = await res.json();
      assert.equal(res.status, 201, `expected 201 for code point len ${Array.from(title).length}`);
      assert.equal(body.item.title, title);
    }

    const rejected = [
      emoji.repeat(121),
      'a'.repeat(121),
      '   ',
      `${' '.repeat(120)}a`,
    ];
    for (const title of rejected) {
      const res = await fetch(`${baseUrl}/api/items`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${TEST_TOKEN}`,
        },
        body: JSON.stringify({ title }),
      });
      const body = await res.json();
      assert.equal(res.status, 400);
      assert.deepEqual(body, { error: 'invalid_title' });
    }
  });
});

test('T1: body limit boundary allows 4096 bytes and rejects 4097 bytes (Content-Length and chunked)', async () => {
  await withServer({ token: TEST_TOKEN, trustProxy: true }, async ({ baseUrl, port }) => {
    const base = '{"title":"ok"}';
    const body4096 = base + ' '.repeat(4096 - Buffer.byteLength(base));
    const body4097 = base + ' '.repeat(4097 - Buffer.byteLength(base));

    const res4096 = await fetch(`${baseUrl}/api/items`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${TEST_TOKEN}`,
      },
      body: body4096,
    });
    assert.equal(res4096.status, 201);

    const res4097 = await fetch(`${baseUrl}/api/items`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${TEST_TOKEN}`,
      },
      body: body4097,
    });
    assert.equal(res4097.status, 413);

    const sendChunked = (firstChunk, secondChunk) =>
      new Promise((resolve, reject) => {
        const req = http.request({
          hostname: '127.0.0.1',
          port,
          path: '/api/items',
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'Transfer-Encoding': 'chunked',
            Authorization: `Bearer ${TEST_TOKEN}`,
          },
        });
        req.on('response', (incoming) => {
          let data = '';
          incoming.on('data', (chunk) => {
            data += chunk.toString('utf8');
          });
          incoming.on('end', () => resolve({ status: incoming.statusCode, body: data }));
        });
        req.on('error', reject);
        req.write(firstChunk);
        req.end(secondChunk);
      });

    const chunked4096 = await sendChunked(body4096.slice(0, 4095), body4096.slice(4095));
    assert.equal(chunked4096.status, 201);

    const chunked4097 = await sendChunked(body4097.slice(0, 4096), body4097.slice(4096));
    assert.equal(chunked4097.status, 413);
    assert.deepEqual(JSON.parse(chunked4097.body), { error: 'payload_too_large' });
  });
});

test('T2: failed POSTs (400, 401, 413) do not mutate items or consume IDs', async () => {
  await withServer({ token: TEST_TOKEN, trustProxy: true }, async ({ baseUrl }) => {
    const initial = await (await fetch(`${baseUrl}/api/items`)).json();

    const r400 = await fetch(`${baseUrl}/api/items`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${TEST_TOKEN}`,
      },
      body: '{bad',
    });
    assert.equal(r400.status, 400);
    assert.deepEqual((await (await fetch(`${baseUrl}/api/items`)).json()).items, initial.items);

    const r401 = await fetch(`${baseUrl}/api/items`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ title: 'nope' }),
    });
    assert.equal(r401.status, 401);
    assert.deepEqual((await (await fetch(`${baseUrl}/api/items`)).json()).items, initial.items);

    const r413 = await fetch(`${baseUrl}/api/items`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${TEST_TOKEN}`,
      },
      body: JSON.stringify({ title: 'z'.repeat(4200) }),
    });
    assert.equal(r413.status, 413);
    assert.deepEqual((await (await fetch(`${baseUrl}/api/items`)).json()).items, initial.items);

    const r201 = await fetch(`${baseUrl}/api/items`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${TEST_TOKEN}`,
      },
      body: JSON.stringify({ title: 'first valid' }),
    });
    const created = await r201.json();
    assert.equal(r201.status, 201);
    assert.equal(created.item.id, 3);
  });
});

test('T3: 10 concurrent valid POSTs all succeed with unique IDs', async () => {
  await withServer({ token: TEST_TOKEN, trustProxy: true }, async ({ baseUrl }) => {
    const titles = Array.from({ length: 10 }, (_, i) => `concurrent-${i}`);
    const results = await Promise.all(
      titles.map(async (title) => {
        const res = await fetch(`${baseUrl}/api/items`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${TEST_TOKEN}`,
          },
          body: JSON.stringify({ title }),
        });
        assert.equal(res.status, 201);
        return (await res.json()).item;
      })
    );

    const ids = new Set(results.map((item) => item.id));
    assert.equal(ids.size, 10);

    const list = await (await fetch(`${baseUrl}/api/items`)).json();
    for (const title of titles) {
      const matches = list.items.filter((item) => item.title === title);
      assert.equal(matches.length, 1);
    }
  });
});

test('T4: server.close drains in-flight POST and refuses new connections', { timeout: 3000 }, async (t) => {
  const server = createServer({ token: TEST_TOKEN, trustProxy: true });
  const harness = createServerHarness(t, server);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();

  let serverSawChunkResolve;
  const serverSawChunk = new Promise((resolve) => {
    serverSawChunkResolve = resolve;
  });
  harness.addListener(server, 'request', (req) => {
    if (req.method === 'POST' && req.url === '/api/items') {
      req.once('data', () => serverSawChunkResolve());
    }
  });

  const body = JSON.stringify({ title: 'draining' });
  let closing;
  const inFlight = new Promise((resolve, reject) => {
    const req = harness.track(
      http.request({
        hostname: '127.0.0.1',
        port,
        path: '/api/items',
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(body),
          Authorization: `Bearer ${TEST_TOKEN}`,
        },
      })
    );
    req.on('response', (incoming) => {
      let data = '';
      incoming.on('data', (chunk) => {
        data += chunk.toString('utf8');
      });
      incoming.on('end', () => resolve({ status: incoming.statusCode, body: JSON.parse(data) }));
    });
    req.on('error', reject);
    req.write(body.slice(0, 12));

    serverSawChunk
      .then(() => {
        closing = harness.beginClose();
        return fetch(`http://127.0.0.1:${port}/api/health`).then(
          () => {
            throw new Error('expected new connection to be refused after server.close');
          },
          () => {
            req.end(body.slice(12));
          }
        );
      })
      .catch((err) => {
        req.destroy();
        reject(err);
      });
  });
  inFlight.catch(() => {});

  const result = await inFlight;
  await closing;
  assert.equal(result.status, 201);
  assert.equal(result.body.item.title, 'draining');
});

function createServerHarness(t, server) {
  const resources = new Set();
  const serverSockets = new Set();
  const timers = new Set();
  const listenerCleanups = [];
  let closingPromise = null;
  let cleaned = false;

  const onConnection = (socket) => {
    serverSockets.add(socket);
    socket.once('close', () => serverSockets.delete(socket));
  };
  server.on('connection', onConnection);

  const track = (resource) => {
    resources.add(resource);
    return resource;
  };

  const trackTimer = (timer) => {
    timers.add(timer);
    return timer;
  };

  const clearTrackedTimer = (timer) => {
    clearTimeout(timer);
    timers.delete(timer);
  };

  const addListener = (emitter, event, fn, prepend = false) => {
    if (prepend) {
      emitter.prependListener(event, fn);
    } else {
      emitter.on(event, fn);
    }
    listenerCleanups.push(() => emitter.removeListener(event, fn));
  };

  const beginClose = () => {
    if (!closingPromise) {
      if (server.listening) {
        closingPromise = new Promise((resolve) => server.close(resolve));
      } else {
        closingPromise = Promise.resolve();
      }
    }
    return closingPromise;
  };

  const cleanup = async () => {
    if (cleaned) return;
    cleaned = true;

    for (const timer of Array.from(timers)) {
      clearTimeout(timer);
      timers.delete(timer);
    }
    while (listenerCleanups.length > 0) {
      listenerCleanups.pop()();
    }
    server.removeListener('connection', onConnection);

    const pendingClose = beginClose();
    for (const resource of Array.from(resources)) {
      if (resource && typeof resource.destroy === 'function' && !resource.destroyed) {
        resource.destroy();
      }
      resources.delete(resource);
    }
    for (const socket of Array.from(serverSockets)) {
      if (!socket.destroyed) {
        socket.destroy();
      }
      serverSockets.delete(socket);
    }
    if (typeof server.closeAllConnections === 'function') {
      server.closeAllConnections();
    }
    await pendingClose;
  };

  t.after(cleanup);

  return {
    track,
    trackTimer,
    clearTrackedTimer,
    addListener,
    beginClose,
    cleanup,
    isCleaned: () => cleaned,
  };
}

function parseHttpResponses(buffer) {
  const responses = [];
  let offset = 0;
  while (offset < buffer.length) {
    const headerEnd = buffer.indexOf('\r\n\r\n', offset);
    if (headerEnd === -1) break;
    const headerText = buffer.subarray(offset, headerEnd).toString('latin1');
    const lines = headerText.split('\r\n');
    const statusMatch = /^HTTP\/1\.\d (\d{3})/.exec(lines[0]);
    assert.ok(statusMatch, `invalid status line: ${lines[0]}`);
    let contentLength = 0;
    for (const line of lines.slice(1)) {
      const idx = line.indexOf(':');
      if (idx === -1) continue;
      if (line.slice(0, idx).trim().toLowerCase() === 'content-length') {
        contentLength = Number(line.slice(idx + 1).trim());
      }
    }
    const bodyStart = headerEnd + 4;
    const bodyEnd = bodyStart + contentLength;
    assert.ok(bodyEnd <= buffer.length, 'truncated HTTP response body');
    responses.push({
      status: Number(statusMatch[1]),
      body: JSON.parse(buffer.subarray(bodyStart, bodyEnd).toString('utf8')),
    });
    offset = bodyEnd;
  }
  assert.equal(offset, buffer.length, 'unexpected trailing bytes after HTTP responses');
  return responses;
}

test('R5/T5: pipelined POSTs on one socket both complete in order during server.close', { timeout: 3000 }, async (t) => {
  const server = createServer({ token: TEST_TOKEN, trustProxy: true });
  const harness = createServerHarness(t, server);
  let reqCount = 0;
  let closing;

  harness.addListener(server, 'request', () => {
    reqCount += 1;
    if (reqCount === 2) {
      closing = harness.beginClose();
    }
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();

  const body1 = JSON.stringify({ title: 'one' });
  const body2 = JSON.stringify({ title: 'two' });
  const rawRequests =
    `POST /api/items HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nAuthorization: Bearer ${TEST_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body1)}\r\n\r\n${body1}` +
    `POST /api/items HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nAuthorization: Bearer ${TEST_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body2)}\r\n\r\n${body2}`;

  const rawResponse = await new Promise((resolve, reject) => {
    const chunks = [];
    const socket = harness.track(
      net.createConnection({ host: '127.0.0.1', port }, () => {
        socket.write(rawRequests);
      })
    );
    socket.on('data', (chunk) => chunks.push(chunk));
    socket.on('error', reject);
    socket.on('end', () => resolve(Buffer.concat(chunks)));
  });

  await closing;
  assert.equal(reqCount, 2);

  const responses = parseHttpResponses(rawResponse);
  assert.equal(responses.length, 2);
  assert.equal(responses[0].status, 201);
  assert.equal(responses[1].status, 201);
  assert.equal(responses[0].body.item.title, 'one');
  assert.equal(responses[1].body.item.title, 'two');
  assert.notEqual(responses[0].body.item.id, responses[1].body.item.id);
});

test('T9/T13: multi-byte Vietnamese and emoji title split across UTF-8 byte boundary returns 201', { timeout: 3000 }, async (t) => {
  await withServer({ token: TEST_TOKEN, trustProxy: true }, async ({ port, server }) => {
    const title = 'Ti\u1ebfng Vi\u1ec7t \u{1F600}';
    const payload = Buffer.from(JSON.stringify({ title }), 'utf8');
    // Split right inside the 4-byte UTF-8 sequence of the emoji.
    const emojiOffset = payload.indexOf(Buffer.from('\u{1F600}', 'utf8'));
    const splitAt = emojiOffset + 2;
    assert.ok(emojiOffset > 0 && splitAt < payload.length);

    const receivedChunks = [];
    const boundaries = [];
    let totalBytes = 0;
    let timer;
    let firstPartResolve;
    let firstPartReject;
    const firstPartArrived = new Promise((resolve, reject) => {
      firstPartResolve = resolve;
      firstPartReject = reject;
    });

    const onRequest = (req) => {
      if (req.method !== 'POST' || req.url !== '/api/items') {
        return;
      }
      req.on('data', (chunk) => {
        receivedChunks.push(Buffer.from(chunk));
        totalBytes += chunk.length;
        boundaries.push(totalBytes);
        if (totalBytes === splitAt) {
          firstPartResolve();
        }
      });
    };
    server.on('request', onRequest);

    try {
      timer = setTimeout(() => {
        firstPartReject(new Error(`timed out waiting for server to receive ${splitAt} bytes (got ${totalBytes})`));
      }, 2000);

      const result = await new Promise((resolve, reject) => {
        const req = http.request({
          hostname: '127.0.0.1',
          port,
          path: '/api/items',
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'Content-Length': payload.length,
            Authorization: `Bearer ${TEST_TOKEN}`,
          },
        });
        req.on('response', (incoming) => {
          const chunks = [];
          incoming.on('data', (chunk) => chunks.push(chunk));
          incoming.on('end', () => {
            resolve({
              status: incoming.statusCode,
              body: JSON.parse(Buffer.concat(chunks).toString('utf8')),
            });
          });
        });
        req.on('error', reject);
        req.write(payload.subarray(0, splitAt));
        firstPartArrived.then(() => {
          req.end(payload.subarray(splitAt));
        }, (err) => {
          req.destroy(err);
          reject(err);
        });
      });

      const chunkLengths = receivedChunks.map((chunk) => chunk.length);
      t.diagnostic(`T9/T13 chunks=${JSON.stringify(chunkLengths)} splitAt=${splitAt} emojiOffset=${emojiOffset}`);

      assert.ok(receivedChunks.length >= 2, `expected at least 2 reads, got ${chunkLengths.length}`);
      assert.ok(boundaries.includes(splitAt), `expected boundary at byte ${splitAt}, got ${JSON.stringify(boundaries)}`);
      assert.equal(Buffer.concat(receivedChunks).equals(payload), true);
      assert.equal(result.status, 201);
      assert.equal(result.body.item.title, title);
      assert.equal(result.body.item.title.includes('\uFFFD'), false);
    } finally {
      clearTimeout(timer);
      server.removeListener('request', onRequest);
    }
  });
});

function createChildHarness({ useIpcHook = false, hookSource = null } = {}) {
  const hookUrl = hookSource
    ? `data:text/javascript;base64,${Buffer.from(hookSource, 'utf8').toString('base64')}`
    : IPC_HOOK_URL;
  const useHook = Boolean(useIpcHook || hookSource);
  const args = useHook ? ['--import', hookUrl, SERVER_PATH] : [SERVER_PATH];
  const stdio = useHook ? ['ignore', 'pipe', 'pipe', 'ipc'] : ['ignore', 'pipe', 'pipe'];
  const child = spawn(process.execPath, args, {
    env: {
      ...process.env,
      HOST: '127.0.0.1',
      PORT: '0',
      API_TOKEN: TEST_TOKEN,
      TRUST_PROXY: '1',
    },
    stdio,
  });

  const trackedResources = new Set();
  const activeTimers = new Set();
  const waiters = new Set();

  let stdout = '';
  let stderr = '';
  let stdoutRemainder = '';
  let exitInfo = null;
  let spawnError = null;
  let sigtermSentAt = null;
  let listeningPort = null;
  const shutdownSignals = [];
  const receivedSignals = [];
  let closeCalls = 0;
  let partialBodyInfo = null;

  const track = (resource) => {
    trackedResources.add(resource);
    return resource;
  };

  const failWaiters = (makeError) => {
    for (const waiter of Array.from(waiters)) {
      waiter.reject(makeError(waiter.stage));
    }
  };

  const addWaiter = (stage, timeoutMs, isReady) => {
    const existing = isReady();
    if (existing !== undefined) {
      return Promise.resolve(existing);
    }
    if (spawnError) {
      return Promise.reject(new Error(`stage "${stage}" failed: child error: ${spawnError.message}`));
    }
    if (exitInfo) {
      return Promise.reject(
        new Error(`stage "${stage}" failed: child exited early code=${exitInfo.code} signal=${exitInfo.signal}`)
      );
    }

    return new Promise((resolve, reject) => {
      let settled = false;
      const waiter = {
        stage,
        resolve: (value) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          activeTimers.delete(timer);
          waiters.delete(waiter);
          resolve(value);
        },
        reject: (err) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          activeTimers.delete(timer);
          waiters.delete(waiter);
          reject(err);
        },
        check: () => {
          const val = isReady();
          if (val !== undefined) {
            waiter.resolve(val);
          }
        },
      };

      const timer = setTimeout(() => {
        waiter.reject(new Error(`timed out after ${timeoutMs}ms waiting for stage "${stage}"`));
      }, timeoutMs);
      activeTimers.add(timer);
      waiters.add(waiter);
    });
  };

  const notifyWaiters = () => {
    for (const waiter of Array.from(waiters)) {
      waiter.check();
    }
  };

  const exited = new Promise((resolve) => {
    child.on('exit', (code, signal) => {
      const elapsedMs = sigtermSentAt === null ? null : performance.now() - sigtermSentAt;
      exitInfo = { code, signal, elapsedMs, stdout, stderr };
      failWaiters(
        (stage) =>
          new Error(`stage "${stage}" failed: child exited early (code=${code}, signal=${signal})`)
      );
    });
    child.once('close', () => {
      resolve({ ...exitInfo, stdout, stderr, shutdownSignals, receivedSignals, closeCalls });
    });
  });

  child.on('error', (err) => {
    spawnError = err;
    failWaiters((stage) => new Error(`stage "${stage}" failed: child process error: ${err.message}`));
  });

  child.stdout.on('data', (chunk) => {
    const text = chunk.toString('utf8');
    stdout += text;
    stdoutRemainder += text;
    const lines = stdoutRemainder.split('\n');
    stdoutRemainder = lines.pop() || '';
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      try {
        const entry = JSON.parse(trimmed);
        if (entry.msg === 'aegis app listening' && listeningPort === null) {
          listeningPort = entry.port;
        }
        if (entry.msg === 'shutting down') {
          shutdownSignals.push(entry.signal);
        }
      } catch {
        // Ignore non-JSON lines.
      }
    }
    notifyWaiters();
  });

  child.stderr.on('data', (chunk) => {
    stderr += chunk.toString('utf8');
  });

  if (useHook) {
    child.on('message', (msg) => {
      if (msg?.type === 'signal') {
        receivedSignals.push(msg.signal);
        notifyWaiters();
      }
      if (msg?.type === 'server_close') closeCalls = msg.count;
      if (msg && msg.type === 'partial_body' && partialBodyInfo === null) {
        partialBodyInfo = msg;
        notifyWaiters();
      }
    });
  }

  const sendSignal = (signal) => {
    if (sigtermSentAt === null) {
      sigtermSentAt = performance.now();
    }
    child.kill(signal);
    return performance.now();
  };

  const waitForExitWithTimeout = (timeoutMs) =>
    new Promise((resolve) => {
      if (exitInfo) {
        resolve(true);
        return;
      }
      const timer = setTimeout(() => resolve(false), timeoutMs);
      exited.then(() => {
        clearTimeout(timer);
        resolve(true);
      });
    });

  const cleanup = async () => {
    for (const timer of Array.from(activeTimers)) {
      clearTimeout(timer);
      activeTimers.delete(timer);
    }
    failWaiters((stage) => new Error(`stage "${stage}" aborted during test cleanup`));

    for (const resource of Array.from(trackedResources)) {
      if (resource && typeof resource.destroy === 'function' && !resource.destroyed) {
        resource.destroy();
      }
      trackedResources.delete(resource);
    }

    if (child.exitCode === null && child.signalCode === null && child.pid) {
      try {
        child.kill(process.platform === 'win32' ? undefined : 'SIGTERM');
      } catch {
        // Child may have exited concurrently.
      }
      const stopped = await waitForExitWithTimeout(1500);
      if (!stopped && child.exitCode === null && child.signalCode === null) {
        try {
          child.kill('SIGKILL');
        } catch {
          // Child may have exited concurrently.
        }
        await exited;
      }
    }
  };

  return {
    child,
    track,
    sendSigterm: () => sendSignal('SIGTERM'),
    sendSignal,
    waitForSignal: (index, signal) =>
      addWaiter(`signal ${index + 1} (${signal})`, 2000, () => receivedSignals[index]),
    cleanup,
    exited,
    waitForListening: (timeoutMs = 3000) =>
      addWaiter('listening', timeoutMs, () => (listeningPort === null ? undefined : listeningPort)),
    waitForPartialBody: (timeoutMs = 3000) =>
      addWaiter('partial_body', timeoutMs, () => (partialBodyInfo === null ? undefined : partialBodyInfo)),
    waitForShutdown: (timeoutMs = 3000) =>
      addWaiter('shutting_down', timeoutMs, () => (shutdownSignals.length ? true : undefined)),
  };
}

test('T6: SIGTERM drains in-flight POST, refuses new TCP connection, and exits 0', {
  skip: process.platform === 'win32' ? 'POSIX SIGTERM requires Linux/Unix' : false,
  timeout: 10_000,
}, async (t) => {
  const proc = createChildHarness({ useIpcHook: true });
  t.after(() => proc.cleanup());

  const port = await proc.waitForListening();
  const body = JSON.stringify({ title: 'sigterm-drain' });

  const req = proc.track(
    http.request({
      hostname: '127.0.0.1',
      port,
      path: '/api/items',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(body),
        Authorization: `Bearer ${TEST_TOKEN}`,
      },
    })
  );
  const responsePromise = new Promise((resolve, reject) => {
    req.on('response', (incoming) => {
      const chunks = [];
      incoming.on('data', (chunk) => chunks.push(chunk));
      incoming.on('end', () => {
        resolve({
          status: incoming.statusCode,
          body: JSON.parse(Buffer.concat(chunks).toString('utf8')),
        });
      });
    });
    req.on('error', reject);
  });
  responsePromise.catch(() => {});

  req.write(body.slice(0, 12));
  await Promise.race([
    proc.waitForPartialBody(),
    responsePromise.then(() => {
      throw new Error('POST response ended before partial_body confirmation');
    }),
  ]);

  const shutdownWait = proc.waitForShutdown();
  proc.sendSigterm();
  await shutdownWait;

  await new Promise((resolve, reject) => {
    const probe = proc.track(net.createConnection({ host: '127.0.0.1', port }));
    probe.on('connect', () => {
      probe.destroy();
      reject(new Error('expected new TCP connection to be refused during shutdown'));
    });
    probe.on('error', (err) => {
      if (err.code !== 'ECONNREFUSED') {
        reject(new Error(`expected ECONNREFUSED during shutdown, got ${err.code}: ${err.message}`));
        return;
      }
      resolve();
    });
  });

  req.end(body.slice(12));
  const [res, exitInfo] = await Promise.all([responsePromise, proc.exited]);
  const elapsedRounded = Math.round(exitInfo.elapsedMs);
  t.diagnostic(`T6 exit=${exitInfo.code} signal=${exitInfo.signal} elapsed_ms=${elapsedRounded}`);

  assert.equal(res.status, 201);
  assert.equal(res.body.item.title, 'sigterm-drain');
  assert.equal(exitInfo.code, 0, `expected exit 0, got ${exitInfo.code} after ${elapsedRounded}ms`);
  assert.equal(exitInfo.signal, null);
  assert.ok(
    exitInfo.elapsedMs < 5000,
    `expected T6 to exit before 5000ms deadline, got ${elapsedRounded}ms`
  );
});

test('T7: SIGTERM exits 1 after ~5s when in-flight POST never completes', {
  skip: process.platform === 'win32' ? 'POSIX SIGTERM requires Linux/Unix' : false,
  timeout: 12_000,
}, async (t) => {
  const proc = createChildHarness({ useIpcHook: true });
  t.after(() => proc.cleanup());

  const port = await proc.waitForListening();
  const socket = proc.track(net.createConnection({ host: '127.0.0.1', port }));
  let socketErr = null;
  await new Promise((resolve, reject) => {
    socket.once('connect', resolve);
    socket.once('error', reject);
  });
  socket.on('error', (err) => {
    socketErr = err;
  });

  socket.write(
    `POST /api/items HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nAuthorization: Bearer ${TEST_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{"title":"stalled`
  );

  await proc.waitForPartialBody();
  assert.equal(socketErr, null, `unexpected socket error before SIGTERM: ${socketErr?.message}`);

  const shutdownWait = proc.waitForShutdown();
  proc.sendSigterm();
  await shutdownWait;
  const exitInfo = await proc.exited;
  const elapsedRounded = Math.round(exitInfo.elapsedMs);

  t.diagnostic(`T7 exit=${exitInfo.code} signal=${exitInfo.signal} elapsed_ms=${elapsedRounded}`);
  assert.equal(exitInfo.code, 1, `expected exit 1, got ${exitInfo.code} after ${elapsedRounded}ms`);
  assert.equal(exitInfo.signal, null);
  assert.ok(
    exitInfo.elapsedMs >= 4500 && exitInfo.elapsedMs <= 5500,
    `expected shutdown deadline near 5000ms (4500..5500ms), got ${elapsedRounded}ms`
  );
});

test('R8/R15/T11: abrupt socket destroy with two active requests on one socket cleans tracker entry', { timeout: 5000 }, async (t) => {
  const tracker = new Map();
  const server = createServer({ token: TEST_TOKEN, trustProxy: true, _inFlightBySocket: tracker });
  const harness = createServerHarness(t, server);

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const body1 = JSON.stringify({ title: 'one' });
  const req1Raw =
    `POST /api/items HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nAuthorization: Bearer ${TEST_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body1)}\r\n\r\n${body1}`;
  const req2Head =
    `POST /api/items HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nAuthorization: Bearer ${TEST_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n`;

  let peakConcurrent = 0;

  // Rounds 0-2: hold response 1 open so request 2 shares the same socket deterministically,
  // sending request 2 in multiple chunks before abrupt destroy.
  // Round 3: also verify single-write pipelined burst behavior.
  for (let round = 0; round < 4; round += 1) {
    let reqCount = 0;
    let maxCount = 0;
    let countAtReq2FirstData = 0;
    let firstSocket = null;
    let secondSocket = null;
    let req2ChunkCount = 0;
    let firstHeldResolve;
    let req2FirstChunkResolve;
    let req2SecondChunkResolve;
    let closedResolve;
    const firstHeld = new Promise((resolve) => {
      firstHeldResolve = resolve;
    });
    const req2FirstChunk = new Promise((resolve) => {
      req2FirstChunkResolve = resolve;
    });
    const req2SecondChunk = new Promise((resolve) => {
      req2SecondChunkResolve = resolve;
    });
    const serverSocketClosed = new Promise((resolve) => {
      closedResolve = resolve;
    });

    const onPreRequest = (req, res) => {
      reqCount += 1;
      if (reqCount === 1) {
        firstSocket = req.socket;
        const origEnd = res.end.bind(res);
        let held = false;
        res.end = (...args) => {
          if (held) {
            return origEnd(...args);
          }
          held = true;
          res.end = origEnd;
          firstHeldResolve();
          return res;
        };
      } else if (reqCount === 2) {
        secondSocket = req.socket;
        maxCount = Math.max(maxCount, tracker.get(req.socket) || 0);
        req.on('data', () => {
          req2ChunkCount += 1;
          if (req2ChunkCount === 1) {
            countAtReq2FirstData = tracker.get(req.socket) || 0;
            maxCount = Math.max(maxCount, countAtReq2FirstData);
            req2FirstChunkResolve();
            if (round === 3) {
              req.socket.destroy();
            }
          } else if (round < 3 && req2ChunkCount === 2) {
            maxCount = Math.max(maxCount, tracker.get(req.socket) || 0);
            req2SecondChunkResolve();
          }
        });
      }
    };
    const onConnection = (socket) => {
      socket.once('close', () => closedResolve());
    };
    server.prependListener('request', onPreRequest);
    server.once('connection', onConnection);

    const client = harness.track(net.createConnection({ host: '127.0.0.1', port }));
    client.on('error', () => {});
    try {
      await new Promise((resolve, reject) => {
        client.once('connect', resolve);
        client.once('error', reject);
      });

      if (round < 3) {
        client.write(req1Raw);
        await firstHeld;
        assert.equal(tracker.get(firstSocket), 1);

        client.write(`${req2Head}{"ti`);
        await req2FirstChunk;
        assert.equal(secondSocket, firstSocket);
        assert.equal(countAtReq2FirstData, 2);

        client.write('tle":');
        await req2SecondChunk;
        assert.equal(tracker.get(secondSocket), 2);
        secondSocket.destroy();
      } else {
        client.write(`${req1Raw}${req2Head}{"title":`);
      }

      await serverSocketClosed;
      await new Promise((resolve) => setImmediate(resolve));

      peakConcurrent = Math.max(peakConcurrent, maxCount);
      assert.equal(reqCount, 2);
      assert.equal(maxCount, 2);
      assert.equal(secondSocket, firstSocket);
      assert.equal(firstSocket.destroyed, true);
      assert.equal(tracker.has(firstSocket), false, `stale socket entry left in round ${round + 1}`);
      assert.equal(tracker.size, 0);
    } finally {
      client.destroy();
      server.removeListener('request', onPreRequest);
      server.removeListener('connection', onConnection);
    }
  }

  t.diagnostic(`R15/T11 peakConcurrent=${peakConcurrent} trackerSizeAfter=${tracker.size}`);
  const health = await fetch(`http://127.0.0.1:${port}/api/health`);
  assert.equal(health.status, 200);
});

function partialPipeline(port, token) {
  const body1 = JSON.stringify({ title: 'one' });
  const body2 = JSON.stringify({ title: 'two' });
  const body3 = JSON.stringify({ title: 'three' });
  const firstPart =
    `POST /api/items HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nAuthorization: Bearer ${token}\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body1)}\r\n\r\n${body1}` +
    `POST /api/items HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nAuthorization: Bearer ${token}\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body2)}\r\n\r\n${body2}` +
    `POST /api/items HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nAuthorization: Bearer ${token}\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body3)}\r\n\r\n${body3.slice(0, 10)}`;
  return { firstPart, body3 };
}

test('T12: three pipelined POSTs with partial third body all finish 201 in order during shutdown', { timeout: 5000 }, async (t) => {
  const tracker = new Map();
  const server = createServer({ token: TEST_TOKEN, trustProxy: true, _inFlightBySocket: tracker });
  const harness = createServerHarness(t, server);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();

  let reqCount = 0;
  let thirdPartialResolve;
  const thirdPartialSeen = new Promise((resolve) => {
    thirdPartialResolve = resolve;
  });
  let closing;

  harness.addListener(server, 'request', (req) => {
    reqCount += 1;
    if (reqCount === 3) {
      req.once('data', () => thirdPartialResolve());
    }
  });

  const { firstPart, body3 } = partialPipeline(port, TEST_TOKEN);

  const rawResponse = await new Promise((resolve, reject) => {
    const chunks = [];
    const socket = harness.track(
      net.createConnection({ host: '127.0.0.1', port }, () => {
        socket.write(firstPart);
      })
    );
    socket.on('data', (chunk) => chunks.push(chunk));
    socket.on('error', reject);
    socket.on('end', () => resolve(Buffer.concat(chunks)));

    thirdPartialSeen
      .then(() => {
        closing = harness.beginClose();
        socket.write(body3.slice(10));
      })
      .catch(reject);
  });

  await closing;
  assert.equal(reqCount, 3);
  assert.equal(tracker.size, 0);

  const responses = parseHttpResponses(rawResponse);
  assert.equal(responses.length, 3);
  assert.deepEqual(
    responses.map((r) => ({ status: r.status, title: r.body.item.title })),
    [
      { status: 201, title: 'one' },
      { status: 201, title: 'two' },
      { status: 201, title: 'three' },
    ]
  );
  assert.equal(new Set(responses.map((r) => r.body.item.id)).size, 3);
});

test('T14: three independent sockets complete in reverse order during shutdown without dropping responses', { timeout: 5000 }, async (t) => {
  const tracker = new Map();
  const server = createServer({ token: TEST_TOKEN, trustProxy: true, _inFlightBySocket: tracker });
  const harness = createServerHarness(t, server);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();

  const titles = ['first', 'second', 'third'];
  let seenCount = 0;
  let allSeenResolve;
  const allSeen = new Promise((resolve) => {
    allSeenResolve = resolve;
  });

  harness.addListener(server, 'request', (req) => {
    req.once('data', () => {
      seenCount += 1;
      if (seenCount === titles.length) {
        allSeenResolve();
      }
    });
  });

  const clients = titles.map((title) => {
    const body = JSON.stringify({ title });
    const req = harness.track(
      http.request({
        hostname: '127.0.0.1',
        port,
        path: '/api/items',
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(body),
          Authorization: `Bearer ${TEST_TOKEN}`,
        },
      })
    );
    const response = new Promise((resolve, reject) => {
      req.on('response', (incoming) => {
        const chunks = [];
        incoming.on('data', (chunk) => chunks.push(chunk));
        incoming.on('end', () => {
          resolve({
            status: incoming.statusCode,
            body: JSON.parse(Buffer.concat(chunks).toString('utf8')),
          });
        });
      });
      req.on('error', reject);
    });
    // Ensure early timeout/failure in setup does not trigger an unhandled rejection during cleanup.
    response.catch(() => {});
    req.write(body.slice(0, 10));
    return { title, body, req, response };
  });

  await allSeen;
  const closing = harness.beginClose();

  const results = new Array(clients.length);
  for (let i = clients.length - 1; i >= 0; i -= 1) {
    clients[i].req.end(clients[i].body.slice(10));
    results[i] = await clients[i].response;
  }

  await closing;
  assert.equal(tracker.size, 0);
  for (let i = 0; i < titles.length; i += 1) {
    assert.equal(results[i].status, 201);
    assert.equal(results[i].body.item.title, titles[i]);
  }
  assert.equal(new Set(results.map((r) => r.body.item.id)).size, 3);
});

test('T15: harness cleanup exits child and closes sockets while preserving original error', { timeout: 7000 }, async (t) => {
  // Case 1: failure immediately after spawn, before listening.
  const procEarly = createChildHarness({ useIpcHook: false });
  const earlyError = new Error('simulated failure before listening');
  let caughtEarly = null;
  try {
    throw earlyError;
  } catch (err) {
    caughtEarly = err;
  } finally {
    await procEarly.cleanup();
  }
  assert.equal(caughtEarly, earlyError);
  assert.ok(procEarly.child.exitCode !== null || procEarly.child.signalCode !== null);

  // Case 2: failure while authenticated partial POST is in flight.
  const procMid = createChildHarness({ useIpcHook: true });
  const midError = new Error('simulated failure during partial POST');
  let caughtMid = null;
  let socket = null;
  try {
    const port = await procMid.waitForListening();
    socket = procMid.track(net.createConnection({ host: '127.0.0.1', port }));
    await new Promise((resolve, reject) => {
      socket.once('connect', resolve);
      socket.once('error', reject);
    });
    socket.on('error', () => {});
    socket.write(
      `POST /api/items HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nAuthorization: Bearer ${TEST_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{"title":"mid`
    );
    await procMid.waitForPartialBody();
    throw midError;
  } catch (err) {
    caughtMid = err;
  } finally {
    await procMid.cleanup();
  }
  assert.equal(caughtMid, midError);
  assert.equal(socket.destroyed, true);
  assert.ok(procMid.child.exitCode !== null || procMid.child.signalCode !== null);
  t.diagnostic('T15 both cleanup cases exited child and destroyed tracked socket');
});

test('T16: SIGTERM with no active requests exits 0 promptly', {
  skip: process.platform === 'win32' ? 'POSIX SIGTERM requires Linux/Unix' : false,
  timeout: 7000,
}, async (t) => {
  const proc = createChildHarness({ useIpcHook: false });
  t.after(() => proc.cleanup());

  await proc.waitForListening();
  const shutdownWait = proc.waitForShutdown();
  proc.sendSigterm();
  await shutdownWait;
  const exitInfo = await proc.exited;
  const elapsedRounded = Math.round(exitInfo.elapsedMs);

  t.diagnostic(`T16 exit=${exitInfo.code} signal=${exitInfo.signal} elapsed_ms=${elapsedRounded}`);
  assert.equal(exitInfo.code, 0, `expected exit 0, got ${exitInfo.code} after ${elapsedRounded}ms`);
  assert.equal(exitInfo.signal, null);
  assert.ok(exitInfo.elapsedMs < 5000, `expected idle SIGTERM exit < 5000ms, got ${elapsedRounded}ms`);
});

function runTempFixture(t, filePath, { watchdogMs = 2500 } = {}) {
  return new Promise((resolve, reject) => {
    const start = performance.now();
    // Run each fixture as a standalone node:test program with its own reporter.
    const env = { ...process.env };
    delete env.NODE_TEST_CONTEXT;
    // The watchdog owns the process executing the fixture on both POSIX and Windows.
    const child = spawn(process.execPath, [path.basename(filePath)], {
      cwd: path.dirname(filePath),
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    let timedOut = false;

    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGKILL');
    }, watchdogMs);

    t.after(async () => {
      clearTimeout(timer);
      if (child.exitCode === null && child.signalCode === null) {
        child.kill('SIGKILL');
        await new Promise((r) => child.once('exit', r));
      }
    });

    child.stdout.on('data', (chunk) => {
      stdout += chunk.toString('utf8');
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk.toString('utf8');
    });
    child.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.once('close', (code, signal) => {
      clearTimeout(timer);
      resolve({
        runnerPid: child.pid,
        code,
        signal,
        timedOut,
        elapsedMs: Math.round(performance.now() - start),
        output: `${stdout}\n${stderr}`,
      });
    });
  });
}

test('T27/T29: watchdog stops the process executing the fixture', { timeout: 10000 }, async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-t27-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, 'watchdog.test.js');
  const marker = path.join(dir, 'started.json');
  fs.writeFileSync(file, `
    const fs = require('node:fs');
    fs.writeFileSync(${JSON.stringify(marker)}, JSON.stringify({ pid: process.pid, run: __filename }));
    setTimeout(() => process.exit(2), 6000);
  `);
  const result = await runTempFixture(t, file, { watchdogMs: 2000 });
  assert.ok(fs.existsSync(marker), 'watchdog fired before fixture started');
  const started = JSON.parse(fs.readFileSync(marker, 'utf8'));
  assert.equal(started.run, file);
  assert.equal(result.timedOut, true);
  t.diagnostic(`runnerPid=${result.runnerPid} fixturePid=${started.pid} timedOut=${result.timedOut} code=${result.code} signal=${result.signal} elapsed=${result.elapsedMs}ms`);
  assert.equal(result.runnerPid, started.pid);
  assert.equal(result.signal, 'SIGKILL');
  assert.equal(result.code, null);
  assert.ok(result.elapsedMs >= 2000 && result.elapsedMs < 4500);
  assert.throws(() => process.kill(started.pid, 0), { code: 'ESRCH' });
});

test('T17: R13 failing/timed-out T12 and T14 fixtures self-exit cleanly without hanging node:test', { timeout: 10_000 }, async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-t17-'));
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

  const serverImport = JSON.stringify(SERVER_PATH);
  const harnessSource = `
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const net = require('node:net');
const { createServer } = require(${serverImport});
const TOKEN = ${JSON.stringify(TEST_TOKEN)};
${createServerHarness.toString()}
${partialPipeline.toString()}
`;

  const t14TimeoutFixture = path.join(tmpDir, 't14-timeout.test.js');
  fs.writeFileSync(
    t14TimeoutFixture,
    `${harnessSource}
test('fixture-t14-timeout', { timeout: 400 }, async (t) => {
  const server = createServer({ token: TOKEN, trustProxy: true });
  const harness = createServerHarness(t, server);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const titles = ['first', 'second', 'third'];
  let seenCount = 0;
  let allSeenResolve;
  const allSeen = new Promise((resolve) => { allSeenResolve = resolve; });
  harness.addListener(server, 'request', (req) => {
    req.once('data', () => {
      seenCount += 1;
      if (seenCount === titles.length + 1) allSeenResolve();
    });
  });
  for (const title of titles) {
    const body = JSON.stringify({ title });
    const req = harness.track(http.request({
      hostname: '127.0.0.1', port, path: '/api/items', method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body), Authorization: 'Bearer ' + TOKEN },
    }));
    const p = new Promise((resolve, reject) => {
      req.on('response', (res) => { res.resume(); res.on('end', resolve); });
      req.on('error', reject);
    });
    p.catch(() => {});
    req.write(body.slice(0, 10));
  }
  await allSeen;
});
`
  );

  const t12TimeoutFixture = path.join(tmpDir, 't12-timeout.test.js');
  fs.writeFileSync(
    t12TimeoutFixture,
    `${harnessSource}
test('fixture-t12-timeout', { timeout: 400 }, async (t) => {
  const server = createServer({ token: TOKEN, trustProxy: true });
  const harness = createServerHarness(t, server);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const sockets = [];
  harness.addListener(server, 'request', (req) => {
    sockets.push(req.socket);
    if (sockets.length === 3) {
      req.once('data', (chunk) => {
        assert.equal(new Set(sockets).size, 1);
        assert.ok(chunk.length > 0 && chunk.length < Number(req.headers['content-length']));
        assert.equal(req.complete, false);
        console.log('T26_THIRD_BODY_PARTIAL');
      });
    }
  });
  const { firstPart } = partialPipeline(port, TOKEN);
  const socket = harness.track(net.createConnection({ host: '127.0.0.1', port }, () => socket.write(firstPart)));
  socket.on('error', () => {});
  await new Promise(() => {});
});
`
  );

  const earlyFailFixture = path.join(tmpDir, 'early-assert.test.js');
  fs.writeFileSync(
    earlyFailFixture,
    `${harnessSource}
test('fixture-early-assertion', { timeout: 1000 }, async (t) => {
  const server = createServer({ token: TOKEN, trustProxy: true });
  const harness = createServerHarness(t, server);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const req = harness.track(http.request({
    hostname: '127.0.0.1', port, path: '/api/items', method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Content-Length': '50', Authorization: 'Bearer ' + TOKEN },
  }));
  req.on('error', () => {});
  req.write('{"title":"open');
  assert.fail('early_assertion_preserved');
});
`
  );

  const r14 = await runTempFixture(t, t14TimeoutFixture);
  assert.equal(r14.timedOut, false, 'T14 timeout fixture hung past watchdog');
  assert.notEqual(r14.code, 0);
  assert.match(r14.output, /testTimeoutFailure|timed out/);

  const r12 = await runTempFixture(t, t12TimeoutFixture);
  assert.equal(r12.timedOut, false, 'T12 timeout fixture hung past watchdog');
  assert.match(r12.output, /T26_THIRD_BODY_PARTIAL/, 'third POST never reached partial-body stage');
  assert.equal(r12.signal, null);
  assert.equal(r12.code, 1);
  assert.match(r12.output, /testTimeoutFailure|timed out/);

  const rEarly = await runTempFixture(t, earlyFailFixture);
  assert.equal(rEarly.timedOut, false, 'early assertion fixture hung past watchdog');
  assert.notEqual(rEarly.code, 0);
  assert.match(rEarly.output, /early_assertion_preserved/);

  t.diagnostic(
    `T17 t14_exit=${r14.code} (${r14.elapsedMs}ms), t12_exit=${r12.code} (${r12.elapsedMs}ms), early_exit=${rEarly.code} (${rEarly.elapsedMs}ms)`
  );
});

test('T18: R14 early child exit and connection failure reject at exact stage with zero unhandled rejections', { timeout: 6000 }, async (t) => {
  const unhandled = [];
  const warnings = [];
  const onUnhandled = (err) => unhandled.push(err);
  const onWarning = (w) => {
    if (w && w.name === 'PromiseRejectionHandledWarning') {
      warnings.push(w);
    }
  };
  process.on('unhandledRejection', onUnhandled);
  process.on('warning', onWarning);
  t.after(() => {
    process.removeListener('unhandledRejection', onUnhandled);
    process.removeListener('warning', onWarning);
  });

  // Case A: child exits with code 42 right after listening before partial_body arrives.
  const exitAfterListenHook = `
import http from 'node:http';
const orig = http.createServer;
http.createServer = function(...args) {
  const s = orig.apply(this, args);
  s.once('listening', () => {
    setTimeout(() => process.exit(42), 20);
  });
  return s;
};
`;
  const procA = createChildHarness({ useIpcHook: true, hookSource: exitAfterListenHook });
  t.after(() => procA.cleanup());

  await procA.waitForListening();
  await assert.rejects(
    () => procA.waitForPartialBody(2000),
    (err) => {
      assert.match(err.message, /partial_body/);
      assert.match(err.message, /code=42/);
      return true;
    }
  );
  await procA.exited;
  assert.ok(procA.child.exitCode === 42);

  // Case B: connection failure to closed port rejects with ECONNREFUSED and cleans up child.
  const probeServer = net.createServer();
  await new Promise((resolve) => probeServer.listen(0, '127.0.0.1', resolve));
  const closedPort = probeServer.address().port;
  await new Promise((resolve) => probeServer.close(resolve));

  const procB = createChildHarness({ useIpcHook: true });
  t.after(() => procB.cleanup());
  await procB.waitForListening();

  await assert.rejects(
    () =>
      new Promise((resolve, reject) => {
        const badSocket = procB.track(net.createConnection({ host: '127.0.0.1', port: closedPort }));
        badSocket.once('connect', () => resolve());
        badSocket.once('error', reject);
      }),
    (err) => err && err.code === 'ECONNREFUSED'
  );
  await procB.cleanup();
  await new Promise((resolve) => setImmediate(resolve));

  assert.equal(unhandled.length, 0, `unexpected unhandled rejections: ${unhandled.map((e) => e?.message)}`);
  assert.equal(warnings.length, 0, `unexpected rejection warnings: ${warnings.map((w) => w?.message)}`);
});

test('T19: R14 shutdown timer starts only after partial_body and fails at shutting_down when log missing', {
  skip: process.platform === 'win32' ? 'POSIX SIGTERM requires Linux/Unix' : false,
  timeout: 10_000,
}, async (t) => {
  const unhandled = [];
  const warnings = [];
  const onUnhandled = (err) => unhandled.push(err);
  const onWarning = (w) => {
    if (w && w.name === 'PromiseRejectionHandledWarning') {
      warnings.push(w);
    }
  };
  process.on('unhandledRejection', onUnhandled);
  process.on('warning', onWarning);
  t.after(() => {
    process.removeListener('unhandledRejection', onUnhandled);
    process.removeListener('warning', onWarning);
  });

  // Case A: 250ms body delay does not eat into a tighter 200ms shutdownWait budget.
  const procA = createChildHarness({ useIpcHook: true });
  t.after(() => procA.cleanup());
  const portA = await procA.waitForListening();
  const body = JSON.stringify({ title: 'delayed-partial' });
  const reqA = procA.track(
    http.request({
      hostname: '127.0.0.1',
      port: portA,
      path: '/api/items',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(body),
        Authorization: `Bearer ${TEST_TOKEN}`,
      },
    })
  );
  const resPromiseA = new Promise((resolve, reject) => {
    reqA.on('response', (incoming) => {
      const chunks = [];
      incoming.on('data', (c) => chunks.push(c));
      incoming.on('end', () => resolve({ status: incoming.statusCode, body: JSON.parse(Buffer.concat(chunks).toString('utf8')) }));
    });
    reqA.on('error', reject);
  });
  resPromiseA.catch(() => {});

  await new Promise((resolve) => setTimeout(resolve, 250));
  reqA.write(body.slice(0, 10));
  await procA.waitForPartialBody(1000);

  const shutdownWaitA = procA.waitForShutdown(200);
  procA.sendSigterm();
  await shutdownWaitA;
  reqA.end(body.slice(10));
  const [resA, exitA] = await Promise.all([resPromiseA, procA.exited]);
  assert.equal(resA.status, 201);
  assert.equal(exitA.code, 0);

  // Case B: missing shutting_down log rejects specifically at stage "shutting_down".
  const suppressShutdownHook = `
import http from 'node:http';
const origCreateServer = http.createServer;
const origLog = console.log;
console.log = function(...args) {
  if (typeof args[0] === 'string' && args[0].includes('shutting down')) return;
  return origLog.apply(this, args);
};
http.createServer = function(...args) {
  const server = origCreateServer.apply(this, args);
  server.on('request', (req) => {
    if (req.method !== 'POST' || req.url !== '/api/items') return;
    const cl = Number(req.headers['content-length']);
    let bytes = 0;
    let notified = false;
    req.on('data', (chunk) => {
      bytes += chunk.length;
      if (!notified && bytes > 0 && Number.isFinite(cl) && bytes < cl) {
        notified = true;
        if (typeof process.send === 'function') {
          process.send({ type: 'partial_body', path: req.url, bytes, contentLength: cl });
        }
      }
    });
  });
  return server;
};
`;
  const procB = createChildHarness({ useIpcHook: true, hookSource: suppressShutdownHook });
  t.after(() => procB.cleanup());
  const portB = await procB.waitForListening();
  const sockB = procB.track(net.createConnection({ host: '127.0.0.1', port: portB }));
  await new Promise((resolve, reject) => {
    sockB.once('connect', resolve);
    sockB.once('error', reject);
  });
  sockB.on('error', () => {});
  sockB.write(
    `POST /api/items HTTP/1.1\r\nHost: 127.0.0.1:${portB}\r\nAuthorization: Bearer ${TEST_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{"title":"no-log`
  );
  await procB.waitForPartialBody(1000);

  const shutdownWaitB = procB.waitForShutdown(150);
  procB.sendSigterm();
  await assert.rejects(
    () => shutdownWaitB,
    (err) => {
      assert.match(err.message, /shutting_down/);
      assert.match(err.message, /150ms/);
      return true;
    }
  );
  await procB.cleanup();
  await new Promise((resolve) => setImmediate(resolve));

  assert.equal(unhandled.length, 0);
  assert.equal(warnings.length, 0);
});

test('T20: keep-alive socket reuse keeps tracker empty and close listener count constant', { timeout: 5000 }, async (t) => {
  const tracker = new Map();
  const server = createServer({ token: TEST_TOKEN, trustProxy: true, _inFlightBySocket: tracker });
  const harness = createServerHarness(t, server);

  let connCount = 0;
  let serverSocket = null;
  let serverClosedResolve;
  const serverSocketClosed = new Promise((resolve) => {
    serverClosedResolve = resolve;
  });

  harness.addListener(server, 'connection', (socket) => {
    connCount += 1;
    serverSocket = socket;
    socket.once('close', () => serverClosedResolve());
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
  t.after(() => agent.destroy());

  const sendKeepAlive = (method, reqPath, body = null) =>
    new Promise((resolve, reject) => {
      const headers = body
        ? {
            'Content-Type': 'application/json',
            'Content-Length': Buffer.byteLength(body),
            Authorization: `Bearer ${TEST_TOKEN}`,
          }
        : {};
      const req = harness.track(
        http.request({
          hostname: '127.0.0.1',
          port,
          path: reqPath,
          method,
          agent,
          headers,
        })
      );
      req.on('response', (incoming) => {
        const chunks = [];
        incoming.on('data', (c) => chunks.push(c));
        incoming.on('end', () => resolve({ status: incoming.statusCode, body: Buffer.concat(chunks).toString('utf8') }));
      });
      req.on('error', reject);
      if (body) req.write(body);
      req.end();
    });

  const r1 = await sendKeepAlive('GET', '/api/health');
  assert.equal(r1.status, 200);
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(connCount, 1);
  assert.equal(tracker.has(serverSocket), false);
  assert.equal(tracker.size, 0);
  const baselineCloseListeners = serverSocket.listenerCount('close');

  const steps = [
    ['GET', '/api/items', null, 200],
    ['POST', '/api/items', JSON.stringify({ title: 'keepalive-item' }), 201],
    ['GET', '/api/whoami', null, 200],
    ['GET', '/api/health', null, 200],
  ];
  for (const [method, reqPath, body, expectedStatus] of steps) {
    const res = await sendKeepAlive(method, reqPath, body);
    assert.equal(res.status, expectedStatus);
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(connCount, 1);
    assert.equal(tracker.has(serverSocket), false);
    assert.equal(tracker.size, 0);
    assert.equal(serverSocket.listenerCount('close'), baselineCloseListeners);
  }

  agent.destroy();
  await serverSocketClosed;
  assert.equal(tracker.size, 0);
  t.diagnostic(`T20 connCount=${connCount} closeListeners=${baselineCloseListeners} trackerSize=${tracker.size}`);
});

const titles = ['alpha', 'bravo', 'charlie'];
for (const first of titles) {
  for (const second of titles.filter(title => title !== first)) {
    const order = [first, second, titles.find(title => title !== first && title !== second)];
    test(`T21/T23: abort bravo during shutdown after arrival order ${order.join(', ')}`, { timeout: 5000 }, async (t) => {
      const tracker = new Map();
      const server = createServer({ token: TEST_TOKEN, trustProxy: true, _inFlightBySocket: tracker });
      const harness = createServerHarness(t, server);
      await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
      const { port } = server.address();

      const arrivals = [];
      const partial = new Map(order.map(id => [id, Promise.withResolvers()]));
      const aborted = Promise.withResolvers();
      harness.addListener(server, 'request', (req) => {
        const id = req.headers['x-request-id'];
        if (id === 'bravo') req.once('close', () => aborted.resolve(req.complete));
        req.once('data', () => {
          arrivals.push(id);
          partial.get(id).resolve();
        });
      });
      const clients = new Map();
      for (const title of order) {
        const body = JSON.stringify({ title });
        const req = harness.track(
          http.request({
            hostname: '127.0.0.1',
            port,
            path: '/api/items',
            method: 'POST',
            headers: {
              'X-Request-ID': title,
              'Content-Type': 'application/json',
              'Content-Length': Buffer.byteLength(body),
              Authorization: `Bearer ${TEST_TOKEN}`,
            },
          })
        );
        const response = new Promise((resolve, reject) => {
          req.on('response', (incoming) => {
            const chunks = [];
            incoming.on('data', (c) => chunks.push(c));
            incoming.on('end', () => resolve({ status: incoming.statusCode, body: JSON.parse(Buffer.concat(chunks).toString('utf8')) }));
          });
          req.on('error', reject);
        });
        response.catch(() => {});
        req.write(body.slice(0, 10));
        clients.set(title, { req, body, response });
        await partial.get(title).promise;
      }
      assert.deepEqual(arrivals, order);
      const closing = harness.beginClose();
      clients.get('bravo').req.destroy();
      assert.equal(await aborted.promise, false);
      const ids = [];
      for (const title of ['alpha', 'charlie']) {
        const { req, body, response } = clients.get(title);
        req.end(body.slice(10));
        const res = await response;
        assert.equal(res.status, 201);
        assert.equal(res.body.item.title, title);
        ids.push(res.body.item.id);
      }
      await closing;
      assert.deepEqual(ids.sort(), [3, 4]);
      assert.equal(tracker.size, 0);
    });
  }
}

for (const [scenario, secondSignal, stalled] of [
  ['T24-A', 'SIGTERM', false],
  ['T24-B', 'SIGTERM', true],
  ['T25', 'SIGINT', false],
]) {
  test(`T22/${scenario}: ${secondSignal} during shutdown, stalled=${stalled}`, {
    skip: process.platform === 'win32' && 'POSIX signals require Linux/Unix',
    timeout: 10000,
  }, async (t) => {
    const proc = createChildHarness({ useIpcHook: true });
    t.after(() => proc.cleanup());
    const port = await proc.waitForListening();
    const body = JSON.stringify({ title: scenario });
    const req = proc.track(http.request({
      hostname: '127.0.0.1', port, path: '/api/items', method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(body),
        Authorization: `Bearer ${TEST_TOKEN}`,
      },
    }));
    const response = new Promise((resolve, reject) => {
      req.on('error', reject);
      req.on('response', res => {
        const chunks = [];
        res.on('data', chunk => chunks.push(chunk));
        res.on('error', reject);
        res.on('end', () => resolve({ status: res.statusCode, text: Buffer.concat(chunks).toString() }));
      });
    });
    response.catch(() => {});
    req.write(body.slice(0, 8));
    await proc.waitForPartialBody();
    proc.sendSigterm();
    assert.equal(await proc.waitForSignal(0, 'SIGTERM'), 'SIGTERM');
    await proc.waitForShutdown();
    if (stalled) await new Promise(resolve => setTimeout(resolve, 1500));
    proc.sendSignal(secondSignal);
    assert.equal(await proc.waitForSignal(1, secondSignal), secondSignal);
    if (!stalled) {
      req.end(body.slice(8));
      const res = await response;
      assert.equal(res.status, 201);
      assert.equal(JSON.parse(res.text).item.title, scenario);
    }
    const result = await proc.exited;
    assert.deepEqual(result.receivedSignals, ['SIGTERM', secondSignal]);
    assert.deepEqual(result.shutdownSignals, ['SIGTERM']);
    assert.equal(result.closeCalls, 1);
    assert.equal(result.signal, null);
    assert.equal(result.code, stalled ? 1 : 0);
    t.diagnostic(`signals=${result.receivedSignals} shutdown=${result.shutdownSignals} exit=${result.code} elapsed=${Math.round(result.elapsedMs)}ms`);
    if (stalled) assert.ok(result.elapsedMs >= 4500 && result.elapsedMs <= 5500);
    else assert.ok(result.elapsedMs < 5000);
  });
}

for (const finishFirst of [true, false]) {
  test(`T28: pipelined responses, ${finishFirst ? 'finish before close' : 'close before finish'}`, { timeout: 5000 }, async (t) => {
    const changes = [];
    class RecordingMap extends Map {
      set(socket, count) {
        changes.push(count);
        return super.set(socket, count);
      }
      delete(socket) {
        if (this.has(socket)) changes.push(0);
        return super.delete(socket);
      }
    }
    const tracker = new RecordingMap();
    const server = createServer({ token: TEST_TOKEN, _inFlightBySocket: tracker });
    const harness = createServerHarness(t, server);
    const held = Promise.withResolvers();
    const partial = Promise.withResolvers();
    const closed = Promise.withResolvers();
    let requests = 0;
    server.prependListener('request', (req, res) => {
      if (++requests === 1) {
        const end = res.end.bind(res);
        res.end = (...args) => {
          held.resolve(() => end(...args));
          return res;
        };
      } else {
        req.once('data', () => partial.resolve(req.socket));
      }
    });
    server.once('connection', socket => socket.once('close', closed.resolve));
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const port = server.address().port;
    const client = harness.track(net.createConnection({ host: '127.0.0.1', port }));
    client.on('error', () => {});
    client.write('GET /api/health HTTP/1.1\r\nHost: localhost\r\n\r\n' +
      `POST /api/items HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer ${TEST_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: 25\r\n\r\n{"title":`);
    const finish = await held.promise;
    const socket = await partial.promise;
    assert.deepEqual(changes, [1, 2]);
    if (finishFirst) {
      const data = new Promise(resolve => client.once('data', resolve));
      finish();
      await data;
      assert.equal(tracker.get(socket), 1);
    }
    client.destroy();
    await closed.promise;
    if (!finishFirst) finish();
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(changes, finishFirst ? [1, 2, 1, 0] : [1, 2, 0]);
    assert.equal(tracker.size, 0);
  });
}
test('T31: unsupported expectations return JSON and 100-continue allows one create', { timeout: 5000 }, async () => {
  await withServer({ token: TEST_TOKEN }, async ({ baseUrl }) => {
    for (const id of ['p3-expect', null]) {
      const res = await new Promise((resolve, reject) => {
        const headers = { Expect: 'nonstandard', Authorization: `Bearer ${TEST_TOKEN}` };
        if (id) headers['X-Request-ID'] = id;
        http.get(baseUrl + '/api/health', { headers }, resolve).once('error', reject);
      });
      const chunks = [];
      for await (const chunk of res) chunks.push(chunk);
      const body = Buffer.concat(chunks).toString();
      const headers = new Headers(res.headers);
      assert.equal(res.statusCode, 417);
      assertSecurityHeaders({ headers });
      assertNoTokenLeak(body, { headers });
      assert.deepEqual(JSON.parse(body), { error: 'expectation_failed' });
      if (id) assert.equal(headers.get('x-request-id'), id);
      else assert.match(headers.get('x-request-id'), UUID_RE);
    }
    const payload = JSON.stringify({ title: 'continued' });
    let continued = false;
    const res = await new Promise((resolve, reject) => {
      const req = http.request(baseUrl + '/api/items', {
        method: 'POST',
        headers: {
          Expect: '100-continue', Authorization: `Bearer ${TEST_TOKEN}`,
          'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload),
        },
      }, resolve);
      req.once('error', reject);
      req.once('continue', () => { continued = true; req.end(payload); });
      req.flushHeaders();
    });
    const chunks = [];
    for await (const chunk of res) chunks.push(chunk);
    assert.equal(continued, true);
    assert.equal(res.statusCode, 201);
    assert.equal(JSON.parse(Buffer.concat(chunks)).item.title, 'continued');
    const { items } = await (await fetch(baseUrl + '/api/items')).json();
    assert.equal(items.filter(item => item.title === 'continued').length, 1);
    assert.equal((await fetch(baseUrl + '/api/health')).status, 200);
  });
});

function expectPost(baseUrl, expect, payload, { eager = false, onContinue } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request(baseUrl + '/api/items', {
      method: 'POST',
      headers: {
        Expect: expect, Authorization: `Bearer ${TEST_TOKEN}`,
        'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload),
      },
      signal: AbortSignal.timeout(4000),
    });
    req.on('error', reject);
    req.once('continue', async () => {
      try {
        if (onContinue) await onContinue();
        if (!eager) req.end(payload);
      } catch (err) {
        req.destroy(err);
      }
    });
    req.once('response', resolve);
    if (eager) req.end(payload);
    else req.flushHeaders();
  });
}

test('T37/T38/T39/T40: reject mixed expectations without consuming IDs and accept 100-Continue', async () => {
  await withServer({ token: TEST_TOKEN }, async ({ baseUrl }) => {
    const list = async () => (await (await fetch(baseUrl + '/api/items')).json()).items;
    const before = await list();
    const payload = JSON.stringify({ title: 'expected' });
    for (const expect of ['nonstandard', '100-continue, other', 'other, 100-continue']) {
      for (const eager of [false, true]) {
        let continued = false;
        const res = await expectPost(baseUrl, expect, payload, {
          eager, onContinue: () => { continued = true; },
        });
        const chunks = [];
        for await (const chunk of res) chunks.push(chunk);
        assert.equal(continued, false);
        assert.equal(res.statusCode, 417);
        assert.equal(res.headers.connection, 'close');
        assert.deepEqual(JSON.parse(Buffer.concat(chunks)), { error: 'expectation_failed' });
      }
    }
    assert.deepEqual(await list(), before);
    const created = await expectPost(baseUrl, '100-Continue', payload);
    const chunks = [];
    for await (const chunk of created) chunks.push(chunk);
    assert.equal(created.statusCode, 201);
    assert.equal(JSON.parse(Buffer.concat(chunks)).item.id, 3);
    assert.equal((await list()).length, before.length + 1);
  });
});

test('T42: 100-continue does not bypass the body limit', async () => {
  await withServer({ token: TEST_TOKEN }, async ({ baseUrl }) => {
    const res = await expectPost(baseUrl, '100-continue', '{"title":"ok"}'.padEnd(4097));
    const chunks = [];
    for await (const chunk of res) chunks.push(chunk);
    assert.equal(res.statusCode, 413);
    assert.equal(JSON.parse(Buffer.concat(chunks)).error, 'payload_too_large');
    assert.equal((await (await fetch(baseUrl + '/api/items')).json()).items.length, 2);
  });
});

test('T41: SIGTERM drains a POST after 100 Continue but before its body', {
  skip: process.platform === 'win32' && 'POSIX SIGTERM required',
  timeout: 8000,
}, async (t) => {
  const proc = createChildHarness();
  t.after(() => proc.cleanup());
  const port = await proc.waitForListening();
  const res = await expectPost(`http://127.0.0.1:${port}`, '100-continue', '{"title":"drain"}', {
    onContinue: async () => {
      proc.sendSigterm();
      await proc.waitForShutdown();
    },
  });
  const chunks = [];
  for await (const chunk of res) chunks.push(chunk);
  assert.equal(res.statusCode, 201);
  assert.equal(JSON.parse(Buffer.concat(chunks)).item.title, 'drain');
  const exit = await proc.exited;
  assert.equal(exit.code, 0);
  assert.ok(exit.elapsedMs < 5000);
});

test('T32: unhandled rejection logs a fixed event and exits the app', { timeout: 5000 }, async (t) => {
  const marker = 'private-rejection-detail';
  const proc = createChildHarness({ hookSource: `
    process.once('message', () => {
      const err = new Error('${marker}');
      err.name = 'custom-' + process.env.API_TOKEN;
      Promise.reject(err);
    });
  ` });
  t.after(() => proc.cleanup());
  await proc.waitForListening();
  proc.child.send('reject');
  const result = await proc.exited;
  assert.equal(result.code, 1);
  assert.equal(result.signal, null);
  assert.deepEqual(JSON.parse(result.stderr), { msg: 'unhandled_rejection' });
  const output = result.stdout + result.stderr;
  assert.ok(!output.includes(marker) && !output.includes(TEST_TOKEN));
  assert.doesNotMatch(output, /\n\s*at\s/);
});

test('T30: first SIGINT drains a partial POST through the app handler', {
  skip: process.platform === 'win32' && 'POSIX signals require Linux/Unix',
  timeout: 6000,
}, async (t) => {
  const proc = createChildHarness({ hookSource: bodyHook(false) });
  t.after(() => proc.cleanup());
  const port = await proc.waitForListening();
  const payload = JSON.stringify({ title: 'first-sigint' });
  const req = proc.track(http.request({
    hostname: '127.0.0.1', port, path: '/api/items', method: 'POST',
    headers: { Authorization: `Bearer ${TEST_TOKEN}`, 'Content-Length': Buffer.byteLength(payload), 'Content-Type': 'application/json' },
  }));
  const response = new Promise((resolve, reject) => {
    req.once('error', reject);
    req.once('response', resolve);
  });
  response.catch(() => {});
  req.write(payload.slice(0, 8));
  await proc.waitForPartialBody();
  proc.sendSignal('SIGINT');
  await proc.waitForShutdown();
  req.end(payload.slice(8));
  const res = await response;
  const chunks = [];
  for await (const chunk of res) chunks.push(chunk);
  assert.equal(res.statusCode, 201);
  assert.equal(JSON.parse(Buffer.concat(chunks)).item.title, 'first-sigint');
  const result = await proc.exited;
  assert.deepEqual(result.shutdownSignals, ['SIGINT']);
  assert.equal(result.code, 0);
  assert.equal(result.signal, null);
});

test('T34: restarting the app restores only the seeded items', { timeout: 10000 }, async (t) => {
  async function start() {
    const proc = createChildHarness();
    t.after(() => proc.cleanup());
    const port = await proc.waitForListening();
    return { proc, url: `http://127.0.0.1:${port}/api/items` };
  }
  const first = await start();
  const seeds = await (await fetch(first.url)).json();
  assert.deepEqual(seeds.items.map(item => item.id), [1, 2]);
  const res = await fetch(first.url, {
    method: 'POST', headers: { Authorization: `Bearer ${TEST_TOKEN}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ title: 'temporary-restart-item' }),
  });
  assert.equal(res.status, 201);
  const { item } = await res.json();
  assert.equal(item.title, 'temporary-restart-item');
  assert.deepEqual((await (await fetch(first.url)).json()).items, [...seeds.items, item]);
  await first.proc.cleanup();
  await first.proc.exited;
  const second = await start();
  assert.deepEqual(await (await fetch(second.url)).json(), seeds);
});
