'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const net = require('node:net');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { performance } = require('node:perf_hooks');
const { createServer } = require('../server');

const SERVER_PATH = path.resolve(__dirname, '../server.js');
// Inline ESM --import hook avoids node --test treating a helper file under test/ as a test suite.
const IPC_HOOK_SOURCE = `
import http from 'node:http';
const originalCreateServer = http.createServer;
http.createServer = function patchedCreateServer(...args) {
  const server = originalCreateServer.apply(this, args);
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

test('T4: server.close drains in-flight POST and refuses new connections', { timeout: 3000 }, async () => {
  const server = createServer({ token: TEST_TOKEN, trustProxy: true });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();

  let serverSawChunkResolve;
  const serverSawChunk = new Promise((resolve) => {
    serverSawChunkResolve = resolve;
  });
  server.on('request', (req) => {
    if (req.method === 'POST' && req.url === '/api/items') {
      req.once('data', () => serverSawChunkResolve());
    }
  });

  const body = JSON.stringify({ title: 'draining' });
  let closing;
  const inFlight = new Promise((resolve, reject) => {
    const req = http.request({
      hostname: '127.0.0.1',
      port,
      path: '/api/items',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(body),
        Authorization: `Bearer ${TEST_TOKEN}`,
      },
    });
    req.on('response', (incoming) => {
      let data = '';
      incoming.on('data', (chunk) => {
        data += chunk.toString('utf8');
      });
      incoming.on('end', () => resolve({ status: incoming.statusCode, body: JSON.parse(data) }));
    });
    req.on('error', reject);
    req.write(body.slice(0, 12));

    serverSawChunk.then(() => {
      closing = new Promise((closeResolve) => server.close(closeResolve));
      fetch(`http://127.0.0.1:${port}/api/health`).then(
        () => reject(new Error('expected new connection to be refused after server.close')),
        () => {
          req.end(body.slice(12));
        }
      );
    });
  });

  const result = await inFlight;
  await closing;
  assert.equal(result.status, 201);
  assert.equal(result.body.item.title, 'draining');
});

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

test('R5/T5: pipelined POSTs on one socket both complete in order during server.close', { timeout: 3000 }, async () => {
  const server = createServer({ token: TEST_TOKEN, trustProxy: true });
  let reqCount = 0;
  let closing;

  server.on('request', () => {
    reqCount += 1;
    if (reqCount === 2) {
      closing = new Promise((resolve) => server.close(resolve));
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
    const socket = net.createConnection({ host: '127.0.0.1', port }, () => {
      socket.write(rawRequests);
    });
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

function createChildHarness({ useIpcHook = false } = {}) {
  const args = useIpcHook ? ['--import', IPC_HOOK_URL, SERVER_PATH] : [SERVER_PATH];
  const stdio = useIpcHook ? ['ignore', 'pipe', 'pipe', 'ipc'] : ['ignore', 'pipe', 'pipe'];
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
  let shutdownSeen = false;
  let partialBodyInfo = null;

  const track = (resource) => {
    trackedResources.add(resource);
    return resource;
  };

  const failWaiters = (err) => {
    for (const waiter of Array.from(waiters)) {
      waiter.reject(err);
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
        new Error(`child exited before expected stage completed (code=${code}, signal=${signal})`)
      );
      resolve(exitInfo);
    });
  });

  child.on('error', (err) => {
    spawnError = err;
    failWaiters(new Error(`child process error: ${err.message}`));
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
          shutdownSeen = true;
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

  if (useIpcHook) {
    child.on('message', (msg) => {
      if (msg && msg.type === 'partial_body' && partialBodyInfo === null) {
        partialBodyInfo = msg;
        notifyWaiters();
      }
    });
  }

  const sendSigterm = () => {
    sigtermSentAt = performance.now();
    child.kill('SIGTERM');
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
    failWaiters(new Error('test cleanup started'));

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
    sendSigterm,
    cleanup,
    exited,
    waitForListening: (timeoutMs = 3000) =>
      addWaiter('listening', timeoutMs, () => (listeningPort === null ? undefined : listeningPort)),
    waitForPartialBody: (timeoutMs = 3000) =>
      addWaiter('partial_body', timeoutMs, () => (partialBodyInfo === null ? undefined : partialBodyInfo)),
    waitForShutdown: (timeoutMs = 3000) =>
      addWaiter('shutting_down', timeoutMs, () => (shutdownSeen ? true : undefined)),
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
  const partialWait = proc.waitForPartialBody();
  const shutdownWait = proc.waitForShutdown();

  const responsePromise = new Promise((resolve, reject) => {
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
    req.write(body.slice(0, 12));

    partialWait
      .then(() => {
        proc.sendSigterm();
        return shutdownWait;
      })
      .then(() => {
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
          req.end(body.slice(12));
        });
      })
      .catch((err) => {
        req.destroy();
        reject(err);
      });
  });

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
  const partialWait = proc.waitForPartialBody();
  const shutdownWait = proc.waitForShutdown();

  const socket = proc.track(net.createConnection({ host: '127.0.0.1', port }));
  await new Promise((resolve, reject) => {
    socket.once('connect', resolve);
    socket.once('error', reject);
  });
  socket.on('error', () => {});
  socket.write(
    `POST /api/items HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nAuthorization: Bearer ${TEST_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{"title":"stalled`
  );

  await partialWait;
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

test('R8/T11: abrupt socket destroy between pipelined POSTs cleans tracker entry', { timeout: 5000 }, async (t) => {
  const tracker = new Map();
  const server = createServer({ token: TEST_TOKEN, trustProxy: true, _inFlightBySocket: tracker });
  t.after(async () => {
    if (server.listening) {
      await new Promise((resolve) => server.close(resolve));
    }
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const body1 = JSON.stringify({ title: 'one' });
  const raw =
    `POST /api/items HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nAuthorization: Bearer ${TEST_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body1)}\r\n\r\n${body1}` +
    `POST /api/items HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nAuthorization: Bearer ${TEST_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{"title":`;

  for (let round = 0; round < 3; round += 1) {
    let reqCount = 0;
    let maxCount = 0;
    let trackedSocket = null;
    let closedResolve;
    const serverSocketClosed = new Promise((resolve) => {
      closedResolve = resolve;
    });

    const onRequest = (req) => {
      reqCount += 1;
      trackedSocket = req.socket;
      maxCount = Math.max(maxCount, tracker.get(req.socket) || 0);
      if (reqCount === 2) {
        req.once('data', () => {
          req.socket.destroy();
        });
      }
    };
    const onConnection = (socket) => {
      socket.once('close', () => closedResolve());
    };
    server.on('request', onRequest);
    server.once('connection', onConnection);

    const client = net.createConnection({ host: '127.0.0.1', port });
    client.on('error', () => {});
    try {
      await new Promise((resolve, reject) => {
        client.once('connect', resolve);
        client.once('error', reject);
      });
      client.write(raw);
      await serverSocketClosed;
      await new Promise((resolve) => setImmediate(resolve));

      assert.equal(reqCount, 2);
      assert.equal(maxCount, 2);
      assert.equal(trackedSocket.destroyed, true);
      assert.equal(tracker.has(trackedSocket), false, `stale socket entry left in round ${round + 1}`);
      assert.equal(tracker.size, 0);
    } finally {
      client.destroy();
      server.removeListener('request', onRequest);
      server.removeListener('connection', onConnection);
    }
  }

  const health = await fetch(`http://127.0.0.1:${port}/api/health`);
  assert.equal(health.status, 200);
});

test('T12: three pipelined POSTs with partial third body all finish 201 in order during shutdown', { timeout: 5000 }, async () => {
  const tracker = new Map();
  const server = createServer({ token: TEST_TOKEN, trustProxy: true, _inFlightBySocket: tracker });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();

  let reqCount = 0;
  let thirdPartialResolve;
  const thirdPartialSeen = new Promise((resolve) => {
    thirdPartialResolve = resolve;
  });
  let closing;

  server.on('request', (req) => {
    reqCount += 1;
    if (reqCount === 3) {
      req.once('data', () => thirdPartialResolve());
    }
  });

  const body1 = JSON.stringify({ title: 'one' });
  const body2 = JSON.stringify({ title: 'two' });
  const body3 = JSON.stringify({ title: 'three' });
  const firstPart =
    `POST /api/items HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nAuthorization: Bearer ${TEST_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body1)}\r\n\r\n${body1}` +
    `POST /api/items HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nAuthorization: Bearer ${TEST_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body2)}\r\n\r\n${body2}` +
    `POST /api/items HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nAuthorization: Bearer ${TEST_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body3)}\r\n\r\n${body3.slice(0, 10)}`;

  const rawResponse = await new Promise((resolve, reject) => {
    const chunks = [];
    const socket = net.createConnection({ host: '127.0.0.1', port }, () => {
      socket.write(firstPart);
    });
    socket.on('data', (chunk) => chunks.push(chunk));
    socket.on('error', reject);
    socket.on('end', () => resolve(Buffer.concat(chunks)));

    thirdPartialSeen.then(() => {
      closing = new Promise((closeResolve) => server.close(closeResolve));
      socket.write(body3.slice(10));
    });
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

test('T14: three independent sockets complete in reverse order during shutdown without dropping responses', { timeout: 5000 }, async () => {
  const tracker = new Map();
  const server = createServer({ token: TEST_TOKEN, trustProxy: true, _inFlightBySocket: tracker });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();

  const titles = ['first', 'second', 'third'];
  let seenCount = 0;
  let allSeenResolve;
  const allSeen = new Promise((resolve) => {
    allSeenResolve = resolve;
  });

  server.on('request', (req) => {
    req.once('data', () => {
      seenCount += 1;
      if (seenCount === titles.length) {
        allSeenResolve();
      }
    });
  });

  const clients = titles.map((title) => {
    const body = JSON.stringify({ title });
    const req = http.request({
      hostname: '127.0.0.1',
      port,
      path: '/api/items',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(body),
        Authorization: `Bearer ${TEST_TOKEN}`,
      },
    });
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
    req.write(body.slice(0, 10));
    return { title, body, req, response };
  });

  await allSeen;
  const closing = new Promise((resolve) => server.close(resolve));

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
    const partialWait = procMid.waitForPartialBody();
    socket = procMid.track(net.createConnection({ host: '127.0.0.1', port }));
    await new Promise((resolve, reject) => {
      socket.once('connect', resolve);
      socket.once('error', reject);
    });
    socket.on('error', () => {});
    socket.write(
      `POST /api/items HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nAuthorization: Bearer ${TEST_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{"title":"mid`
    );
    await partialWait;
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
