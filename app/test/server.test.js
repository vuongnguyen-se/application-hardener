'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { createServer } = require('../server');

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

test('R2: aborted authenticated POST does not double-write or log request_error', async () => {
  const logged = [];
  const origError = console.error;
  console.error = (...args) => logged.push(args.join(' '));
  try {
    await withServer({ token: TEST_TOKEN, trustProxy: true }, async ({ baseUrl, port }) => {
      const before = await (await fetch(`${baseUrl}/api/items`)).json();

      await new Promise((resolve) => {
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
        req.on('error', () => resolve());
        req.write('{"title":"par');
        setTimeout(() => {
          req.destroy(new Error('client abort'));
          setTimeout(resolve, 50);
        }, 20);
      });

      const after = await (await fetch(`${baseUrl}/api/items`)).json();
      assert.deepEqual(after.items, before.items);

      const health = await fetch(`${baseUrl}/api/health`);
      assert.equal(health.status, 200);
      assert.equal(logged.length, 0, `unexpected error logs: ${logged.join('; ')}`);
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

test('T4: server.close drains in-flight POST and refuses new connections', async () => {
  const server = createServer({ token: TEST_TOKEN, trustProxy: true });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();

  let closing;
  const inFlight = new Promise((resolve, reject) => {
    const req = http.request({
      hostname: '127.0.0.1',
      port,
      path: '/api/items',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength('{"title":"draining"}'),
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
    req.write('{"title":"drain');

    setTimeout(() => {
      closing = new Promise((closeResolve) => server.close(closeResolve));
      fetch(`http://127.0.0.1:${port}/api/health`).then(
        () => reject(new Error('expected new connection to be refused after server.close')),
        () => {
          req.end('ing"}');
        }
      );
    }, 30);
  });

  const result = await inFlight;
  await closing;
  assert.equal(result.status, 201);
  assert.equal(result.body.item.title, 'draining');
});
