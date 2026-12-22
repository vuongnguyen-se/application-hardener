'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { createChildHarness } = require('../test-support/process');
const { TEST_TOKEN, UUID_RE, assertSecurityHeaders, assertNoTokenLeak, withServer } = require('../test-support/http');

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

test('startup rejects invalid tokens before listening', { timeout: 6000 }, async (t) => {
  const validToken = 'a'.repeat(32);
  for (const token of ['', 'x'.repeat(31), 'change-me-to-a-32-char-hex-token',
    ' ' + validToken, validToken + ' ', validToken + ' b', validToken + '\t']) {
    const proc = createChildHarness({ token });
    t.after(() => proc.cleanup());
    const result = await proc.exited;
    assert.equal(result.code, 1);
    assert.equal(result.signal, null);
    assert.equal(result.stdout, '');
    assert.deepEqual(JSON.parse(result.stderr), { msg: 'invalid_api_token' });
  }
  const valid = createChildHarness({ token: validToken });
  t.after(() => valid.cleanup());
  await valid.waitForListening();
});

test('POST accepts mixed-case Bearer and caps the list at 500 including seeds', async () => {
  await withServer({ token: TEST_TOKEN }, async ({ baseUrl }) => {
    const url = baseUrl + '/api/items';
    const create = () => fetch(url, {
      method: 'POST',
      headers: { Authorization: `bEaReR ${TEST_TOKEN}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ title: 'bounded' }),
    });
    for (let id = 3; id < 500; id++) {
      const res = await create();
      assert.equal(res.status, 201);
      assert.equal((await res.json()).item.id, id);
    }
    const results = await Promise.all([create(), create()]);
    assert.deepEqual(results.map(res => res.status).sort(), [201, 409]);
    const conflict = results.find(res => res.status === 409);
    assertSecurityHeaders(conflict);
    assert.deepEqual(await conflict.json(), { error: 'items_full' });
    const { items } = await (await fetch(url)).json();
    assert.equal(items.length, 500);
    assert.equal(items.at(-1).id, 500);
  });
});
