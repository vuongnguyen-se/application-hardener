'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { TEST_TOKEN, UUID_RE, assertSecurityHeaders, assertNoTokenLeak, withServer } = require('../test-support/http');
const { createChildHarness } = require('../test-support/process');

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
