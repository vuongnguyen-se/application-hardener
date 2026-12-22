'use strict';

const assert = require('node:assert/strict');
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

module.exports = { TEST_TOKEN, UUID_RE, assertSecurityHeaders, assertNoTokenLeak, withServer };
