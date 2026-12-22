'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const net = require('node:net');
const { createServer } = require('../server');
const { TEST_TOKEN } = require('../test-support/http');
const { createServerHarness, parseHttpResponses, partialPipeline } = require('../test-support/socket');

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
