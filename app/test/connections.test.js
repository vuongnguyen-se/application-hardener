'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const net = require('node:net');
const { createServer } = require('../server');
const { TEST_TOKEN } = require('../test-support/http');
const { createServerHarness } = require('../test-support/socket');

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
