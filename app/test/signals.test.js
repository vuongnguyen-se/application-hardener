'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const net = require('node:net');
const { TEST_TOKEN } = require('../test-support/http');
const { bodyHook, createChildHarness } = require('../test-support/process');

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
