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
const { TEST_TOKEN } = require('../test-support/http');
const { SERVER_PATH, createChildHarness } = require('../test-support/process');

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
const { createServerHarness, partialPipeline } = require(${JSON.stringify(require.resolve('../test-support/socket'))});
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
