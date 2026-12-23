'use strict';

const path = require('node:path');
const { spawn } = require('node:child_process');
const { performance } = require('node:perf_hooks');
const { TEST_TOKEN } = require('./http');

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

function createChildHarness({ useIpcHook = false, hookSource = null, token = TEST_TOKEN } = {}) {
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
      API_TOKEN: token,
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

module.exports = { SERVER_PATH, bodyHook, createChildHarness };
