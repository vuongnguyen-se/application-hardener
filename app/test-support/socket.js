'use strict';

const assert = require('node:assert/strict');

function createServerHarness(t, server) {
  const resources = new Set();
  const serverSockets = new Set();
  const timers = new Set();
  const listenerCleanups = [];
  let closingPromise = null;
  let cleaned = false;

  const onConnection = (socket) => {
    serverSockets.add(socket);
    socket.once('close', () => serverSockets.delete(socket));
  };
  server.on('connection', onConnection);

  const track = (resource) => {
    resources.add(resource);
    return resource;
  };

  const trackTimer = (timer) => {
    timers.add(timer);
    return timer;
  };

  const clearTrackedTimer = (timer) => {
    clearTimeout(timer);
    timers.delete(timer);
  };

  const addListener = (emitter, event, fn, prepend = false) => {
    if (prepend) {
      emitter.prependListener(event, fn);
    } else {
      emitter.on(event, fn);
    }
    listenerCleanups.push(() => emitter.removeListener(event, fn));
  };

  const beginClose = () => {
    if (!closingPromise) {
      if (server.listening) {
        closingPromise = new Promise((resolve) => server.close(resolve));
      } else {
        closingPromise = Promise.resolve();
      }
    }
    return closingPromise;
  };

  const cleanup = async () => {
    if (cleaned) return;
    cleaned = true;

    for (const timer of Array.from(timers)) {
      clearTimeout(timer);
      timers.delete(timer);
    }
    while (listenerCleanups.length > 0) {
      listenerCleanups.pop()();
    }
    server.removeListener('connection', onConnection);

    const pendingClose = beginClose();
    for (const resource of Array.from(resources)) {
      if (resource && typeof resource.destroy === 'function' && !resource.destroyed) {
        resource.destroy();
      }
      resources.delete(resource);
    }
    for (const socket of Array.from(serverSockets)) {
      if (!socket.destroyed) {
        socket.destroy();
      }
      serverSockets.delete(socket);
    }
    if (typeof server.closeAllConnections === 'function') {
      server.closeAllConnections();
    }
    await pendingClose;
  };

  t.after(cleanup);

  return {
    track,
    trackTimer,
    clearTrackedTimer,
    addListener,
    beginClose,
    cleanup,
    isCleaned: () => cleaned,
  };
}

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

function partialPipeline(port, token) {
  const body1 = JSON.stringify({ title: 'one' });
  const body2 = JSON.stringify({ title: 'two' });
  const body3 = JSON.stringify({ title: 'three' });
  const firstPart =
    `POST /api/items HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nAuthorization: Bearer ${token}\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body1)}\r\n\r\n${body1}` +
    `POST /api/items HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nAuthorization: Bearer ${token}\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body2)}\r\n\r\n${body2}` +
    `POST /api/items HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nAuthorization: Bearer ${token}\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body3)}\r\n\r\n${body3.slice(0, 10)}`;
  return { firstPart, body3 };
}

module.exports = { createServerHarness, parseHttpResponses, partialPipeline };
