'use strict';

const http = require('node:http');
const crypto = require('node:crypto');

const MAX_BODY_BYTES = 4096;
const MAX_ITEMS = 500;
const MAX_TITLE_LENGTH = 120;
const REQUEST_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const UTF8_DECODER = new TextDecoder('utf-8', { fatal: true });

class PayloadTooLargeError extends Error {
  constructor() {
    super('payload_too_large');
  }
}

class ClientAbortedError extends Error {
  constructor() {
    super('client_aborted');
  }
}

function getHeaderValue(header) {
  if (Array.isArray(header)) {
    return typeof header[0] === 'string' ? header[0] : '';
  }
  return typeof header === 'string' ? header : '';
}

function resolveRequestId(req) {
  const candidate = getHeaderValue(req.headers['x-request-id']).trim();
  if (REQUEST_ID_RE.test(candidate)) {
    return candidate;
  }
  return crypto.randomUUID();
}

function resolveClientIp(req, trustProxy) {
  const rawForwardedFor = getHeaderValue(req.headers['x-forwarded-for']).trim();
  if (trustProxy && rawForwardedFor.length > 0) {
    const firstIp = rawForwardedFor.split(',')[0].trim();
    if (firstIp.length > 0) {
      return { clientIp: firstIp, forwardedFor: rawForwardedFor };
    }
  }
  return {
    clientIp: req.socket?.remoteAddress || '',
    forwardedFor: rawForwardedFor.length > 0 ? rawForwardedFor : null,
  };
}

function hasValidBearer(authHeader, expectedToken) {
  if (typeof expectedToken !== 'string' || expectedToken.length === 0) {
    return false;
  }
  if (typeof authHeader !== 'string') {
    return false;
  }
  const parts = authHeader.split(' ');
  if (parts.length !== 2 || parts[0].toLowerCase() !== 'bearer' || parts[1].length === 0) {
    return false;
  }
  // Hash both sides to fixed 32-byte buffers so timingSafeEqual never throws or leaks length.
  const providedDigest = crypto.createHash('sha256').update(parts[1], 'utf8').digest();
  const expectedDigest = crypto.createHash('sha256').update(expectedToken, 'utf8').digest();
  return crypto.timingSafeEqual(providedDigest, expectedDigest);
}

function readBody(req, maxBytes = MAX_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const contentLengthHeader = getHeaderValue(req.headers['content-length']).trim();
    if (contentLengthHeader.length > 0) {
      const contentLength = Number(contentLengthHeader);
      if (Number.isFinite(contentLength) && contentLength > maxBytes) {
        reject(new PayloadTooLargeError());
        return;
      }
    }

    const chunks = [];
    let totalBytes = 0;
    let settled = false;

    const cleanup = () => {
      req.removeListener('data', onData);
      req.removeListener('end', onEnd);
      req.removeListener('error', onError);
      req.removeListener('close', onClose);
    };

    const onData = (chunk) => {
      if (settled) return;
      totalBytes += chunk.length;
      if (totalBytes > maxBytes) {
        settled = true;
        cleanup();
        req.pause();
        reject(new PayloadTooLargeError());
        return;
      }
      chunks.push(chunk);
    };

    const onEnd = () => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(Buffer.concat(chunks, totalBytes));
    };

    const onError = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };

    const onClose = () => {
      if (settled || req.complete) return;
      settled = true;
      cleanup();
      reject(new ClientAbortedError());
    };

    req.on('data', onData);
    req.on('end', onEnd);
    req.on('error', onError);
    req.on('close', onClose);
  });
}

function sendJson(res, status, body, requestId, extraHeaders = {}, onFinish = null) {
  if (res.headersSent || res.writableEnded || res.destroyed) {
    return false;
  }
  const payload = JSON.stringify(body);
  const headers = {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(payload),
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'X-Request-ID': requestId,
    ...extraHeaders,
  };
  if (typeof onFinish === 'function') {
    res.once('finish', onFinish);
  }
  res.writeHead(status, headers);
  res.end(payload);
  return true;
}

function createServer({ token = '', trustProxy = false, _inFlightBySocket = null } = {}) {
  const startedAt = Date.now();
  const isTrustProxy = Boolean(trustProxy);
  const items = [
    { id: 1, title: 'edge tls configured', createdAt: '2026-12-20T00:00:00.000Z' },
    { id: 2, title: 'internal network isolated', createdAt: '2026-12-20T00:00:00.000Z' },
  ];
  let nextId = items.length + 1;

  const allowedMethods = {
    '/api/health': ['GET'],
    '/api/items': ['GET', 'POST'],
    '/api/whoami': ['GET'],
  };

  // Track active requests per socket so shutdown closes a socket only after its final response.
  const inFlightBySocket = _inFlightBySocket || new Map();

  const server = http.createServer(async (req, res) => {
    const requestId = resolveRequestId(req);
    const socket = req.socket;

    if (socket && !socket.destroyed) {
      inFlightBySocket.set(socket, (inFlightBySocket.get(socket) || 0) + 1);
      let released = false;
      const releaseSocket = () => {
        if (released) return;
        released = true;
        if (!inFlightBySocket.has(socket)) {
          return;
        }
        const remaining = inFlightBySocket.get(socket) - 1;
        if (remaining <= 0) {
          inFlightBySocket.delete(socket);
          if (!server.listening && !socket.destroyed && !socket.writableEnded) {
            socket.end();
          }
        } else {
          inFlightBySocket.set(socket, remaining);
        }
      };
      res.once('finish', releaseSocket);
      res.once('close', releaseSocket);
    }

    // Prevent unhandled stream errors outside readBody without double-writing responses.
    req.on('error', () => {});
    res.on('error', () => {});

    let url;
    try {
      url = new URL(req.url || '/', 'http://localhost');
    } catch {
      sendJson(res, 400, { error: 'bad_request' }, requestId);
      return;
    }

    const methods = allowedMethods[url.pathname];
    if (!methods) {
      sendJson(res, 404, { error: 'not_found' }, requestId);
      return;
    }

    if (!methods.includes(req.method)) {
      sendJson(res, 405, { error: 'method_not_allowed' }, requestId, {
        Allow: methods.join(', '),
      });
      return;
    }

    try {
      if (url.pathname === '/api/health' && req.method === 'GET') {
        sendJson(
          res,
          200,
          {
            status: 'ok',
            uptime: Math.round((Date.now() - startedAt) / 1000),
            requestId,
          },
          requestId
        );
        return;
      }

      if (url.pathname === '/api/whoami' && req.method === 'GET') {
        const { clientIp, forwardedFor } = resolveClientIp(req, isTrustProxy);
        sendJson(res, 200, { clientIp, requestId, forwardedFor }, requestId);
        return;
      }

      if (url.pathname === '/api/items' && req.method === 'GET') {
        sendJson(res, 200, { items }, requestId);
        return;
      }

      if (url.pathname === '/api/items' && req.method === 'POST') {
        if (!hasValidBearer(getHeaderValue(req.headers.authorization), token)) {
          sendJson(res, 401, { error: 'unauthorized' }, requestId, {
            'WWW-Authenticate': 'Bearer',
          });
          return;
        }

        let rawBody;
        try {
          rawBody = await readBody(req, MAX_BODY_BYTES);
        } catch (err) {
          if (err instanceof PayloadTooLargeError) {
            sendJson(
              res,
              413,
              { error: 'payload_too_large' },
              requestId,
              { Connection: 'close' },
              () => {
                setImmediate(() => req.destroy());
              }
            );
            return;
          }
          if (err instanceof ClientAbortedError || req.socket?.destroyed || res.destroyed) {
            return;
          }
          sendJson(res, 400, { error: 'bad_request' }, requestId);
          return;
        }

        let parsed;
        try {
          parsed = JSON.parse(UTF8_DECODER.decode(rawBody));
        } catch {
          sendJson(res, 400, { error: 'invalid_json' }, requestId);
          return;
        }

        if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
          sendJson(res, 400, { error: 'invalid_json' }, requestId);
          return;
        }

        const keys = Object.keys(parsed);
        if (keys.some((key) => key !== 'title')) {
          sendJson(res, 400, { error: 'unknown_field' }, requestId);
          return;
        }

        if (typeof parsed.title !== 'string') {
          sendJson(res, 400, { error: 'invalid_title' }, requestId);
          return;
        }

        const title = parsed.title.trim();
        if (Array.from(parsed.title).length > MAX_TITLE_LENGTH || title.length === 0) {
          sendJson(res, 400, { error: 'invalid_title' }, requestId);
          return;
        }

        if (items.length >= MAX_ITEMS) {
          sendJson(res, 409, { error: 'items_full' }, requestId);
          return;
        }

        const item = {
          id: nextId++,
          title,
          createdAt: new Date().toISOString(),
        };
        items.push(item);
        sendJson(res, 201, { item }, requestId);
      }
    } catch (err) {
      console.error(
        JSON.stringify({
          msg: 'request_error',
          requestId,
          error: err instanceof Error ? err.name : 'unknown_error',
        })
      );
      if (!res.headersSent) {
        sendJson(res, 500, { error: 'internal_error' }, requestId);
      }
    }
  });

  function rejectExpectation(req, res) {
    // The client may withhold its body. Never reuse that connection.
    sendJson(res, 417, { error: 'expectation_failed' }, resolveRequestId(req), {
      Connection: 'close',
    });
  }

  server.on('checkExpectation', rejectExpectation);
  server.on('checkContinue', (req, res) => {
    // Node also dispatches mixed expectation lists to checkContinue.
    if (req.headers.expect.trim().toLowerCase() !== '100-continue') {
      return rejectExpectation(req, res);
    }
    res.writeContinue();
    server.emit('request', req, res);
  });

  server.on('connection', (socket) => {
    // Delete once per socket on close so abrupt disconnects never leak Map entries.
    socket.once('close', () => {
      inFlightBySocket.delete(socket);
    });
  });

  server.headersTimeout = 10_000;
  server.requestTimeout = 15_000;
  server.keepAliveTimeout = 5_000;

  return server;
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3080);
  const host = process.env.HOST || '0.0.0.0';
  const token = process.env.API_TOKEN || '';
  if (token.length < 32 || /\s/.test(token) || token === 'change-me-to-a-32-char-hex-token') {
    console.error(JSON.stringify({ msg: 'invalid_api_token' }));
    process.exit(1);
  }
  const trustProxy = process.env.TRUST_PROXY === '1';

  const server = createServer({ token, trustProxy });

  server.listen(port, host, () => {
    const boundPort = server.address()?.port ?? port;
    console.log(JSON.stringify({ msg: 'aegis app listening', host, port: boundPort, trustProxy }));
  });

  let shuttingDown = false;
  function shutdown(signal) {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    server.close(() => process.exit(0));
    console.log(JSON.stringify({ msg: 'shutting down', signal }));
    server.closeIdleConnections();
    setTimeout(() => process.exit(1), 5000).unref();
  }

  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('unhandledRejection', () => {
    console.error(JSON.stringify({ msg: 'unhandled_rejection' }));
    process.exit(1);
  });
}

module.exports = { createServer };
