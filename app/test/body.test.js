'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { TEST_TOKEN, withServer } = require('../test-support/http');

test('R2/T10: aborted authenticated POST after first chunk leaves state clean and health 200', { timeout: 3000 }, async () => {
  const logged = [];
  const origError = console.error;
  console.error = (...args) => logged.push(args.join(' '));
  try {
    await withServer({ token: TEST_TOKEN, trustProxy: true }, async ({ baseUrl, port, server }) => {
      const before = await (await fetch(`${baseUrl}/api/items`)).json();

      let intentionalAbort = false;
      let serverSawChunkResolve;
      let serverClosedResolve;
      const serverSawChunk = new Promise((resolve) => {
        serverSawChunkResolve = resolve;
      });
      const serverRequestClosed = new Promise((resolve) => {
        serverClosedResolve = resolve;
      });

      const onRequest = (req) => {
        if (req.method === 'POST' && req.url === '/api/items') {
          req.once('data', () => serverSawChunkResolve());
          req.once('close', () => serverClosedResolve());
        }
      };
      server.on('request', onRequest);

      try {
        await new Promise((resolve, reject) => {
          const req = http.request({
            hostname: '127.0.0.1',
            port,
            path: '/api/items',
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              'Content-Length': '100',
              Authorization: `Bearer ${TEST_TOKEN}`,
            },
          });
          req.on('error', (err) => {
            if (!intentionalAbort) {
              reject(new Error(`unexpected client error before abort: ${err.message}`));
              return;
            }
            resolve();
          });
          req.write('{"title":"par');

          serverSawChunk.then(() => {
            intentionalAbort = true;
            req.destroy(new Error('client abort'));
          });
        });

        await serverRequestClosed;
        // Let any pending catch block microtasks settle before inspecting logs.
        await new Promise((resolve) => setImmediate(resolve));
      } finally {
        server.removeListener('request', onRequest);
      }

      const after = await (await fetch(`${baseUrl}/api/items`)).json();
      assert.deepEqual(after.items, before.items);

      const health = await fetch(`${baseUrl}/api/health`);
      assert.equal(health.status, 200);
      assert.equal(logged.length, 0, `unexpected error logs: ${logged.join('; ')}`);

      const validRes = await fetch(`${baseUrl}/api/items`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${TEST_TOKEN}`,
        },
        body: JSON.stringify({ title: 'after abort' }),
      });
      const validBody = await validRes.json();
      assert.equal(validRes.status, 201);
      assert.equal(validBody.item.id, 3);
    });
  } finally {
    console.error = origError;
  }
});

test('R3: invalid UTF-8 bytes return 400 invalid_json and valid Vietnamese title returns 201', async () => {
  await withServer({ token: TEST_TOKEN, trustProxy: true }, async ({ baseUrl, port }) => {
    const before = await (await fetch(`${baseUrl}/api/items`)).json();
    const badUtf8Body = Buffer.concat([
      Buffer.from('{"title":"bad ', 'utf8'),
      Buffer.from([0xff]),
      Buffer.from('"}', 'utf8'),
    ]);

    const badResult = await new Promise((resolve, reject) => {
      const req = http.request({
        hostname: '127.0.0.1',
        port,
        path: '/api/items',
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': badUtf8Body.length,
          Authorization: `Bearer ${TEST_TOKEN}`,
        },
      });
      req.on('response', (incoming) => {
        let data = '';
        incoming.on('data', (chunk) => {
          data += chunk.toString('utf8');
        });
        incoming.on('end', () => resolve({ status: incoming.statusCode, body: data }));
      });
      req.on('error', reject);
      req.end(badUtf8Body);
    });

    assert.equal(badResult.status, 400);
    assert.deepEqual(JSON.parse(badResult.body), { error: 'invalid_json' });

    const mid = await (await fetch(`${baseUrl}/api/items`)).json();
    assert.deepEqual(mid.items, before.items);

    const viTitle = 'Ki\u1ec3m tra ti\u1ebfng Vi\u1ec7t c\u00f3 d\u1ea5u: \u0110\u0103k L\u0103k';
    const viRes = await fetch(`${baseUrl}/api/items`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${TEST_TOKEN}`,
      },
      body: JSON.stringify({ title: viTitle }),
    });
    const viBody = await viRes.json();
    assert.equal(viRes.status, 201);
    assert.equal(viBody.item.id, 3);
    assert.equal(viBody.item.title, viTitle);
  });
});

test('R4: title length counts Unicode code points before trim', async () => {
  await withServer({ token: TEST_TOKEN, trustProxy: true }, async ({ baseUrl }) => {
    const emoji = '\u{1F600}';
    const accepted = [
      emoji.repeat(61),
      emoji.repeat(120),
      'a'.repeat(120),
    ];
    for (const title of accepted) {
      const res = await fetch(`${baseUrl}/api/items`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${TEST_TOKEN}`,
        },
        body: JSON.stringify({ title }),
      });
      const body = await res.json();
      assert.equal(res.status, 201, `expected 201 for code point len ${Array.from(title).length}`);
      assert.equal(body.item.title, title);
    }

    const rejected = [
      emoji.repeat(121),
      'a'.repeat(121),
      '   ',
      `${' '.repeat(120)}a`,
    ];
    for (const title of rejected) {
      const res = await fetch(`${baseUrl}/api/items`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${TEST_TOKEN}`,
        },
        body: JSON.stringify({ title }),
      });
      const body = await res.json();
      assert.equal(res.status, 400);
      assert.deepEqual(body, { error: 'invalid_title' });
    }
  });
});

test('T1: body limit boundary allows 4096 bytes and rejects 4097 bytes (Content-Length and chunked)', async () => {
  await withServer({ token: TEST_TOKEN, trustProxy: true }, async ({ baseUrl, port }) => {
    const base = '{"title":"ok"}';
    const body4096 = base + ' '.repeat(4096 - Buffer.byteLength(base));
    const body4097 = base + ' '.repeat(4097 - Buffer.byteLength(base));

    const res4096 = await fetch(`${baseUrl}/api/items`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${TEST_TOKEN}`,
      },
      body: body4096,
    });
    assert.equal(res4096.status, 201);

    const res4097 = await fetch(`${baseUrl}/api/items`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${TEST_TOKEN}`,
      },
      body: body4097,
    });
    assert.equal(res4097.status, 413);

    const sendChunked = (firstChunk, secondChunk) =>
      new Promise((resolve, reject) => {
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
          incoming.on('end', () => resolve({ status: incoming.statusCode, body: data }));
        });
        req.on('error', reject);
        req.write(firstChunk);
        req.end(secondChunk);
      });

    const chunked4096 = await sendChunked(body4096.slice(0, 4095), body4096.slice(4095));
    assert.equal(chunked4096.status, 201);

    const chunked4097 = await sendChunked(body4097.slice(0, 4096), body4097.slice(4096));
    assert.equal(chunked4097.status, 413);
    assert.deepEqual(JSON.parse(chunked4097.body), { error: 'payload_too_large' });
  });
});

test('T2: failed POSTs (400, 401, 413) do not mutate items or consume IDs', async () => {
  await withServer({ token: TEST_TOKEN, trustProxy: true }, async ({ baseUrl }) => {
    const initial = await (await fetch(`${baseUrl}/api/items`)).json();

    const r400 = await fetch(`${baseUrl}/api/items`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${TEST_TOKEN}`,
      },
      body: '{bad',
    });
    assert.equal(r400.status, 400);
    assert.deepEqual((await (await fetch(`${baseUrl}/api/items`)).json()).items, initial.items);

    const r401 = await fetch(`${baseUrl}/api/items`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ title: 'nope' }),
    });
    assert.equal(r401.status, 401);
    assert.deepEqual((await (await fetch(`${baseUrl}/api/items`)).json()).items, initial.items);

    const r413 = await fetch(`${baseUrl}/api/items`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${TEST_TOKEN}`,
      },
      body: JSON.stringify({ title: 'z'.repeat(4200) }),
    });
    assert.equal(r413.status, 413);
    assert.deepEqual((await (await fetch(`${baseUrl}/api/items`)).json()).items, initial.items);

    const r201 = await fetch(`${baseUrl}/api/items`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${TEST_TOKEN}`,
      },
      body: JSON.stringify({ title: 'first valid' }),
    });
    const created = await r201.json();
    assert.equal(r201.status, 201);
    assert.equal(created.item.id, 3);
  });
});

test('T3: 10 concurrent valid POSTs all succeed with unique IDs', async () => {
  await withServer({ token: TEST_TOKEN, trustProxy: true }, async ({ baseUrl }) => {
    const titles = Array.from({ length: 10 }, (_, i) => `concurrent-${i}`);
    const results = await Promise.all(
      titles.map(async (title) => {
        const res = await fetch(`${baseUrl}/api/items`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${TEST_TOKEN}`,
          },
          body: JSON.stringify({ title }),
        });
        assert.equal(res.status, 201);
        return (await res.json()).item;
      })
    );

    const ids = new Set(results.map((item) => item.id));
    assert.equal(ids.size, 10);

    const list = await (await fetch(`${baseUrl}/api/items`)).json();
    for (const title of titles) {
      const matches = list.items.filter((item) => item.title === title);
      assert.equal(matches.length, 1);
    }
  });
});

test('T9/T13: multi-byte Vietnamese and emoji title split across UTF-8 byte boundary returns 201', { timeout: 3000 }, async (t) => {
  await withServer({ token: TEST_TOKEN, trustProxy: true }, async ({ port, server }) => {
    const title = 'Ti\u1ebfng Vi\u1ec7t \u{1F600}';
    const payload = Buffer.from(JSON.stringify({ title }), 'utf8');
    // Split right inside the 4-byte UTF-8 sequence of the emoji.
    const emojiOffset = payload.indexOf(Buffer.from('\u{1F600}', 'utf8'));
    const splitAt = emojiOffset + 2;
    assert.ok(emojiOffset > 0 && splitAt < payload.length);

    const receivedChunks = [];
    const boundaries = [];
    let totalBytes = 0;
    let timer;
    let firstPartResolve;
    let firstPartReject;
    const firstPartArrived = new Promise((resolve, reject) => {
      firstPartResolve = resolve;
      firstPartReject = reject;
    });

    const onRequest = (req) => {
      if (req.method !== 'POST' || req.url !== '/api/items') {
        return;
      }
      req.on('data', (chunk) => {
        receivedChunks.push(Buffer.from(chunk));
        totalBytes += chunk.length;
        boundaries.push(totalBytes);
        if (totalBytes === splitAt) {
          firstPartResolve();
        }
      });
    };
    server.on('request', onRequest);

    try {
      timer = setTimeout(() => {
        firstPartReject(new Error(`timed out waiting for server to receive ${splitAt} bytes (got ${totalBytes})`));
      }, 2000);

      const result = await new Promise((resolve, reject) => {
        const req = http.request({
          hostname: '127.0.0.1',
          port,
          path: '/api/items',
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'Content-Length': payload.length,
            Authorization: `Bearer ${TEST_TOKEN}`,
          },
        });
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
        req.write(payload.subarray(0, splitAt));
        firstPartArrived.then(() => {
          req.end(payload.subarray(splitAt));
        }, (err) => {
          req.destroy(err);
          reject(err);
        });
      });

      const chunkLengths = receivedChunks.map((chunk) => chunk.length);
      t.diagnostic(`T9/T13 chunks=${JSON.stringify(chunkLengths)} splitAt=${splitAt} emojiOffset=${emojiOffset}`);

      assert.ok(receivedChunks.length >= 2, `expected at least 2 reads, got ${chunkLengths.length}`);
      assert.ok(boundaries.includes(splitAt), `expected boundary at byte ${splitAt}, got ${JSON.stringify(boundaries)}`);
      assert.equal(Buffer.concat(receivedChunks).equals(payload), true);
      assert.equal(result.status, 201);
      assert.equal(result.body.item.title, title);
      assert.equal(result.body.item.title.includes('\uFFFD'), false);
    } finally {
      clearTimeout(timer);
      server.removeListener('request', onRequest);
    }
  });
});
