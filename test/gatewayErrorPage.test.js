'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { once } = require('node:events');
const { createProxyRequestHandler, createRequestTracker, createLogStore } = require('../src/reverseProxy');

async function serve(t, handler) {
  const server = http.createServer(handler);
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise((resolve) => {
    server.close(resolve);
    server.closeAllConnections();
  }));
  return server.address().port;
}

async function fixture(t, capacity = 8) {
  const upstreamPort = await serve(t, (req, res) => {
    if (req.url === '/unavailable') req.socket.destroy();
    if (req.url === '/upstream-error') res.writeHead(504, { 'Content-Type': 'text/plain' }).end('Origin response');
    // Other paths deliberately wait for the proxy's read timeout.
  });
  const handler = createProxyRequestHandler({
    hosts: { 'site.test': { host: '127.0.0.1', port: upstreamPort, protocol: 'http:' } },
    config: { connectTimeoutMs: 2000, upstreamTimeoutMs: 100, inboundTimeoutMs: 3000 },
    tracker: createRequestTracker({ maxParallelRequests: capacity }),
    logStore: createLogStore()
  });
  const port = await serve(t, handler);
  return (path, headers = {}, method = 'GET') => new Promise((resolve, reject) => {
    const req = http.request({ hostname: '127.0.0.1', port, path, method, headers: { Host: 'site.test', ...headers } }, (res) => {
      res.setEncoding('utf8');
      let body = '';
      res.on('data', (part) => { body += part; });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
    });
    req.on('error', reject);
    req.end();
  });
}

test('document navigation receives the localized edge timeout and the edge request ID', async (t) => {
  const request = await fixture(t);
  const headers = { Accept: 'text/html,application/xhtml+xml,*/*;q=0.8', 'Accept-Language': 'en;q=0.4,ru-BY;q=0.9', 'Sec-Fetch-Dest': 'document' };
  const page = await request('/nested/page?tab=2', headers);
  assert.equal(page.status, 504);
  assert.match(page.headers['content-type'], /^text\/html/);
  assert.equal(page.headers['content-language'], 'ru');
  assert.equal(page.headers['cache-control'], 'no-store');
  assert.match(page.body, /<html lang="ru">/);
  assert.match(page.body, /Сайт долго не отвечает/);
  assert.match(page.body, /<a href="">Попробовать снова/);
  assert.ok(page.body.includes(page.headers['x-request-id']));
  assert.equal(Buffer.byteLength(page.body), Number(page.headers['content-length']));
  const head = await request('/nested/page?tab=2', headers, 'HEAD');
  assert.equal(head.status, 504);
  assert.equal(head.headers['content-length'], page.headers['content-length']);
  assert.equal(head.body, '');
});

test('API, fetch, wildcard, non-GET and JSON-preferring requests retain their error contract', async (t) => {
  const request = await fixture(t);
  for (const [path, headers, method] of [
    ['/api/check', { Accept: 'text/html' }], ['/test', { Accept: '*/*' }],
    ['/test', { Accept: 'text/html;q=0.2, application/json' }], ['/test', { Accept: 'text/html;q=0' }],
    ['/test', { Accept: 'text/html', 'Sec-Fetch-Dest': 'empty' }], ['/test', { Accept: 'text/html' }, 'POST']
  ]) {
    const res = await request(path, headers, method);
    assert.equal(res.status, 504);
    assert.match(res.headers['content-type'], /^application\/json/);
    const { error } = JSON.parse(res.body);
    assert.equal(error.code, 'REVERSE_PROXY_TIMEOUT');
    assert.equal(error.requestId, res.headers['x-request-id']);
  }
});

test('only synthesized gateway errors receive the page', async (t) => {
  const request = await fixture(t);
  const headers = { Accept: 'text/html', 'Accept-Language': 'en-GB' };
  const unavailable = await request('/unavailable', headers);
  assert.equal(unavailable.status, 502);
  assert.match(unavailable.body, /Site temporarily unavailable/);
  const origin = await request('/upstream-error', headers);
  assert.equal(origin.status, 504);
  assert.equal(origin.body, 'Origin response');
  const overloaded = await fixture(t, 0);
  const busy = await overloaded('/', headers);
  assert.equal(busy.status, 503);
  assert.match(busy.body, /The site is busy/);
});
