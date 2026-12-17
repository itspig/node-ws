'use strict';

const test = require('node:test');
const assert = require('node:assert');
const http = require('http');

process.env.UUID = '11111111-1111-4111-8111-111111111111';

test('resolveHost uses DOH_URL JSON API', async () => {
  let seenUrl = '';
  const server = http.createServer((req, res) => {
    seenUrl = req.url;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '5.6.7.8' }] }));
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  process.env.DOH_URL = `http://127.0.0.1:${server.address().port}/resolve`;
  process.env.DOH_MODE = 'json';

  const mod = require('../index.js');
  const ip = await mod.resolveHost('foo.example');
  assert.equal(ip, '5.6.7.8');
  assert.ok(seenUrl.includes('name=foo.example'));
  await new Promise((r) => server.close(r));
});
