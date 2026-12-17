'use strict';

const test = require('node:test');
const assert = require('node:assert');
const http = require('http');
const { WebSocketServer } = require('ws');

process.env.UUID = '11111111-1111-4111-8111-111111111111';
process.env.DOMAIN = 'example.com';
process.env.WSPATH = 'api/v3/download.getFile';

const { KomariV2Client, collectBasicInfo, ReportCollector } = require('../komari-v2.js');

function delay(ms) { return new Promise((r) => setTimeout(r, ms)); }
async function waitFor(fn, timeout = 3000) {
  const t0 = Date.now();
  while (Date.now() - t0 < timeout) { if (fn()) return; await delay(20); }
  throw new Error('timeout');
}

function startFakeKomari() {
  const basicInfos = []; const reports = [];
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      try {
        const m = JSON.parse(body);
        if (m.method === 'agent.basicInfo') basicInfos.push(m);
      } catch (e) {}
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: null, result: { status: 'success' } }));
    });
  });
  const wss = new WebSocketServer({ noServer: true });
  server.on('upgrade', (req, socket, head) => {
    if (req.url.includes('/api/clients/v2/rpc')) {
      wss.handleUpgrade(req, socket, head, (ws) => {
        ws.on('message', (d) => { try { reports.push(JSON.parse(d.toString())); } catch (e) {} });
      });
    } else socket.destroy();
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({
    server, wss, basicInfos, reports, port: server.address().port
  })));
}

test('collectBasicInfo / ReportCollector shapes', () => {
  const b = collectBasicInfo();
  assert.equal(typeof b.arch, 'string');
  assert.ok(b.cpu_cores >= 1);
  assert.ok(b.mem_total > 0);
  const r = new ReportCollector().collect();
  assert.equal(typeof r.cpu.usage, 'number');
  assert.ok(r.cpu.usage >= 0 && r.cpu.usage <= 100);
  assert.ok(r.ram.total > 0 && r.ram.used >= 0);
  assert.ok(r.load.load1 >= 0 && r.load.load1 <= 1000);
  assert.equal(typeof r.uptime, 'number');
  assert.equal(typeof r.process, 'number');
  assert.ok(r.disk.total >= 0);
});

test('KomariV2Client sends agent.basicInfo with params.info and agent.report with params.report', async () => {
  const f = await startFakeKomari();
  const c = new KomariV2Client({ server: `http://127.0.0.1:${f.port}`, token: 'tok', interval: 100, infoInterval: 999999, pingInterval: 999999 });
  c.start();
  await waitFor(() => f.basicInfos.length > 0 && f.reports.length > 0);
  const bi = f.basicInfos[0];
  assert.equal(bi.jsonrpc, '2.0'); assert.equal(bi.method, 'agent.basicInfo');
  assert.ok(bi.params && bi.params.info && typeof bi.params.info === 'object');
  assert.ok(bi.params.info.cpu_cores >= 1);
  const rp = f.reports.find((x) => x.method === 'agent.report');
  assert.ok(rp && rp.params && rp.params.report);
  assert.equal(typeof rp.params.report.cpu.usage, 'number');
  assert.ok(rp.params.report.ram.total > 0);
  c.stop(); f.wss.close(); await new Promise((r) => f.server.close(r));
});
