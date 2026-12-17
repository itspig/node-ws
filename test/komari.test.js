'use strict';

const test = require('node:test');
const assert = require('node:assert');
const http = require('http');
const net = require('net');
const os = require('os');
const fs = require('fs');
const path = require('path');
const { WebSocketServer } = require('ws');

process.env.UUID = '11111111-1111-4111-8111-111111111111';
process.env.WSPATH = 'api/v3/download.getFile';
delete process.env.KOMARI_DISABLE_WEB_SSH;

const { KomariV2Client, collectBasicInfo, ReportCollector } = require('../komari-v2.js');

function delay(ms) { return new Promise((r) => setTimeout(r, ms)); }
async function waitFor(fn, timeout = 3000) {
  const t0 = Date.now();
  while (Date.now() - t0 < timeout) { if (fn()) return; await delay(20); }
  throw new Error('timeout');
}

function startFakeKomari(opts = {}) {
  let failBasicInfo = opts.failBasicInfo || 0;
  const basicInfos = []; const basicAttempts = []; const reports = []; const clients = []; const terminalConns = [];
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      try {
        const m = JSON.parse(body);
        if (m.method === 'agent.basicInfo') {
          basicAttempts.push(m);
          if (failBasicInfo > 0) {
            failBasicInfo--;
            res.writeHead(400, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ jsonrpc: '2.0', id: m.id, error: { code: -32000, message: 'forced failure' } }));
            return;
          }
          basicInfos.push(m);
        }
      } catch (e) {}
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: null, result: { status: 'success' } }));
    });
  });
  const rpcWss = new WebSocketServer({ noServer: true });
  const termWss = new WebSocketServer({ noServer: true });
  server.on('upgrade', (req, socket, head) => {
    if (req.url.includes('/api/clients/v2/rpc')) {
      rpcWss.handleUpgrade(req, socket, head, (ws) => {
        clients.push(ws);
        ws.on('message', (d) => { try { reports.push(JSON.parse(d.toString())); } catch (e) {} });
      });
    } else if (req.url.includes('/api/clients/terminal')) {
      termWss.handleUpgrade(req, socket, head, (ws) => {
        terminalConns.push({ ws, url: req.url });
      });
    } else socket.destroy();
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({
    server, rpcWss, termWss, basicInfos, basicAttempts, reports, clients, terminalConns, port: server.address().port
  })));
}

const TEST_IPS = async () => ({ ipv4: '203.0.113.1', ipv6: '2001:db8::1' });

function startClient(port) {
  return new KomariV2Client({ server: `http://127.0.0.1:${port}`, token: 'tok', interval: 100, infoInterval: 999999, pingInterval: 999999, resolvePublicIPs: TEST_IPS });
}

test('collectBasicInfo / ReportCollector shapes', () => {
  const b = collectBasicInfo('203.0.113.1', '2001:db8::1');
  assert.equal(b.ipv4, '203.0.113.1'); assert.equal(b.ipv6, '2001:db8::1');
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
  const c = startClient(f.port);
  c.start();
  await waitFor(() => f.basicInfos.length > 0 && f.reports.length > 0);
  const bi = f.basicInfos[0];
  assert.equal(bi.jsonrpc, '2.0'); assert.equal(bi.method, 'agent.basicInfo');
  assert.ok(bi.params && bi.params.info && typeof bi.params.info === 'object');
  assert.ok(bi.params.info.cpu_cores >= 1);
  assert.equal(bi.params.info.ipv4, '203.0.113.1');
  assert.equal(bi.params.info.ipv6, '2001:db8::1');
  const rp = f.reports.find((x) => x.method === 'agent.report');
  assert.ok(rp && rp.params && rp.params.report);
  assert.equal(typeof rp.params.report.cpu.usage, 'number');
  assert.ok(rp.params.report.ram.total > 0);
  c.stop(); f.rpcWss.close(); f.termWss.close(); await new Promise((r) => f.server.close(r));
});

test('agent.exec -> agent.taskResult', async () => {
  const f = await startFakeKomari(); const c = startClient(f.port); c.start();
  await waitFor(() => f.clients.length > 0);
  f.clients[0].send(JSON.stringify({ jsonrpc: '2.0', method: 'agent.exec', params: { task_id: 't1', command: 'printf exec-ok' }, id: 'evt-1' }));
  await waitFor(() => f.reports.some((m) => m.method === 'agent.taskResult' && m.params && m.params.task_id === 't1'));
  const r = f.reports.find((m) => m.method === 'agent.taskResult');
  assert.equal(r.params.exit_code, 0);
  assert.ok(r.params.result.includes('exec-ok'));
  assert.ok(!Number.isNaN(Date.parse(r.params.finished_at)));
  c.stop(); f.rpcWss.close(); f.termWss.close(); await new Promise((r2) => f.server.close(r2));
});

test('agent.ping (tcp) -> agent.pingResult', async () => {
  const echo = net.createServer((s) => s.end());
  await new Promise((r) => echo.listen(0, '127.0.0.1', r));
  const p = echo.address().port;
  const f = await startFakeKomari(); const c = startClient(f.port); c.start();
  await waitFor(() => f.clients.length > 0);
  f.clients[0].send(JSON.stringify({ jsonrpc: '2.0', method: 'agent.ping', params: { ping_task_id: 42, ping_type: 'tcp', ping_target: `127.0.0.1:${p}` }, id: 'evt-2' }));
  await waitFor(() => f.reports.some((m) => m.method === 'agent.pingResult'));
  const r = f.reports.find((m) => m.method === 'agent.pingResult');
  assert.equal(r.params.task_id, 42); assert.equal(r.params.ping_type, 'tcp');
  assert.ok(r.params.value >= 0); assert.ok(!Number.isNaN(Date.parse(r.params.finished_at)));
  c.stop(); f.rpcWss.close(); f.termWss.close(); echo.close(); await new Promise((r2) => f.server.close(r2));
});

test('agent.terminal.request -> terminal WebSocket roundtrip', async () => {
  const f = await startFakeKomari(); const c = startClient(f.port); c.start();
  await waitFor(() => f.clients.length > 0);
  f.clients[0].send(JSON.stringify({ jsonrpc: '2.0', method: 'agent.terminal.request', params: { request_id: 'req-1', shell_integration: false, retention_seconds: 60 }, id: 'evt-3' }));
  await waitFor(() => f.terminalConns.length > 0);
  const tc = f.terminalConns[0];
  assert.ok(tc.url.includes('id=req-1')); assert.ok(tc.url.includes('token=tok'));
  const got = [];
  tc.ws.on('message', (data, isBinary) => got.push({ data: Buffer.from(data), isBinary }));
  tc.ws.send('stty size; echo term-ok\n');
  await waitFor(() => got.some((g) => g.isBinary && g.data.toString().includes('term-ok')));
  const termOut = got.filter((g) => g.isBinary).map((g) => g.data.toString()).join('');
  assert.ok(termOut.includes('24 80'), 'terminal should have a real tty with rows/cols');
  assert.ok(!termOut.includes("can't access tty"));
  tc.ws.send(JSON.stringify({ type: 'terminate' }));
  await delay(50);
  c.stop(); f.rpcWss.close(); f.termWss.close(); await new Promise((r2) => f.server.close(r2));
});

test('agent.file list -> agent.file.result', async () => {
  const f = await startFakeKomari(); const c = startClient(f.port); c.start();
  await waitFor(() => f.clients.length > 0);
  f.clients[0].send(JSON.stringify({ jsonrpc: '2.0', method: 'agent.file', params: { uuid: 'u1', request_id: 'r1', op: 'list', args: { path: __dirname } }, id: 'evt-4' }));
  await waitFor(() => f.reports.some((m) => m.method === 'agent.file.result'));
  const r = f.reports.find((m) => m.method === 'agent.file.result');
  assert.equal(r.params.ok, true); assert.ok(Array.isArray(r.params.result));
  assert.ok(r.params.result.some((x) => x.name === 'komari.test.js'));
  c.stop(); f.rpcWss.close(); f.termWss.close(); await new Promise((r2) => f.server.close(r2));
});

test('agent.startupConfig -> agent.startupConfig.result', async () => {
  const f = await startFakeKomari(); const c = startClient(f.port); c.start();
  await waitFor(() => f.clients.length > 0);
  f.clients[0].send(JSON.stringify({ jsonrpc: '2.0', method: 'agent.startupConfig', params: { request_id: 'sc-1' }, id: 'evt-5' }));
  await waitFor(() => f.reports.some((m) => m.method === 'agent.startupConfig.result'));
  const r = f.reports.find((m) => m.method === 'agent.startupConfig.result');
  assert.equal(r.params.request_id, 'sc-1'); assert.equal(typeof r.params.config, 'object');
  c.stop(); f.rpcWss.close(); f.termWss.close(); await new Promise((r2) => f.server.close(r2));
});


test('basicInfo retries after transient failure', async () => {
  const f = await startFakeKomari({ failBasicInfo: 1 });
  const c = new KomariV2Client({ server: `http://127.0.0.1:${f.port}`, token: 'tok', interval: 999999, infoInterval: 999999, infoRetryInterval: 50, pingInterval: 999999, resolvePublicIPs: TEST_IPS });
  c.start();
  await waitFor(() => f.basicInfos.length > 0);
  assert.ok(f.basicAttempts.length >= 2);
  c.stop(); f.rpcWss.close(); f.termWss.close(); await new Promise((r) => f.server.close(r));
});

test('disableWebSsh blocks file operations', async () => {
  const f = await startFakeKomari(); const c = startClient(f.port); c.disableWebSsh = true; c.start();
  await waitFor(() => f.clients.length > 0);
  f.clients[0].send(JSON.stringify({ jsonrpc: '2.0', method: 'agent.file', params: { uuid: 'u1', request_id: 'r2', op: 'list', args: { path: __dirname } }, id: 'evt-6' }));
  await waitFor(() => f.reports.some((m) => m.method === 'agent.file.result' && m.params && m.params.request_id === 'r2'));
  const r = f.reports.find((m) => m.method === 'agent.file.result' && m.params.request_id === 'r2');
  assert.equal(r.params.ok, false);
  assert.ok(String(r.params.error).includes('disabled'));
  c.stop(); f.rpcWss.close(); f.termWss.close(); await new Promise((r2) => f.server.close(r2));
});


test('download_stream / upload_stream via transfer endpoint', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'komari-'));
  const src = path.join(tmp, 'src.bin');
  const target = path.join(tmp, 'uploaded.bin');
  const content = Buffer.from('0123456789abcdef');
  const upData = Buffer.from('UPLOAD-DATA-123');
  fs.writeFileSync(src, content);
  const transfers = new Map([
    ['d1', { dir: 'download' }],
    ['u1', { dir: 'upload', data: upData }]
  ]);
  let downloaded = null;
  const srv = http.createServer((req, res) => {
    const m = /^\/api\/clients\/transfer\/([^/?]+)/.exec(req.url);
    if (!m) { res.writeHead(404); res.end(); return; }
    const tr = transfers.get(decodeURIComponent(m[1]));
    if (!tr) { res.writeHead(404); res.end(); return; }
    if (tr.dir === 'download') {
      const bufs = [];
      req.on('data', (d) => bufs.push(d));
      req.on('end', () => { downloaded = Buffer.concat(bufs); res.writeHead(200, { 'Content-Type': 'application/json' }); res.end(JSON.stringify({ received: downloaded.length })); });
    } else {
      res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': tr.data.length });
      res.end(tr.data);
    }
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const c = new KomariV2Client({ server: `http://127.0.0.1:${srv.address().port}`, token: 'tok', resolvePublicIPs: TEST_IPS });
  const notes = [];
  c._notify = async (method, params) => { notes.push({ method, params }); };

  await c._handleFileOperation({ uuid: 'u1', request_id: 'r1', op: 'download_stream', args: { transfer_id: 'd1', transfer_token: 'tt', path: src, offset: 2, length: 5, file_size: content.length } });
  const dn = notes.find((n) => n.method === 'agent.file.result' && n.params.request_id === 'r1');
  assert.ok(dn && dn.params.ok === true, JSON.stringify(dn));
  assert.equal(dn.params.result.sent, 5);
  assert.equal(downloaded.toString(), content.subarray(2, 7).toString());

  await c._handleFileOperation({ uuid: 'u1', request_id: 'r2', op: 'upload_stream', args: { upload_id: 'up1', path: target, offset: 0, chunk_size: upData.length, total_size: upData.length, chunk_index: 0, chunk_count: 1, first: true, transfer_id: 'u1', transfer_token: 'tt2' } });
  const un = notes.find((n) => n.method === 'agent.file.result' && n.params.request_id === 'r2');
  assert.ok(un && un.params.ok === true, JSON.stringify(un));
  assert.equal(un.params.result.received, upData.length);
  await c._handleFileOperation({ uuid: 'u1', request_id: 'r3', op: 'upload_commit', args: { upload_id: 'up1', path: target, total_size: upData.length, chunk_size: upData.length, chunk_count: 1 } });
  const cm = notes.find((n) => n.method === 'agent.file.result' && n.params.request_id === 'r3');
  assert.ok(cm && cm.params.ok === true, JSON.stringify(cm));
  assert.equal(cm.params.result.final, true);
  assert.deepEqual(fs.readFileSync(target), upData);

  await new Promise((r) => srv.close(r));
  fs.rmSync(tmp, { recursive: true, force: true });
});

test('collectBasicInfo uses cgroup memory and detects container virtualization', () => {
  const info = collectBasicInfo();
  // On this Linux host cgroup v2 is present; in CI without cgroup it falls back.
  assert.ok(info.mem_total > 0);
  assert.equal(typeof info.virtualization, 'string');
  assert.ok(['none', 'container', 'docker', 'kubernetes', 'podman', 'lxc'].includes(info.virtualization));
  const r = new ReportCollector().collect();
  assert.ok(r.ram.total > 0);
  assert.ok(r.ram.used >= 0 && r.ram.used <= r.ram.total);
});

test('getDiskInfo falls back to statfs and respects KOMARI_DISK_TOTAL', () => {
  const old = process.env.KOMARI_DISK_TOTAL;
  try {
    const d = require('../komari-v2.js').getDiskInfo();
    assert.ok(d.total >= 0 && d.used >= 0);
    process.env.KOMARI_DISK_TOTAL = '999999999';
    delete require.cache[require.resolve('../komari-v2.js')];
    const m2 = require('../komari-v2.js');
    assert.deepEqual(m2.getDiskInfo(), { total: 999999999, used: 0 });
  } finally {
    if (old === undefined) delete process.env.KOMARI_DISK_TOTAL;
    else process.env.KOMARI_DISK_TOTAL = old;
    delete require.cache[require.resolve('../komari-v2.js')];
  }
});
