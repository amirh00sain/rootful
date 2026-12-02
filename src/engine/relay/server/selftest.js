// Local self-test of node.js with the same client framing the app uses.  Run: node selftest.js
'use strict';
process.env.RELAY_ALLOW_LOCAL = '1';
const fs = require('fs'), net = require('net'), http = require('http'), crypto = require('crypto'), path = require('path');
const ID = crypto.randomBytes(16).toString('hex');
const IDH = crypto.createHash('sha256').update(ID).digest('hex');
const src = fs.readFileSync(path.join(__dirname, 'node.js'), 'utf8').replace('__ID_HASH__', IDH);
const tmp = path.join(require('os').tmpdir(), 'xr-relay-test.js'); fs.writeFileSync(tmp, src);
const server = require(tmp);
const assert = require('assert');

function mask(op, p) {
  const n = p.length, m = crypto.randomBytes(4); let h;
  if (n < 126) h = Buffer.from([0x80 | op, 0x80 | n]);
  else if (n < 65536) { h = Buffer.alloc(4); h[0] = 0x80 | op; h[1] = 0x80 | 126; h.writeUInt16BE(n, 2); }
  else { h = Buffer.alloc(10); h[0] = 0x80 | op; h[1] = 0x80 | 127; h.writeUInt32BE(n, 6); }
  const o = Buffer.allocUnsafe(n); for (let i = 0; i < n; i++) o[i] = p[i] ^ m[i & 3];
  return Buffer.concat([h, m, o]);
}
function wsClient(port, p) {
  return new Promise((res, rej) => {
    const s = net.connect(port, '127.0.0.1'); const key = crypto.randomBytes(16).toString('base64');
    let buf = Buffer.alloc(0), up = false; const q = []; let waiter = null;
    const api = {
      send: (d) => s.write(mask(2, d)), ping: () => s.write(mask(9, Buffer.from('hi'))),
      next: () => new Promise((r) => { if (q.length) r(q.shift()); else waiter = r; }),
      close: () => s.destroy(), sock: s,
    };
    s.on('error', rej);
    s.on('data', (d) => {
      buf = Buffer.concat([buf, d]);
      if (!up) {
        const i = buf.indexOf('\r\n\r\n'); if (i < 0) return;
        const head = buf.subarray(0, i).toString();
        if (!head.startsWith('HTTP/1.1 101')) return rej(new Error('handshake: ' + head.split('\r\n')[0]));
        const want = crypto.createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
        if (!head.includes(want)) return rej(new Error('bad accept'));
        buf = buf.subarray(i + 4); up = true; res(api);
      }
      for (; ;) {
        if (buf.length < 2) return; const op = buf[0] & 15; let len = buf[1] & 0x7f, off = 2;
        if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
        else if (len === 127) { if (buf.length < 10) return; len = buf.readUInt32BE(6); off = 10; }
        if (buf.length < off + len) return; const pl = Buffer.from(buf.subarray(off, off + len)); buf = buf.subarray(off + len);
        const m = { op, pl }; if (waiter) { const w = waiter; waiter = null; w(m); } else q.push(m);
      }
    });
    s.on('connect', () => s.write(`GET ${p} HTTP/1.1\r\nHost: t\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: 13\r\n\r\n`));
  });
}
const get = (port, p) => new Promise((r) => http.get({ port, host: '127.0.0.1', path: p }, (x) => { let b = ''; x.on('data', (d) => b += d); x.on('end', () => r([x.statusCode, b])); }));
const open = (host, port) => Buffer.concat([Buffer.from([1, host.length]), Buffer.from(host), Buffer.from([port >> 8, port & 255])]);

(async () => {
  const echo = net.createServer((c) => c.on('data', (d) => c.write(d))).listen(0, '127.0.0.1');
  await new Promise((r) => echo.once('listening', r)); const ep = echo.address().port;
  await new Promise((r) => server.listen(0, '127.0.0.1', r)); const port = server.address().port;

  assert.deepStrictEqual(await get(port, '/' + ID + '/check'), [200, 'xr-relay-ok']); console.log('ok  check with id');
  assert.strictEqual((await get(port, '/wrong'))[0], 404); console.log('ok  wrong id -> 404');
  assert.strictEqual((await get(port, '/'))[0], 404); console.log('ok  no id -> 404');
  await assert.rejects(wsClient(port, '/nope')); console.log('ok  ws with wrong id refused');

  let c = await wsClient(port, '/' + ID); c.send(Buffer.from([2])); let m = await c.next();
  assert.deepStrictEqual([...m.pl], [2]); console.log('ok  ping/pong command');
  c.ping(); m = await c.next(); assert.strictEqual(m.op, 10); console.log('ok  ws ping answered');
  c.send(open('127.0.0.1', ep)); m = await c.next(); assert.deepStrictEqual([...m.pl], [0]);
  c.send(Buffer.from('hello')); m = await c.next(); assert.strictEqual(m.pl.toString(), 'hello'); console.log('ok  connect + echo');
  const big = crypto.randomBytes(300000); c.send(big); let got = Buffer.alloc(0);
  while (got.length < big.length) { m = await c.next(); got = Buffer.concat([got, m.pl]); }
  assert.ok(got.equals(big)); console.log('ok  300 KB round trip (' + got.length + ' bytes, 16/64-bit lengths)');
  c.close();

  c = await wsClient(port, '/' + ID); c.send(open('127.0.0.1', 1)); m = await c.next();
  assert.deepStrictEqual([...m.pl], [1]); console.log('ok  refused port reported');
  c.close();

  c = await wsClient(port, '/' + ID); c.send(open('127.0.0.1', ep)); c.send(Buffer.from('early')); m = await c.next();
  assert.deepStrictEqual([...m.pl], [0]); m = await c.next(); assert.strictEqual(m.pl.toString(), 'early'); console.log('ok  data sent before the connect answer is kept');
  c.close();
  process.env.RELAY_ALLOW_LOCAL = ''; c = await wsClient(port, '/' + ID); c.send(open('localhost', ep)); m = await c.next();
  assert.deepStrictEqual([...m.pl], [1]); console.log('ok  loopback target blocked'); c.close();
  console.log('ALL PASSED'); process.exit(0);
})().catch((e) => { console.error('FAIL', e); process.exit(1); });
