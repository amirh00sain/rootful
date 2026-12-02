// X VPN relay (Node): Railway and Vercel run this same file.
// A WebSocket-to-TCP gateway with no dependencies. It answers only to the device id (its SHA-256 is baked in at
// deploy time); anything else gets a plain 404, so the address looks like an empty site.
//
// Wire format (one WebSocket per proxied connection, binary messages):
//   client -> [1, hostLen, host..., port(2, big endian)]   open a TCP connection        => server -> [0] ok | [1] failed
//   client -> [2]                                          ping (no TCP needed)         => server -> [2]
//   after [0]: every binary message is raw bytes, both ways. Closing either side closes the other.
'use strict';
const http = require('http'), net = require('net'), crypto = require('crypto');
const IDH = '__ID_HASH__';
const MARK = 'xr-relay-ok';
const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

function idOk(url) {
  const seg = String(url || '').split('?')[0].split('/')[1] || '';
  if (!seg || seg.length > 64) return false;
  const h = Buffer.from(crypto.createHash('sha256').update(seg).digest('hex'));
  const w = Buffer.from(IDH);
  return h.length === w.length && crypto.timingSafeEqual(h, w);
}

function blocked(host) {
  if (process.env.RELAY_ALLOW_LOCAL) return false; // self-test only
  const h = String(host).toLowerCase();
  return h === 'localhost' || h === '::1' || h === '0.0.0.0' || /^127\./.test(h) || /^169\.254\./.test(h);
}

const server = http.createServer((req, res) => {
  if (idOk(req.url)) { res.writeHead(200, { 'content-type': 'text/plain', 'cache-control': 'no-store' }); return res.end(MARK); }
  res.writeHead(404, { 'content-type': 'text/plain' }); res.end('Not found');
});

server.on('upgrade', (req, sock, head) => {
  const key = req.headers['sec-websocket-key'];
  if (!idOk(req.url) || String(req.headers.upgrade || '').toLowerCase() !== 'websocket' || !key) {
    sock.end('HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n'); return;
  }
  const accept = crypto.createHash('sha1').update(key + GUID).digest('base64');
  sock.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' + accept + '\r\n\r\n');
  serve(sock, head);
});

function frame(op, p) {
  const n = p.length; let h;
  if (n < 126) h = Buffer.from([0x80 | op, n]);
  else if (n < 65536) { h = Buffer.alloc(4); h[0] = 0x80 | op; h[1] = 126; h.writeUInt16BE(n, 2); }
  else { h = Buffer.alloc(10); h[0] = 0x80 | op; h[1] = 127; h.writeUInt32BE(0, 2); h.writeUInt32BE(n, 6); }
  return Buffer.concat([h, p]);
}

function serve(ws, head) {
  let buf = head && head.length ? Buffer.from(head) : Buffer.alloc(0);
  let tcp = null, state = 0, closed = false, frag = [], timer = null;
  const pending = [];
  ws.setNoDelay(true);

  const send = (op, p) => { if (closed || ws.destroyed) return true; return ws.write(frame(op, p)); };
  const close = () => {
    if (closed) return; closed = true; clearTimeout(timer);
    try { ws.write(frame(8, Buffer.alloc(0))); } catch (e) { }
    try { ws.end(); } catch (e) { }
    try { if (tcp) tcp.destroy(); } catch (e) { }
  };

  function onMessage(d) {
    if (state === 0) {
      if (d[0] === 2) { send(2, Buffer.from([2])); return; }
      if (d[0] !== 1 || d.length < 5) return close();
      const hl = d[1];
      if (hl === 0 || d.length < 2 + hl + 2) return close();
      const host = d.toString('utf8', 2, 2 + hl), port = d.readUInt16BE(2 + hl);
      if (!port || blocked(host)) { send(2, Buffer.from([1])); return close(); }
      state = 1;
      tcp = net.connect({ host, port });
      tcp.setNoDelay(true);
      timer = setTimeout(() => { if (state === 1) { send(2, Buffer.from([1])); close(); } }, 12000);
      tcp.once('connect', () => {
        clearTimeout(timer); state = 2; send(2, Buffer.from([0]));
        for (const x of pending) tcp.write(x);
        pending.length = 0;
      });
      tcp.on('data', (c) => {
        for (let i = 0; i < c.length; i += 65536) {
          if (!send(2, c.subarray(i, Math.min(c.length, i + 65536)))) { tcp.pause(); ws.once('drain', () => tcp.resume()); break; }
        }
      });
      tcp.on('error', () => { if (state === 1) send(2, Buffer.from([1])); close(); });
      tcp.on('close', close);
      tcp.on('end', close);
      return;
    }
    if (state === 1) { pending.push(d); return; }
    if (tcp && !tcp.write(d)) { ws.pause(); tcp.once('drain', () => ws.resume()); }
  }

  function parse() {
    for (; ;) {
      if (closed || buf.length < 2) return;
      const b0 = buf[0], b1 = buf[1], fin = !!(b0 & 0x80), op = b0 & 15, masked = !!(b1 & 0x80);
      let len = b1 & 0x7f, off = 2;
      if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
      else if (len === 127) { if (buf.length < 10) return; if (buf.readUInt32BE(2)) return close(); len = buf.readUInt32BE(6); off = 10; }
      if (len > 16 * 1024 * 1024) return close();
      const mo = off, po = off + (masked ? 4 : 0), need = po + len;
      if (buf.length < need) return;
      let p;
      if (masked) { p = Buffer.allocUnsafe(len); for (let i = 0; i < len; i++) p[i] = buf[po + i] ^ buf[mo + (i & 3)]; }
      else p = Buffer.from(buf.subarray(po, need));
      buf = buf.subarray(need);
      if (op === 8) return close();
      if (op === 9) { send(10, p); continue; }
      if (op === 10) continue;
      if (op === 1 || op === 2) frag = [];
      frag.push(p);
      if (fin) { const m = frag.length === 1 ? frag[0] : Buffer.concat(frag); frag = []; onMessage(m); }
    }
  }

  ws.on('data', (d) => { buf = buf.length ? Buffer.concat([buf, d]) : d; parse(); });
  ws.on('error', close);
  ws.on('close', close);
  ws.on('end', close);
  if (buf.length) parse();
}

module.exports = server;
module.exports.default = server;
if (require.main === module) {
  const port = Number(process.env.PORT) || 8080;
  server.listen(port, '0.0.0.0', () => console.log('relay up on ' + port));
}
