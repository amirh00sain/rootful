// X VPN relay (Cloudflare Worker): the same wire format as node.js, TCP through cloudflare:sockets.
// Answers only to the device id (its SHA-256 is baked in at deploy time); everything else is a plain 404.
import { connect } from 'cloudflare:sockets';

const IDH = '__ID_HASH__';
const MARK = 'xr-relay-ok';

async function idOk(seg) {
  if (!seg || seg.length > 64) return false;
  const d = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(seg)));
  const h = [...d].map((b) => b.toString(16).padStart(2, '0')).join('');
  if (h.length !== IDH.length) return false;
  let x = 0;
  for (let i = 0; i < h.length; i++) x |= h.charCodeAt(i) ^ IDH.charCodeAt(i);
  return x === 0;
}

export default {
  async fetch(req) {
    const u = new URL(req.url);
    if (!(await idOk(u.pathname.split('/')[1] || ''))) return new Response('Not found', { status: 404 });
    if ((req.headers.get('Upgrade') || '').toLowerCase() !== 'websocket') {
      return new Response(MARK, { headers: { 'cache-control': 'no-store', 'content-type': 'text/plain' } });
    }
    const pair = new WebSocketPair();
    const client = pair[0], server = pair[1];
    server.accept();
    serve(server);
    return new Response(null, { status: 101, webSocket: client });
  },
};

function serve(ws) {
  let state = 0, writer = null, sock = null, closed = false;
  const pending = [];
  const close = () => {
    if (closed) return; closed = true;
    try { if (sock) sock.close(); } catch (e) { }
    try { ws.close(1000, ''); } catch (e) { }
  };
  const blocked = (h) => { h = h.toLowerCase(); return h === 'localhost' || h === '::1' || /^127\./.test(h) || /^169\.254\./.test(h); };

  ws.addEventListener('message', async (ev) => {
    const data = typeof ev.data === 'string' ? new TextEncoder().encode(ev.data) : new Uint8Array(ev.data);
    if (state === 0) {
      if (data[0] === 2) { ws.send(Uint8Array.of(2)); return; }
      if (data[0] !== 1 || data.length < 5) return close();
      const hl = data[1];
      if (hl === 0 || data.length < 2 + hl + 2) return close();
      const host = new TextDecoder().decode(data.subarray(2, 2 + hl));
      const port = (data[2 + hl] << 8) | data[3 + hl];
      if (!port || blocked(host)) { try { ws.send(Uint8Array.of(1)); } catch (e) { } return close(); }
      state = 1;
      try {
        sock = connect({ hostname: host, port });
        await sock.opened;
      } catch (e) {
        try { ws.send(Uint8Array.of(1)); } catch (e2) { }
        return close();
      }
      writer = sock.writable.getWriter();
      state = 2;
      ws.send(Uint8Array.of(0));
      for (const d of pending) writer.write(d).catch(close);
      pending.length = 0;
      sock.readable.pipeTo(new WritableStream({ write(c) { ws.send(c); } })).then(close, close);
      return;
    }
    if (state === 1) { pending.push(data); return; }
    writer.write(data).catch(close);
  });
  ws.addEventListener('close', close);
  ws.addEventListener('error', close);
}
