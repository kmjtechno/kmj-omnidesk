const encoder = new TextEncoder();
const domain = encoder.encode('KMJ_OMNIDESK_INTERNET_RELAY_JOIN_V1');
const joinLength = 129;
const signedLength = 65;
const maxFrame = 64 * 1024;
const maxForwardBytes = 128 * 1024 * 1024;
const maxForwardMessages = 8192;

export function parseAllowlist(value) {
  const entries = String(value ?? '').split(/\s+/).filter(Boolean);
  const keys = new Set(entries.map((entry) => entry.toLowerCase()));
  return keys.size === entries.length && keys.size >= 2 && keys.size <= 64
    && entries.every((entry) => /^[0-9a-f]{64}$/i.test(entry))
    ? keys : null;
}

function hex(bytes) {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

export async function verifyJoin(challenge, frame, allowed) {
  const role = frame[0];
  if (frame.length !== joinLength || (role !== 1 && role !== 2)) return null;
  const sender = frame.subarray(1, 33);
  const senderHex = hex(sender);
  const expected = hex(frame.subarray(33, signedLength));
  if (senderHex === expected || !allowed.has(senderHex) || !allowed.has(expected)) return null;
  const signed = new Uint8Array(domain.length + challenge.length + signedLength);
  signed.set(domain);
  signed.set(challenge, domain.length);
  signed.set(frame.subarray(0, signedLength), domain.length + challenge.length);
  const verifier = await crypto.subtle.importKey('raw', sender, 'Ed25519', false, ['verify']);
  if (!await crypto.subtle.verify('Ed25519', verifier, frame.subarray(signedLength), signed)) return null;
  const pair = role === 1 ? senderHex + expected : expected + senderHex;
  return { role, pair };
}

export default {
  fetch(request, env) {
    const { pathname } = new URL(request.url);
    if (request.method !== 'GET') return new Response(null, { status: 405 });
    if (pathname === '/healthz') {
      return new Response(null, { status: parseAllowlist(env.PILOT_PUBLIC_KEYS) ? 204 : 503 });
    }
    if (pathname !== '/relay') return new Response(null, { status: 404 });
    if (request.headers.get('Upgrade')?.toLowerCase() !== 'websocket') {
      return new Response(null, { status: 426 });
    }
    return env.BROKER.getByName('pilot-v1').fetch(request);
  },
};

export class RelayPilot {
  constructor(_state, env) {
    this.allowed = parseAllowlist(env.PILOT_PUBLIC_KEYS);
    this.peers = new Set();
    this.waiting = new Map();
  }

  fetch() {
    if (!this.allowed || this.peers.size >= 64) return new Response(null, { status: 503 });
    const [client, socket] = Object.values(new WebSocketPair());
    socket.binaryType = 'arraybuffer';
    socket.accept();
    const challenge = crypto.getRandomValues(new Uint8Array(36));
    challenge.set(encoder.encode('ODRC'));
    const peer = {
      socket, challenge, join: new Uint8Array(joinLength), received: 0,
      forwarded: 0, messagesForwarded: 0, phase: 'join',
    };
    this.peers.add(peer);
    this.expireAfter(peer, 3000);
    socket.addEventListener('close', () => this.close(peer));
    socket.addEventListener('error', () => this.close(peer));
    socket.addEventListener('message', (event) => {
      this.receive(peer, event.data).catch(() => this.close(peer));
    });
    socket.send(challenge);
    return new Response(null, { status: 101, webSocket: client });
  }

  expireAfter(peer, timeout) {
    clearTimeout(peer.expiry);
    peer.expiry = setTimeout(() => this.close(peer, peer.phase === 'waiting'), timeout);
  }

  close(peer, unavailable = false) {
    if (!this.peers.delete(peer)) return;
    clearTimeout(peer.expiry);
    if (this.waiting.get(peer.pair) === peer) this.waiting.delete(peer.pair);
    const counterpart = peer.counterpart;
    peer.phase = 'closed';
    peer.counterpart = null;
    try {
      if (unavailable) peer.socket.send(encoder.encode('ODRN'));
      peer.socket.close(1000);
    } catch {
      // The peer's network connection can close before the event is delivered.
    }
    if (counterpart) this.close(counterpart);
  }

  async receive(peer, data) {
    if (!this.peers.has(peer)) return;
    if (!(data instanceof ArrayBuffer) || data.byteLength === 0 || data.byteLength > maxFrame) {
      this.close(peer);
      return;
    }
    if (peer.phase === 'ready') {
      peer.forwarded += data.byteLength;
      peer.messagesForwarded += 1;
      if (peer.forwarded > maxForwardBytes || peer.messagesForwarded > maxForwardMessages) {
        this.close(peer);
      } else {
        peer.counterpart.socket.send(data);
      }
      return;
    }
    if (peer.phase !== 'join' || peer.received + data.byteLength > joinLength) {
      this.close(peer);
      return;
    }
    peer.join.set(new Uint8Array(data), peer.received);
    peer.received += data.byteLength;
    if (peer.received < joinLength) return;
    peer.phase = 'verifying';
    const join = await verifyJoin(peer.challenge, peer.join, this.allowed);
    if (!this.peers.has(peer)) return;
    if (!join) {
      this.close(peer, true);
      return;
    }
    peer.pair = join.pair;
    const waiting = this.waiting.get(join.pair);
    if (join.role === 1 && !waiting) {
      peer.phase = 'waiting';
      this.waiting.set(join.pair, peer);
      peer.socket.send(encoder.encode('ODRW'));
      this.expireAfter(peer, 10000);
    } else if (join.role === 2 && waiting) {
      this.waiting.delete(join.pair);
      peer.counterpart = waiting;
      waiting.counterpart = peer;
      for (const endpoint of [waiting, peer]) {
        endpoint.phase = 'ready';
        endpoint.socket.send(encoder.encode('ODRY'));
        this.expireAfter(endpoint, 60000);
      }
    } else {
      this.close(peer, true);
    }
  }
}
