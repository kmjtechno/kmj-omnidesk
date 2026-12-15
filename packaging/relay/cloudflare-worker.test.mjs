import assert from 'node:assert/strict';
import { test } from 'node:test';
import { Buffer } from 'node:buffer';
import { parseAllowlist, RelayPilot, verifyJoin } from './cloudflare-worker.mjs';

test('joins require an allowed pair and a signature for this challenge', async () => {
  const keys = await Promise.all([1, 2, 3].map(() => crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify'])));
  const publicKeys = await Promise.all(keys.map(({ publicKey }) => crypto.subtle.exportKey('raw', publicKey)));
  const allowed = parseAllowlist(publicKeys.slice(0, 2).map((key) => Buffer.from(key).toString('hex')).join('\n'));
  assert.equal(parseAllowlist(''), null);
  assert.equal(parseAllowlist('00'.repeat(32)), null);
  const challenge = Buffer.from(crypto.getRandomValues(new Uint8Array(36)));
  const frame = async (sender, peer) => {
    const body = Buffer.concat([Buffer.from([1]), Buffer.from(publicKeys[sender]), Buffer.from(publicKeys[peer])]);
    const signed = Buffer.concat([Buffer.from('KMJ_OMNIDESK_INTERNET_RELAY_JOIN_V1'), challenge, body]);
    const signature = await crypto.subtle.sign('Ed25519', keys[sender].privateKey, signed);
    return Buffer.concat([body, Buffer.from(signature)]);
  };
  const valid = await frame(0, 1);
  assert.equal((await verifyJoin(challenge, valid, allowed)).role, 1);
  assert.equal(await verifyJoin(challenge, await frame(0, 2), allowed), null);
  assert.equal(await verifyJoin(challenge, await frame(2, 0), allowed), null);
  const wrongChallenge = Buffer.from(challenge);
  wrongChallenge[5] ^= 1;
  assert.equal(await verifyJoin(wrongChallenge, valid, allowed), null);
});

test('tiny messages cannot exceed the relay session message budget', async () => {
  const relay = new RelayPilot(null, {});
  let forwarded = 0;
  let closed = 0;
  const sender = {
    phase: 'ready', forwarded: 0, messagesForwarded: 0,
    socket: { close: () => { closed += 1; } },
  };
  const receiver = {
    phase: 'ready', counterpart: sender,
    socket: { send: () => { forwarded += 1; }, close: () => { closed += 1; } },
  };
  sender.counterpart = receiver;
  relay.peers.add(sender);
  relay.peers.add(receiver);
  const tiny = new ArrayBuffer(1);
  for (let i = 0; i < 8192; i += 1) await relay.receive(sender, tiny);
  assert.equal(forwarded, 8192);
  assert.equal(closed, 0);
  await relay.receive(sender, tiny);
  assert.equal(forwarded, 8192);
  assert.equal(closed, 2);
  await relay.receive(sender, tiny);
  assert.equal(forwarded, 8192);
});
