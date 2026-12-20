import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { once } from 'node:events';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  sealProtocolCompact,
  openProtocolCompact
} from '../src/product/protocol.mjs';
import {
  REQUEST_PLAIN,
  RESPONSE_PLAIN,
  REQUEST_BYTES,
  RESPONSE_BYTES,
  DAAT20_BYTES,
  HWM1_SL2_BYTES,
  COMPACT_CONJUGATE_SEAM_BYTES,
  generateEnvelopeKey,
  encapsulate,
  decapsulate,
  sealDaat20,
  verifyDaat20,
  initHwm1Sl2,
  stepHwm1Sl2,
  readHwm1Sl2,
  verifyHwm1Sl2,
  sealCompactConjugate,
  openCompactConjugate
} from '../src/conjugate/envelope.mjs';
import {
  packTunnelN2,
  applyTunnelN2,
  tunnelN2PacketBytes,
  frameTunnelN2Stream,
  readTunnelN2Stream
} from '../src/product/transport.mjs';

test('uniform 4,096 B request and 16,384 B response HPKE envelopes remain 100% backwards-compatible', async () => {
  assert.equal(REQUEST_PLAIN, 4096);
  assert.equal(RESPONSE_PLAIN, 16384);
  assert.equal(REQUEST_BYTES, 32 + 4096 + 16);
  assert.equal(RESPONSE_BYTES, 12 + 16384 + 16);

  const kp = await generateEnvelopeKey();
  const reqPayload = { operation: 'read', path: '/index.html', nonce: '0123456789abcdef0123456789abcdef' };
  const sender = await encapsulate(kp.publicKey, reqPayload);
  assert.equal(sender.wire.length, REQUEST_BYTES);

  const recipient = await decapsulate(kp.privateKey, sender.wire);
  assert.deepEqual(recipient.request, reqPayload);

  const respPayload = { status: 200, content_sha256: 'ab'.repeat(32) };
  const respWire = recipient.seal(respPayload);
  assert.equal(respWire.length, RESPONSE_BYTES);
  assert.deepEqual(sender.open(respWire), respPayload);
});

test('Da\'at-20 (20 B) and HWM1-SL2 (88 B) enforce exhaustive 160/160 and 704/704 single-bit altered rejection and t < 0 rewind', () => {
  const daat = sealDaat20({ tag: 0x02, arity: 1, refId: 17, epoch: 99, relCode: 512 });
  assert.equal(daat.length, DAAT20_BYTES);
  assert.equal(verifyDaat20(daat).ok, true);

  let daatCaught = 0;
  for (let bit = 0; bit < 160; bit++) {
    const mutated = Buffer.from(daat);
    mutated[bit >>> 3] ^= 1 << (bit & 7);
    const res = verifyDaat20(mutated);
    assert.equal(res.ok, false, `Da'at-20 bit ${bit} accepted`);
    assert.equal(res.status, 'altered', `Da'at-20 bit ${bit} wrong status`);
    daatCaught++;
  }
  assert.equal(daatCaught, 160);

  // SL(2, Z/65521Z) matrix [[2, 1], [1, 1]] has det = 2*1 - 1*1 = 1 mod 65521.
  const stateRoot = Buffer.alloc(32, 0x5a);
  const hwm0 = initHwm1Sl2({
    signedEpoch: -3,
    sl2Q: 144,
    sl2P: 89,
    sl2A: 2,
    sl2B: 1,
    sl2C: 1,
    sl2D: 1,
    policyU64: 0x0102030405060708n,
    waveId: 77n,
    stateRoot
  });
  assert.equal(hwm0.length, HWM1_SL2_BYTES);
  assert.equal(verifyHwm1Sl2(hwm0).ok, true);

  // Reversible forward and prehistory (t < 0) step roundtrip returns to exact initial state.
  let cur = hwm0;
  for (let i = 0; i < 7; i++) cur = stepHwm1Sl2(cur, true);
  assert.equal(readHwm1Sl2(cur).signedEpoch, 4);
  for (let i = 0; i < 7; i++) cur = stepHwm1Sl2(cur, false);
  assert.deepEqual(cur, hwm0);

  // Exhaustive 704/704 single-bit altered rejection on 88 B HWM1-SL2.
  let hwmCaught = 0;
  for (let bit = 0; bit < 704; bit++) {
    const mutated = Buffer.from(hwm0);
    mutated[bit >>> 3] ^= 1 << (bit & 7);
    const res = verifyHwm1Sl2(mutated);
    assert.equal(res.ok, false, `HWM1-SL2 bit ${bit} accepted`);
    assert.equal(res.status, 'altered', `HWM1-SL2 bit ${bit} wrong status`);
    hwmCaught++;
  }
  assert.equal(hwmCaught, 704);

  // Optional compact conjugate frame (payload + 20 B Da'at-20 + 88 B HWM1-SL2) with zero intermediate egress.
  const msg = { action: 'conjugate-step', coordinate: 2884, epoch: 12 };
  const compact = sealCompactConjugate(msg, { shardId: 5, signedEpoch: 12, sl2A: 2, sl2B: 1, sl2C: 1, sl2D: 1 });
  assert(compact.length > COMPACT_CONJUGATE_SEAM_BYTES);
  const opened = openCompactConjugate(compact, { expectedShardId: 5, expectedSignedEpoch: 12 });
  assert.equal(opened.ok, true);
  assert.deepEqual(opened.payload, msg);

  // Prepending 1 unauthenticated intermediate egress byte fails closed.
  const leaked = Buffer.concat([Buffer.from([0x00]), compact]);
  const leakedOpen = openCompactConjugate(leaked);
  assert.equal(leakedOpen.ok, false);
  assert.equal(leakedOpen.status, 'altered');
});

test('T-N2 sparse wave tunnel codec achieves O(changed) wire contraction, involutory undo, and full bit-tamper refusal', async () => {
  const particleCount = 256; // 4,096 B slab
  const baseSlab = Buffer.alloc(particleCount * 16);
  for (let i = 0; i < baseSlab.length; i++) baseSlab[i] = (i * 37 + 11) & 0xff;

  const curSlab = Buffer.from(baseSlab);
  // Mutate only k = 3 sparse 16-byte particles out of 256.
  for (const idx of [5, 73, 211]) {
    curSlab[idx * 16] ^= 0xa5;
    curSlab[idx * 16 + 15] ^= 0x5a;
  }

  const wave0 = initHwm1Sl2({ signedEpoch: 10, sl2Q: 13, sl2P: 21, sl2A: 2, sl2B: 1, sl2C: 1, sl2D: 1 });
  const packed = packTunnelN2(baseSlab, curSlab, { baseEpoch: 10n, shardId: 3, waveEnv: wave0 });
  assert.equal(packed.deltaCount, 3);
  assert.equal(packed.wireBytes, tunnelN2PacketBytes(3)); // 32 + 72 + 20 + 88 = 212 B << 4,096 B
  assert(packed.wireBytes < packed.rawSlabBytes / 10);

  // Stream transport roundtrip over local loopback TCP socket.
  const server = net.createServer(socket => {
    socket.end(frameTunnelN2Stream(packed.packet));
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  let wirePacket;
  try {
    const client = net.connect({ host: '127.0.0.1', port: server.address().port });
    await once(client, 'connect');
    wirePacket = await readTunnelN2Stream(client);
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
  assert.deepEqual(wirePacket, packed.packet);

  // Exhaustive single-bit tamper rejection across the ENTIRE 212 B T-N2 packet
  // (including all 160 Da'at-20 bits, all 704 HWM1-SL2 bits, 32 B header, and 72 B sparse XOR entries),
  // verifying target slab stays completely untouched on every altered bit.
  const receiverSlab = Buffer.from(baseSlab);
  const totalBits = packed.packet.length * 8;
  let packetBitsCaught = 0;
  for (let bit = 0; bit < totalBits; bit++) {
    const alteredPkt = Buffer.from(packed.packet);
    alteredPkt[bit >>> 3] ^= 1 << (bit & 7);
    const res = applyTunnelN2(alteredPkt, receiverSlab);
    assert.equal(res.ok, false, `T-N2 packet bit ${bit} accepted`);
    assert.equal(res.status, 'altered', `T-N2 packet bit ${bit} wrong status`);
    packetBitsCaught++;
  }
  assert.equal(packetBitsCaught, totalBits);
  assert.equal(Buffer.compare(receiverSlab, baseSlab), 0);

  // Forward apply reaches curSlab bit-for-bit; second apply involutorily unfolds back to baseSlab (memcmp == 0).
  const fwd = applyTunnelN2(packed.packet, receiverSlab);
  assert.equal(fwd.ok, true);
  assert.equal(fwd.deltaCount, 3);
  assert.equal(Buffer.compare(receiverSlab, curSlab), 0);

  const undo = applyTunnelN2(packed.packet, receiverSlab);
  assert.equal(undo.ok, true);
  assert.equal(Buffer.compare(receiverSlab, baseSlab), 0);
});

test('protocol.mjs and bin/httpc.mjs expose live compact HWM1-SL2/Da\'at-20 and T-N2 tunnel CLI flows', () => {
  const here = dirname(fileURLToPath(import.meta.url));
  const cli = join(here, '..', 'bin', 'httpc.mjs');
  const dir = mkdtempSync(join(tmpdir(), 'httpc-compact-cli-'));
  try {
    const reqObj = { version: 'httpc/1-aquarius', action: 'compact-check', epoch: 7 };
    const framed = sealProtocolCompact(reqObj, { shardId: 9, signedEpoch: 7 });
    const opened = openProtocolCompact(framed, { expectedShardId: 9, expectedSignedEpoch: 7 });
    assert.equal(opened.ok, true);
    assert.deepEqual(opened.payload, reqObj);

    const badFrame = Buffer.from(framed);
    badFrame[badFrame.length - 1] ^= 0x01;
    assert.throws(() => openProtocolCompact(badFrame), /altered/);

    const inJson = join(dir, 'req.json');
    const outFrame = join(dir, 'req.compact.bin');
    writeFileSync(inJson, JSON.stringify(reqObj));

    const sealOut = JSON.parse(execFileSync('node', [cli, 'seal-compact', inJson, outFrame, '9', '7'], { encoding: 'utf8' }));
    assert.equal(sealOut.ok, true);
    assert.equal(sealOut.bytes, framed.length);

    const openOut = JSON.parse(execFileSync('node', [cli, 'open-compact', outFrame, '9', '7'], { encoding: 'utf8' }));
    assert.equal(openOut.ok, true);
    assert.deepEqual(openOut.payload, reqObj);

    const basePath = join(dir, 'base.bin');
    const curPath = join(dir, 'cur.bin');
    const pktPath = join(dir, 'delta.tn2');
    const outPath = join(dir, 'reconstructed.bin');
    const base = Buffer.alloc(64 * 16, 0x11);
    const cur = Buffer.from(base);
    cur[3 * 16] ^= 0x77;
    writeFileSync(basePath, base);
    writeFileSync(curPath, cur);

    const packOut = JSON.parse(execFileSync('node', [cli, 'pack-tunnel', basePath, curPath, pktPath, '4', '12'], { encoding: 'utf8' }));
    assert.equal(packOut.ok, true);
    assert.equal(packOut.deltaCount, 1);

    const applyOut = JSON.parse(execFileSync('node', [cli, 'apply-tunnel', pktPath, basePath, outPath], { encoding: 'utf8' }));
    assert.equal(applyOut.ok, true);
    assert.equal(applyOut.deltaCount, 1);
    assert.equal(Buffer.compare(readFileSync(outPath), cur), 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('freestanding 0-import wasm32-simd128 httpc core passes selftest and fails closed when missing', async () => {
  const { loadHttpcCoreWasm } = await import('../src/core_wasm.mjs');
  const core = loadHttpcCoreWasm();
  assert.equal(core.backend, 'wasm');
  assert.equal(core.importCount, 0);
  const rep = core.selftest();
  assert.equal(rep.status, 'pass');
  assert.equal(rep.daat_tamper_refused, '160/160');
  assert.equal(rep.hwm1_tamper_refused, '704/704');

  const prev = process.env.HTTPC_CORE_WASM_PATH;
  process.env.HTTPC_CORE_WASM_PATH = '/nonexistent/httpc_core.wasm';
  try {
    assert.throws(() => loadHttpcCoreWasm(), /fail-closed/i);
  } finally {
    if (prev === undefined) delete process.env.HTTPC_CORE_WASM_PATH;
    else process.env.HTTPC_CORE_WASM_PATH = prev;
  }
});
