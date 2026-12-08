// Run: node test/identity.test.js   (Secure Drone Identity: keys, signed beacons, verification statuses)
const ID = require('../src/identity.js');
const SK = require('../src/intel.js');
let pass = 0, fail = 0;
const ok = (c, m) => { if (c) pass++; else { fail++; console.log('FAIL:', m); } };

(async () => {
  const T0 = Date.UTC(2026, 9, 30, 17, 10, 0);
  const signer = await ID.createSigner('DEMO-UA-0201', 'DEMO-UIN-0201');
  const entry = { id: 'AUTH-201', droneId: 'DEMO-UA-0201', uin: 'DEMO-UIN-0201', publicKey: signer.publicKey, keyId: signer.keyId, keyStatus: 'ACTIVE', status: 'Approved' };
  const fields = (n, extra) => Object.assign({ latitude: 21.1478, longitude: 79.0829, altitude: 40, timestamp: T0 + n * 1000, nonce: 'n' + n, sequenceNumber: n }, extra || {});
  const ctx = (replay, nowMs, approval) => ({ nowMs, replay, approval });

  // key generation
  ok(/^[A-Za-z0-9+/=]+$/.test(signer.publicKey) && Buffer.from(signer.publicKey, 'base64').length === 65, 'P-256 public key, raw uncompressed (65 bytes)');
  ok(/^[0-9a-f]{16}$/.test(signer.keyId), 'key fingerprint');
  ok(!('privateKey' in signer) && !JSON.stringify(signer).includes('private":') && !Object.values(signer).some(v => v && v.type === 'private'), 'private key is not reachable from the signer object');
  { const j = JSON.parse(JSON.stringify(signer)); ok(j.publicKey === signer.publicKey && Object.keys(j).sort().join() === 'droneId,keyId,note,publicKey,uin', 'serialising a signer exposes only the public key'); }
  const other = await ID.createSigner('DEMO-UA-0201', 'DEMO-UIN-0201');
  ok(other.publicKey !== signer.publicKey, 'every key pair is unique');

  // signature generation and verification
  const b1 = await signer.sign(fields(1));
  ok(typeof b1.signature === 'string' && Buffer.from(b1.signature, 'base64').length === 64, 'ECDSA signature (r||s, 64 bytes)');
  ok(await ID.checkSignature(b1, entry.publicKey), 'valid signature verifies with the registered key');
  ok(ID.serialise(b1.payload) === ID.serialise(ID.normalise(JSON.parse(JSON.stringify(b1.payload)))), 'canonical serialisation survives transport');
  const rs = ID.newReplayState();
  let r = await ID.verifyBeacon(b1, entry, ctx(rs, T0 + 1200));
  ok(r.status === 'VERIFIED' && r.ok && r.identityVerified, 'fresh registered beacon: VERIFIED');
  ok(r.checks.length >= 8 && r.checks.every(c => c.ok), 'every check listed and passed');

  // invalid / modified
  const forged = ID.tamper(await signer.sign(fields(2)), { latitude: 21.2 });
  r = await ID.verifyBeacon(forged, entry, ctx(rs, T0 + 2100));
  ok(r.status === 'INVALID SIGNATURE' && !r.identityVerified, 'modified payload: INVALID SIGNATURE');
  ok(/does not prove hostile intent/.test(r.detail), 'invalid signature reported as anomaly, not intent');
  const otherKey = await other.sign(fields(3));
  r = await ID.verifyBeacon(otherKey, entry, ctx(rs, T0 + 3100));
  ok(r.status === 'INVALID SIGNATURE', 'beacon signed with a different key is rejected');
  const garbage = { payload: b1.payload, keyId: entry.keyId, signature: 'AAAA' };
  ok((await ID.verifyBeacon(garbage, entry, ctx(rs, T0 + 1300))).status === 'INVALID SIGNATURE', 'malformed signature rejected, no exception');
  ok(rs.lastSeq === 1, 'rejected beacons do not change replay memory');

  // unknown, expired, replay, sequence, revoked
  const stranger = await ID.createSigner('DEMO-UA-9999', 'DEMO-UIN-9999');
  ok((await ID.verifyBeacon(await stranger.sign(fields(1)), undefined, ctx(ID.newReplayState(), T0 + 1100))).status === 'UNKNOWN DRONE', 'unregistered drone: UNKNOWN DRONE');
  const b4 = await signer.sign(fields(4));
  ok((await ID.verifyBeacon(b4, entry, ctx(rs, T0 + 4000 + 9000))).status === 'EXPIRED BEACON', 'beacon 9 s old: EXPIRED BEACON');
  ok((await ID.verifyBeacon(await signer.sign(fields(5)), entry, ctx(rs, T0 + 5000 - 4000))).status === 'EXPIRED BEACON', 'beacon from the future beyond skew: rejected');
  const b6 = await signer.sign(fields(6));
  ok((await ID.verifyBeacon(b6, entry, ctx(rs, T0 + 6100))).status === 'VERIFIED', 'next beacon verified');
  ok((await ID.verifyBeacon(b6, entry, ctx(rs, T0 + 6500))).status === 'REPLAY DETECTED', 'same beacon again: REPLAY DETECTED');
  const sameNonce = await signer.sign(fields(7, { nonce: 'n6' }));
  ok((await ID.verifyBeacon(sameNonce, entry, ctx(rs, T0 + 7100))).status === 'REPLAY DETECTED', 'duplicate nonce with new sequence: REPLAY DETECTED');
  const oldSeq = await signer.sign(fields(6, { nonce: 'fresh-x', sequenceNumber: 6, timestamp: T0 + 7200 }));
  ok((await ID.verifyBeacon(oldSeq, entry, ctx(rs, T0 + 7300))).status === 'REPLAY DETECTED', 'duplicate sequence number: REPLAY DETECTED');
  const lower = await signer.sign(fields(3, { nonce: 'fresh-y', sequenceNumber: 3, timestamp: T0 + 7400 }));
  ok((await ID.verifyBeacon(lower, entry, ctx(rs, T0 + 7500))).status === 'REPLAY DETECTED', 'decreasing sequence number: REPLAY DETECTED');
  ok((await ID.verifyBeacon(await signer.sign(fields(8)), Object.assign({}, entry, { keyStatus: 'REVOKED' }), ctx(rs, T0 + 8100))).status === 'REVOKED IDENTITY', 'revoked key: REVOKED IDENTITY');
  ok((await ID.verifyBeacon(await signer.sign(fields(9)), Object.assign({}, entry, { status: 'Revoked' }), ctx(rs, T0 + 9100))).status === 'REVOKED IDENTITY', 'revoked registration: REVOKED IDENTITY');
  ok((await ID.verifyBeacon(await signer.sign(fields(10)), Object.assign({}, entry, { uin: 'DEMO-UIN-0000' }), ctx(rs, T0 + 10100))).status === 'INVALID SIGNATURE', 'UIN different from registry is rejected');

  // zone and permission (uses the existing registry approval check)
  const zones = [{ id: 'filters', type: 'infrastructure', buffer: 20, poly: [{ x: 250, y: 150 }, { x: 362, y: 150 }, { x: 362, y: 228 }, { x: 250, y: 228 }], name: { en: 'Filter Beds' } }];
  const reg = { id: 'AUTH-201', zoneId: 'filters', date: '2026-10-30', from: '22:00', to: '06:00', status: 'Approved' };
  const approval = pos => () => SK.approvalStatus(reg, { date: '2026-10-30', hour: 22.8, pos, zones });
  ok((await ID.verifyBeacon(await signer.sign(fields(11)), entry, ctx(rs, T0 + 11100, approval({ x: 300, y: 190 })))).status === 'VERIFIED', 'inside approved zone: VERIFIED');
  r = await ID.verifyBeacon(await signer.sign(fields(12)), entry, ctx(rs, T0 + 12100, approval({ x: 30, y: 40 })));
  ok(r.status === 'UNAUTHORISED ZONE' && r.identityVerified, 'genuine identity outside its zone: UNAUTHORISED ZONE (identity still verified)');
  const late = () => SK.approvalStatus(reg, { date: '2026-10-30', hour: 12, pos: { x: 300, y: 190 }, zones });
  ok((await ID.verifyBeacon(await signer.sign(fields(13)), entry, ctx(rs, T0 + 13100, late))).status === 'OUTSIDE PERMISSION PERIOD', 'outside approved time: OUTSIDE PERMISSION PERIOD');

  // identity keys separate from the evidence device key
  const dev = await SK.createDevice('dev-1', 'SITE-7');
  ok(JSON.stringify(dev.cert).indexOf(signer.publicKey.slice(0, 20)) < 0, 'evidence device key and drone identity key are different keys');

  console.log(`${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})();
