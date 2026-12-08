/* SkyKavach Secure Drone Identity (v5.2).
 *
 * A drone-side signer and a ground-side verifier for signed identity beacons.
 *  - Each demo drone gets its own ECDSA P-256 key pair from WebCrypto. The private key is created
 *    NON-EXTRACTABLE and lives only inside the signer object (a closure). It is never exported, never
 *    written to dashboard state, localStorage, logs or the registry. Only the public key is registered.
 *  - These drone identity keys are separate from the incident-evidence device key in engine.js.
 *  - The "radio link" is simulated: a beacon is a JavaScript object handed from the simulated drone to
 *    the verifier. Nothing here talks to a real drone.
 *
 * Beacon on the wire: { payload: {v, droneId, uin, latitude, longitude, altitude, timestamp, nonce,
 *   sequenceNumber}, keyId, signature }  signature = base64 ECDSA-SHA256 (IEEE P1363 r||s) over
 *   SK.canonical(payload) (sorted keys, UTF-8). The signer and verifier use the same function.
 *
 * Runs in the browser (window.SKID) and in Node 18+ (require('./identity.js')).
 */
(function (root) {
  'use strict';
  const SK = (typeof module !== 'undefined' && module.exports) ? require('./engine.js') : root.SK;
  const ID = {};
  const subtle = () => (root.crypto || globalThis.crypto).subtle;
  const enc = s => new TextEncoder().encode(s);
  const toHex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
  const toB64 = buf => { let s = ''; new Uint8Array(buf).forEach(b => { s += String.fromCharCode(b); }); return btoa(s); };
  const fromB64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const ALG = { name: 'ECDSA', namedCurve: 'P-256' }, SIG = { name: 'ECDSA', hash: 'SHA-256' };

  ID.FIELDS = ['v', 'droneId', 'uin', 'latitude', 'longitude', 'altitude', 'timestamp', 'nonce', 'sequenceNumber'];
  /** The exact bytes that are signed and verified. Numbers are rounded first so both sides agree. */
  ID.normalise = p => ({
    v: 1, droneId: String(p.droneId), uin: String(p.uin || ''),
    latitude: +(+p.latitude).toFixed(7), longitude: +(+p.longitude).toFixed(7), altitude: +(+p.altitude).toFixed(1),
    timestamp: Math.round(+p.timestamp), nonce: String(p.nonce), sequenceNumber: Math.round(+p.sequenceNumber)
  });
  ID.serialise = payload => SK.canonical(payload);

  /** Short fingerprint of a public key (first 16 hex chars of SHA-256 of the raw key). */
  ID.fingerprint = async pubB64 => (toHex(await subtle().digest('SHA-256', fromB64(pubB64)))).slice(0, 16);

  /** Random nonce (hex). Tests can pass their own. */
  ID.newNonce = () => { const b = new Uint8Array(12); (root.crypto || globalThis.crypto).getRandomValues(b); return toHex(b); };

  /** Drone-side signer. The private key never leaves this closure.
   *  Returns {droneId, uin, publicKey (base64 raw, 65 bytes), keyId, sign(fields) -> beacon, seq()}. */
  ID.createSigner = async function (droneId, uin) {
    const kp = await subtle().generateKey(ALG, false, ['sign', 'verify']); // private key not extractable
    const publicKey = toB64(await subtle().exportKey('raw', kp.publicKey));
    const keyId = await ID.fingerprint(publicKey);
    const privateKey = kp.privateKey; // closure only
    let seq = 0;
    const signer = {
      droneId, uin, publicKey, keyId, simulated: true,
      get sequence() { return seq; },
      /** fields: {latitude, longitude, altitude, timestamp, nonce?, sequenceNumber?} */
      async sign(fields) {
        if (fields.sequenceNumber === undefined) seq += 1; else seq = Math.max(seq, fields.sequenceNumber);
        const payload = ID.normalise(Object.assign({ droneId, uin, nonce: fields.nonce || ID.newNonce(), sequenceNumber: seq }, fields));
        const signature = toB64(await subtle().sign(SIG, privateKey, enc(ID.serialise(payload))));
        return { payload, keyId, signature };
      }
    };
    Object.defineProperty(signer, 'toJSON', { value: () => ({ droneId, uin, publicKey, keyId, note: 'private key not exportable' }) });
    return Object.freeze(signer);
  };

  /** Check an ECDSA signature against a registered public key. Never throws. */
  ID.checkSignature = async function (beacon, publicKeyB64) {
    try {
      if (!beacon || !beacon.payload || typeof beacon.signature !== 'string' || !publicKeyB64) return false;
      const key = await subtle().importKey('raw', fromB64(publicKeyB64), ALG, false, ['verify']);
      return await subtle().verify(SIG, key, fromB64(beacon.signature), enc(ID.serialise(ID.normalise(beacon.payload))));
    } catch (e) { return false; }
  };

  /* ---------------- verification ---------------- */
  ID.STATUS = {
    VERIFIED: 'VERIFIED', INVALID_SIGNATURE: 'INVALID SIGNATURE', UNKNOWN_DRONE: 'UNKNOWN DRONE', REPLAY: 'REPLAY DETECTED',
    EXPIRED: 'EXPIRED BEACON', UNAUTHORISED_ZONE: 'UNAUTHORISED ZONE', OUTSIDE_PERIOD: 'OUTSIDE PERMISSION PERIOD', REVOKED: 'REVOKED IDENTITY'
  };
  ID.STATUS_TEXT = {
    'VERIFIED': 'Registered identity, valid signature, fresh and new beacon, inside its approved zone and period.',
    'INVALID SIGNATURE': 'The signature does not match the registered public key: the message was altered or not signed by the registered key. Security anomaly to investigate; it does not prove hostile intent.',
    'UNKNOWN DRONE': 'No drone with this ID is in the registry.',
    'REPLAY DETECTED': 'This beacon (nonce or sequence number) was already received. A recorded message was sent again; it is rejected.',
    'EXPIRED BEACON': 'The beacon timestamp is outside the freshness window; it is rejected.',
    'UNAUTHORISED ZONE': 'Identity is genuine but the reported position is outside the approved zone.',
    'OUTSIDE PERMISSION PERIOD': 'Identity is genuine but the flight is outside its approved date, time or approval status.',
    'REVOKED IDENTITY': 'The drone\'s identity key or registration has been revoked.'
  };
  /** Defaults; every value can be overridden per call. Times in milliseconds. */
  ID.DEFAULTS = { maxAgeMs: 5000, maxFutureMs: 2000, nonceMemory: 500 };

  /** Fresh replay-protection memory for one drone. */
  ID.newReplayState = () => ({ lastSeq: 0, nonces: [], lastTs: null });

  /**
   * Verify one received beacon.
   *  entry  registry entry or undefined: {droneId, uin, publicKey, keyId, keyStatus:'ACTIVE'|'REVOKED'|'NONE', status:'Approved'|...}
   *  ctx    {nowMs, replay (state, updated only when the beacon is accepted), approval(entry, payload) -> {state, checks}, cfg}
   * Returns {status, ok (identity proven + fresh + new), identityVerified, signatureValid, accepted, checks[], detail}.
   * Order: registered → not revoked → key matches → signature → freshness → replay → zone & period.
   */
  ID.verifyBeacon = async function (beacon, entry, ctx) {
    const cfg = Object.assign({}, ID.DEFAULTS, ctx.cfg || {});
    const p = beacon && beacon.payload || {};
    const checks = [];
    const add = (label, ok, detail) => { checks.push({ label, ok, detail }); return ok; };
    const out = (status, extra) => Object.assign({ status, checks, droneId: p.droneId, seq: p.sequenceNumber, detail: ID.STATUS_TEXT[status] }, { identityVerified: false, signatureValid: false, accepted: false, ok: false }, extra || {});

    if (!add('Drone is registered', !!entry, entry ? `${entry.droneId} (${entry.id || ''})` : `${p.droneId || 'no ID'} not in registry`)) return out(ID.STATUS.UNKNOWN_DRONE);
    if (!add('Identity key is active', entry.keyStatus === 'ACTIVE' && !!entry.publicKey, entry.keyStatus === 'REVOKED' ? 'key revoked' : entry.publicKey ? entry.keyStatus : 'no key registered')) return out(ID.STATUS.REVOKED);
    if (!add('Registration not revoked', entry.status !== 'Revoked', entry.status)) return out(ID.STATUS.REVOKED);
    const keyMatch = add('Signed with the registered key', beacon.keyId === entry.keyId, beacon.keyId === entry.keyId ? `key ${entry.keyId}` : `beacon key ${beacon.keyId || 'none'} ≠ registered ${entry.keyId}`);
    const uinOk = add('UIN matches registry', p.uin === entry.uin, `${p.uin} / ${entry.uin}`);
    const sigOk = await ID.checkSignature(beacon, entry.publicKey);
    add('ECDSA P-256 signature valid', sigOk, sigOk ? 'payload unchanged since signing' : 'signature check failed');
    if (!keyMatch || !sigOk || !uinOk) return out(ID.STATUS.INVALID_SIGNATURE);

    const age = ctx.nowMs - p.timestamp;
    const fresh = add('Beacon is fresh', age <= cfg.maxAgeMs && age >= -cfg.maxFutureMs, `${(age / 1000).toFixed(1)} s old (limit ${cfg.maxAgeMs / 1000} s)`);
    if (!fresh) return out(ID.STATUS.EXPIRED, { signatureValid: true });
    const rs = ctx.replay || ID.newReplayState();
    const nonceNew = !rs.nonces.includes(p.nonce), seqNew = p.sequenceNumber > rs.lastSeq;
    add('Nonce not seen before', nonceNew, nonceNew ? 'new' : 'already received');
    add('Sequence number increases', seqNew, `#${p.sequenceNumber} (last accepted #${rs.lastSeq})`);
    if (!nonceNew || !seqNew) return out(ID.STATUS.REPLAY, { signatureValid: true });

    // accepted: identity is proven and the message is new. Remember it.
    rs.nonces.push(p.nonce); if (rs.nonces.length > cfg.nonceMemory) rs.nonces.shift();
    rs.lastSeq = p.sequenceNumber; rs.lastTs = p.timestamp;
    const base = { signatureValid: true, identityVerified: true, accepted: true };
    const ap = ctx.approval ? ctx.approval(entry, p) : { state: 'AUTHORISED', checks: [] };
    (ap.checks || []).forEach(c => add(c.label, c.ok, c.detail));
    const zoneCheck = (ap.checks || []).find(c => /zone/i.test(c.label));
    if (ap.state !== 'AUTHORISED') return out(zoneCheck && !zoneCheck.ok ? ID.STATUS.UNAUTHORISED_ZONE : ID.STATUS.OUTSIDE_PERIOD, base);
    return out(ID.STATUS.VERIFIED, Object.assign(base, { ok: true }));
  };

  /** Attack helpers for the demonstrations (they never touch a private key). */
  ID.tamper = (beacon, changes) => ({ payload: Object.assign({}, beacon.payload, changes), keyId: beacon.keyId, signature: beacon.signature });

  if (typeof module !== 'undefined' && module.exports) module.exports = ID; else root.SKID = ID;
})(typeof window !== 'undefined' ? window : globalThis);
