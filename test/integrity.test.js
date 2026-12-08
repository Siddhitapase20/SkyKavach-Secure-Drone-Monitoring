// Run: node test/integrity.test.js   (GPS spoofing, impossible movement, geofence, replay, compromise, TISE contribution)
const IG = require('../src/integrity.js');
const SK = require('../src/intel.js');
const D = require('../src/data.js');
let pass = 0, fail = 0;
const ok = (c, m) => { if (c) pass++; else { fail++; console.log('FAIL:', m); } };
const near = (a, b, e) => Math.abs(a - b) <= e;

// geography
const geo = D.SITE.geo;
ok(geo && typeof geo.lat === 'number', 'site has a demo geo-reference');
ok(near(IG.haversine({ lat: 21.1458, lon: 79.0882 }, { lat: 21.1458, lon: 79.0882 }), 0, 1e-6), 'haversine of a point to itself is 0');
ok(near(IG.haversine({ lat: 0, lon: 0 }, { lat: 1, lon: 0 }), 111195, 10), 'one degree of latitude ≈ 111.2 km');
const p = { x: 306, y: 189 }, g = IG.toGeo(geo, p), back = IG.toLocal(geo, g);
ok(near(back.x, p.x, 0.01) && near(back.y, p.y, 0.01), 'site metres ↔ lat/lon round trip');
ok(near(IG.haversine(IG.toGeo(geo, { x: 0, y: 0 }), IG.toGeo(geo, { x: 300, y: 400 })), 500, 0.5), 'haversine agrees with site metres (3-4-5)');

const zones = D.ZONES;
const verified = seq => ({ status: 'VERIFIED', identityVerified: true, signatureValid: true, accepted: true, ok: true, seq });
const obsAt = (pt, conf) => Object.assign({ available: true, conf: conf === undefined ? 0.9 : conf, simulated: true }, IG.toGeo(geo, pt));
const T0 = 1e12;
function run(steps, cfg) {
  const st = IG.newState(); let snap;
  steps.forEach((s, i) => { snap = IG.step(st, Object.assign({ t: i, tsMs: T0 + i * 1000, verify: verified(i + 1), geo, zones, authZoneId: 'filters', authOk: true, cfg }, s)); s.out = snap; });
  return { st, snap, steps };
}
const inspect = i => ({ x: 280 + i * 2, y: 180 });

// 1. normal agreement
let r = run(Array.from({ length: 10 }, (_, i) => ({ reported: IG.toGeo(geo, { x: inspect(i).x + 3, y: inspect(i).y - 2 }), observed: obsAt(inspect(i)) })));
ok(r.snap.class === 'NORMAL' && r.snap.posStatus === 'AGREES' && r.snap.discrepancyM < 5, 'normal flight: reported and observed agree → NORMAL');
ok(r.snap.headline === 'Identity Verified – No Anomalies' && r.snap.geofence.text === 'IN APPROVED ZONE', 'normal headline and geofence');

// 2. discrepancy + consecutive handling
const tol = IG.tolerance(IG.DEFAULTS);
ok(near(tol, 20 + 2 * Math.sqrt(25 + 64), 1e-9), 'tolerance = max discrepancy + k·√(σgps² + σcam²)');
r = run([0, 1, 2, 3, 4].map(i => ({ reported: IG.toGeo(geo, { x: inspect(i).x - 90, y: inspect(i).y - 60 }), observed: obsAt(inspect(i)) })));
ok(r.steps[0].out.posStatus === 'UNCONFIRMED MISMATCH' && r.steps[0].out.class === 'CAUTION', 'first mismatch only CAUTION (never confirmed by one observation)');
ok(r.steps[1].out.posStatus === 'UNCONFIRMED MISMATCH', 'second mismatch still unconfirmed');
ok(r.steps[2].out.posStatus === 'MISMATCH' && r.steps[2].out.labels.includes('Possible GPS Spoofing'), 'third consecutive mismatch: Possible GPS Spoofing');
ok(r.snap.class === 'HIGH RISK' && near(r.snap.discrepancyM, 108, 2), 'measured discrepancy recorded (≈108 m) → HIGH RISK');
ok(r.snap.labels.includes('Identity Verified – Navigation Integrity Uncertain'), 'verified identity + spoofing wording');
r = run([0, 1, 0, 1, 0, 1].map((m, i) => ({ reported: IG.toGeo(geo, { x: inspect(i).x - (m ? 90 : 0), y: inspect(i).y }), observed: obsAt(inspect(i)) })));
ok(!r.steps.some(s => s.out.posStatus === 'MISMATCH'), 'alternating noise never reaches the consecutive threshold');
r = run([0, 1, 2, 3].map(i => ({ reported: IG.toGeo(geo, { x: inspect(i).x - 90, y: inspect(i).y }), observed: obsAt(inspect(i)) })), { consecutive: 5 });
ok(r.snap.posStatus === 'UNCONFIRMED MISMATCH', 'consecutive threshold is configurable');
r = run([0, 1, 2].map(i => ({ reported: IG.toGeo(geo, { x: inspect(i).x - 35, y: inspect(i).y }), observed: obsAt(inspect(i)) })));
ok(r.snap.posStatus === 'AGREES', '35 m difference is within tolerance with default noise');
r = run([0, 1, 2].map(i => ({ reported: IG.toGeo(geo, { x: inspect(i).x - 35, y: inspect(i).y }), observed: obsAt(inspect(i)) })), { maxDiscrepancyM: 5, camSigmaM: 2 });
ok(r.snap.posStatus === 'MISMATCH', 'tighter tolerance makes the same difference a mismatch');

// 3. missing calibration / uncertain observation
r = run([0, 1, 2, 3].map(i => ({ reported: IG.toGeo(geo, { x: 100, y: 100 }), observed: { available: false, reason: 'camera calibration not available' } })));
ok(r.snap.posStatus === 'UNAVAILABLE' && r.snap.discrepancyM === null && r.snap.observedReason === 'camera calibration not available', 'no calibration: position verification UNAVAILABLE, no invented camera position');
ok(!r.snap.labels.includes('Possible GPS Spoofing'), 'no calibration: no spoofing claim');
r = run([0, 1, 2, 3, 4].map(i => ({ reported: IG.toGeo(geo, { x: inspect(i).x - 90, y: inspect(i).y }), observed: obsAt(inspect(i), 0.3) })));
ok(r.snap.posStatus === 'UNCERTAIN' && r.st.consec === 0, 'low-confidence observation: UNCERTAIN, not counted');

// 4. impossible speed and sudden jump (time and sequence aware)
r = run([{ x: 280, y: 180 }, { x: 290, y: 180 }, { x: 300, y: 180 }, { x: 420, y: 60 }].map(q => ({ reported: IG.toGeo(geo, q), observed: { available: false, reason: 'n/a' } })));
ok(r.snap.fired.includes('IMPOSSIBLE_SPEED') && r.snap.fired.includes('LOCATION_JUMP') && r.snap.speedMps > 150, 'jump of 170 m in 1 s: impossible speed and location jump');
ok(r.steps[1].out.speedMps === 10 && !r.steps[1].out.fired.includes('IMPOSSIBLE_SPEED'), '10 m/s is plausible');
r = run([{ x: 280, y: 180 }, { x: 295, y: 180 }].map(q => ({ reported: IG.toGeo(geo, q), observed: { available: false } })), { maxSpeedMps: 5 });
ok(!r.snap.fired.includes('IMPOSSIBLE_SPEED'), '15 m in 1 s with 5 m/s limit stays within GPS noise allowance');
r = run([{ x: 280, y: 180 }, { x: 330, y: 180 }].map(q => ({ reported: IG.toGeo(geo, q), observed: { available: false } })), { maxSpeedMps: 5 });
ok(r.snap.fired.includes('IMPOSSIBLE_SPEED'), 'drone-specific speed limit is used');
{ const st = IG.newState();
  IG.step(st, { t: 0, tsMs: T0, verify: verified(1), reported: IG.toGeo(geo, { x: 280, y: 180 }), geo, zones, authZoneId: 'filters' });
  const s2 = IG.step(st, { t: 0.1, tsMs: T0 + 100, verify: verified(2), reported: IG.toGeo(geo, { x: 284, y: 180 }), geo, zones, authZoneId: 'filters' });
  ok(s2.speedMps === null && !s2.fired.includes('IMPOSSIBLE_SPEED'), 'speed not computed over very short intervals (noise)');
  const s3 = IG.step(st, { t: 1, tsMs: T0 - 5000, verify: verified(3), reported: IG.toGeo(geo, { x: 400, y: 60 }), geo, zones, authZoneId: 'filters' });
  ok(!s3.fired.includes('IMPOSSIBLE_SPEED'), 'no speed from a beacon whose timestamp goes backwards'); }

// 5. geofence: restricted vs permission
r = run([{ x: 426, y: 144 }].map(q => ({ reported: IG.toGeo(geo, q), observed: obsAt(q) })));
ok(r.snap.fired.includes('RESTRICTED_ENTRY') && r.snap.labels.includes('Restricted Zone Violation') && r.snap.class === 'HIGH RISK', 'inside chlorine bay (restricted): Restricted Zone Violation');
r = run([{ x: 190, y: 120 }].map(q => ({ reported: IG.toGeo(geo, q), observed: obsAt(q), authOk: false })));
ok(r.snap.labels.includes('Permission Violation') && !r.snap.labels.includes('Possible GPS Spoofing') && r.snap.class === 'CAUTION', 'outside approved zone: permission violation, not spoofing');

// 6. replay / signature indicators
const st = IG.newState();
IG.step(st, { t: 0, tsMs: T0, verify: verified(1), reported: IG.toGeo(geo, inspect(0)), observed: obsAt(inspect(0)), geo, zones, authZoneId: 'filters' });
let s = IG.step(st, { t: 1, verify: { status: 'REPLAY DETECTED', seq: 1 }, geo, zones });
ok(s.replay === 'REPLAY REJECTED' && s.labels.includes('Replay Attack Detected') && s.class === 'CAUTION', 'one replay: Replay Attack Detected, CAUTION');
s = IG.step(st, { t: 2, verify: { status: 'REPLAY DETECTED', seq: 1 }, geo, zones });
ok(s.class === 'HIGH RISK', 'repeated replays: HIGH RISK');
s = IG.step(st, { t: 40, verify: verified(2), reported: IG.toGeo(geo, inspect(2)), observed: obsAt(inspect(2)), geo, zones, authZoneId: 'filters' });
ok(s.class === 'NORMAL', 'indicators expire after the hold window');
s = IG.step(IG.newState(), { t: 0, verify: { status: 'INVALID SIGNATURE', seq: 3 }, geo, zones });
ok(s.labels.includes('Invalid Signature – Investigate') && s.class === 'CAUTION' && s.posStatus === 'NO BEACON', 'forged beacon: investigate, its position is not used');

// 7. potential friendly drone compromise (corroborating indicators + verified identity)
{ const st2 = IG.newState(); const seen = [];
  for (let i = 0; i < 13; i++) {
    // reported GPS is pulled north at 12 m/s from beacon 4 (a gradual spoofing pull-off); one replay at beacon 11
    const truth = { x: 300 + i * 5, y: 180 - i * 3 }, rep = { x: truth.x, y: truth.y - Math.max(0, i - 3) * 12 };
    const v = i === 11 ? { status: 'REPLAY DETECTED', seq: 3 } : verified(i + 1);
    const sn = IG.step(st2, { t: i, tsMs: T0 + i * 1000, verify: v, reported: IG.toGeo(geo, rep), observed: obsAt(truth), geo, zones, authZoneId: 'filters', authOk: true });
    seen.push(sn.class);
  }
  ok(seen[0] === 'NORMAL' && seen.includes('CAUTION') && seen.includes('HIGH RISK') && seen[seen.length - 1] === 'CRITICAL', 'progression NORMAL → CAUTION → HIGH RISK → CRITICAL: ' + seen.join(','));
  ok(st2.last.labels[0] === 'Potential Friendly Drone Compromise' && /Do not attempt to jam/.test(st2.last.action), 'compromise headline and human-only action');
  ok(st2.last.reasons[0].includes('independent security indicators'), 'CRITICAL explains which indicators corroborate'); }
{ const st3 = IG.newState();
  for (let i = 0; i < 5; i++) IG.step(st3, { t: i, verify: { status: 'UNKNOWN DRONE', droneId: 'X' }, geo, zones });
  ok(st3.last.class !== 'CRITICAL', 'unverified identity is never classed as friendly-drone compromise'); }

// 8. TISE contribution: traceable, NORMAL leaves the score unchanged
const score = { ts: 0.4, level: 'MEDIUM', best: { S: 1.2, zone: zones[0] } };
const same = IG.applyToScore(score, { class: 'NORMAL', reasons: [] });
ok(same.ts === 0.4 && same.level === 'MEDIUM' && same.integrity.I === 1, 'NORMAL integrity: TISE score unchanged');
const up = IG.applyToScore(score, { class: 'HIGH RISK', reasons: ['x'] });
ok(near(up.ts, 0.6, 1e-9) && up.level === 'HIGH' && up.tise.ts === 0.4 && up.integrity.I === 1.5, 'HIGH RISK: ×1.5 on top of TISE, original TISE kept for explanation');
ok(near(IG.applyToScore(score, { class: 'CRITICAL', reasons: [] }).ts, 0.8, 1e-9), 'CRITICAL: ×2');
ok(SK.THRESH.MEDIUM === 0.30 && SK.THRESH.HIGH === 0.60 && SK.C_MAX === 3, 'TISE thresholds untouched');

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
