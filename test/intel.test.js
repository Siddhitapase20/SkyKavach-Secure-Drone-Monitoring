// Run: node test/intel.test.js   (tests for src/intel.js: smoothing, explanations, registry)
const SK = require('../src/intel.js');
const D = require('../src/data.js');
let pass = 0, fail = 0;
const ok = (cond, msg) => { if (cond) pass++; else { fail++; console.log('FAIL:', msg); } };

// smoothing
ok(SK.smoothLabel([]) === 'UNKNOWN', 'empty -> UNKNOWN');
ok(SK.smoothLabel(['ORBIT', 'ORBIT', 'MANOEUVRE', 'ORBIT', 'APPROACH']) === 'ORBIT', 'majority wins');
ok(SK.smoothLabel(['HOVER', 'DESCENT']) === 'DESCENT', 'tie -> most recent');
ok(SK.smoothLabel(['TRANSIT', 'TRANSIT', 'DESCENT', 'DESCENT']) === 'DESCENT', 'tie -> most recent of tied');

// smoothing reduces label flips on the orbit scenario without changing the engine
const sc = D.SCENARIOS.find(s => s.id === 'orbit').tracks()[0];
const s = SK.buildPath(sc.start, sc.segs, sc.seed).filter((_, i) => i % 5 === 0).map((p, i) => ({ t: i * 0.5, ...p }));
let raw = [], flipsRaw = 0, flipsSm = 0, prevR = null, prevS = null;
for (let i = 8; i < s.length; i++) {
  const r = SK.classifyPattern(s.slice(Math.max(0, i - 120), i + 1).filter(p => p.t >= s[i].t - 60), D.ZONES).label;
  raw.push(r); if (raw.length > SK.SMOOTH_WINDOW) raw.shift();
  const m = SK.smoothLabel(raw);
  if (prevR && r !== prevR) flipsRaw++; if (prevS && m !== prevS) flipsSm++;
  prevR = r; prevS = m;
}
ok(flipsSm < flipsRaw, `smoothing reduces flips (${flipsRaw} raw -> ${flipsSm} smoothed)`);

// explanation of a real score
const sq = (x0, y0, x1, y1) => [{ x: x0, y: y0 }, { x: x1, y: y0 }, { x: x1, y: y1 }, { x: x0, y: y1 }];
const zones = [{ id: 'intake', c: 3, buffer: 30, R0: 50, poly: sq(300, 40, 350, 80), name: { en: 'Water Intake' } }];
const tr = { pos: { x: 325, y: 95 }, vel: { x: 0, y: 0 }, dwell: { intake: 200 } };
const score = SK.scoreTrack(tr, { zones, posture: 'NORMAL', pattern: { label: 'HOVER', m: 1 }, dt: 0.5 });
const ex = SK.explainThreat(score, { auth: 'UNVERIFIED' });
ok(ex.factors.length === 6 && ex.factors.map(f => f.k).join('') === 'CPDHMK', 'six factors in order');
ok(ex.factors.every(f => f.meaning && f.text), 'each factor has a meaning and a reading');
const S = ex.factors.reduce((a, f) => a * f.v, 1);
ok(Math.abs(Math.min(1, S / 3) - score.ts) < 1e-9, 'factors multiply back to the score');
ok(ex.summary.startsWith(score.level === 'HIGH' ? 'High risk' : score.level === 'MEDIUM' ? 'Medium risk' : 'Low risk'), 'summary starts with level: ' + ex.summary);
ok(/Water Intake/.test(ex.summary) && /hovering/.test(ex.summary), 'summary names zone and behaviour');
ok(ex.raising.some(r => /Critical zone/.test(r)), 'critical zone listed as a reason');
ok(!/hostile|malicious|attack/i.test(ex.summary + ex.action), 'no intent words in summary or action');
ok(/Verify|Watch|monitor/i.test(ex.action), 'action is a human verification step');
ok(SK.explainThreat(null) === null, 'no score -> null');
const far = SK.scoreTrack({ pos: { x: 20, y: 280 }, vel: { x: 0, y: 8 }, dwell: {} }, { zones, posture: 'NORMAL', pattern: { label: 'TRANSIT', m: 0.6 }, dt: 0.5 });
const exFar = SK.explainThreat(far, {});
ok(exFar.level === 'LOW' && exFar.lowering.length >= 2, 'distant transit gives lowering reasons');
ok(SK.recommendedAction('HIGH', 'AUTHORISED', 'X').startsWith('Matches an active approval'), 'authorised action');
ok(/contact Acme/i.test(SK.recommendedAction('HIGH', 'UNAUTHORISED', 'X', 'Acme')), 'unauthorised action names operator');

// registry
ok(Math.abs(SK.hhmm('22:30') - 22.5) < 1e-9 && isNaN(SK.hhmm('25')), 'hhmm parsing');
const entry = { id: 'AUTH-001', droneId: 'UA-123', operator: 'MSEDCL', purpose: 'Line inspection', zoneId: 'intake', date: '2026-10-30', from: '22:30', to: '23:45', status: 'Approved' };
const ctx = { date: '2026-10-30', hour: 22.8, pos: { x: 325, y: 60 }, zones };
ok(SK.approvalStatus(entry, ctx).state === 'AUTHORISED', 'all conditions met -> AUTHORISED');
ok(SK.approvalStatus(entry, Object.assign({}, ctx, { hour: 12 })).state === 'UNAUTHORISED', 'wrong time -> UNAUTHORISED');
ok(SK.approvalStatus(entry, Object.assign({}, ctx, { date: '2026-10-31' })).state === 'UNAUTHORISED', 'wrong date -> UNAUTHORISED');
ok(SK.approvalStatus(entry, Object.assign({}, ctx, { pos: { x: 20, y: 280 } })).state === 'UNAUTHORISED', 'wrong place -> UNAUTHORISED');
ok(SK.approvalStatus(Object.assign({}, entry, { status: 'Revoked' }), ctx).state === 'UNAUTHORISED', 'revoked -> UNAUTHORISED');
ok(SK.approvalStatus(null, ctx).state === 'UNVERIFIED', 'no entry -> UNVERIFIED');
ok(SK.approvalStatus(Object.assign({}, entry, { from: '23:30', to: '01:00' }), Object.assign({}, ctx, { hour: 0.5 })).checks[2].ok, 'window across midnight');
ok(SK.registryCandidates([entry], ctx).length === 1 && SK.registryCandidates([entry], Object.assign({}, ctx, { hour: 9 })).length === 0, 'candidates only when every condition holds');
ok(SK.validateRegistryEntry(entry, zones).length === 0, 'valid entry passes');
ok(SK.validateRegistryEntry({ droneId: '', operator: '', zoneId: 'nope', date: 'x', from: 'a', to: 'b', status: 'Maybe' }, zones).length === 6, 'invalid entry lists 6 problems');
ok(SK.DECISIONS.length === 5, 'five operator decisions');

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
