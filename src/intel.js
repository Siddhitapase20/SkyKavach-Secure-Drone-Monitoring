/* SkyKavach intelligence layer (v4).
 * Pure functions that sit on top of engine.js. Nothing here changes the TISE 2.0 maths:
 * it only explains a score in plain words, steadies the behaviour label shown to the operator,
 * and checks an observation against the Authorised Drone Registry.
 * Runs in the browser (adds to window.SK) and in Node (require('./intel.js') returns SK).
 */
(function (root) {
  'use strict';
  const SK = (typeof module !== 'undefined' && module.exports) ? require('./engine.js') : root.SK;

  /* ---------------- behaviour-label smoothing ---------------- */
  /** Majority vote over the most recent labels (oldest first). A tie goes to the most recent of
   *  the tied labels. Used for display and scoring so a label does not flicker every half second. */
  SK.SMOOTH_WINDOW = 7; // 7 ticks x 0.5 s = 3.5 s
  SK.smoothLabel = function (labels) {
    if (!labels || !labels.length) return 'UNKNOWN';
    const counts = {};
    labels.forEach(l => { counts[l] = (counts[l] || 0) + 1; });
    const max = Math.max(...Object.values(counts));
    for (let i = labels.length - 1; i >= 0; i--) if (counts[labels[i]] === max) return labels[i];
    return labels[labels.length - 1];
  };

  /* ---------------- plain-language TISE factors ---------------- */
  SK.FACTOR_INFO = {
    C: { name: 'Zone criticality', range: '1 to 3', meaning: 'How important the protected zone is. Set by the operator in the Site Digital Twin. A time window can raise it.' },
    P: { name: 'Proximity', range: '0 to 1', meaning: '1 when the drone is inside the zone\'s alert distance; falls as it gets further away.' },
    D: { name: 'Dwell time', range: '0 to 1', meaning: 'How long the drone has stayed within alert range. Grows with time and reaches 1 at about 5 minutes.' },
    H: { name: 'Heading', range: '0 to 1', meaning: '1 when flying straight at the zone, or hovering, circling or already inside the alert distance. 0 when flying away.' },
    M: { name: 'Behaviour weight', range: '0.6 to 1.5', meaning: 'Weight of the observed flight pattern: passing through 0.6, hovering 1.0, approaching 1.2, circling or survey 1.3, descending 1.5.' },
    K: { name: 'Site posture', range: '1.0 to 1.5', meaning: 'Site alert level set by the supervisor: normal 1.0, elevated 1.25, high alert 1.5.' }
  };
  SK.BEHAVIOUR_TEXT = {
    TRANSIT: 'passing through', HOVER: 'hovering in one place', ORBIT: 'circling', SURVEY: 'flying a back-and-forth survey pattern',
    APPROACH: 'approaching', DESCENT: 'descending', MANOEUVRE: 'manoeuvring', UNKNOWN: 'just observed'
  };
  const CRIT_WORD = { 3: 'critical', 2: 'important', 1: 'low-importance' };
  const cap = s => s.charAt(0).toUpperCase() + s.slice(1);

  /** Recommended human action. Always a recommendation for review, never an automatic verdict. */
  SK.recommendedAction = function (level, auth, zoneName, operator) {
    const z = zoneName || 'the zone';
    if (auth === 'AUTHORISED') return 'Matches an active approval. Keep monitoring; act only if it leaves its approved zone or time.';
    if (auth === 'UNAUTHORISED') {
      if (level === 'LOW') return `An approval exists but this flight is outside its zone, date, time or status. Contact ${operator || 'the approved operator'} to confirm.`;
      return `Unauthorised flight: contact ${operator || 'the approved operator'} now. If it cannot be confirmed, verify on camera and inform the control room.`;
    }
    if (level === 'HIGH') return `Verify the activity with the security team on camera now. Inform the control room and keep people away from ${z}. Do not attempt to jam, shoot or capture the drone.`;
    if (level === 'MEDIUM') return `Watch this track and check the camera. Prepare to inform the control room if it moves closer to ${z} or stays longer.`;
    return 'No action needed. Keep monitoring.';
  };

  /** Explain a scoreTrack() result. opts: {auth, operator, zoneName(fn zone->string)}.
   *  Returns {level, ts, zone, factors[], raising[], lowering[], summary, action}. */
  SK.explainThreat = function (score, opts) {
    opts = opts || {};
    const auth = opts.auth || 'UNVERIFIED';
    if (!score || !score.best) return null;
    const b = score.best, z = b.zone;
    const zn = opts.zoneName ? opts.zoneName(z) : (z.name && (z.name.en || z.name)) || z.id;
    const pat = score.pattern || 'UNKNOWN';
    const alertDist = z.buffer;
    const d = Math.round(b.d), dwell = Math.round(b.dwell);
    const forcedH = b.H === 1 && (b.d <= z.buffer || ['HOVER', 'ORBIT'].includes(pat));
    const factors = [
      { k: 'C', v: b.C, text: `${zn} is rated ${CRIT_WORD[b.C] || b.C} (${b.C} of 3).` },
      { k: 'P', v: b.P, text: b.d < 1 ? 'Over the zone.' : b.d <= alertDist ? `Inside the ${alertDist} m alert distance (${d} m from the edge).` : `${d} m from the zone edge; alert distance is ${alertDist} m.` },
      { k: 'D', v: b.D, text: dwell ? `${dwell} s spent within alert range.` : 'Has not stayed within alert range yet.' },
      { k: 'H', v: b.H, text: forcedH ? 'Hovering, circling or inside the alert distance, so heading counts fully.' : b.H >= 0.8 ? 'Flying towards the zone.' : b.H <= 0.1 ? 'Flying away from or past the zone.' : 'Flying partly towards the zone.' },
      { k: 'M', v: b.M, text: `Observed behaviour: ${SK.BEHAVIOUR_TEXT[pat] || pat} (weight ${b.M}).` },
      { k: 'K', v: b.K, text: b.K > 1 ? `Site posture raised (${score.posture.replace('_', ' ')}), weight ${b.K}.` : 'Site posture normal.' }
    ].map(f => Object.assign(f, SK.FACTOR_INFO[f.k]));
    const raising = [], lowering = [];
    if (b.C >= 2) raising.push(`${cap(CRIT_WORD[b.C])} zone: ${zn}`);
    if (b.P >= 0.7) raising.push(b.d < 1 ? 'Directly over the zone' : 'Within or close to the alert distance');
    if (b.D >= 0.4) raising.push(`Stayed nearby for ${dwell} s`);
    if (b.H >= 0.8 && !forcedH) raising.push('Heading towards the zone');
    if (b.M > 1) raising.push(`${cap(SK.BEHAVIOUR_TEXT[pat] || pat)} pattern`);
    if (b.K > 1) raising.push('Site posture raised by supervisor');
    if (b.C <= 1) lowering.push('Zone is low importance');
    if (b.P < 0.4) lowering.push('Still far from the zone');
    if (b.D < 0.2) lowering.push('Has not stayed nearby');
    if (b.H < 0.2) lowering.push('Not heading towards the zone');
    if (b.M < 1) lowering.push('Passing-through pattern');
    const lvWord = { HIGH: 'High', MEDIUM: 'Medium', LOW: 'Low' }[score.level];
    const parts = [`the observed drone is ${SK.BEHAVIOUR_TEXT[pat] || pat} ${b.d < 1 ? 'over' : 'near'} ${zn} (${CRIT_WORD[b.C] || ''} zone)`];
    if (dwell >= 10) parts.push(`with ${dwell} s spent within alert range`);
    const summary = `${lvWord} risk: ${parts.join(', ')}.`;
    return { level: score.level, ts: score.ts, zone: z, zoneName: zn, pattern: pat, factors, raising, lowering, summary,
      action: SK.recommendedAction(score.level, auth, zn, opts.operator) };
  };

  /* ---------------- Authorised Drone Registry ---------------- */
  /** 'HH:MM' -> decimal hours */
  SK.hhmm = s => { const m = /^(\d{1,2}):(\d{2})$/.exec(String(s || '').trim()); return m ? +m[1] + +m[2] / 60 : NaN; };
  const inWindow = (h, from, to) => from <= to ? h >= from && h < to : h >= from || h < to;
  SK.APPROVAL_MARGIN = 20; // metres beyond the zone's alert distance that still count as "in the approved zone"

  /** Check one registry entry against what is observed now.
   *  ctx: {date:'YYYY-MM-DD', hour:decimal, pos:{x,y}, zones:[...]}.
   *  Returns {state:'AUTHORISED'|'UNAUTHORISED', checks:[{label, ok, detail}]}.
   *  UNAUTHORISED = an approval was matched but this observation breaks at least one of its conditions. */
  SK.approvalStatus = function (entry, ctx) {
    if (!entry) return { state: 'UNVERIFIED', checks: [] };
    const zone = (ctx.zones || []).find(z => z.id === entry.zoneId);
    const from = SK.hhmm(entry.from), to = SK.hhmm(entry.to);
    const checks = [
      { label: 'Approval is active', ok: entry.status === 'Approved', detail: entry.status },
      { label: 'Approved for today', ok: entry.date === ctx.date, detail: `${entry.date} (today ${ctx.date})` },
      { label: 'Within approved time', ok: !isNaN(from) && !isNaN(to) && inWindow(ctx.hour, from, to), detail: `${entry.from}–${entry.to}` },
      { label: 'Inside approved zone', ok: !!zone && !!ctx.pos && SK.distToPoly(ctx.pos, zone.poly) <= zone.buffer + SK.APPROVAL_MARGIN,
        detail: zone ? `${(zone.name && zone.name.en) || zone.id}` : 'zone missing' }
    ];
    return { state: checks.every(c => c.ok) ? 'AUTHORISED' : 'UNAUTHORISED', checks };
  };
  /** Entries whose every condition is met right now: candidates to suggest to the operator. */
  SK.registryCandidates = (entries, ctx) => (entries || []).filter(e => SK.approvalStatus(e, ctx).state === 'AUTHORISED');

  /** Validate a registry entry from the form. Returns a list of problems (empty = valid). */
  SK.validateRegistryEntry = function (e, zones) {
    const p = [];
    if (!e.droneId || !String(e.droneId).trim()) p.push('Drone or registration ID is required');
    if (!e.operator || !String(e.operator).trim()) p.push('Operator is required');
    if (!(zones || []).some(z => z.id === e.zoneId)) p.push('Approved zone must be one of the site zones');
    if (!/^\d{4}-\d{2}-\d{2}$/.test(e.date || '')) p.push('Valid date is required');
    if (isNaN(SK.hhmm(e.from)) || isNaN(SK.hhmm(e.to))) p.push('Start and end time must be HH:MM');
    if (!['Approved', 'Pending', 'Revoked'].includes(e.status)) p.push('Status must be Approved, Pending or Revoked');
    return p;
  };

  /* ---------------- incidents ---------------- */
  SK.DECISIONS = ['Confirmed security concern', 'Authorised activity', 'False alarm', 'Unverified activity', 'Other observation'];

  if (typeof module !== 'undefined' && module.exports) module.exports = SK;
})(typeof window !== 'undefined' ? window : globalThis);
