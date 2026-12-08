/* SkyKavach Drone Integrity & Spoofing Monitor (v5.2).
 *
 * IDENTITY AUTHENTICITY ≠ FLIGHT BEHAVIOUR TRUSTWORTHINESS.
 * A valid signature proves the beacon was signed with the registered key. It does not prove the
 * GPS position inside it is true. This module checks the reported positions on their own:
 *   A. position discrepancy against an independent observation (camera-derived, only when calibrated)
 *   B. physically impossible speed between consecutive accepted beacons
 *   C. sudden location jumps
 *   D. geofence: restricted-zone entry (security) vs. leaving the approved zone (permission)
 *   E. replayed, stale or forged beacons (from the identity verifier)
 *   F. verified identity + inconsistent position = possible compromise of an authorised drone
 * Every threshold is configurable (DEFAULTS); a single mismatch never confirms spoofing.
 * It also adds a separate, traceable "security integrity" factor on top of a TISE 2.0 score
 * without changing engine.js weights or thresholds.
 *
 * Coordinates: the site map uses local metres (x east, y south). A demo geo-reference turns them into
 * latitude/longitude so beacons can carry GPS; distances between lat/lon use the Haversine formula.
 */
(function (root) {
  'use strict';
  const SK = (typeof module !== 'undefined' && module.exports) ? require('./engine.js') : root.SK;
  const IG = {};
  const R = 6371008.8, rad = d => d * Math.PI / 180, deg = r => r * 180 / Math.PI;

  /* ---------------- geography ---------------- */
  /** Great-circle distance in metres between {lat, lon} points. */
  IG.haversine = function (a, b) {
    const dLat = rad(b.lat - a.lat), dLon = rad(b.lon - a.lon);
    const h = Math.sin(dLat / 2) ** 2 + Math.cos(rad(a.lat)) * Math.cos(rad(b.lat)) * Math.sin(dLon / 2) ** 2;
    return 2 * R * Math.asin(Math.min(1, Math.sqrt(h)));
  };
  /** Local site metres {x east, y south} → {lat, lon}. geo = {lat, lon} of the map origin (top-left). */
  IG.toGeo = (geo, p) => ({ lat: geo.lat - deg(p.y / R), lon: geo.lon + deg(p.x / (R * Math.cos(rad(geo.lat)))) });
  IG.toLocal = (geo, g) => ({ x: rad(g.lon - geo.lon) * R * Math.cos(rad(geo.lat)), y: rad(geo.lat - g.lat) * R });

  /* ---------------- configuration ---------------- */
  IG.DEFAULTS = {
    maxDiscrepancyM: 20,   // allowed difference between reported GPS and observed position, before noise
    gpsSigmaM: 5,          // 1-sigma GPS noise
    camSigmaM: 8,          // 1-sigma error of the camera-derived position
    k: 2,                  // noise multiplier (about 95 %)
    minConfidence: 0.5,    // observations below this detection confidence are "uncertain" and not counted
    consecutive: 3,        // mismatches in a row needed before "possible GPS spoofing"
    maxSpeedMps: 20,       // drone-specific limit (registry entry maxSpeedMps overrides)
    maxJumpM: 80,          // largest believable change between two consecutive beacons, before noise
    minDtS: 0.5,           // do not compute speed over shorter intervals (noise dominates)
    holdS: 30,             // an indicator counts towards the risk class for this long
    replayHigh: 2,         // replays within holdS that make it HIGH RISK
    approvedMarginM: 20    // metres beyond a zone's alert distance still counted as "in the approved zone"
  };
  IG.tolerance = c => c.maxDiscrepancyM + c.k * Math.sqrt(c.gpsSigmaM ** 2 + c.camSigmaM ** 2);

  IG.CLASSES = ['NORMAL', 'CAUTION', 'HIGH RISK', 'CRITICAL'];
  /** Extra factor applied on top of TISE 2.0 (traceable, see applyToScore). */
  IG.WEIGHT = { NORMAL: 1, CAUTION: 1.15, 'HIGH RISK': 1.5, CRITICAL: 2 };
  IG.INDICATORS = {
    POSITION_DIFF: { cat: 'position', sev: 1, text: 'Reported GPS differs from the observed position (not yet confirmed)' },
    POSITION_MISMATCH: { cat: 'position', sev: 2, text: 'Reported GPS repeatedly differs from the independently observed position' },
    IMPOSSIBLE_SPEED: { cat: 'movement', sev: 2, text: 'Reported positions imply a speed this drone cannot fly' },
    LOCATION_JUMP: { cat: 'movement', sev: 2, text: 'Reported position jumped further than possible between two beacons' },
    RESTRICTED_ENTRY: { cat: 'geofence', sev: 2, text: 'Drone is inside a restricted zone' },
    OUTSIDE_APPROVED: { cat: 'permission', sev: 1, text: 'Outside its approved zone or period (permission issue, not spoofing)' },
    REPLAY: { cat: 'replay', sev: 1, text: 'A previously received beacon was sent again' },
    EXPIRED: { cat: 'replay', sev: 1, text: 'A stale beacon (old timestamp) was received' },
    INVALID_SIGNATURE: { cat: 'signature', sev: 1, text: 'A beacon failed the signature check' },
    UNKNOWN_ID: { cat: 'signature', sev: 1, text: 'A beacon claimed an ID that is not registered' },
    REVOKED: { cat: 'signature', sev: 2, text: 'Beacon from a revoked identity' }
  };

  IG.newState = () => ({ prev: null, consec: 0, events: [], verifiedAt: null, history: [], last: null });

  const inZone = (p, z, margin) => SK.distToPoly(p, z.poly) <= margin;
  function geofence(p, zones, authZoneId, margin) {
    if (!p) return null;
    const restricted = zones.filter(z => z.type === 'restricted' && SK.pointInPoly(p, z.poly));
    const az = zones.find(z => z.id === authZoneId);
    return { restricted: restricted.map(z => z.id), inApproved: az ? inZone(p, az, az.buffer + margin) : false,
      text: restricted.length ? 'IN RESTRICTED ZONE' : !az ? 'NO APPROVED ZONE' : inZone(p, az, az.buffer + margin) ? 'IN APPROVED ZONE' : 'OUTSIDE APPROVED ZONE' };
  }

  /**
   * Process one beacon (or attempted beacon) for one drone.
   * input: {
   *   t (seconds), tsMs (beacon timestamp), verify (result of SKID.verifyBeacon),
   *   reported {lat, lon, alt}  position inside the beacon (used only when the beacon was accepted),
   *   observed {available, reason, lat, lon, conf, simulated}  independent camera-derived position or {available:false, reason},
   *   geo, zones (site metres), authZoneId, authOk (approval state AUTHORISED), cfg (overrides), maxSpeedMps }
   * Returns a snapshot {class, headline, labels[], indicators[], reasons[], discrepancyM, tolM, posStatus, speedMps, ...}.
   */
  IG.step = function (st, input) {
    const c = Object.assign({}, IG.DEFAULTS, input.cfg || {});
    if (input.maxSpeedMps) c.maxSpeedMps = input.maxSpeedMps;
    const t = input.t, v = input.verify || {}, fired = [];
    const fire = (code, detail) => { fired.push(code); st.events.push({ t, code, detail }); };
    const tol = IG.tolerance(c);
    const snap = { t, identity: v.status || '—', identityVerified: !!v.identityVerified, seq: v.seq, tolM: +tol.toFixed(1), cfg: c,
      reported: null, observed: null, reportedLocal: null, observedLocal: null, discrepancyM: null, posStatus: 'NO BEACON',
      speedMps: null, jumpM: null, geofence: null, observedGeofence: null, replay: 'NONE' };

    // E. identity / replay results
    if (v.status === 'REPLAY DETECTED') { fire('REPLAY', `seq #${v.seq}`); snap.replay = 'REPLAY REJECTED'; }
    if (v.status === 'EXPIRED BEACON') { fire('EXPIRED', `seq #${v.seq}`); snap.replay = 'STALE REJECTED'; }
    if (v.status === 'INVALID SIGNATURE') fire('INVALID_SIGNATURE', `seq #${v.seq}`);
    if (v.status === 'UNKNOWN DRONE') fire('UNKNOWN_ID', v.droneId);
    if (v.status === 'REVOKED IDENTITY') fire('REVOKED', v.droneId);
    if (v.identityVerified) st.verifiedAt = t;

    // independent observation (only meaningful with a calibrated camera or a labelled simulated feed)
    const ob = input.observed || { available: false, reason: 'no independent observation' };
    if (ob.available) { snap.observed = { lat: ob.lat, lon: ob.lon, conf: ob.conf, simulated: !!ob.simulated }; snap.observedLocal = input.geo ? IG.toLocal(input.geo, ob) : null; }
    snap.observedReason = ob.available ? null : ob.reason;
    // D. geofence on the observed position (independent of the beacon)
    if (ob.available && snap.observedLocal && ob.conf >= c.minConfidence) {
      snap.observedGeofence = geofence(snap.observedLocal, input.zones || [], input.authZoneId, c.approvedMarginM);
      if (snap.observedGeofence.restricted.length) fire('RESTRICTED_ENTRY', 'observed in ' + snap.observedGeofence.restricted.join(', '));
    }

    if (v.accepted && input.reported) {
      const rep = input.reported;
      snap.reported = rep; snap.reportedLocal = input.geo ? IG.toLocal(input.geo, rep) : null;
      // A. position discrepancy
      if (!ob.available) { snap.posStatus = 'UNAVAILABLE'; }
      else {
        const d = IG.haversine(rep, ob); snap.discrepancyM = +d.toFixed(1);
        if (ob.conf < c.minConfidence) snap.posStatus = 'UNCERTAIN'; // neither counts nor clears
        else if (d > tol) {
          st.consec += 1;
          if (st.consec >= c.consecutive) { snap.posStatus = 'MISMATCH'; fire('POSITION_MISMATCH', `${d.toFixed(0)} m > ${tol.toFixed(0)} m for ${st.consec} beacons`); }
          else { snap.posStatus = 'UNCONFIRMED MISMATCH'; fire('POSITION_DIFF', `${d.toFixed(0)} m (${st.consec}/${c.consecutive})`); }
        } else { st.consec = 0; snap.posStatus = 'AGREES'; }
      }
      // B + C. movement between consecutive accepted beacons (sequence already checked by the verifier)
      if (st.prev && input.tsMs > st.prev.tsMs) {
        const dt = (input.tsMs - st.prev.tsMs) / 1000, d = IG.haversine(st.prev, rep), noise = c.k * c.gpsSigmaM * Math.SQRT2;
        snap.jumpM = +d.toFixed(1);
        if (dt >= c.minDtS) {
          snap.speedMps = +(d / dt).toFixed(1);
          if (d / dt > c.maxSpeedMps + noise / dt) fire('IMPOSSIBLE_SPEED', `${(d / dt).toFixed(0)} m/s > ${c.maxSpeedMps} m/s`);
        }
        if (d > c.maxJumpM + noise) fire('LOCATION_JUMP', `${d.toFixed(0)} m in ${dt.toFixed(1)} s`);
      }
      st.prev = { lat: rep.lat, lon: rep.lon, tsMs: input.tsMs };
      // D. geofence on the reported position
      snap.geofence = geofence(snap.reportedLocal, input.zones || [], input.authZoneId, c.approvedMarginM);
      if (snap.geofence && snap.geofence.restricted.length) fire('RESTRICTED_ENTRY', 'reported in ' + snap.geofence.restricted.join(', '));
      if (input.authOk === false || (snap.geofence && !snap.geofence.inApproved)) fire('OUTSIDE_APPROVED', snap.geofence ? snap.geofence.text : 'approval conditions not met');
    }

    Object.assign(snap, IG.classify(st, t, c), { fired });
    st.last = snap;
    st.history.push({ t, cls: snap.class, d: snap.discrepancyM });
    if (st.history.length > 600) st.history.shift();
    st.events = st.events.filter(e => t - e.t <= Math.max(c.holdS, 120));
    return snap;
  };

  /** Risk class from indicators seen within the hold window. Explains every contribution. */
  IG.classify = function (st, t, cfg) {
    const c = Object.assign({}, IG.DEFAULTS, cfg || {});
    const recent = st.events.filter(e => t - e.t <= c.holdS);
    const count = code => recent.filter(e => e.code === code).length;
    const seen = {}; recent.forEach(e => { seen[e.code] = e; });
    const indicators = Object.keys(seen).map(code => {
      const info = IG.INDICATORS[code]; let sev = info.sev;
      if ((code === 'REPLAY' || code === 'EXPIRED') && count('REPLAY') + count('EXPIRED') >= c.replayHigh) sev = 2;
      if (code === 'INVALID_SIGNATURE' && count(code) >= 2) sev = 2;
      return { code, cat: info.cat, sev, text: info.text, detail: seen[code].detail, count: count(code), since: recent.find(e => e.code === code).t };
    }).sort((a, b) => b.sev - a.sev);
    const verified = st.verifiedAt !== null && t - st.verifiedAt <= c.holdS;
    // corroborating security categories (permission problems alone do not count)
    const strong = new Set(indicators.filter(i => (i.cat === 'position' && i.sev === 2) || i.cat === 'movement' || (i.cat === 'geofence') || (i.cat === 'replay')).map(i => i.cat));
    const navProblem = indicators.some(i => (i.cat === 'position' && i.sev === 2) || i.cat === 'movement');
    let cls = 'NORMAL';
    if (indicators.some(i => i.sev >= 1)) cls = 'CAUTION';
    if (indicators.some(i => i.sev >= 2)) cls = 'HIGH RISK';
    if (verified && navProblem && strong.size >= 2) cls = 'CRITICAL'; // e.g. position anomaly + replay, or + impossible movement
    const has = code => !!seen[code];
    const labels = [];
    if (cls === 'CRITICAL') labels.push('Potential Friendly Drone Compromise');
    if (verified && navProblem) labels.push('Identity Verified – Navigation Integrity Uncertain');
    if (has('POSITION_MISMATCH')) labels.push('Possible GPS Spoofing');
    if (has('IMPOSSIBLE_SPEED') || has('LOCATION_JUMP')) labels.push('Impossible Movement');
    if (has('REPLAY')) labels.push('Replay Attack Detected');
    if (has('RESTRICTED_ENTRY')) labels.push('Restricted Zone Violation');
    if (has('INVALID_SIGNATURE')) labels.push('Invalid Signature – Investigate');
    if (has('UNKNOWN_ID')) labels.push('Unknown Drone Identity');
    if (has('REVOKED')) labels.push('Revoked Identity');
    if (has('OUTSIDE_APPROVED')) labels.push('Permission Violation');
    if (has('POSITION_DIFF') && !has('POSITION_MISMATCH')) labels.push('Position Inconsistency (unconfirmed)');
    const headline = labels[0] || (verified ? 'Identity Verified – No Anomalies' : 'No verified beacon');
    const reasons = indicators.map(i => `${i.text}${i.detail ? ' (' + i.detail + ')' : ''}${i.count > 1 ? ` ×${i.count}` : ''}`);
    if (cls === 'CRITICAL') reasons.unshift(`${strong.size} independent security indicators together with a verified identity`);
    return { class: cls, headline, labels, indicators, reasons, verifiedRecently: verified, action: IG.action(cls, labels) };
  };

  /** Recommended human response. Always for a person to decide; nothing here acts on the drone. */
  IG.action = function (cls, labels) {
    const L = labels || [];
    if (cls === 'CRITICAL') return 'Treat as a possibly compromised authorised drone. Call the registered operator now to confirm control of the aircraft, verify its position on camera, inform the control room and keep people clear of the area it is heading to. Do not attempt to jam, spoof or take over the drone.';
    if (L.includes('Possible GPS Spoofing')) return 'Ask the operator to check the drone\'s navigation and switch to manual or return-to-home under their control. Keep watching it on camera; do not rely on its reported position.';
    if (L.includes('Restricted Zone Violation')) return 'Inform the control room and the operator. Verify on camera and keep people away from the restricted area.';
    if (L.includes('Replay Attack Detected')) return 'Replayed beacons were rejected. Report to the operator and IT security; someone may be recording and re-sending the drone\'s messages.';
    if (L.includes('Invalid Signature – Investigate') || L.includes('Unknown Drone Identity') || L.includes('Revoked Identity')) return 'Treat the drone as unverified. Check it on camera and contact the operator; investigate where the bad beacons come from.';
    if (L.includes('Permission Violation')) return 'Contact the operator: the flight is outside its approved zone or time.';
    if (cls === 'CAUTION') return 'Keep watching. One inconsistency is not proof of a problem.';
    return 'No action needed. Keep monitoring.';
  };

  /**
   * Traceable TISE contribution. Keeps the engine.js score as `tise` and adds a separate factor I:
   *   S' = S_TISE × I,  ts' = min(1, S' / C_MAX), same MEDIUM / HIGH thresholds.
   * I = 1 when NORMAL, so a drone with no integrity problems scores exactly as before.
   */
  IG.applyToScore = function (score, snap) {
    if (!score || !score.best) return score;
    const cls = snap ? snap.class : 'NORMAL', I = IG.WEIGHT[cls] || 1;
    const ts = I === 1 ? score.ts : Math.min(1, score.best.S * I / SK.C_MAX);
    return Object.assign({}, score, { ts, level: SK.levelOf(ts), tise: { ts: score.ts, level: score.level }, integrity: { class: cls, I, reasons: snap ? snap.reasons : [] } });
  };

  if (typeof module !== 'undefined' && module.exports) module.exports = IG; else root.SKIG = IG;
})(typeof window !== 'undefined' ? window : globalThis);
