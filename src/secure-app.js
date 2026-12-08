/* SkyKavach v5.2 dashboard modules: "Secure Drone Identity" and "Drone Integrity & Spoofing Monitor".
 *
 * Wires src/identity.js (signed beacons) and src/integrity.js (spoofing / compromise indicators) into the app:
 * registry, TISE 2.0 (separate integrity factor), Site Digital Twin, incidents, evidence and spoken alerts.
 * app.js calls SKSecureApp(api) once and then the returned hooks.
 *
 * SIMULATION: the drone, its radio link and the "independent camera-derived position" are simulated.
 * Private keys: created non-extractable by identity.js and kept only in SIGNERS (this closure). They are never
 * placed in S (dashboard state), localStorage, logs, exports or the registry.
 */
(function (root) {
  'use strict';
  root.SKSecureApp = function (A) {
    const { S, SK, $, esc, setHTML, toast, need, access, persist, pushFeed, dispatch } = A;
    const ID = root.SKID, IG = root.SKIG, D = root.SKDATA, SITE = D.SITE;
    const SIGNERS = new Map(); // droneId -> simulated drone-side signer (holds the private key)
    let stranger = null;       // signer for an ID that is not registered (forged-identity demo)
    const SEC_ALERTS = { IDENTITY: 'UNKNOWN / UNAUTHORISED ID', BADSIG: 'INVALID SIGNATURE', SPOOF: 'POSSIBLE GPS SPOOFING', REPLAY: 'REPLAY ATTACK', COMPROMISE: 'POSSIBLE COMPROMISE', RESTRICTED: 'RESTRICTED ZONE' };
    const HIGH_SEC = ['SPOOF', 'COMPROMISE', 'RESTRICTED'];
    S.sec = { cfg: Object.assign({}, IG.DEFAULTS, { maxAgeS: 5, calibration: true }), drones: {}, events: [], scenario: null, selected: D.SECURE_DRONE.droneId };

    /* ---------------- helpers ---------------- */
    const cfg = () => S.sec.cfg;
    const entryFor = droneId => S.registry.find(e => e.droneId === droneId);
    const epochMs = () => new Date(S.dateBase).getTime() + (S.day - 1 + S.dateOffsetDays) * 86400000 + Math.round(A.nowClock() * 1000);
    const toGeo = p => IG.toGeo(SITE.geo, p), toLocal = g => IG.toLocal(SITE.geo, g);
    const fmtLL = g => g ? `${g.lat.toFixed(5)}, ${g.lon.toFixed(5)}` : '—';
    const trackOf = dr => dr && dr.trackId ? S.tracks.find(t => t.id === dr.trackId) : null;
    // deterministic noise (same scenario → same numbers)
    const gauss = (seed, i, k) => { let x = Math.sin(seed * 12.9898 + i * 78.233 + k * 37.719) * 43758.5453; const u = x - Math.floor(x); x = Math.sin(seed * 93.989 + i * 67.345 + k * 11.13) * 24634.6345; const v = x - Math.floor(x); return Math.sqrt(-2 * Math.log(Math.max(1e-9, u))) * Math.cos(2 * Math.PI * v); };
    function drone(droneId) {
      if (!S.sec.drones[droneId]) S.sec.drones[droneId] = { droneId, replay: ID.newReplayState(), ig: IG.newState(), sim: false, trackId: null, captured: [], last: null, lastBeacon: null, lastAccepted: null,
        lastRxTime: '—', lastRxT: null, rx: 0, accepted: 0, rejected: 0, log: [], script: {}, t0: 0, nextT: null, fired: {}, chain: Promise.resolve(), alerted: {}, prevClass: 'NORMAL', seed: 1, trustNote: null };
      return S.sec.drones[droneId];
    }
    function event(dr, text, cls) { S.sec.events.unshift({ time: A.siteTime(), day: S.day, t: S.t, droneId: dr.droneId, text, cls: cls || 'INFO' }); if (S.sec.events.length > 200) S.sec.events.length = 200; }
    function approvalFor(entry, payload) {
      return SK.approvalStatus(entry, { date: A.isoDate(A.siteDate()), hour: A.hourOf(A.nowClock()), pos: toLocal({ lat: payload.latitude, lon: payload.longitude }), zones: S.zones });
    }
    /** Independent position: SIMULATED camera-derived position (camera-to-world calibration assumed). */
    function observe(dr) {
      const tr = trackOf(dr);
      if (!cfg().calibration) return { available: false, reason: 'Camera-to-world calibration not available: position verification unavailable' };
      if (!tr || tr.done || S.t < tr.t0) return { available: false, reason: 'drone not in camera view' };
      const cams = S.sensors.cams.filter(c => A.sensorOnline(c.id) && S.health[c.id].sees !== false && A.camCanSee(c, tr.pos, tr.alt));
      if (!cams.length) return { available: false, reason: 'no online camera sees the drone' };
      const camParts = (tr.parts || []).filter(p => cams.some(c => c.id === p.id)).map(p => p.c);
      const conf = camParts.length ? Math.max(...camParts) : tr.conf;
      const n = Math.round(S.t * 10), sig = cfg().camSigmaM * 0.5;
      const local = { x: tr.pos.x + sig * gauss(dr.seed, n, 1), y: tr.pos.y + sig * gauss(dr.seed, n, 2) };
      return Object.assign({ available: true, simulated: true, conf, cams: cams.map(c => c.id) }, toGeo(local));
    }

    /* ---------------- registry identity: keys, registration, revocation ---------------- */
    async function generateKeys(entry, quiet) {
      const signer = await ID.createSigner(entry.droneId, entry.uin);
      const rotated = !!entry.publicKey;
      SIGNERS.set(entry.droneId, signer);
      Object.assign(entry, { publicKey: signer.publicKey, keyId: signer.keyId, keyStatus: 'ACTIVE', keyCreated: `D${S.day} ${A.siteTime()}` });
      const dr = drone(entry.droneId); dr.replay = ID.newReplayState(); // a new key starts a new sequence space
      event(dr, `${rotated ? 'Identity key rotated' : 'Identity key pair generated'} (ECDSA P-256). Public key ${signer.keyId} registered; private key stays in the simulated drone signer.`, 'AUTH');
      access(rotated ? 'identity key rotated' : 'identity key generated', entry.id);
      if (!quiet) toast(`${entry.droneId}: ${rotated ? 'new' : ''} identity keys generated (${signer.keyId})`);
      persist(); A.markDirty();
      return signer;
    }
    function registerDemoDrone() {
      if (!need('identity.manage')) return null;
      const n = Math.max(201, ...S.registry.map(e => +String(e.id).replace(/\D/g, '') || 0)) + 1;
      const z = S.zones.find(x => x.id === 'filters') || S.zones[0];
      const e = { id: 'AUTH-' + n, droneId: 'DEMO-UA-0' + n, uin: 'DEMO-UIN-0' + n, model: 'Quadcopter (demo)', operator: 'Demo operator', purpose: 'Inspection (demo)',
        zoneId: z.id, date: A.isoDate(A.siteDate()), from: '22:00', to: '06:00', status: 'Approved', keyStatus: 'NONE', maxSpeedMps: 15, beacon: true };
      S.registry.push(e); S.sec.selected = e.droneId;
      event(drone(e.droneId), `Demo drone ${e.droneId} registered (${e.id}, UIN ${e.uin}, zone ${A.zoneName(z)}). No identity key yet.`, 'AUTH');
      access('demo drone registered', e.id); toast(`Registered ${e.droneId}. Next: Generate Identity Keys.`);
      persist(); A.markDirty(); return e;
    }
    function revoke(entry) {
      if (!entry || !need('identity.manage')) return;
      entry.keyStatus = 'REVOKED';
      event(drone(entry.droneId), `Identity key ${entry.keyId || ''} REVOKED by ${S.role}. Further beacons will be rejected.`, 'HIGH');
      access('identity key revoked', entry.id); toast(`${entry.droneId}: identity revoked`);
      persist(); A.markDirty();
    }
    /** Make the demo drone usable now: registered, approved for today's site date, with a key in this session. */
    async function ensureDemoDrone() {
      let e = entryFor(D.SECURE_DRONE.droneId);
      if (!e) { e = Object.assign({}, D.SECURE_DRONE); S.registry.push(e); event(drone(e.droneId), `Demo drone ${e.droneId} added to the registry (${e.id}).`, 'AUTH'); }
      const today = A.isoDate(A.siteDate());
      if (e.date !== today || e.status !== 'Approved') { e.date = today; e.status = 'Approved'; event(drone(e.droneId), `Demo approval ${e.id} set for today (${today}, ${e.from}–${e.to}).`, 'AUTH'); }
      if (e.keyStatus !== 'ACTIVE' || !SIGNERS.has(e.droneId)) await generateKeys(e, true);
      return e;
    }

    /* ---------------- the simulated beacon link ---------------- */
    function send(dr, makeBeacon, via) {
      dr.chain = dr.chain.then(async () => { const b = await makeBeacon(); if (b) await receive(b, via); }).catch(err => { console.warn('beacon', err); });
      return dr.chain;
    }
    function emitGenuine(dr, rel) {
      const tr = trackOf(dr), signer = SIGNERS.get(dr.droneId); if (!tr || !signer) return;
      const sc = dr.script || {}, c = cfg(), n = Math.round(rel);
      let base = { x: tr.pos.x, y: tr.pos.y };
      // simulated GPS spoofing: the reported position is pulled away from the true one (until `until`, if set)
      if (sc.spoof && rel >= sc.spoof.from && !(sc.spoof.until && rel >= sc.spoof.until)) { const off = Math.min(sc.spoof.cap || 1e9, sc.spoof.rate * (rel - sc.spoof.from)); base = { x: base.x + sc.spoof.dir.x * off, y: base.y + sc.spoof.dir.y * off }; }
      (sc.jump || []).forEach(j => { if (n === j.at) base = { x: base.x + j.dx, y: base.y + j.dy }; });
      const g = c.gpsSigmaM * 0.5, rep = { x: base.x + g * gauss(dr.seed, n, 3), y: base.y + g * gauss(dr.seed, n, 4) };
      const g2 = toGeo(rep), ll = { latitude: g2.lat, longitude: g2.lon, altitude: tr.alt, timestamp: epochMs() };
      send(dr, async () => { const b = await signer.sign(ll); dr.captured.push(b); if (dr.captured.length > 60) dr.captured.shift(); return b; }, 'beacon');
    }
    function runAttacks(dr, rel) {
      const sc = dr.script || {}, once = key => { if (dr.fired[key]) return false; dr.fired[key] = true; return true; };
      (sc.tamper || []).forEach(at => { if (rel >= at && once('tamper' + at)) send(dr, async () => { const b = dr.captured[dr.captured.length - 1]; return b ? ID.tamper(b, { latitude: b.payload.latitude + 0.0011 }) : null; }, 'modified'); });
      (sc.unknown || []).forEach(at => { if (rel >= at && once('unknown' + at)) send(dr, async () => {
        // a beacon from a key pair that was never registered, claiming an ID that is not in the registry
        stranger = stranger || await ID.createSigner('DEMO-UA-9999', 'DEMO-UIN-9999');
        const tr = trackOf(dr), g = toGeo(tr ? tr.pos : { x: 300, y: 190 });
        return stranger.sign({ latitude: g.lat, longitude: g.lon, altitude: 30, timestamp: epochMs() });
      }, 'unregistered ID'); });
      (sc.replay || []).forEach(r => { if (rel >= r.at && once('replay' + r.at)) send(dr, async () => dr.captured[dr.captured.length - 1 - r.back] || null, 'replayed copy'); });
      (sc.stale || []).forEach(r => { if (rel >= r.at && once('stale' + r.at)) send(dr, async () => dr.captured[0] || null, 'old copy'); });
    }
    /** Called by the app every 0.1 s of simulated time. */
    function tick() {
      Object.values(S.sec.drones).forEach(dr => {
        if (!dr.sim) return;
        const tr = trackOf(dr);
        if (!tr || tr.done) { dr.sim = false; event(dr, 'Beacon simulation stopped: drone left the area.'); A.markDirty(); return; }
        const rel = S.t - dr.t0;
        if (S.t >= tr.t0 && S.t + 1e-6 >= dr.nextT) { dr.nextT = +(dr.nextT + 1).toFixed(2); emitGenuine(dr, rel); }
        runAttacks(dr, rel);
      });
    }

    /* ---------------- receiving and verifying ---------------- */
    async function receive(beacon, via) {
      const p = beacon.payload, entry = entryFor(p.droneId), dr = drone(p.droneId);
      const watched = Object.values(S.sec.drones).find(d => d.sim && d.droneId !== p.droneId);
      const owner = entry ? dr : (watched || dr); // an unregistered ID counts against the drone being watched
      const res = await ID.verifyBeacon(beacon, entry, { nowMs: epochMs(), replay: dr.replay, approval: approvalFor, cfg: { maxAgeMs: cfg().maxAgeS * 1000 } });
      dr.rx++; if (res.accepted) dr.accepted++; else dr.rejected++;
      dr.last = res; dr.lastBeacon = { payload: beacon.payload, keyId: beacon.keyId, signature: beacon.signature, via }; dr.lastRxTime = A.siteTime(); dr.lastRxT = S.t;
      if (res.accepted) dr.lastAccepted = { res, t: S.t, time: A.siteTime() };
      // integrity: a beacon claiming another ID still counts against the drone that was being watched
      const target = entry ? dr : owner;
      const snap = IG.step(target.ig, { t: S.t, tsMs: p.timestamp, verify: res, reported: res.accepted ? { lat: p.latitude, lon: p.longitude, alt: p.altitude } : null,
        observed: observe(target), geo: SITE.geo, zones: S.zones, authZoneId: entry && entry.zoneId, authOk: res.accepted ? res.status === 'VERIFIED' : undefined, cfg: cfg(), maxSpeedMps: entry && entry.maxSpeedMps });
      if (target !== dr) target.lastForeign = { status: res.status, droneId: p.droneId, time: A.siteTime() };
      dr.log.unshift({ time: A.siteTime(), t: S.t, seq: p.sequenceNumber, via, status: res.status, d: snap.discrepancyM, cls: snap.class, droneId: p.droneId });
      if (dr.log.length > 200) dr.log.length = 200;
      if (snap.class !== target.prevClass) { event(target, `Integrity ${target.prevClass} → ${snap.class}: ${snap.headline}`, snap.class === 'NORMAL' ? 'LOW' : snap.class === 'CAUTION' ? 'MEDIUM' : 'HIGH'); target.prevClass = snap.class; }
      if (!res.accepted) event(dr, `Beacon #${p.sequenceNumber} (${via}) ${res.status}: rejected.`, res.status === 'REPLAY DETECTED' || res.status === 'EXPIRED BEACON' ? 'MEDIUM' : 'HIGH');
      raiseAlerts(target, snap, res, entry, p);
      A.markDirty();
      return { res, snap };
    }
    function raiseAlerts(dr, snap, res, entry, p) {
      const tr = trackOf(dr), cool = (type, s) => { if (dr.alerted[type] !== undefined && S.t - dr.alerted[type] < (s || 30)) return false; dr.alerted[type] = S.t; return true; };
      const go = (type, en, extra) => {
        const zoneId = (extra && extra.zoneId) || (entry && entry.zoneId) || null;
        const msg = { en, mr: SKVoice.sentence(D, 'mr', type, { zoneId }), hi: SKVoice.sentence(D, 'hi', type, { zoneId }) };
        dispatch({ type, trackId: tr ? tr.id : null, zoneId, msg, reason: `${en} ${snap.reasons.join('; ')}`, requiresAck: HIGH_SEC.includes(type), seal: HIGH_SEC.includes(type) || type === 'BADSIG',
          sec: secSummary(dr, snap, res, entry), secEvidence: evidence(dr, snap, res, entry) });
      };
      const id = p.droneId;
      if ((res.status === 'UNKNOWN DRONE' || res.status === 'REVOKED IDENTITY') && cool('IDENTITY')) go('IDENTITY', `${id}: ${res.status}. Beacon rejected; treat the drone as unverified.`);
      if (res.status === 'INVALID SIGNATURE' && cool('BADSIG')) go('BADSIG', `${id}: beacon #${p.sequenceNumber} failed the signature check (INVALID SIGNATURE). Security anomaly to investigate; not proof of intent.`);
      if ((res.status === 'REPLAY DETECTED' || res.status === 'EXPIRED BEACON') && cool('REPLAY')) go('REPLAY', `${id}: ${res.status === 'REPLAY DETECTED' ? 'Replay attack detected' : 'Stale beacon rejected'}: beacon #${p.sequenceNumber} was rejected.`);
      if (snap.fired.includes('POSITION_MISMATCH') && cool('SPOOF', 120)) go('SPOOF', `${id}: Possible GPS spoofing. Identity verified, but reported GPS is ${snap.discrepancyM} m from the camera-derived position (tolerance ${snap.tolM} m, ${snap.cfg.consecutive} beacons in a row).`);
      const rz = (snap.observedGeofence && snap.observedGeofence.restricted[0]) || (snap.geofence && snap.geofence.restricted[0]);
      if (rz && cool('RESTRICTED', 120)) go('RESTRICTED', `${dr.droneId}: Restricted zone violation (${A.zoneName(A.zoneById(rz))}).`, { zoneId: rz });
      if (snap.class === 'CRITICAL' && cool('COMPROMISE', 300)) go('COMPROMISE', `${dr.droneId}: Potential friendly drone compromise. ${snap.reasons[0]}.`);
    }
    function secSummary(dr, snap, res, entry) {
      return { droneId: dr.droneId, registryId: entry ? entry.id : null, verification: res.status, identityVerified: !!snap.verifiedRecently, integrityClass: snap.class, headline: snap.headline,
        labels: snap.labels, anomalies: snap.reasons, gpsDiscrepancyM: snap.discrepancyM, toleranceM: snap.tolM, positionCheck: snap.posStatus, speedMps: snap.speedMps,
        geofence: snap.geofence ? snap.geofence.text : snap.observedGeofence ? snap.observedGeofence.text : '—', action: snap.action, simulated: true };
    }
    /** Public data only: beacon payload, signature, key fingerprint, verification checks, integrity snapshot. */
    function evidence(dr, snap, res, entry) {
      return { note: 'Simulated beacon link and simulated camera-derived position.', droneId: dr.droneId, registryId: entry ? entry.id : null, uin: entry ? entry.uin : null,
        identityKey: entry && entry.keyId ? { alg: 'ECDSA P-256', keyId: entry.keyId, publicKey: entry.publicKey, status: entry.keyStatus } : null,
        lastBeacon: dr.lastBeacon, verification: { status: res.status, checks: res.checks },
        integrity: { class: snap.class, headline: snap.headline, labels: snap.labels, reasons: snap.reasons, discrepancyM: snap.discrepancyM, toleranceM: snap.tolM, positionCheck: snap.posStatus, speedMps: snap.speedMps },
        recentBeacons: dr.log.slice(0, 15).map(l => ({ time: l.time, seq: l.seq, source: l.via, result: l.status, discrepancyM: l.d, integrity: l.cls })),
        tolerances: { maxDiscrepancyM: cfg().maxDiscrepancyM, gpsSigmaM: cfg().gpsSigmaM, camSigmaM: cfg().camSigmaM, k: cfg().k, consecutive: cfg().consecutive, maxAgeS: cfg().maxAgeS } };
    }

    /* ---------------- TISE 2.0 integration (called after engine scoring) ---------------- */
    function onScore(tr) {
      const dr = S.sec.drones[tr.secDrone]; if (!dr) return;
      const entry = entryFor(dr.droneId);
      const cl = IG.classify(dr.ig, S.t, cfg());
      const fresh = dr.lastAccepted && S.t - dr.lastAccepted.t <= cfg().maxAgeS + 1;
      const identityOk = fresh && dr.lastAccepted.res.status === 'VERIFIED' && entry && entry.keyStatus === 'ACTIVE';
      const navProblem = cl.indicators.some(i => (i.cat === 'position' && i.sev === 2) || i.cat === 'movement' || i.cat === 'geofence');
      const trusted = identityOk && !navProblem && cl.class !== 'CRITICAL';
      if (entry && fresh) tr.regId = entry.id;
      const why = !fresh ? 'no verified beacon in the last few seconds' : !identityOk ? `identity ${dr.lastAccepted.res.status}` : `integrity ${cl.class}: ${cl.headline}`;
      if (trusted) { if (tr.auth !== 'CONFIRMED') pushFeed('AUTH', `${tr.label} = ${dr.droneId}: identity VERIFIED by signed beacon (ECDSA). AUTHORISED.`, tr); tr.auth = 'CONFIRMED'; tr.authBy = 'signed beacon'; dr.trustNote = null; }
      else if (tr.auth === 'CONFIRMED') { tr.auth = 'VOID'; dr.trustNote = why; pushFeed('INFO', `${tr.label} (${dr.droneId}) no longer treated as authorised: ${why}. Scored like any drone.`, tr); }
      else if (tr.auth === null) { tr.auth = 'VOID'; }
      tr.secClass = cl.class;
      tr.score = IG.applyToScore(tr.score, cl);
    }
    function threatNote(tr) {
      if (!tr || !tr.score || !tr.score.integrity) return '';
      const g = tr.score.integrity, dr = S.sec.drones[tr.secDrone];
      return `<tr><td><b>I</b> · Security integrity <span class="src-badge small-badge">v5.2</span><div class="faint">1.0 to 2.0</div></td><td class="num">×${g.I.toFixed(2)}</td><td class="muted">Separate factor from the Drone Integrity monitor: NORMAL 1.0, CAUTION 1.15, HIGH RISK 1.5, CRITICAL 2.0. TISE 2.0 weights and thresholds are unchanged.</td>
        <td>${esc(g.class)}${g.reasons.length ? ': ' + esc(g.reasons.slice(0, 3).join('; ')) : ''}. TISE alone: ${tr.score.tise.ts.toFixed(2)} (${tr.score.tise.level}); with integrity: ${tr.score.ts.toFixed(2)} (${tr.score.level}).${dr && dr.trustNote ? ' Authorised exemption removed: ' + esc(dr.trustNote) + '.' : ''}</td></tr>`;
    }
    function authNote(tr) {
      const dr = tr && tr.secDrone && S.sec.drones[tr.secDrone]; if (!dr) return '';
      const v = dr.lastAccepted ? dr.lastAccepted.res.status : 'no verified beacon';
      return `<div class="small" style="margin:4px 0">Signed beacon identity: <b>${esc(dr.droneId)}</b> · ${pill(v)} · integrity ${pill(tr.secClass || 'NORMAL')} <button class="linkbtn" data-goto="integrity">details →</button></div>`;
    }

    /* ---------------- scenarios and controls ---------------- */
    async function runScenario(sc) {
      if (!need('demo.control')) return;
      const e = await ensureDemoDrone();
      S.tracks = []; S.selectedId = null; S.scenario = null;
      Object.values(S.sec.drones).forEach(d => { d.sim = false; });
      const tr = A.spawn(sc.track()); tr.secDrone = e.droneId; tr.label = 'D-' + String(tr.id).padStart(2, '0');
      const dr = drone(e.droneId);
      Object.assign(dr, { ig: IG.newState(), sim: true, trackId: tr.id, captured: [], script: sc.script || {}, t0: S.t, nextT: S.t + 1, fired: {}, alerted: {}, prevClass: 'NORMAL', seed: sc.n * 17 + 3, log: [], trustNote: null });
      S.sec.scenario = sc.id; S.sec.selected = e.droneId; S.selectedId = tr.id;
      event(dr, `Scenario ${sc.n} started: ${sc.name}. Beacon simulation on (1 per second, SIMULATED link).`, 'INFO');
      A.showScenInfo(`Secure drone scenario ${sc.n}: ${sc.name}`, sc.explain, sc.watch);
      access('secure scenario ' + sc.id); toast(`Scenario ${sc.n}: ${sc.name}`);
      A.markDirty();
      return tr;
    }
    async function startBeacons(entry) {
      if (!entry || !need('demo.control')) return;
      if (entry.keyStatus === 'NONE' || !entry.publicKey) { toast('Generate identity keys first.'); return; }
      if (!SIGNERS.has(entry.droneId)) { toast('This drone\'s private key was only in memory and is gone after a reload. Generate new identity keys.'); return; }
      const dr = drone(entry.droneId);
      let tr = trackOf(dr);
      if (!tr || tr.done) {
        const z = A.zoneById(entry.zoneId) || S.zones[0], c = SK.centroid(z.poly);
        tr = A.spawn({ cls: 'drone', conf: 0.9, size: 'M', t0: 0, start: { x: c.x - 60, y: Math.min(SITE.h - 5, c.y + 90), alt: 30 },
          segs: [{ to: { x: c.x, y: c.y }, speed: 6 }, { orbit: { x: c.x, y: c.y }, r: 18, turns: 3, speed: 3 }, { hover: 20 }, { to: { x: c.x - 60, y: Math.min(SITE.h - 5, c.y + 90) }, speed: 6 }], seed: 400 + S.trackSeq });
        tr.secDrone = entry.droneId; tr.label = 'D-' + String(tr.id).padStart(2, '0');
        Object.assign(dr, { ig: IG.newState(), trackId: tr.id, captured: [], script: {}, fired: {}, alerted: {}, prevClass: 'NORMAL', seed: tr.id * 7 + 1 });
      }
      Object.assign(dr, { sim: true, t0: S.t, nextT: S.t + 1 });
      event(dr, `Beacon simulation started for ${entry.droneId} (SIMULATED link, 1 beacon per second).`);
      toast(`${entry.droneId}: beacon simulation started`); A.markDirty();
    }
    function stopBeacons(entry) {
      const dr = entry && S.sec.drones[entry.droneId]; if (!dr || !dr.sim) { toast('No beacon simulation running for this drone.'); return; }
      dr.sim = false; event(dr, `Beacon simulation stopped by ${S.role}. Without fresh beacons the drone is no longer treated as verified.`);
      toast(`${entry.droneId}: beacons stopped`); A.markDirty();
    }
    /** Independent re-check of the latest received beacon against the registered key, without accepting it again. */
    async function verifyLatest(entry) {
      if (!need('evidence.verify')) return;
      const dr = entry && S.sec.drones[entry.droneId];
      if (!dr || !dr.lastBeacon) { toast('No beacon received from this drone yet.'); return; }
      const b = dr.lastBeacon, sigOk = await ID.checkSignature(b, entry.publicKey), age = (epochMs() - b.payload.timestamp) / 1000;
      const seen = dr.replay.nonces.includes(b.payload.nonce);
      dr.recheck = { time: A.siteTime(), seq: b.payload.sequenceNumber, via: b.via, sigOk, keyMatch: b.keyId === entry.keyId, age, seen, keyStatus: entry.keyStatus };
      event(dr, `Manual re-check of beacon #${b.payload.sequenceNumber}: signature ${sigOk ? 'VALID' : 'INVALID'} against key ${entry.keyId || '—'}.`, sigOk ? 'LOW' : 'HIGH');
      access('beacon re-checked', entry.id); A.markDirty();
      return dr.recheck;
    }

    /* ---------------- rendering ---------------- */
    const pill = s => { const cls = { VERIFIED: 'LOW', NORMAL: 'LOW', ACTIVE: 'LOW', AGREES: 'LOW', 'IN APPROVED ZONE': 'LOW', NONE: 'NORMAL', CAUTION: 'MEDIUM', 'HIGH RISK': 'HIGH', CRITICAL: 'ATTACK', 'REPLAY DETECTED': 'MEDIUM', 'EXPIRED BEACON': 'MEDIUM', 'UNAUTHORISED ZONE': 'MEDIUM', 'OUTSIDE PERMISSION PERIOD': 'MEDIUM', 'OUTSIDE APPROVED ZONE': 'MEDIUM', 'UNCONFIRMED MISMATCH': 'MEDIUM', UNCERTAIN: 'NORMAL', UNAVAILABLE: 'NORMAL', 'IN RESTRICTED ZONE': 'HIGH', MISMATCH: 'HIGH', 'INVALID SIGNATURE': 'HIGH', 'UNKNOWN DRONE': 'HIGH', 'REVOKED IDENTITY': 'HIGH', REVOKED: 'HIGH' }[s] || 'NORMAL';
      return s === '—' || !s ? '<span class="faint">—</span>' : `<span class="pill lv-${cls}"><span class="dot"></span>${esc(s)}</span>`; };
    function identityStatus(e) {
      const dr = S.sec.drones[e.droneId];
      if (e.keyStatus === 'REVOKED') return 'REVOKED';
      if (e.keyStatus !== 'ACTIVE') return 'NO KEY';
      if (!dr || !dr.last) return 'NO BEACON YET';
      if (dr.lastRxT !== null && S.t - dr.lastRxT > cfg().maxAgeS + 1 && !dr.sim) return 'SILENT (' + (dr.lastAccepted ? dr.lastAccepted.res.status : dr.last.status) + ')';
      return dr.last.status;
    }
    function counts() {
      const beaconed = S.registry.filter(e => e.beacon || e.publicKey);
      const verified = beaconed.filter(e => identityStatus(e) === 'VERIFIED').length;
      const revoked = beaconed.filter(e => e.keyStatus === 'REVOKED').length;
      const suspicious = Object.values(S.sec.drones).filter(d => { const c = d.ig.last && IG.classify(d.ig, S.t, cfg()).class; return c && c !== 'NORMAL'; }).length
        + Object.values(S.sec.drones).filter(d => !entryFor(d.droneId) && d.rx).length;
      return { registered: beaconed.length, keyed: beaconed.filter(e => e.keyStatus === 'ACTIVE').length, verified, revoked, suspicious };
    }
    function renderIdentity() {
      const k = counts(), all = Object.values(S.sec.drones).filter(d => d.lastBeacon).sort((a, b) => b.lastRxT - a.lastRxT), latest = all[0];
      setHTML($('#secKpis'), [
        ['Registered drones', `${k.registered}`, `${k.keyed} with an active identity key`],
        ['Verified now', `${k.verified}`, 'valid signature, fresh beacon'],
        ['Suspicious identities', `${k.suspicious}`, 'integrity not NORMAL or unknown ID'],
        ['Revoked identities', `${k.revoked}`, 'beacons rejected'],
        ['Latest beacon', latest ? `${esc(latest.droneId)} #${latest.lastBeacon.payload.sequenceNumber}` : '—', latest ? esc(latest.lastBeacon.via) : 'none received'],
        ['Signature check', latest ? (latest.last.signatureValid ? 'VALID' : 'FAILED') : '—', latest ? esc(latest.last.status) : ''],
        ['Last communication', latest ? `D${S.day} ${esc(latest.lastRxTime)}` : '—', 'site time']
      ].map(([h, v, s]) => `<div class="kpi"><div class="eyebrow">${h}</div><div class="kpi-v">${v}</div><div class="faint small">${s}</div></div>`).join(''));
      setHTML($('#secScenarios'), D.SEC_SCENARIOS.map(sc => `<button data-secsc="${sc.id}" data-perm="demo.control" aria-pressed="${S.sec.scenario === sc.id}"><b>${sc.n}. ${esc(sc.name)}</b><span>${esc(sc.expect)}</span></button>`).join(''));
      const beaconed = S.registry.filter(e => e.beacon || e.publicKey);
      if (!beaconed.some(e => e.droneId === S.sec.selected) && beaconed[0]) S.sec.selected = beaconed[0].droneId;
      setHTML($('#secDroneSel'), beaconed.map(e => `<option value="${esc(e.droneId)}"${e.droneId === S.sec.selected ? ' selected' : ''}>${esc(e.droneId)} · ${esc(e.id)}</option>`).join('') || '<option value="">No beacon-equipped drone</option>');
      const unknown = Object.values(S.sec.drones).filter(d => !entryFor(d.droneId) && d.rx);
      setHTML($('#secTable'), beaconed.map(e => { const dr = S.sec.drones[e.droneId];
        return `<tr data-secpick="${esc(e.droneId)}" class="${e.droneId === S.sec.selected ? 'sel' : ''}"><td class="mono">${esc(e.droneId)}<div class="faint">${esc(e.id)}</div></td><td class="mono">${esc(e.uin || '—')}<div class="faint">demo, not DGCA-verified</div></td><td>${esc(e.operator)}</td><td>${esc(A.zoneName(A.zoneById(e.zoneId)))}</td><td>${pill(identityStatus(e))}</td><td class="mono">${dr && dr.lastBeacon ? `#${dr.lastBeacon.payload.sequenceNumber} · ${esc(dr.lastRxTime)}` : '—'}</td></tr>`; }).join('')
        + unknown.map(d => `<tr><td class="mono">${esc(d.droneId)}</td><td class="mono">—</td><td class="muted">not registered</td><td>—</td><td>${pill('UNKNOWN DRONE')}</td><td class="mono">#${d.lastBeacon.payload.sequenceNumber} · ${esc(d.lastRxTime)}</td></tr>`).join('')
        || '<tr><td colspan="6" class="muted">No beacon-equipped drone registered. Use Register Demo Drone.</td></tr>');
      const e = entryFor(S.sec.selected), dr = e && S.sec.drones[e.droneId];
      if (!e) { setHTML($('#secDetail'), '<p class="muted">Select a drone.</p>'); setHTML($('#secLog'), ''); return; }
      const b = dr && dr.lastBeacon, rc = dr && dr.recheck;
      setHTML($('#secDetail'), `<dl class="kv ctx">
        <dt>Drone</dt><dd><b>${esc(e.droneId)}</b> · ${esc(e.model || '—')}</dd><dt>UIN</dt><dd class="mono">${esc(e.uin || '—')} <span class="faint">(demo identifier; not checked with DGCA)</span></dd>
        <dt>Operator</dt><dd>${esc(e.operator)} · ${esc(e.purpose || '')}</dd><dt>Authorised zone</dt><dd>${esc(A.zoneName(A.zoneById(e.zoneId)))}</dd>
        <dt>Permission validity</dt><dd class="mono">${esc(e.date)} ${esc(e.from)}–${esc(e.to)}</dd><dt>Registration status</dt><dd>${esc(e.status)}</dd>
        <dt>Identity key</dt><dd>${pill(e.keyStatus || 'NONE')} ${e.keyId ? `<span class="mono">ECDSA P-256 · fingerprint ${esc(e.keyId)}</span>` : ''}${e.keyCreated ? ` <span class="faint">created ${esc(e.keyCreated)}</span>` : ''}</dd>
        <dt>Public key</dt><dd class="mono small" style="word-break:break-all">${e.publicKey ? esc(e.publicKey.slice(0, 44)) + '…' : '—'}</dd>
        <dt>Private key</dt><dd class="small">${SIGNERS.has(e.droneId) ? 'Held only by the simulated drone signer in this browser tab (non-extractable). Not shown, stored or exported.' : e.publicKey ? 'Not in this session (lost on reload by design). Generate new keys to send beacons.' : '—'}</dd>
        <dt>Max speed</dt><dd>${e.maxSpeedMps || cfg().maxSpeedMps} m/s (used by the spoofing monitor)</dd></dl>
        ${b ? `<h3 style="margin-top:10px">Latest beacon <span class="src-badge small-badge">SIMULATED LINK</span> <span class="faint">${esc(b.via)}</span></h3>
        <pre class="code small">${esc(JSON.stringify(b.payload, null, 1))}</pre><div class="mono small faint" style="word-break:break-all">keyId ${esc(b.keyId || '—')} · signature ${esc((b.signature || '').slice(0, 40))}…</div>
        <h3 style="margin-top:8px">Verification ${pill(dr.last.status)}</h3><ul class="steps-list">${dr.last.checks.map(c => `<li><span class="${c.ok ? 'ok' : 'bad'}">${c.ok ? '✓' : '✗'}</span><span>${esc(c.label)} <span class="faint">${esc(c.detail || '')}</span></span></li>`).join('')}</ul>
        <p class="note">${esc(ID.STATUS_TEXT[dr.last.status] || '')}</p>` : '<p class="muted small">No beacon received yet.</p>'}
        ${rc ? `<div class="reason" id="secRecheck"><b>Manual re-check (${esc(rc.time)}) of beacon #${rc.seq}:</b> signature ${rc.sigOk ? '<span class="ok">VALID</span>' : '<span class="bad">INVALID</span>'} against the registered key${rc.keyMatch ? '' : ' (beacon names a different key)'}; ${rc.age.toFixed(1)} s old now; ${rc.seen ? 'already accepted once, so receiving it again would be REPLAY DETECTED' : 'not accepted'}; key ${esc(rc.keyStatus)}.</div>` : ''}`);
      setHTML($('#secLog'), dr && dr.log.length ? dr.log.slice(0, 25).map(l => `<tr><td class="mono">${esc(l.time)}</td><td class="mono">#${l.seq}</td><td>${esc(l.via)}${l.droneId !== e.droneId ? ' · ' + esc(l.droneId) : ''}</td><td>${pill(l.status)}</td></tr>`).join('') : '<tr><td colspan="4" class="muted">No beacons yet.</td></tr>');
    }
    function monitorRows() {
      return Object.values(S.sec.drones).filter(d => d.ig.last || d.rx).map(d => {
        const s = d.ig.last || {}, cl = IG.classify(d.ig, S.t, cfg()), e = entryFor(d.droneId);
        return { d, s, cl, e };
      });
    }
    function renderIntegrity() {
      const c = cfg();
      setHTML($('#igCalib'), c.calibration ? '<span class="pill lv-INFO"><span class="dot"></span>Independent position: SIMULATED camera-derived (calibration assumed)</span>' : '<span class="pill lv-NORMAL"><span class="dot"></span>Camera calibration OFF: position verification unavailable</span>');
      const rows = monitorRows();
      if (!rows.some(r => r.d.droneId === S.sec.selected) && rows[0]) S.sec.selected = rows[0].d.droneId;
      setHTML($('#igTable'), rows.length ? rows.map(({ d, s, cl, e }) => `<tr data-secpick="${esc(d.droneId)}" class="${d.droneId === S.sec.selected ? 'sel' : ''}">
        <td class="mono">${esc(d.droneId)}${e ? '' : '<div class="faint">not registered</div>'}</td><td>${pill(d.lastAccepted && S.t - d.lastAccepted.t <= c.maxAgeS + 1 ? d.lastAccepted.res.status : d.last ? d.last.status : '—')}</td>
        <td class="mono small">${fmtLL(s.reported)}</td><td class="mono small">${s.observed ? fmtLL(s.observed) + ` <span class="faint">conf ${s.observed.conf.toFixed(2)}</span>` : `<span class="faint">${esc(s.observedReason || '—')}</span>`}</td>
        <td class="num">${s.discrepancyM !== null && s.discrepancyM !== undefined ? s.discrepancyM.toFixed(1) + ' m' : '—'}<div>${pill(s.posStatus || '—')}</div></td><td class="num">${s.speedMps !== null && s.speedMps !== undefined ? s.speedMps.toFixed(1) + ' m/s' : '—'}</td>
        <td>${pill(s.observedGeofence && s.observedGeofence.restricted.length ? 'IN RESTRICTED ZONE' : s.geofence ? s.geofence.text : '—')}</td><td>${esc(s.replay || 'NONE')}</td>
        <td class="small">${cl.indicators.length ? cl.indicators.map(i => esc(i.code.replace(/_/g, ' ').toLowerCase())).join(', ') : '<span class="faint">none</span>'}</td><td>${pill(cl.class)}</td><td class="mono">${d.lastAccepted ? esc(d.lastAccepted.time) : '—'}</td></tr>`).join('')
        : '<tr><td colspan="11" class="muted">No beacons received. Run a secure drone scenario from Secure Drone Identity.</td></tr>');
      const r = rows.find(x => x.d.droneId === S.sec.selected);
      if (!r) { setHTML($('#igDetail'), '<p class="muted">No drone selected.</p>'); }
      else {
        const { d, s, cl } = r, tr = trackOf(d), tol = IG.tolerance(c);
        setHTML($('#igDetail'), `<div class="threat-head"><div class="bigLevel" style="color:${{ NORMAL: 'var(--low)', CAUTION: 'var(--med)', 'HIGH RISK': 'var(--high)', CRITICAL: 'var(--attack)' }[cl.class]}">${esc(cl.class)}</div>
          <div><div style="font-size:15px"><b>${esc(cl.headline)}</b></div><div class="row" style="margin-top:4px">${cl.labels.slice(1).map(l => `<span class="pill lv-MEDIUM">${esc(l)}</span>`).join(' ')}</div></div></div>
          <div class="grid-2" style="margin-top:8px"><div><h3>Questions an operator asks</h3><dl class="kv ctx">
            <dt>Is it authorised?</dt><dd>${esc(d.lastAccepted ? (d.lastAccepted.res.status === 'VERIFIED' ? 'Yes: active approval, inside zone and period' : d.lastAccepted.res.status) : 'No verified beacon')}</dd>
            <dt>Identity verified?</dt><dd>${cl.verifiedRecently ? 'Yes: ECDSA signature valid with the registered key' : 'No'}</dd>
            <dt>Position trustworthy?</dt><dd>${s.posStatus === 'AGREES' ? 'Yes: reported GPS agrees with the camera-derived position' : s.posStatus === 'UNAVAILABLE' ? 'Cannot tell: ' + esc(s.observedReason || 'no independent observation') : s.posStatus === 'UNCERTAIN' ? 'Cannot tell: camera confidence too low' : s.posStatus === 'MISMATCH' ? 'No: repeated mismatch' : s.posStatus === 'UNCONFIRMED MISMATCH' ? 'Doubtful: mismatch not yet confirmed' : '—'}</dd>
            <dt>Spoofing or compromise?</dt><dd>${cl.class === 'CRITICAL' ? 'Possible compromise: several indicators agree' : cl.labels.includes('Possible GPS Spoofing') ? 'Possible GPS spoofing (not confirmed)' : 'No evidence'}</dd></dl></div>
          <div><h3>Position check</h3><p class="small">${s.discrepancyM !== null && s.discrepancyM !== undefined ? `Haversine distance between reported GPS and observed position: <b>${s.discrepancyM.toFixed(1)} m</b>. Tolerance = ${c.maxDiscrepancyM} + ${c.k} × √(${c.gpsSigmaM}² + ${c.camSigmaM}²) = <b>${tol.toFixed(1)} m</b>. In a row beyond tolerance: <b>${d.ig.consec}</b> of ${c.consecutive} needed.` : esc(s.observedReason || 'No accepted beacon with an independent observation yet.')}</p>
          <canvas id="igChart" class="chart" width="520" height="120"></canvas></div></div>
          <h3>Indicators behind this status <span class="faint">(last ${c.holdS} s)</span></h3>${cl.indicators.length ? `<ul class="reasons up">${cl.reasons.map(x => `<li>${esc(x)}</li>`).join('')}</ul>` : '<p class="muted small">None.</p>'}
          ${tr && tr.score && tr.score.integrity ? `<p class="small">TISE 2.0 for ${esc(tr.label)}: ${tr.score.tise.ts.toFixed(2)} (${tr.score.tise.level}) × integrity ${tr.score.integrity.I} → <b>${tr.score.ts.toFixed(2)} (${tr.score.level})</b>. ${tr.auth === 'CONFIRMED' ? 'Treated as AUTHORISED (no TISE alert).' : 'Not treated as authorised: TISE alerts apply.'}</p>` : ''}
          <div class="reason action"><b>Recommended for human review:</b> ${esc(cl.action)}<div class="muted small" style="margin-top:4px">SkyKavach never jams, spoofs, intercepts or takes over a drone. A person decides.</div></div>`);
        drawChart($('#igChart'), d.ig.history, tol);
      }
      setHTML($('#igEvents'), S.sec.events.length ? S.sec.events.slice(0, 40).map(ev => `<div class="item"><span class="pill lv-${ev.cls}" style="font-size:10.5px"><span class="dot"></span>${esc(ev.droneId)}</span><span>${esc(ev.text)}</span><span class="when">D${ev.day} ${esc(ev.time.slice(0, 8))}</span></div>`).join('') : '<p class="muted">No security events yet.</p>');
      if (!S.sec.cfgShown) { S.sec.cfgShown = true; fillCfg(); }
    }
    function drawChart(cv, hist, tol) {
      if (!cv) return; const ctx = cv.getContext('2d'), W = cv.width, H = cv.height; ctx.clearRect(0, 0, W, H);
      const pts = (hist || []).filter(h => h.d !== null && h.d !== undefined).slice(-120);
      const maxD = Math.max(tol * 2, ...pts.map(p => p.d), 10), t0 = pts.length ? pts[0].t : 0, t1 = pts.length ? Math.max(pts[pts.length - 1].t, t0 + 10) : 10;
      const X = t => 30 + (t - t0) / (t1 - t0) * (W - 36), Y = d => H - 16 - d / maxD * (H - 24);
      ctx.font = '10px IBM Plex Mono, monospace'; ctx.fillStyle = '#7f90a6'; ctx.fillText('GPS vs camera (m)', 32, 10);
      ctx.strokeStyle = '#e0a63a'; ctx.setLineDash([4, 3]); ctx.beginPath(); ctx.moveTo(30, Y(tol)); ctx.lineTo(W - 6, Y(tol)); ctx.stroke(); ctx.setLineDash([]); ctx.fillText('tolerance ' + tol.toFixed(0), W - 92, Y(tol) - 3);
      const col = { NORMAL: '#3fbf7f', CAUTION: '#e0a63a', 'HIGH RISK': '#ef5b5b', CRITICAL: '#c86bff' };
      for (let i = 1; i < pts.length; i++) { ctx.strokeStyle = col[pts[i].cls] || '#9fb0c4'; ctx.lineWidth = 2; ctx.beginPath(); ctx.moveTo(X(pts[i - 1].t), Y(pts[i - 1].d)); ctx.lineTo(X(pts[i].t), Y(pts[i].d)); ctx.stroke(); }
      if (!pts.length) { ctx.fillStyle = '#7f90a6'; ctx.fillText('no position comparisons yet', 40, H / 2); }
    }
    const CFG_FIELDS = [['maxDiscrepancyM', 'Max discrepancy (m)'], ['gpsSigmaM', 'GPS uncertainty σ (m)'], ['camSigmaM', 'Camera position σ (m)'], ['minConfidence', 'Min detection confidence'], ['consecutive', 'Consecutive anomalies'], ['maxSpeedMps', 'Default max speed (m/s)'], ['maxJumpM', 'Max jump between beacons (m)'], ['maxAgeS', 'Beacon freshness (s)']];
    function fillCfg() {
      setHTML($('#igCfg'), CFG_FIELDS.map(([k, l]) => `<label class="field">${l}<input type="number" step="any" min="0" data-cfg="${k}" value="${cfg()[k]}" data-perm="security.config"></label>`).join('')
        + `<label class="field"><span>Camera-to-world calibration</span><select data-cfg="calibration" data-perm="security.config"><option value="1"${cfg().calibration ? ' selected' : ''}>Available (simulated)</option><option value="0"${cfg().calibration ? '' : ' selected'}>Not available</option></select></label>`);
    }
    function setCfg(k, v) {
      if (!need('security.config')) { fillCfg(); return; }
      if (k === 'calibration') cfg().calibration = v === '1';
      else { const n = +v; if (!isFinite(n) || n < 0 || (k === 'consecutive' && (n < 1 || n % 1))) { toast('Enter a valid non-negative number' + (k === 'consecutive' ? ' (whole number ≥ 1)' : '')); fillCfg(); return; } cfg()[k] = n; }
      event({ droneId: 'CONFIG' }, `Spoofing-detection setting ${k} = ${cfg()[k]} (by ${S.role}).`);
      access('security setting ' + k, String(cfg()[k])); A.markDirty();
    }
    /** Site Digital Twin overlay: reported GPS vs observed position for beacon drones. */
    function twinOverlay(C, r1) {
      let h = '';
      Object.values(S.sec.drones).forEach(d => {
        const s = d.ig.last, tr = trackOf(d); if (!s || !s.reportedLocal || !tr || tr.done || S.t - s.t > 6) return;
        const cl = IG.classify(d.ig, S.t, cfg()).class, col = { NORMAL: C.AUTH, CAUTION: C.MEDIUM, 'HIGH RISK': C.HIGH, CRITICAL: C.ATTACK }[cl];
        const rp = s.reportedLocal, x = Math.max(4, Math.min(SITE.w - 4, rp.x)), y = Math.max(4, Math.min(SITE.h - 4, rp.y)), off = x !== rp.x || y !== rp.y;
        if (s.discrepancyM !== null) h += `<line x1="${r1(x)}" y1="${r1(y)}" x2="${r1(tr.pos.x)}" y2="${r1(tr.pos.y)}" stroke="${col}" stroke-dasharray="3 2" stroke-width="1" pointer-events="none"/>`;
        h += `<path d="M${r1(x)} ${r1(y - 6)}L${r1(x + 6)} ${r1(y)}L${r1(x)} ${r1(y + 6)}L${r1(x - 6)} ${r1(y)}Z" fill="none" stroke="${col}" stroke-width="1.6" pointer-events="none"/>`;
        const txt = `GPS beacon ${d.droneId}${off ? ' (off map)' : ''} · ${s.discrepancyM !== null ? 'Δ ' + Math.round(s.discrepancyM) + ' m' : 'position check unavailable'} · ${cl}`;
        h += `<rect x="${r1(Math.min(SITE.w - txt.length * 4.3 - 6, x + 8))}" y="${r1(y + 4)}" width="${r1(txt.length * 4.3 + 6)}" height="11" rx="2" fill="#08121c" fill-opacity=".85" pointer-events="none"/><text x="${r1(Math.min(SITE.w - txt.length * 4.3 - 3, x + 11))}" y="${r1(y + 12)}" class="tw-small tw-bold" fill="${col}" pointer-events="none">${esc(txt)}</text>`;
      });
      return h;
    }
    function incidentBlock(inc) {
      const s = inc.security; if (!s) return '';
      return `<h3>Drone security event <span class="src-badge small-badge">SIMULATION</span></h3><dl class="kv ctx"><dt>Drone ID</dt><dd class="mono">${esc(s.droneId)}${s.registryId ? ' · ' + esc(s.registryId) : ''}</dd>
        <dt>Category</dt><dd>${esc((s.categories || []).join(', '))}</dd><dt>Verification status</dt><dd>${esc(s.verification)}</dd><dt>Integrity</dt><dd>${esc(s.integrityClass)} · ${esc(s.headline)}</dd>
        <dt>GPS discrepancy</dt><dd>${s.gpsDiscrepancyM !== null && s.gpsDiscrepancyM !== undefined ? s.gpsDiscrepancyM + ' m (tolerance ' + s.toleranceM + ' m)' : 'not measured'}</dd>
        <dt>Detected anomalies</dt><dd>${esc((s.anomalies || []).join('; ') || 'none')}</dd><dt>Geofence</dt><dd>${esc(s.geofence)}</dd></dl>`;
    }

    /* ---------------- wiring ---------------- */
    function selected() { return entryFor(S.sec.selected); }
    function wire() {
      $('#secRegister').onclick = () => registerDemoDrone();
      $('#secKeys').onclick = async () => { const e = selected(); if (!e) return toast('Select a drone first.'); if (!need('identity.manage')) return; await generateKeys(e); };
      $('#secStart').onclick = () => startBeacons(selected());
      $('#secStop').onclick = () => stopBeacons(selected());
      $('#secVerify').onclick = () => verifyLatest(selected());
      $('#secRevoke').onclick = () => revoke(selected());
      $('#secDroneSel').onchange = ev => { S.sec.selected = ev.target.value; A.markDirty(); };
      document.addEventListener('click', ev => {
        const sc = ev.target.closest('[data-secsc]'); if (sc) { const s = D.SEC_SCENARIOS.find(x => x.id === sc.dataset.secsc); if (s) runScenario(s); return; }
        const pk = ev.target.closest('[data-secpick]'); if (pk) { S.sec.selected = pk.dataset.secpick; A.markDirty(); }
      });
      $('#igCfg').addEventListener('change', ev => { const k = ev.target.dataset.cfg; if (k) setCfg(k, ev.target.value); });
    }
    function dashboardTile() {
      const k = counts(), worst = Object.values(S.sec.drones).map(d => d.ig.last ? IG.classify(d.ig, S.t, cfg()).class : 'NORMAL').sort((a, b) => IG.CLASSES.indexOf(b) - IG.CLASSES.indexOf(a))[0] || 'NORMAL';
      return `<div class="eyebrow">Secure drone identity</div><div class="row" style="margin:6px 0">${pill(worst)}</div><div class="small">${k.verified} verified · ${k.suspicious} suspicious · ${k.revoked} revoked</div><button class="linkbtn small" data-goto="secure">Open →</button>`;
    }

    return { tick, onScore, renderIdentity, renderIntegrity, twinOverlay, incidentBlock, threatNote, authNote, wire, runScenario, receive, generateKeys, registerDemoDrone, revoke, startBeacons, stopBeacons, verifyLatest,
      ensureDemoDrone, dashboardTile, SEC_ALERTS, HIGH_SEC, signerCount: () => SIGNERS.size, observe: id => observe(drone(id)), drone, setCfg };
  };
})(typeof window !== 'undefined' ? window : globalThis);
