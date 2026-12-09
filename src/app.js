/* SkyKavach command centre (v5). Depends on window.SK (engine.js, intel.js, detection.js) and window.SKDATA (data.js).
 * Four modules: Drone Detection & Tracking, Threat Intelligence (TISE 2.0), Site Digital Twin, Incidents & Evidence. */
(function () {
  'use strict';
  const { SITE, ZONES, SENSORS, REGISTRY, T, SCENARIOS } = window.SKDATA;
  const $ = s => document.querySelector(s);
  const $$ = s => [...document.querySelectorAll(s)];
  const clone = o => JSON.parse(JSON.stringify(o));
  const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const fill = (s, m) => s.replace(/\{(\w+)\}/g, (_, k) => m[k] !== undefined ? m[k] : '');
  const L = o => (o && (o[S.lang] || o.en)) || '';
  const css = n => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
  const COLORS = {};
  const setHTML = (el, html) => { if (el && el._h !== html) { el._h = html; el.innerHTML = html; } };
  const pad = n => String(n).padStart(2, '0');
  const clockStr = sec => { sec = ((sec % 86400) + 86400) % 86400; return `${pad(Math.floor(sec / 3600))}:${pad(Math.floor(sec / 60) % 60)}:${pad(Math.floor(sec % 60))}`; };
  const hourOf = sec => ((sec / 3600) % 24 + 24) % 24;

  /* ---------------- state ---------------- */
  const S = {
    t: 0, speed: 1, running: true, day: 1, clockBase: SITE.startClock, dateBase: new Date(SITE.startDate + 'T00:00:00'),
    lang: 'en', role: 'Admin', userName: '', siteName: SITE.name, whyOpen: false, sound: false, inputMode: 'SIMULATION',
    zones: clone(ZONES), boundary: clone(SITE.boundary), registry: clone(REGISTRY), sensors: clone(SENSORS),
    incidents: [], incSeq: 1, selectedInc: null, savedAt: null,
    reconUntilDay: null,
    tracks: [], trackSeq: 1, selectedId: null,
    alerts: [], alertSeq: 1,
    attacks: { cover: false, power: false },
    health: {}, anomalies: [], attackAlertActive: false, lastCheck: -99, mic: {}, hb: {},
    frames: [], lastFrameT: -1,
    capsules: [], pendingSeals: [], access: [],
    visits: [], reconFlags: new Set(), dateOffsetDays: 0,
    device: null, scenario: null, reconRun: 0, reconNextAt: null,
    camRef: null, camBase: { ent: new SK.Baseline(60, 3, 0.03), var: new SK.Baseline(60, 3, 0.05) }, horizon: 122
  };
  ['cam1', 'cam2', 'micA', 'micB'].forEach(id => { S.health[id] = { state: 'HEALTHY', w: 1, why: '', okRun: 0, since: 0, sees: true, metrics: {} }; });
  ['micA', 'micB'].forEach(id => { S.mic[id] = { base: new SK.Baseline(60, 3, 0.02), recent: [], rms: 38 }; S.hb[id] = { last: 0, lat: 60, lastGasp: false }; });

  const nowClock = () => S.clockBase + S.t;
  const siteTime = () => clockStr(nowClock());
  const siteDate = () => { const d = new Date(S.dateBase); d.setDate(d.getDate() + S.day - 1 + S.dateOffsetDays + Math.floor(nowClock() / 86400)); return d; };
  const zoneById = id => S.zones.find(z => z.id === id);
  const sensorName = id => ({ cam1: 'Camera 1', cam2: 'Camera 2', micA: 'Acoustic node A', micB: 'Acoustic node B' })[id] || id;
  const sensorNameL = id => S.lang === 'en' ? sensorName(id) : ({ cam1: 'कॅमेरा १', cam2: 'कॅमेरा २', micA: 'ध्वनी नोड A', micB: 'ध्वनी नोड B' })[id];
  const sensorOnline = id => S.health[id].state === 'HEALTHY';
  // registry, authorisation state, zone names and types
  const regById = id => S.registry.find(e => e.id === id);
  const isoDate = d => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  const approvalCtx = tr => ({ date: isoDate(siteDate()), hour: hourOf(nowClock()), pos: tr.pos, zones: S.zones });
  /** AUTHORISED / UNAUTHORISED / UNVERIFIED for a track, plus the entry and its checks. */
  function authState(tr) {
    if (tr.regId) { const e = regById(tr.regId); const r = SK.approvalStatus(e, approvalCtx(tr)); return { state: e ? r.state : 'UNVERIFIED', entry: e, checks: r.checks }; }
    if (tr.auth === 'PENDING') return { state: 'UNVERIFIED', entry: null, checks: [], suggestion: regById(tr.permitId) };
    return { state: 'UNVERIFIED', entry: null, checks: [] };
  }
  /** A person links a track to a registry entry; its conditions are then re-checked every tick. */
  function matchTrack(tr, entryId) {
    const e = regById(entryId); if (!tr || !e) return;
    tr.regId = e.id; tr.authBy = S.role; S.matchPick = null;
    const st = SK.approvalStatus(e, approvalCtx(tr)).state;
    tr.auth = st === 'AUTHORISED' ? 'CONFIRMED' : 'VOID';
    pushFeed('AUTH', `${tr.label} matched to approved flight ${e.id} by ${S.role}: ${st}.`, tr);
    access('registry match: ' + st, e.id);
    const inc = tr.incidentId && S.incidents.find(i => i.id === tr.incidentId);
    if (inc) { inc.auth = st; inc.log.push({ siteTime: siteTime(), event: `Matched to ${e.id}: ${st}`, by: S.role }); persist(); }
    toast(`${tr.label}: ${st}`); dirty.all = true; dirty.incidents = true;
  }
  const AUTH_CLASS = { 'AUTHORISED': 'AUTH', 'UNAUTHORISED': 'HIGH', 'UNVERIFIED': 'NORMAL' };
  const ZONE_TYPES = { restricted: 'Restricted', infrastructure: 'Sensitive', public: 'Public' };
  const zoneName = z => (z && z.name && (z.name[S.lang] || z.name.en)) || (z && z.id) || '—';

  /* ---------------- roles (demo role switch, not authentication) ---------------- */
  const PERMS = {
    'alert.ack': [['Guard', 'Admin'], 'Acknowledge alerts'],
    'registry.match': [['Guard', 'Admin'], 'Match an observation to the drone registry'],
    'incident.decide': [['Guard', 'Admin'], 'Record an operator decision and note'],
    'evidence.seal': [['Guard', 'Admin'], 'Capture evidence for an incident'],
    'evidence.verify': [['Guard', 'Admin'], 'Verify evidence'],
    'evidence.export': [['Guard', 'Admin'], 'Export incident reports and evidence'],
    'demo.control': [['Guard', 'Admin'], 'Run demonstration scenarios'],
    'zone.edit': [['Admin'], 'Configure the site, zones and boundary'],
    'registry.edit': [['Admin'], 'Edit the authorised drone registry'],
    'sensor.test': [['Admin'], 'Run simulated sensor failure tests'],
    'evidence.tamper': [['Admin'], 'Tamper demonstration (changes one byte)'],
    'identity.manage': [['Admin'], 'Register drones, generate or revoke drone identity keys'],
    'security.config': [['Admin'], 'Change spoofing-detection tolerances']
  };
  const can = p => !PERMS[p] || PERMS[p][0].includes(S.role);
  function need(p) { if (can(p)) return true; toast(`Not allowed for ${S.role}: needs ${PERMS[p][0].join(' / ')}`); access('denied: ' + PERMS[p][1]); return false; }
  function applyRoleUI() {
    $$('[data-roles]').forEach(el => { el.hidden = !el.dataset.roles.split(',').includes(S.role); });
    $('#userName').textContent = S.userName || '—'; $('#userRole').textContent = S.role;
    if (S.role !== 'Admin' && twin.mode !== 'select') setTwinMode('select');
    applyRBAC(); dirty.all = true; dirty.setup = true; dirty.incidents = true;
  }
  function applyRBAC() {
    $$('[data-perm]').forEach(el => {
      const ok = can(el.dataset.perm);
      if ('disabled' in el) el.disabled = !ok;
      el.classList.toggle('locked', !ok);
      if (!ok) el.title = 'Needs ' + PERMS[el.dataset.perm][0].join(' / '); else if (el.title && el.title.startsWith('Needs ')) el.title = '';
    });
  }

  /* ---------------- site posture (TISE factor K) ----------------
   * No manual posture control in v5. K is NORMAL, or ELEVATED for 7 days after a repeat-observation review alert. */
  function effectivePosture() {
    if (S.reconUntilDay !== null && S.day <= S.reconUntilDay) return { p: 'ELEVATED', why: 'repeat-observation review alert (7 days)' };
    return { p: 'NORMAL', why: 'default' };
  }

  /* ---------------- sensors & fusion ---------------- */
  function camCanSee(cam, p, alt) {
    const d = SK.dist(cam, p); if (d > cam.range) return 0;
    const off = Math.abs(SK.wrap180(SK.bearing(cam, p) - camHeading(cam))); if (off > cam.fov / 2) return 0;
    if (alt < SITE.treeHeight && SITE.trees.some(t => SK.segIntersectsRect(cam, p, t))) return 0;
    return Math.sqrt(1 - d / cam.range);
  }
  const camHeading = cam => cam.heading;
  function trackConfidence(tr) {
    const parts = [];
    S.sensors.cams.forEach(c => {
      const h = S.health[c.id];
      const geo = camCanSee(c, tr.pos, tr.alt);
      const sees = h.sees !== false;
      parts.push({ id: c.id, w: h.w, c: sees ? tr.conf * geo : 0, note: !sees ? 'not seeing' : geo ? '' : 'out of view' });
    });
    S.sensors.mics.forEach(m => {
      const h = S.health[m.id], d = SK.dist(m, tr.pos);
      const motor = tr.cls === 'drone';
      const alive = !(m.id === 'micA' && S.attacks.power);
      const c = motor && alive && d < m.range ? 0.6 * (1 - d / m.range) : 0;
      parts.push({ id: m.id, w: h.w, c, note: !alive ? 'not hearing' : !motor ? 'no motor sound' : d >= m.range ? 'out of range' : '' });
    });
    return { fused: SK.fuse(parts), parts };
  }

  /* v5.2 Secure Drone Identity + Integrity monitor (src/secure-app.js); created in boot() */
  let SEC = null;

  /* ---------------- scenario & tracks ---------------- */
  function spawn(spec, test) {
    const path = SK.buildPath(spec.start, spec.segs, spec.seed || S.trackSeq, spec.jitter !== undefined ? spec.jitter : 0.25);
    const tr = {
      id: S.trackSeq++, label: (spec.cls === 'drone' ? 'D-' : spec.cls === 'bird' ? 'B-' : 'O-') + pad(S.trackSeq - 1),
      cls: spec.cls, conf: spec.conf, size: spec.size || 'S', path, t0: S.t + (spec.t0 || 0),
      samples: [], pos: { x: path[0].x, y: path[0].y }, alt: path[0].alt, vel: { x: 0, y: 0 }, dwell: {},
      pat: { label: 'UNKNOWN', m: 1 }, score: null, history: [], detected: false, firstDetT: null, lastSeenT: null, done: false,
      alerted: {}, auth: null, permitId: null, regId: null, patHist: [], incidentId: null, imgTrail: [], fused: 0, parts: [], patCounts: {}, bestZoneId: null, maxTs: 0, test: !!test, firstPos: null
    };
    S.tracks.push(tr);
    return tr;
  }
  function runScenario(sc) {
    S.tracks = [];
    S.selectedId = null; S.scenario = sc.id;
    if (sc.recon && S.reconRun === 0) { S.reconRun = 1; }
    sc.tracks().forEach(sp => spawn(sp));
    showScenInfo(sc.name, sc.explain, sc.watch);
    toast(`Scenario: ${sc.name}`);
    dirty.all = true;
  }
  function showScenInfo(title, what, watch) {
    const el = $('#scenInfo'); el.hidden = false;
    el.innerHTML = `<b>${esc(title)}</b><span>${esc(what)}</span>${watch ? `<span class="watch">Watch: ${esc(watch)}</span>` : ''}<button class="btn small" id="scenClose" aria-label="Hide">✕</button>`;
    $('#scenClose').onclick = () => { el.hidden = true; };
  }
  function reconStep() { // repeat-visits scenario: Day 1 → 3 → 5
    if (S.reconRun >= 3) { S.reconRun = 0; S.scenario = null; return; }
    S.reconRun++; S.day += 2; S.clockBase = SITE.startClock + 18 * 60 + (S.reconRun * 97) % 300 - S.t;
    toast(`Repeat visits: Day ${S.day}`);
    SCENARIOS.find(s => s.id === 'recon').tracks().forEach(sp => spawn(Object.assign({}, sp, { seed: sp.seed + S.reconRun })));
  }

  function updateTrack(tr, dt) {
    const idx = Math.round((S.t - tr.t0) / 0.1);
    if (idx < 0) return;
    if (idx >= tr.path.length) { if (!tr.done) endTrack(tr); return; }
    const p = tr.path[idx], prev = tr.path[Math.max(0, idx - 5)];
    tr.vel = { x: (p.x - prev.x) / Math.max(0.1, (idx - Math.max(0, idx - 5)) * 0.1), y: (p.y - prev.y) / Math.max(0.1, (idx - Math.max(0, idx - 5)) * 0.1) };
    tr.pos = { x: p.x, y: p.y }; tr.alt = p.alt;
  }
  function endTrack(tr) {
    tr.done = true; tr.doneT = S.t;
    if (tr.cls === 'drone' && !tr.test && tr.detected && tr.auth !== 'PENDING' && tr.auth !== 'CONFIRMED' && (tr.lastSeenT - tr.firstDetT) >= 20) recordVisit(tr);
  }

  /* ---------------- per-tick scoring ---------------- */
  function scoreTick() {
    const posture = effectivePosture().p;
    const clock = nowClock();
    S.tracks.forEach(tr => {
      if (tr.done || S.t < tr.t0) return;
      const { fused, parts } = trackConfidence(tr);
      tr.fused = fused; tr.parts = parts;
      if (!tr.detected && fused >= 0.2) { tr.detected = true; tr.firstDetT = S.t; tr.firstPos = { ...tr.pos }; }
      if (tr.detected && fused >= 0.06) tr.lastSeenT = S.t;
      tr.samples.push({ t: S.t, x: tr.pos.x, y: tr.pos.y, alt: tr.alt });
      while (tr.samples.length && tr.samples[0].t < S.t - 60) tr.samples.shift();
      if (!tr.detected || tr.cls !== 'drone') return;
      // Authorised Drone Registry: a camera cannot read a drone's ID, so the system only SUGGESTS a
      // possible match (place + time); an operator confirms it in Threat Intelligence.
      const actx = approvalCtx(tr);
      if (tr.auth === null && !tr.regId && !tr.secDrone && S.t - tr.firstDetT < 3) {
        const cand = SK.registryCandidates(S.registry.filter(e => !e.beacon), actx)[0]; // beacon-equipped drones are confirmed by their signed beacon instead
        if (cand) { tr.auth = 'PENDING'; tr.permitId = cand.id; pushFeed('AUTH', `${tr.label}: possible match with approved flight ${cand.id} (${cand.operator}). Operator to confirm.`, tr); }
      }
      if (tr.auth === 'PENDING' && !SK.registryCandidates(S.registry.filter(e => e.id === tr.permitId), actx).length) { tr.auth = 'VOID'; pushFeed('INFO', `${tr.label} no longer fits approved flight ${tr.permitId}. Scored as UNVERIFIED.`, tr); }
      if (tr.regId && !tr.secDrone) {
        const st = SK.approvalStatus(regById(tr.regId), actx).state;
        if (tr.auth === 'CONFIRMED' && st !== 'AUTHORISED') { tr.auth = 'VOID'; pushFeed('INFO', `${tr.label} is UNAUTHORISED under approval ${tr.regId} (outside its zone, date, time or status). Scored like any drone.`, tr); }
        else if (tr.auth === 'VOID' && st === 'AUTHORISED') tr.auth = 'CONFIRMED';
      }
      // behaviour label: engine classification, steadied by a short majority vote (SK.smoothLabel)
      const raw = SK.classifyPattern(tr.samples, S.zones);
      if (raw.label === 'ORBIT' && raw.centre) tr.orbitCentre = raw.centre;
      tr.patHist.push(raw.label); if (tr.patHist.length > SK.SMOOTH_WINDOW) tr.patHist.shift();
      const lab = SK.smoothLabel(tr.patHist);
      tr.patRaw = raw;
      tr.pat = lab === raw.label ? raw : { label: lab, m: SK.PATTERNS[lab].m, f: raw.f, centre: lab === 'ORBIT' ? tr.orbitCentre || null : null };
      if (tr.pat.label !== 'UNKNOWN') tr.patCounts[tr.pat.label] = (tr.patCounts[tr.pat.label] || 0) + 1;
      tr.score = SK.scoreTrack(tr, { zones: S.zones, posture, pattern: tr.pat, clockSec: clock, dt: 0.5 });
      if (tr.secDrone && SEC) SEC.onScore(tr); // identity + separate integrity factor on top of TISE 2.0
      tr.history.push([S.t, tr.score.ts]);
      if (tr.score.best && tr.score.best.S > 0.05) tr.bestZoneId = tr.score.best.zone.id;
      tr.maxTs = Math.max(tr.maxTs, tr.score.ts);
      if (tr.auth === 'PENDING' || tr.auth === 'CONFIRMED') return;
      decideAlert(tr);
    });
  }
  function decideAlert(tr) {
    const sc = tr.score, lv = sc.level, best = sc.best;
    if (lv === 'LOW') { if (tr.alerted.HIGH && S.t - tr.alerted.HIGH > 60) tr.alerted = {}; return; }
    if (tr.alerted[lv]) return;
    if (lv === 'MEDIUM' && tr.alerted.HIGH) return;
    tr.alerted[lv] = S.t;
    const zone = best.zone, zn = zone.name;
    const msg = {}; ['en', 'mr', 'hi'].forEach(l => { msg[l] = fill(lv === 'HIGH' ? T.voiceHigh[l] : T.voiceMed[l], { pattern: T.pattern[sc.pattern][l], zone: zn[l] || zn.en }); });
    dispatch({ type: lv, trackId: tr.id, zoneId: zone.id, msg, reason: reasonText(tr, 'en'), requiresAck: lv === 'HIGH', seal: lv === 'HIGH' });
  }
  function reasonText(tr, lang) {
    const sc = tr.score; if (!sc || !sc.best) return '';
    const b = sc.best, z = b.zone, l = lang || S.lang;
    const pat = T.pattern[sc.pattern], post = T.posture[sc.posture];
    const eta = sc.eta === null ? '—' : sc.eta <= 0 ? (l === 'en' ? 'inside buffer' : 'आत') : Math.round(sc.eta) + ' s';
    if (l === 'en') return `${pat.en[0].toUpperCase() + pat.en.slice(1)} ${b.d < 1 ? 'over' : 'near'} ${z.name.en} (criticality ${b.C}), ${Math.round(b.d)} m from edge, ${Math.round(b.dwell)} s nearby. Posture ${post.en}. ${sc.level}. ETA ${eta}.`;
    if (l === 'mr') return `${z.name.mr} (महत्त्व ${b.C}) जवळ ड्रोन ${pat.mr}; कडेपासून ${Math.round(b.d)} मी., ${Math.round(b.dwell)} से. सतर्कता: ${post.mr}. ${T.level[sc.level].mr}. ETA ${eta}.`;
    return `${z.name.hi} (महत्व ${b.C}) के पास ड्रोन ${pat.hi}; किनारे से ${Math.round(b.d)} मी., ${Math.round(b.dwell)} से.। सतर्कता: ${post.hi}। ${T.level[sc.level].hi}। ETA ${eta}।`;
  }
  /* ---------------- alerts ---------------- */
  const SEC_TYPES = ['IDENTITY', 'BADSIG', 'SPOOF', 'REPLAY', 'COMPROMISE', 'RESTRICTED'];
  const IMPORTANT = ['HIGH', 'MEDIUM', 'ATTACK', 'ANOMALY', 'RECON'].concat(SEC_TYPES);
  function dispatch(a) {
    a.id = S.alertSeq++; a.t = S.t; a.time = siteTime(); a.day = S.day; a.acked = false; a.ladder = [{ to: 'Raised on dashboard', t: S.t, time: siteTime() }];
    S.alerts.unshift(a);
    if (['HIGH', 'ATTACK', 'SPOOF', 'COMPROMISE', 'RESTRICTED'].includes(a.type)) siren(); else if (['MEDIUM', 'ANOMALY', 'RECON', 'IDENTITY', 'BADSIG', 'REPLAY'].includes(a.type)) chime();
    speakAlert(a);
    if (a.seal) S.pendingSeals.push({ alertId: a.id, at: S.t + 15, from: S.t - 15 });
    upsertIncident(a);
    dirty.all = true;
    return a;
  }
  function ackAlert(a, by) {
    if (!a || a.acked) return;
    a.acked = true; a.ackBy = by; a.ackT = S.t; a.ackTime = siteTime();
    a.ladder.push({ to: 'Acknowledged by ' + by, t: S.t, time: siteTime() });
    if (a.type === 'ATTACK') S.attackAlertActive = false;
    dirty.all = true;
  }
  function pushFeed(type, text, tr) { S.alerts.unshift({ id: S.alertSeq++, type, t: S.t, time: siteTime(), day: S.day, msg: { en: text, mr: text, hi: text }, info: true, trackId: tr && tr.id, acked: true, ladder: [] }); dirty.all = true; }

  /* ---------------- alert sound (optional, off by default) ---------------- */
  let AC = null;
  function audio() { if (!S.sound) return null; try { AC = AC || new (window.AudioContext || window.webkitAudioContext)(); if (AC.state === 'suspended') AC.resume(); return AC; } catch (e) { return null; } }
  function siren() {
    const ac = audio(); if (!ac) return;
    const o = ac.createOscillator(), g = ac.createGain(); o.type = 'sawtooth'; g.gain.value = 0.12;
    o.connect(g); g.connect(ac.destination); const t = ac.currentTime;
    for (let i = 0; i < 4; i++) { o.frequency.setValueAtTime(650, t + i * 0.5); o.frequency.linearRampToValueAtTime(1100, t + i * 0.5 + 0.25); o.frequency.linearRampToValueAtTime(650, t + i * 0.5 + 0.5); }
    o.start(t); o.stop(t + 2);
  }
  function chime() {
    const ac = audio(); if (!ac) return;
    [880, 1320].forEach((f, i) => { const o = ac.createOscillator(), g = ac.createGain(); o.frequency.value = f; g.gain.setValueAtTime(0.15, ac.currentTime + i * 0.15); g.gain.exponentialRampToValueAtTime(0.001, ac.currentTime + i * 0.15 + 0.4); o.connect(g); g.connect(ac.destination); o.start(ac.currentTime + i * 0.15); o.stop(ac.currentTime + i * 0.15 + 0.45); });
  }
  function setSound(on, quiet) {
    S.sound = on;
    $('#soundBtn').setAttribute('aria-pressed', String(on)); $('#soundBtn').textContent = on ? '🔊 Tone on' : '🔈 Tone off';
    if (on) { const ac = audio(); if (ac && ac.state === 'suspended') ac.resume(); if (!quiet) chime(); }
    if (typeof saveVoiceSettings === 'function' && !quiet) saveVoiceSettings();
  }
  // browsers only start sound after a click: wake the audio on the first click if the tone is on
  document.addEventListener('pointerdown', () => { if (S.sound) audio(); }, true);

  /* ---------------- spoken alerts: English, Hindi, Marathi (src/voice.js) ---------------- */
  const VOICE_KEY = 'skykavach.v5.voice';
  const speaker = SKVoice.createSpeaker({ onChange: st => { const el = $('#voiceNote'); if (el) el.textContent = st; } });
  speaker.onVoices = () => populateVoices();
  /** What an alert says and which recorded clip matches it. */
  function voiceFor(a) {
    const tr = a.trackId ? S.tracks.find(t => t.id === a.trackId) : null;
    const opts = { zoneId: SKDATA.ZONES.some(z => z.id === a.zoneId) ? a.zoneId : 'generic', pattern: tr && tr.score ? tr.score.pattern : 'UNKNOWN', sensor: a.sensor };
    if (!SKDATA.ZONES.some(z => z.id === a.zoneId) && a.zoneId) {
      // a zone the operator drew: speak its own name; there is no recorded clip for it
      const z = zoneById(a.zoneId), base = SKVoice.sentence(SKDATA, S.lang, a.type, opts);
      return { text: z ? base.replace(SKDATA.T.genericZone[S.lang], z.name[S.lang] || z.name.en) : base, key: null };
    }
    return { text: SKVoice.sentence(SKDATA, S.lang, a.type, opts), key: SKVoice.phraseKey(a.type, opts) };
  }
  function speakAlert(a, force) {
    if (!SKVoice.SPOKEN_TYPES.includes(a.type)) return;
    if (!force && !SKVoice.shouldSpeak(a.type, speaker.mode)) return;
    const v = voiceFor(a), prio = SKVoice.HIGH_PRIORITY.includes(a.type) ? 2 : 1;
    const go = () => speaker.speak(v.text, v.key, prio, force);
    // let the siren finish first when the alert tone is also on
    if (!force && S.sound && ['HIGH', 'ATTACK', 'SPOOF', 'COMPROMISE', 'RESTRICTED'].includes(a.type)) setTimeout(go, 2100); else go();
  }
  function updateVoiceChip() {
    const c = $('#voiceChip'); if (!c) return;
    c.textContent = speaker.mode === 'off' ? '🔇 Voice off' : `🔊 ${({ en: 'English', hi: 'हिंदी', mr: 'मराठी' })[S.lang]}`;
    c.setAttribute('aria-pressed', String(speaker.mode !== 'off'));
  }
  function populateVoices() {
    const sel = $('#voiceSel'); if (!sel) return;
    const list = speaker.voicesFor(S.lang);
    setHTML(sel, `<option value="">Voice: automatic (${list.length ? 'best ' + SKVoice.LANG_NAME[S.lang] : 'recorded clips'})</option>` + list.map(v => `<option value="${esc(v.voiceURI)}"${v.voiceURI === speaker.voiceURI ? ' selected' : ''}>${esc(v.name)}</option>`).join(''));
    sel.title = list.length ? `${list.length} ${SKVoice.LANG_NAME[S.lang]} voice(s) in this browser` : `No ${SKVoice.LANG_NAME[S.lang]} voice in this browser: Microsoft Edge has natural Hindi and Marathi voices, or record clips with make_voices.py`;
  }
  function saveVoiceSettings() { try { localStorage.setItem(VOICE_KEY, JSON.stringify({ mode: speaker.mode, lang: S.lang, voiceURI: speaker.voiceURI, sound: !!S.sound })); } catch (e) { /* storage blocked */ } }
  function testVoice() {
    const z = zoneById('intake') ? 'intake' : 'generic';
    const go = () => speaker.speak(SKVoice.sentence(SKDATA, S.lang, 'HIGH', { zoneId: z, pattern: 'ORBIT' }), SKVoice.phraseKey('HIGH', { zoneId: z, pattern: 'ORBIT' }), 2, true);
    if (S.sound) { siren(); setTimeout(go, 2100); } else go(); // with the tone on, Test voice plays the buzzer first, like a real HIGH alert
  }

  /* ---------------- simulated camera view (image coordinates) and sensor health ---------------- */
  const camRaw = document.createElement('canvas'); camRaw.width = 320; camRaw.height = 180;
  const camStore = document.createElement('canvas'); camStore.width = 160; camStore.height = 90;
  const stars = []; { const R = SK.rng(5); for (let i = 0; i < 70; i++) stars.push({ b: R() * 360 - 180, e: R() * 40 + 2, s: R() * 1.3 + 0.4 }); }
  const skyline = []; { const R = SK.rng(9); let b = -180; while (b < 180) { const w = 4 + R() * 10; skyline.push({ b, w, h: 6 + R() * 22 }); b += w + R() * 6; } }
  const camNoise = SK.rng(77);
  function renderCam() {
    const cam = S.sensors.cams[0], ctx = camRaw.getContext('2d'), W = 320, H = 180, hz = S.horizon;
    const hd = camHeading(cam), fov = cam.fov, bx = b => (SK.wrap180(b - hd) / fov + 0.5) * W;
    const g = ctx.createLinearGradient(0, 0, 0, hz); g.addColorStop(0, '#050b18'); g.addColorStop(1, '#1b2a44');
    ctx.fillStyle = g; ctx.fillRect(0, 0, W, hz);
    ctx.fillStyle = '#d9e4f5';
    stars.forEach(s => { const x = bx(s.b); if (x < 0 || x > W) return; ctx.globalAlpha = 0.5 + 0.5 * Math.sin(S.t * 2 + s.b); ctx.fillRect(x, hz - s.e / 45 * hz, s.s, s.s); });
    ctx.globalAlpha = 1;
    // ground and skyline (buildings), landmark pole, road traffic (privacy-relevant)
    ctx.fillStyle = '#0a0f17'; ctx.fillRect(0, hz, W, H - hz);
    ctx.fillStyle = '#121a26'; skyline.forEach(k => { const x = bx(k.b); if (x < -40 || x > W + 40) return; ctx.fillRect(x, hz - k.h, k.w / fov * W, k.h); });
    const poleX = bx(-80); if (poleX > 0 && poleX < W) { ctx.fillStyle = '#5b6d84'; ctx.fillRect(poleX, hz - 62, 3, 62 + 30); ctx.fillRect(poleX - 8, hz - 62, 19, 3); ctx.fillStyle = '#e8b33a'; ctx.fillRect(poleX, hz - 66, 3, 3); }
    ctx.fillStyle = '#1d2733'; ctx.fillRect(0, hz + 34, W, 12);
    for (let i = 0; i < 3; i++) { const x = ((S.t * 22 + i * 120) % (W + 60)) - 30; ctx.fillStyle = i % 2 ? '#c9d4e2' : '#e0c27a'; ctx.fillRect(x, hz + 35, 18, 8); }
    ctx.fillStyle = '#9fb0c4'; ctx.fillRect(((S.t * 5) % W), hz + 22, 3, 9); // pedestrian
    // drones / birds in view
    const boxes = [];
    S.tracks.forEach(tr => {
      if (tr.done || S.t < tr.t0) return;
      const d = SK.dist(cam, tr.pos); if (d > cam.range) return;
      const off = SK.wrap180(SK.bearing(cam, tr.pos) - hd); if (Math.abs(off) > fov / 2) return;
      if (tr.alt < SITE.treeHeight && SITE.trees.some(t => SK.segIntersectsRect(cam, tr.pos, t))) return;
      const el = Math.atan2(tr.alt, Math.max(1, d)) * 180 / Math.PI;
      const x = (off / fov + 0.5) * W, y = hz - el / 45 * hz, sz = Math.max(2, 260 / d);
      ctx.fillStyle = tr.cls === 'bird' ? '#8792a3' : '#dfe8f5';
      if (tr.cls === 'bird') { ctx.fillRect(x - sz, y, sz * 2, 1.2); }
      else { ctx.fillRect(x - sz, y - sz * 0.25, sz * 2, sz * 0.5); ctx.fillStyle = '#ef4e4e'; ctx.fillRect(x - sz, y - sz * 0.4, 1.4, 1.4); }
      boxes.push({ x, y, sz, tr });
    });
    // simulated failure test: covering the lens acts on the actual pixels
    if (S.attacks.cover) { ctx.fillStyle = '#030303'; ctx.fillRect(0, 0, W, H); }
    // sensor grain
    const id = ctx.getImageData(0, 0, W, H), dd = id.data;
    const amp = S.attacks.cover ? 1.5 : 7;
    for (let i = 0; i < dd.length; i += 4) { const n = (camNoise() - 0.5) * amp; dd[i] += n; dd[i + 1] += n; dd[i + 2] += n; }
    ctx.putImageData(id, 0, 0);
    // display copy: privacy mask below horizon + detection boxes
    const view = $('#camView'), vctx = view.getContext('2d');
    vctx.drawImage(camRaw, 0, 0);
    maskBelowHorizon(vctx, W, H, hz);
    vctx.lineWidth = 1;
    // image-plane boxes, class + confidence, track ID and image-plane trail (pixel coordinates, not site metres)
    const seen = new Set();
    boxes.forEach(b => {
      if (!b.tr.detected || S.health.cam1.sees === false) return;
      const tr = b.tr, s = b.sz + 5; seen.add(tr.id);
      tr.img = { x: Math.round(b.x), y: Math.round(b.y), w: Math.round(s * 2), h: Math.round(s * 2) };
      tr.imgTrail.push({ x: b.x, y: b.y }); if (tr.imgTrail.length > 80) tr.imgTrail.shift();
      const lv = tr.cls !== 'drone' ? null : tr.auth === 'PENDING' || tr.auth === 'CONFIRMED' ? 'AUTH' : tr.score ? tr.score.level : 'LOW';
      const col = lv ? COLORS[lv] : '#8792a3';
      if (tr.imgTrail.length > 1) { vctx.strokeStyle = withAlpha(col.startsWith('#') ? col : '#8792a3', 0.55); vctx.beginPath(); tr.imgTrail.forEach((q, i) => i ? vctx.lineTo(q.x, q.y) : vctx.moveTo(q.x, q.y)); vctx.stroke(); }
      vctx.strokeStyle = col; vctx.strokeRect(b.x - s, b.y - s, s * 2, s * 2);
      vctx.fillStyle = col; vctx.font = '8px monospace';
      vctx.fillText(`${tr.label} ${tr.cls} ${tr.conf.toFixed(2)}`, b.x - s, b.y - s - 2);
    });
    S.tracks.forEach(tr => { if (!seen.has(tr.id)) tr.img = null; });
    vctx.strokeStyle = 'rgba(108,199,230,.6)'; vctx.setLineDash([4, 4]); vctx.beginPath(); vctx.moveTo(0, hz); vctx.lineTo(W, hz); vctx.stroke(); vctx.setLineDash([]);
    $('#camOsd').textContent = `CAM-1 · SIMULATED · ${siteTime()} · ${S.health.cam1.state}`;
    $('#camOsd2').textContent = S.health.cam1.metrics.entropy !== undefined ? `H=${S.health.cam1.metrics.entropy.toFixed(2)} · drift ${S.health.cam1.metrics.drift.toFixed(2)}` : '';
  }
  // landmark / skyline band only (static structure: pole P-1 and rooftops), so moving traffic does not count as drift
  function structureThumb() { const y0 = Math.max(0, S.horizon - 70), h = 80; return SK.frameMetrics(camRaw.getContext('2d').getImageData(0, y0, 320, h).data, 320, h).thumb; }
  function maskBelowHorizon(ctx, W, H, hz) {
    ctx.save(); ctx.beginPath(); ctx.rect(0, hz + 1, W, H - hz); ctx.clip();
    ctx.filter = 'blur(5px)'; ctx.drawImage(ctx.canvas, 0, 0); ctx.filter = 'none';
    ctx.fillStyle = 'rgba(10,15,23,.35)'; ctx.fillRect(0, hz + 1, W, H - hz);
    ctx.restore();
  }
  function captureFrame() {
    const c = camStore.getContext('2d');
    c.drawImage(camRaw, 0, 0, 160, 90);
    maskBelowHorizon(c, 160, 90, S.horizon / 2);
    let data = '';
    try { data = camStore.toDataURL('image/jpeg', 0.55); } catch (e) { data = ''; }
    S.frames.push({ t: S.t, day: S.day, time: siteTime(), data });
    while (S.frames.length && S.frames[0].t < S.t - 90) S.frames.shift();
  }

  function healthCheck() {
    const anomaliesNow = [];
    // Camera 1: real pixel metrics
    const m = SK.frameMetrics(camRaw.getContext('2d').getImageData(0, 0, 320, 180).data, 320, 180);
    const st = structureThumb();
    if (!S.camRef) S.camRef = st;
    const drift = SK.driftScore(st, S.camRef);
    const eb = S.camBase.ent.stats();
    const blinded = (S.camBase.ent.v.length >= 5 && m.entropy < eb.mean * 0.5) || m.variance < 8 || m.satFrac > 0.35;
    const moved = drift > 0.15;
    m.drift = drift; S.health.cam1.metrics = m;
    if (!blinded && !moved) { S.camBase.ent.push(m.entropy); S.camBase.var.push(m.variance); }
    const camWhy = blinded ? (m.satFrac > 0.35 ? 'image saturated (glare)' : 'no usable image (lens covered or dark)') : moved ? 'view changed (camera moved)' : '';
    setHealth('cam1', camWhy, !blinded && !moved);
    if (camWhy) anomaliesNow.push({ sensor: 'cam1', why: camWhy });
    // Camera 2: simulated healthy feed
    setHealth('cam2', '', true);
    // Mic A/B: RMS series + heartbeat
    ['micA', 'micB'].forEach(id => {
      const mic = S.mic[id], hb = S.hb[id];
      const powered = !(id === 'micA' && S.attacks.power);
      if (powered) { hb.last = S.t; hb.lat = 40 + Math.random() * 80; hb.lastGasp = false; }
      else if (!hb.lastGasp) { hb.lastGasp = true; S.anomalies.unshift({ sensor: id, t: S.t, time: siteTime(), why: 'last-gasp packet: power dropping' }); }
      const silent = S.t - hb.last > 10;
      const recent = mic.recent.slice(-5);
      const flat = recent.length >= 5 && Math.max(...recent) - Math.min(...recent) < 0.05;
      const st = mic.base.stats();
      const flood = mic.base.v.length >= 10 && mic.rms > st.mean + Math.max(3 * st.sd, 20);
      const why = silent ? 'no heartbeat (power lost)' : flood ? 'signal saturated' : flat ? 'signal flat (no input)' : '';
      setHealth(id, why, !why);
      S.health[id].metrics = { rms: mic.rms, lat: powered ? hb.lat : null, silentFor: powered ? 0 : S.t - hb.last };
      if (why) anomaliesNow.push({ sensor: id, why });
    });
    // co-occurrence => coordinated attack
    anomaliesNow.forEach(a => { const h = S.health[a.sensor]; if (h.newAnomaly) { S.anomalies.unshift({ sensor: a.sensor, t: S.t, time: siteTime(), why: a.why }); h.newAnomaly = false; } });
    const recent = S.anomalies.filter(a => !a.ok && S.health[a.sensor].state !== 'HEALTHY').map(a => ({ sensor: a.sensor, t: a.t }));
    const co = SK.coordinatedAttack(recent, S.t, 30);
    if (co.attack) {
      co.sensors.forEach(id => { S.health[id].state = 'ATTACK'; S.health[id].w = 0; });
      if (!S.attackAlertActive) {
        S.attackAlertActive = true;
        const names = co.sensors.map(sensorNameL).join(', '), msg = {};
        ['en', 'mr', 'hi'].forEach(l => { msg[l] = fill(T.attack[l], { sensors: l === 'en' ? co.sensors.map(sensorName).join(', ') : names }); });
        dispatch({ type: 'ATTACK', msg, reason: 'Multiple sensors offline within 30 s: ' + co.sensors.map(id => `${sensorName(id)} (${S.health[id].why})`).join('; '), requiresAck: true, seal: true });
      }
    } else if (S.attackAlertActive && !co.attack && Object.values(S.health).every(h => h.state !== 'ATTACK')) S.attackAlertActive = false;
    dirty.setup = true;
  }
  function setHealth(id, why, ok) {
    const h = S.health[id];
    h.sees = id.startsWith('cam') ? ok : true;
    if (!ok) {
      if (h.state === 'HEALTHY') {
        h.state = 'ANOMALY'; h.w = 0.5; h.why = why; h.since = S.t; h.newAnomaly = true; h.okRun = 0;
        const msg = {}; ['en', 'mr', 'hi'].forEach(l => { msg[l] = fill(T.anomaly[l], { sensors: l === 'en' ? sensorName(id) : sensorNameL(id), why }); });
        dispatch({ type: 'ANOMALY', sensor: id, msg, reason: `${sensorName(id)}: ${why}`, requiresAck: false });
      } else h.why = why;
    } else {
      h.okRun++;
      if (h.state !== 'HEALTHY' && h.okRun >= 2) { h.state = 'HEALTHY'; h.w = 1; h.why = ''; S.anomalies.unshift({ sensor: id, t: S.t, time: siteTime(), why: 'recovered', ok: true }); }
    }
  }
  function micTick() {
    ['micA', 'micB'].forEach(id => {
      const m = S.sensors.mics.find(x => x.id === id), mic = S.mic[id];
      let rms = 38 + (Math.random() - 0.5) * 3;
      S.tracks.forEach(tr => { if (!tr.done && S.t >= tr.t0 && tr.cls === 'drone') { const d = SK.dist(m, tr.pos); if (d < m.range) rms += 14 * (1 - d / m.range); } });
      if (id === 'micA' && S.attacks.power) rms = 0;
      mic.rms = rms; mic.recent.push(rms); if (mic.recent.length > 20) mic.recent.shift();
      if (S.health[id].state === 'HEALTHY' && rms > 0) mic.base.push(rms);
    });
  }

  /* ---------------- evidence capture: SHA-256 + ECDSA P-256 capsules (engine.js) ---------------- */
  async function sealPending() {
    const due = S.pendingSeals.filter(p => S.t >= p.at); if (!due.length || !S.device) return;
    S.pendingSeals = S.pendingSeals.filter(p => S.t < p.at);
    for (const p of due) {
      const a = S.alerts.find(x => x.id === p.alertId); if (!a) continue;
      const tr = S.tracks.find(x => x.id === a.trackId);
      const frames = S.frames.filter(f => f.t >= p.from && f.t <= p.at).map(f => f.data);
      const payload = {
        capsuleId: 'SKC-' + String(S.capsules.length + 1).padStart(4, '0'), incidentId: a.incidentId || null, source: 'SIMULATION', siteId: SITE.id, deviceId: S.device.cert.deviceId,
        utc: new Date().toISOString(), siteDay: S.day, siteTime: a.time, trigger: a.type,
        reason: { en: a.reason || a.msg.en, mr: tr && tr.score ? reasonText(tr, 'mr') : a.msg.mr, hi: tr && tr.score ? reasonText(tr, 'hi') : a.msg.hi },
        track: tr ? { id: tr.label, cls: tr.cls, pattern: tr.pat.label, maxTs: +tr.maxTs.toFixed(3), points: tr.samples.filter((_, i) => i % 2 === 0).map(s => [+s.t.toFixed(1), +s.x.toFixed(1), +s.y.toFixed(1), +s.alt.toFixed(1)]), scores: tr.history.filter((_, i) => i % 2 === 0).map(h => [+h[0].toFixed(1), +h[1].toFixed(3)]) } : null,
        zone: a.zoneId || null, posture: effectivePosture().p,
        sensorHealth: Object.fromEntries(Object.entries(S.health).map(([k, v]) => [k, { state: v.state, w: v.w, why: v.why }])),
        fusedConfidence: tr ? +tr.fused.toFixed(3) : null,
        acknowledgements: a.ladder.map(l => ({ to: l.to, siteTime: l.time })),
        security: a.secEvidence || undefined, // v5.2: signed beacon + verification + integrity snapshot (public data only, no private keys)
        frames, frameWindow: [Math.round(p.from), Math.round(p.at)], privacy: 'ground below horizon blurred before storage', note: 'Simulated camera frames and simulated track. Tamper-evident record, not secure storage.'
      };
      const cap = await SK.sealCapsule(payload, S.device);
      cap.status = 'sealed'; cap.alertId = a.id; cap.original = null;
      S.capsules.unshift(cap); a.capsuleId = payload.capsuleId;
      const inc = S.incidents.find(i => i.alertIds.includes(a.id));
      if (inc && !inc.capsuleId) { inc.capsuleId = payload.capsuleId; inc.log.push({ siteTime: siteTime(), event: `Evidence captured, hashed and signed (${payload.capsuleId})` }); dirty.incidents = true; }
      persist();
      access('sealed', payload.capsuleId, 'device');
      toast(`Evidence ${payload.capsuleId} captured: hashed and signed`);
      dirty.evidence = true; dirty.all = true;
    }
  }
  /** Internal action log (no dashboard in v5); included in incident exports. */
  function access(action, item, who) { S.access.unshift({ time: siteTime(), day: S.day, who: who || S.role, action, item: item || '—' }); if (S.access.length > 300) S.access.length = 300; }

  /* ---------------- incidents ----------------
   * Detection → threat alert → human review → operator decision → incident record → evidence check → report.
   * One open incident per track; a new alert after a decision opens a new incident. */
  const INC_TYPES = ['HIGH', 'MEDIUM', 'ATTACK', 'RECON'].concat(SEC_TYPES);
  const LEVEL_RANK = { LOW: 0, MEDIUM: 1, HIGH: 2 };
  const explainFor = tr => { const au = authState(tr); return SK.explainThreat(tr.score, { auth: au.state, operator: au.entry && au.entry.operator, zoneName }); };
  function snapshotTrack(inc, tr) {
    if (!tr || !tr.score || !tr.score.best) return;
    const ex = explainFor(tr), b = tr.score.best;
    Object.assign(inc, {
      zoneId: b.zone.id, behaviour: tr.pat.label, score: +tr.maxTs.toFixed(2), auth: authState(tr).state,
      explanation: ex.summary, reasons: ex.raising, action: ex.action,
      factors: { C: b.C, P: +b.P.toFixed(2), D: +b.D.toFixed(2), H: +b.H.toFixed(2), M: b.M, K: b.K },
      distance: Math.round(b.d), dwell: Math.round(b.dwell),
      trajectory: tr.samples.filter((_, i) => i % 4 === 0).map(s => [+s.t.toFixed(1), Math.round(s.x), Math.round(s.y)])
    });
  }
  function upsertIncident(a) {
    if (!INC_TYPES.includes(a.type)) return null;
    const tr = a.trackId ? S.tracks.find(t => t.id === a.trackId) : null;
    let inc = tr && tr.incidentId ? S.incidents.find(i => i.id === tr.incidentId && !i.decision) : null;
    const lvl = ['HIGH', 'ATTACK', 'SPOOF', 'COMPROMISE', 'RESTRICTED'].includes(a.type) ? 'HIGH' : 'MEDIUM';
    if (!inc) {
      inc = {
        id: 'INC-' + String(S.incSeq++).padStart(4, '0'), source: 'SIMULATION',
        kind: { ATTACK: 'Multiple sensors offline (simulated)', RECON: 'Possible repeat observation' }[a.type] || (a.sec ? 'Drone security event' : 'Drone activity'),
        createdUtc: new Date().toISOString(), siteDate: isoDate(siteDate()), siteTime: a.time, day: a.day,
        track: tr ? tr.label : '—', level: lvl, zoneId: a.zoneId || null, behaviour: a.type === 'ATTACK' ? 'Sensor failure' : '—',
        auth: tr ? authState(tr).state : '—', explanation: a.reason || a.msg.en, reasons: [], action: '',
        decision: null, alertIds: [], capsuleId: null, log: []
      };
      S.incidents.unshift(inc);
      if (tr) tr.incidentId = inc.id;
      if (!S.selectedInc) S.selectedInc = inc.id;
    }
    inc.alertIds.push(a.id); a.incidentId = inc.id;
    if (LEVEL_RANK[lvl] > LEVEL_RANK[inc.level]) inc.level = lvl;
    snapshotTrack(inc, tr);
    if (a.sec) { // v5.2 security fields: drone ID, category, verification, GPS discrepancy, anomalies, recommended response
      const cats = ((inc.security && inc.security.categories) || []).concat([SEC.SEC_ALERTS[a.type]]).filter((x, i, arr) => arr.indexOf(x) === i);
      inc.security = Object.assign({}, a.sec, { categories: cats });
      inc.kind = 'Drone security event';
      if (!tr) { inc.explanation = a.msg.en; inc.reasons = a.sec.anomalies; }
      inc.action = a.sec.action;
      if (tr && tr.score && tr.score.integrity) inc.tise = { tiseOnly: +tr.score.tise.ts.toFixed(2), withIntegrity: +tr.score.ts.toFixed(2), level: tr.score.level, integrityFactor: tr.score.integrity.I };
    }
    inc.log.push({ siteTime: a.time, event: `${a.type} alert raised` });
    persist(); dirty.incidents = true;
    return inc;
  }
  function decideIncident(inc, decision, note) {
    if (!inc || !need('incident.decide')) return;
    const tr = S.tracks.find(t => t.label === inc.track && t.incidentId === inc.id);
    if (tr) snapshotTrack(inc, tr);
    Object.assign(inc, { decision, note: (note || '').slice(0, 300), decidedBy: `${S.userName || 'User'} (${S.role})`, decidedAt: siteTime(), decidedUtc: new Date().toISOString() });
    inc.log.push({ siteTime: siteTime(), event: `Operator decision: ${decision}`, by: inc.decidedBy });
    inc.alertIds.forEach(id => { const a = S.alerts.find(x => x.id === id); if (a && !a.acked) ackAlert(a, S.role); });
    access('incident decision: ' + decision, inc.id);
    toast(`${inc.id}: ${decision}`);
    persist(); dirty.all = true; dirty.incidents = true;
  }
  function sealIncident(inc) {
    if (!inc || !need('evidence.seal')) return;
    if (inc.capsuleId) { toast('Evidence already captured for ' + inc.id); return; }
    if (!S.device) { toast('Signing is not available in this browser'); return; }
    const alertId = inc.alertIds[inc.alertIds.length - 1];
    if (!S.alerts.some(a => a.id === alertId)) { toast('The alert for this incident is no longer in memory; evidence can only be captured during the session.'); return; }
    if (S.pendingSeals.some(p => p.alertId === alertId)) { toast('Sealing in progress…'); return; }
    S.pendingSeals.push({ alertId, at: S.t, from: S.t - 30 });
    if (!S.running) sealPending();
    toast('Capturing evidence for ' + inc.id + '…');
  }
  function evidenceStatus(inc) {
    if (!inc.capsuleId) return { text: S.pendingSeals.some(p => inc.alertIds.includes(p.alertId)) ? 'Capturing…' : 'Not captured', cls: 'muted' };
    const c = S.capsules.find(x => x.payload.capsuleId === inc.capsuleId);
    if (!c) return { text: 'Capsule not stored', cls: 'warn' };
    if (c.lastVerify === true) return { text: 'Verified', cls: 'ok' };
    if (c.lastVerify === false) return { text: 'FAILED check', cls: 'bad' };
    return { text: 'Captured, not checked', cls: 'warn' };
  }

  /* ---------------- persistence: this browser's localStorage + JSON files ---------------- */
  const STORE_KEY = 'skykavach.v5.state', OLD_STORE_KEY = 'skykavach.v4.state', KEY_KEY = 'skykavach.v4.demoDeviceKey';
  function persist() { clearTimeout(persist.timer); persist.timer = setTimeout(saveNow, 300); }
  function saveNow() {
    const data = {
      v: 5, savedUtc: new Date().toISOString(), siteName: S.siteName, boundary: S.boundary, zones: S.zones, registry: S.registry,
      incidents: S.incidents.slice(0, 100), incSeq: S.incSeq, visits: S.visits.slice(0, 100),
      capsules: S.capsules.slice(0, 20).map(c => ({ version: c.version, payload: c.payload, hash: c.hash, signature: c.signature, cert: c.cert, alertId: c.alertId, status: c.status }))
    };
    try { localStorage.setItem(STORE_KEY, JSON.stringify(data)); S.savedAt = new Date(); }
    catch (e) { if (!saveNow.warned) { saveNow.warned = true; toast('Could not save in this browser (storage full or blocked). Use Export to keep your data.'); } }
    dirty.setup = true;
  }
  const num = v => typeof v === 'number' && isFinite(v);
  const cleanPoly = poly => Array.isArray(poly) && poly.length >= 3 && poly.every(p => p && num(p.x) && num(p.y)) ? poly.map(p => ({ x: +p.x, y: +p.y })) : null;
  /** Keep only well-formed zones from saved or imported data. */
  function cleanZones(list) {
    if (!Array.isArray(list)) return null;
    const out = list.filter(z => z && typeof z.id === 'string' && [1, 2, 3].includes(z.c) && num(z.buffer) && Array.isArray(z.poly) && z.poly.length >= 3 && z.poly.every(p => p && num(p.x) && num(p.y)) && z.name && typeof z.name.en === 'string')
      .map(z => ({ id: z.id, type: ZONE_TYPES[z.type] ? z.type : 'infrastructure', c: z.c, buffer: Math.max(5, Math.min(80, z.buffer)), R0: num(z.R0) ? z.R0 : 50,
        poly: z.poly.map(p => ({ x: +p.x, y: +p.y })), name: { en: z.name.en.slice(0, 40), mr: String(z.name.mr || z.name.en).slice(0, 40), hi: String(z.name.hi || z.name.mr || z.name.en).slice(0, 40) },
        window: z.window && num(z.window.from) && num(z.window.to) ? { from: z.window.from, to: z.window.to, c: 3 } : undefined }));
    return out.length ? out : null;
  }
  function cleanRegistry(list) {
    if (!Array.isArray(list)) return [];
    return list.filter(e => e && SK.validateRegistryEntry(e, S.zones).length === 0)
      .map((e, i) => {
        const out = { id: typeof e.id === 'string' && e.id ? e.id.slice(0, 20) : 'AUTH-' + (200 + i), droneId: String(e.droneId).slice(0, 40), operator: String(e.operator).slice(0, 60), purpose: String(e.purpose || '').slice(0, 60), zoneId: e.zoneId, date: e.date, from: e.from, to: e.to, status: e.status };
        // v5.2 identity fields: public key only. A private key is never accepted or stored here.
        if (typeof e.uin === 'string') out.uin = e.uin.slice(0, 40);
        if (typeof e.model === 'string') out.model = e.model.slice(0, 60);
        if (e.beacon === true) out.beacon = true;
        if (num(e.maxSpeedMps) && e.maxSpeedMps > 0) out.maxSpeedMps = Math.min(100, e.maxSpeedMps);
        out.keyStatus = ['ACTIVE', 'REVOKED', 'NONE'].includes(e.keyStatus) ? e.keyStatus : 'NONE';
        if (typeof e.publicKey === 'string' && /^[A-Za-z0-9+/]{86}[A-Za-z0-9+/=]{2}$/.test(e.publicKey) && /^[0-9a-f]{16}$/.test(e.keyId || '')) { out.publicKey = e.publicKey; out.keyId = e.keyId; if (typeof e.keyCreated === 'string') out.keyCreated = e.keyCreated.slice(0, 30); }
        else if (out.keyStatus === 'ACTIVE') out.keyStatus = 'NONE';
        return out;
      });
  }
  function loadSaved() {
    let d = null;
    try { d = JSON.parse(localStorage.getItem(STORE_KEY) || localStorage.getItem(OLD_STORE_KEY) || 'null'); } catch (e) { d = null; }
    if (!d || (d.v !== 4 && d.v !== 5)) return false;
    const bd = cleanPoly(d.boundary); if (bd) S.boundary = bd;
    const z = cleanZones(d.zones); if (z) S.zones = z;
    if (typeof d.siteName === 'string' && d.siteName) S.siteName = d.siteName.slice(0, 60);
    S.registry = cleanRegistry(d.registry);
    if (Array.isArray(d.incidents)) S.incidents = d.incidents.filter(i => i && typeof i.id === 'string');
    if (num(d.incSeq)) S.incSeq = d.incSeq;
    if (Array.isArray(d.visits)) S.visits = d.visits.filter(v => v && num(v.day));
    if (Array.isArray(d.capsules)) S.capsules = d.capsules.filter(c => c && c.payload && c.hash && c.signature && c.cert).map(c => ({ version: c.version, payload: c.payload, hash: c.hash, signature: c.signature, cert: c.cert, alertId: c.alertId, status: c.status, original: null }));
    if (S.incidents.length) S.selectedInc = S.incidents[0].id;
    S.savedAt = d.savedUtc ? new Date(d.savedUtc) : null;
    return true;
  }
  /** Demo signing key: created once in this browser and kept in localStorage so capsules still verify after a reload.
   *  It is NOT a trusted device identity (a production build would keep the key in a secure element). */
  async function getDevice() {
    const alg = { name: 'ECDSA', namedCurve: 'P-256' }, subtle = crypto.subtle;
    try {
      const saved = JSON.parse(localStorage.getItem(KEY_KEY) || 'null');
      if (saved && saved.priv && saved.pub && saved.cert) {
        const privateKey = await subtle.importKey('jwk', saved.priv, alg, true, ['sign']);
        const publicKey = await subtle.importKey('jwk', saved.pub, alg, true, ['verify']);
        return { keyPair: { privateKey, publicKey }, cert: saved.cert };
      }
    } catch (e) { /* fall through and make a new key */ }
    const dev = await SK.createDevice('SK-DEMO-07A', SITE.id);
    dev.cert.keyStore = 'Demo key generated in this browser (not a trusted device identity)';
    try { localStorage.setItem(KEY_KEY, JSON.stringify({ priv: await subtle.exportKey('jwk', dev.keyPair.privateKey), pub: await subtle.exportKey('jwk', dev.keyPair.publicKey), cert: dev.cert })); } catch (e) { /* storage blocked: key lives for this session only */ }
    return dev;
  }

  /* ---------------- repeat suspicious observations (SK.checkRecon) ----------------
   * Similar unapproved visits are flagged for review. Similarity is not proof of the same physical drone. */
  function recordVisit(tr) {
    const pat = Object.entries(tr.patCounts).filter(([k, n]) => k !== 'UNKNOWN' && k !== 'MANOEUVRE' && n >= 6).sort((a, b) => SK.PATTERNS[b[0]].m - SK.PATTERNS[a[0]].m || b[1] - a[1])[0];
    const v = { day: S.day, hour: +hourOf(S.clockBase + tr.firstDetT).toFixed(2), time: clockStr(S.clockBase + tr.firstDetT), bearing: Math.round(SK.compass({ x: SITE.w / 2, y: SITE.h / 2 }, tr.firstPos || tr.path[0])), pattern: pat ? pat[0] : 'MANOEUVRE', zoneId: tr.bestZoneId || '—', size: tr.size, track: tr.label };
    S.visits.unshift(v);
    const r = SK.checkRecon(S.visits, v);
    v.matches = r.matches.length;
    if (r.recon) {
      const key = v.zoneId + '|' + v.pattern + '|' + Math.round(v.bearing / 45);
      v.recon = true;
      if (!S.reconFlags.has(key)) {
        S.reconFlags.add(key);
        S.reconUntilDay = S.day + 7;
        const z = zoneById(v.zoneId), msg = {};
        ['en', 'mr', 'hi'].forEach(l => { msg[l] = fill(T.recon[l], { n: r.matches.length + 1, zone: z ? z.name[l] : v.zoneId }); });
        dispatch({ type: 'RECON', msg, reason: msg.en, requiresAck: true, zoneId: v.zoneId });
      }
    }
    dirty.threat = true; persist();
  }

  /* ---------------- main loop ---------------- */
  const dirty = { all: true, setup: true, incidents: true, threat: true };
  let acc = 0, lastReal = performance.now(), lastScore = 0, lastMic = 0, lastPanel = 0, lastCam = 0;
  function loop(now) {
    const realDt = Math.min(0.25, (now - lastReal) / 1000); lastReal = now;
    if (S.running) {
      acc += realDt * S.speed;
      while (acc >= 0.1) {
        acc -= 0.1; S.t = +(S.t + 0.1).toFixed(2);
        S.tracks.forEach(tr => updateTrack(tr, 0.1));
        if (SEC) SEC.tick();
        if (S.t - lastScore >= 0.5 - 1e-6) { lastScore = S.t; scoreTick(); }
        if (S.t - lastMic >= 1 - 1e-6) { lastMic = S.t; micTick(); if (S.t - S.lastFrameT >= 1) { S.lastFrameT = S.t; captureFrame(); } }
        if (S.t - S.lastCheck >= 5 - 1e-6) { S.lastCheck = S.t; healthCheck(); }
      }
      S.tracks = S.tracks.filter(tr => !tr.done || S.t - tr.doneT < 4);
      const sc = SCENARIOS.find(s => s.id === S.scenario);
      if (sc && sc.recon && S.tracks.every(t => t.done) && S.tracks.length === 0) {
        if (S.reconNextAt === null) S.reconNextAt = S.t + 2; else if (S.t >= S.reconNextAt) { S.reconNextAt = null; reconStep(); }
      }
      if (S.pendingSeals.length) sealPending();
    }
    if (now - lastCam > 90) { lastCam = now; renderCam(); }
    if (curView === 'twin') renderTwin();
    if (now - lastPanel > 250) { lastPanel = now; renderPanels(); }
    requestAnimationFrame(loop);
  }

  /* ---------------- shared colour helpers (Digital Twin, camera view, chart) ---------------- */
  const critColor = c => c >= 3 ? COLORS.HIGH : c === 2 ? COLORS.MEDIUM : COLORS.LOW;
  function withAlpha(hex, a) { const n = parseInt(hex.slice(1), 16); return `rgba(${n >> 16 & 255},${n >> 8 & 255},${n & 255},${a})`; }
  function trackColor(tr) {
    if (tr.cls !== 'drone') return '#8f9bab';
    if (tr.auth === 'PENDING' || tr.auth === 'CONFIRMED') return COLORS.AUTH;
    return tr.score ? COLORS[tr.score.level] : COLORS.LOW;
  }

  /* ---------------- panels ---------------- */
  let curView = 'dashboard';
  function selectedTrack() {
    let tr = S.tracks.find(t => t.id === S.selectedId && t.detected);
    if (!tr) tr = S.tracks.filter(t => t.detected && t.cls === 'drone' && !t.done).sort((a, b) => (b.score ? b.score.ts : 0) - (a.score ? a.score.ts : 0))[0];
    if (!tr) tr = S.tracks.filter(t => t.detected && !t.done)[0];
    return tr;
  }
  // Operator-facing behaviour categories. The engine labels are unchanged; these are their display names.
  const BEHAVIOUR_NAME = { TRANSIT: 'Passing through', HOVER: 'Hovering', ORBIT: 'Orbiting (suspicious)', SURVEY: 'Suspicious movement (survey pattern)', APPROACH: 'Approaching', DESCENT: 'Suspicious movement (descending)', MANOEUVRE: 'Other movement', UNKNOWN: 'Just observed' };
  const behaviourName = l => BEHAVIOUR_NAME[l] || l || '—';
  function siteLevel() {
    const top = S.tracks.filter(t => t.detected && t.cls === 'drone' && !t.done && t.score && t.auth !== 'PENDING' && t.auth !== 'CONFIRMED').reduce((m, t) => Math.max(m, t.score.ts), 0);
    const attack = Object.values(S.health).some(h => h.state === 'ATTACK');
    return { attack, lv: attack ? 'ATTACK' : top >= 0.6 ? 'HIGH' : top >= 0.3 ? 'MEDIUM' : 'LOW', active: S.tracks.some(t => t.detected && !t.done && t.cls === 'drone') };
  }
  function renderPanels() {
    $('#clock').textContent = `Day ${S.day} · ${siteTime()}`;
    const sl = siteLevel();
    const pill = $('#sitePill');
    pill.className = 'pill lv-' + sl.lv; pill.lastElementChild.textContent = sl.attack ? 'SENSORS OFFLINE' : sl.lv === 'LOW' ? (sl.active ? 'LOW' : 'CLEAR') : sl.lv;
    $('#attackBanner').hidden = !sl.attack;
    if (sl.attack) $('#attackText').textContent = Object.entries(S.health).filter(([, h]) => h.state === 'ATTACK').map(([k, h]) => `${sensorName(k)}: ${h.why}`).join(' · ') + ' · detection relies on the remaining sensors';
    if (curView === 'dashboard') renderDashboard();
    if (curView === 'detection') renderDetection();
    if (curView === 'threat') renderThreat();
    if (curView === 'twin' && dirty.setup) { renderSetup(); dirty.setup = false; }
    if (curView === 'incidents' && dirty.incidents) { renderIncidents(); dirty.incidents = false; }
    if (curView === 'secure') SEC.renderIdentity();
    if (curView === 'integrity') SEC.renderIntegrity();
    applyRBAC();
    dirty.all = false;
  }
  function authPill(tr) {
    const au = authState(tr);
    const extra = au.suggestion ? ` · possible match ${esc(au.suggestion.id)}` : au.entry ? ` · ${esc(au.entry.id)}` : '';
    return `<span class="pill lv-${AUTH_CLASS[au.state]}" title="Authorisation status"><span class="dot"></span>${au.state}${extra}</span>`;
  }
  const ALERT_NAME = { HIGH: 'HIGH', MEDIUM: 'MEDIUM', ATTACK: 'SENSORS OFFLINE', ANOMALY: 'SENSOR OFFLINE', RECON: 'REPEAT', AUTH: 'REGISTRY', INFO: 'INFO',
    IDENTITY: 'UNKNOWN ID', BADSIG: 'INVALID SIGNATURE', SPOOF: 'POSSIBLE GPS SPOOFING', REPLAY: 'REPLAY', COMPROMISE: 'POSSIBLE COMPROMISE', RESTRICTED: 'RESTRICTED ZONE' };
  function alertItem(a, withAck) {
    return `<div class="item"><span class="pill lv-${a.type}" style="font-size:10.5px"><span class="dot"></span>${ALERT_NAME[a.type] || a.type}</span><span>${esc(a.msg[S.lang] || a.msg.en)}${a.incidentId ? ` <button class="linkbtn mono" data-inc="${esc(a.incidentId)}">${esc(a.incidentId)}</button>` : ''}${withAck && a.requiresAck && !a.acked ? ` <button class="btn small" data-perm="alert.ack" data-feedack="${a.id}">Acknowledge</button>` : ''}${SKVoice.SPOKEN_TYPES.includes(a.type) ? ` <button class="linkbtn" data-say="${a.id}" title="Speak this alert in ${SKVoice.LANG_NAME[S.lang]}" aria-label="Speak this alert">🔊</button>` : ''}</span><span class="when">D${a.day} ${a.time.slice(0, 5)}</span></div>`;
  }
  function renderFeed() {
    const items = S.alerts.slice(0, 40);
    setHTML($('#feed'), items.length ? items.map(a => alertItem(a, true)).join('') : '<p class="muted">Quiet sky.</p>');
  }

  /* ---------------- Module 1: Drone Detection & Tracking ---------------- */
  const PIPELINE = [
    ['Video input', () => S.inputMode === 'SIMULATION' ? ['SIMULATION', 'lv-INFO', 'scripted scenarios'] : ['NOT CONNECTED', 'lv-NORMAL', '']],
    ['Object detection (YOLO)', () => ['NOT CONNECTED', 'lv-NORMAL', 'simulation supplies box, class and confidence']],
    ['Tracking (ByteTrack)', () => ['NOT CONNECTED', 'lv-NORMAL', 'simulation supplies track IDs']],
    ['Behaviour analysis', () => ['ACTIVE', 'lv-LOW', 'trajectory rules + smoothing']],
    ['Site context (Digital Twin)', () => ['ACTIVE', 'lv-LOW', `${S.zones.length} zones`]],
    ['TISE 2.0 assessment', () => ['ACTIVE', 'lv-LOW', 'LOW / MEDIUM / HIGH']],
    ['Alert, incident, evidence', () => ['ACTIVE', 'lv-LOW', 'SHA-256 + ECDSA']]
  ];
  function renderDetection() {
    setHTML($('#pipeline'), PIPELINE.map(([n, f]) => { const [st, cls, note] = f(); return `<li><b>${n}</b><span class="pill ${cls}">${st}</span><span class="muted">${esc(note)}</span></li>`; }).join(''));
    setHTML($('#inputMode'), Object.entries(SK.INPUT_MODES).map(([k, m]) => `<button data-input="${k}" aria-pressed="${S.inputMode === k}"${m.available ? '' : ' class="unavail"'}>${m.label}${m.available ? '' : ' · not connected'}</button>`).join(''));
    $('#inputNote').textContent = SK.INPUT_MODES[S.inputMode].note;
    const rows = S.tracks.filter(t => t.detected && S.t >= t.t0 && (!t.done || S.t - t.doneT < 4));
    setHTML($('#trackTable'), rows.length ? rows.map(t => {
      const lv = t.cls === 'drone' && t.score ? t.score.level : null;
      return `<tr class="click${t.id === S.selectedId ? ' sel' : ''}" data-pick="${t.id}"><td class="mono">${esc(t.label)}</td><td>${esc(t.cls)} <span class="faint">(sim)</span></td><td class="num">${t.fused.toFixed(2)}</td>
        <td class="mono">${t.img ? `${t.img.x}, ${t.img.y}` : '<span class="faint">not in view</span>'}</td><td class="mono">${Math.round(t.pos.x)}, ${Math.round(t.pos.y)} · ${Math.round(t.alt)} m</td>
        <td>${t.cls === 'drone' ? esc(behaviourName(t.pat.label)) : '<span class="faint">not scored</span>'}</td><td>${lv ? `<span class="pill lv-${t.auth === 'CONFIRMED' ? 'AUTH' : lv}">${t.auth === 'CONFIRMED' ? 'AUTHORISED' : lv}</span>` : '—'}</td></tr>`;
    }).join('') : '<tr><td colspan="7" class="muted">No objects detected. Run a demo scenario below.</td></tr>');
    renderFeed();
  }

  function drawChart(cv, hist, title) {
    const ctx = cv.getContext('2d'), W = cv.width, H = cv.height, padL = 34, padB = 18;
    ctx.setTransform(1, 0, 0, 1, 0, 0); ctx.clearRect(0, 0, W, H);
    ctx.font = '11px ' + css('--f-mono'); ctx.fillStyle = COLORS.muted;
    const y = v => (H - padB) - v * (H - padB - 8);
    [0, 0.3, 0.6, 1].forEach(v => { ctx.strokeStyle = v === 0.3 ? withAlpha(COLORS.MEDIUM, 0.5) : v === 0.6 ? withAlpha(COLORS.HIGH, 0.5) : 'rgba(140,160,185,.15)'; ctx.setLineDash(v === 0.3 || v === 0.6 ? [4, 4] : []); ctx.beginPath(); ctx.moveTo(padL, y(v)); ctx.lineTo(W - 6, y(v)); ctx.stroke(); ctx.fillText(v.toFixed(1), 4, y(v) + 4); });
    ctx.setLineDash([]);
    if (!hist || hist.length < 2) { ctx.fillText('No scored track', padL + 8, H / 2); return; }
    const t0 = hist[0][0], t1 = Math.max(hist[hist.length - 1][0], t0 + 30), x = t => padL + (t - t0) / (t1 - t0) * (W - padL - 8);
    ctx.beginPath(); hist.forEach(([t, v], i) => i ? ctx.lineTo(x(t), y(v)) : ctx.moveTo(x(t), y(v)));
    const last = hist[hist.length - 1][1], col = last >= 0.6 ? COLORS.HIGH : last >= 0.3 ? COLORS.MEDIUM : COLORS.LOW;
    ctx.strokeStyle = col; ctx.lineWidth = 2; ctx.stroke();
    ctx.lineTo(x(hist[hist.length - 1][0]), y(0)); ctx.lineTo(x(t0), y(0)); ctx.closePath(); ctx.fillStyle = withAlpha(col, 0.12); ctx.fill();
    ctx.beginPath(); ctx.arc(x(hist[hist.length - 1][0]), y(last), 3.5, 0, 7); ctx.fillStyle = col; ctx.fill();
    ctx.fillStyle = COLORS.muted; ctx.fillText(`${Math.round(t1 - t0)} s`, W - 40, H - 4); ctx.fillText('0 s', padL, H - 4);
  }


  /* ---------------- evidence verification display ---------------- */
  function showVerify(out, r) {
    out.innerHTML = `<ul class="steps-list">${r.steps.map(s => `<li><span class="${s.ok ? 'ok' : 'bad'}">${s.ok ? '✓' : '✗'}</span><span>${esc(s.step)} <span class="hash">${esc(s.detail)}</span></span></li>`).join('')}</ul>
      <div style="margin-top:6px;font-family:var(--f-display);font-size:20px;font-weight:700" class="${r.ok ? 'ok' : 'bad'}">${r.ok ? 'PASS · unchanged since it was captured by this demo key' : 'FAIL · content or key does not match what was signed'}</div>`;
  }
  /** Tamper demonstration (Admin): change one byte of the first stored frame, or restore it. */
  function toggleTamper(c) {
    if (!c || !need('evidence.tamper')) return;
    const p = c.payload;
    if (!c.original) {
      c.original = p.frames[0] || p.reason.en;
      if (p.frames[0]) { const s0 = p.frames[0], k = Math.floor(s0.length * 0.6); p.frames[0] = s0.slice(0, k) + (s0[k] === 'A' ? 'B' : 'A') + s0.slice(k + 1); }
      else p.reason.en = p.reason.en.replace(/\d/, d => String((+d + 1) % 10));
      access('tamper demo: changed one byte', p.capsuleId); toast('One byte of the evidence was changed. Now verify it.');
    } else {
      if (p.frames[0]) p.frames[0] = c.original; else p.reason.en = c.original;
      c.original = null; access('tamper demo: restored original', p.capsuleId); toast('Original evidence restored.');
    }
    c.lastVerify = undefined; c.verifyView = null; dirty.incidents = true; renderPanels();
  }

  const compassWord = b => ['N', 'NE', 'E', 'SE', 'S', 'SW', 'W', 'NW'][Math.round(((b % 360) + 360) % 360 / 45) % 8];
  function renderVisits() {
    setHTML($('#visitTable'), S.visits.length ? S.visits.map(v => `<tr${v.recon ? ' class="sel"' : ''}><td>Day ${v.day}</td><td class="mono">${v.time.slice(0, 5)}</td><td>${compassWord(v.bearing)}</td><td>${esc(behaviourName(v.pattern))}</td><td>${esc((zoneById(v.zoneId) || { name: { en: v.zoneId } }).name.en)}</td><td>${v.recon ? '<span class="pill lv-RECON"><span class="dot"></span>REVIEW · possible repeat</span>' : v.matches ? v.matches + ' similar' : '—'}</td></tr>`).join('') : '<tr><td colspan="6" class="muted">No unapproved visits yet. The "Repeat visits" scenario shows the review alert.</td></tr>');
  }
  /* ---------------- Module 3: Site Digital Twin (SVG) ----------------
   * The same zone data TISE scores against (site coordinates, approximate metres on a demo layout).
   * Admin: select a zone and drag its corners, draw a new zone, or edit the site boundary. Guard: view only. */
  const BOUNDARY_ID = '__boundary';
  let editZoneId = null, pendingPoly = null;
  const editPoly = () => editZoneId === BOUNDARY_ID ? S.boundary : (zoneById(editZoneId) || {}).poly;
  const twin = { mode: 'select', draft: [], drag: null, last: 0 };
  const r1 = v => Math.round(v * 10) / 10;
  const ptsAttr = poly => poly.map(p => `${r1(p.x)},${r1(p.y)}`).join(' ');
  /** Where each active drone track is relative to each zone: inside / near (within alert range) / clear. */
  function zoneStatuses() {
    const live = S.tracks.filter(t => t.detected && !t.done && t.cls === 'drone' && S.t >= t.t0);
    return S.zones.map(z => {
      let st = 'clear', who = [];
      live.forEach(t => { const d = SK.distToPoly(t.pos, z.poly); if (d === 0) { st = 'inside'; who.push(t.label); } else if (d <= z.buffer + z.R0) { if (st !== 'inside') st = 'near'; who.push(t.label); } });
      return { z, st, who };
    });
  }
  function renderTwin(force) {
    const svg = $('#twinSvg'); if (!svg) return;
    const now = performance.now(); if (!force && now - twin.last < 120) return; twin.last = now;
    const clock = nowClock(), statuses = zoneStatuses(), C = COLORS;
    let h = `<rect x="0" y="0" width="${SITE.w}" height="${SITE.h}" fill="${C.land}"/>`;
    h += `<rect x="0" y="${SITE.river.y0}" width="${SITE.w}" height="${SITE.river.y1 - SITE.river.y0}" fill="${C.water}"/><text x="6" y="13" class="tw-small" fill="#6cc7e6" opacity=".6">River</text>`;
    h += `<rect x="0" y="${SITE.road.y0}" width="${SITE.w}" height="${SITE.road.y1 - SITE.road.y0}" fill="${C.road}"/><text x="${SITE.w - 30}" y="${SITE.road.y0 + 11}" class="tw-small" fill="#c8d2e1" opacity=".5">Road</text>`;
    SITE.trees.forEach(t => { h += `<rect x="${t.x0}" y="${t.y0}" width="${t.x1 - t.x0}" height="${t.y1 - t.y0}" rx="14" fill="${C.tree}"/><text x="${t.x0 + 4}" y="${t.y1 - 4}" class="tw-small" fill="#8cc8a0" opacity=".7">Trees</text>`; });
    if (S.boundary) h += `<polygon points="${ptsAttr(S.boundary)}" fill="none" stroke="${C.accent}" stroke-opacity="${editZoneId === BOUNDARY_ID ? 1 : 0.55}" stroke-width="${editZoneId === BOUNDARY_ID ? 1.6 : 1}" stroke-dasharray="6 4"/><text x="${S.boundary[S.boundary.length - 1].x + 4}" y="${S.boundary[S.boundary.length - 1].y - 4}" class="tw-small" fill="${C.accent}" opacity=".8">Protected site boundary</text>`;
    // approved flight areas from the registry (zone + alert boundary), only while the approval is active
    const hNow = hourOf(clock), today = isoDate(siteDate());
    S.registry.forEach(e => {
      const z = zoneById(e.zoneId), f = SK.hhmm(e.from), to = SK.hhmm(e.to);
      if (!z || e.status !== 'Approved' || e.date !== today || !(f <= to ? hNow >= f && hNow < to : hNow >= f || hNow < to)) return;
      const xs = z.poly.map(q => q.x), ys = z.poly.map(q => q.y), m = z.buffer, x0 = Math.min(...xs) - m, y0 = Math.min(...ys) - m;
      h += `<rect x="${r1(x0)}" y="${r1(y0)}" width="${r1(Math.max(...xs) + m - x0)}" height="${r1(Math.max(...ys) + m - y0)}" fill="none" stroke="${C.AUTH}" stroke-dasharray="3 3" stroke-width=".9" pointer-events="none"/><text x="${r1(x0 + 3)}" y="${r1(y0 + 8)}" class="tw-small" fill="${C.AUTH}" pointer-events="none">approved flight ${esc(e.id)}</text>`;
    });
    statuses.forEach(({ z, st, who }) => {
      const crit = SK.zoneCriticality(z, clock), col = critColor(crit), sel = z.id === editZoneId, pts = ptsAttr(z.poly), c = SK.centroid(z.poly);
      h += `<polygon points="${pts}" fill="none" stroke="${col}" stroke-opacity=".09" stroke-width="${z.buffer * 2}" stroke-linejoin="round" pointer-events="none"/>`;
      h += `<polygon points="${pts}" fill="${col}" fill-opacity="${st === 'clear' ? 0.16 : 0.3}" data-zid="${z.id}" class="tw-zone"/>`;
      if (z.type === 'public') h += `<polygon points="${pts}" fill="none" stroke="${col}" stroke-width="1.2" stroke-dasharray="4 3" pointer-events="none"/>`;
      else if (z.type === 'infrastructure') h += `<polygon points="${pts}" fill="none" stroke="${col}" stroke-width="3" pointer-events="none"/><polygon points="${pts}" fill="none" stroke="${C.land}" stroke-width="1" pointer-events="none"/>`;
      else h += `<polygon points="${pts}" fill="none" stroke="${col}" stroke-width="1.8" pointer-events="none"/>`;
      if (st !== 'clear') h += `<polygon points="${pts}" fill="none" stroke="${st === 'inside' ? C.HIGH : C.MEDIUM}" stroke-width="2.4" stroke-dasharray="2 2" pointer-events="none"/>`;
      h += `<text x="${r1(c.x)}" y="${r1(c.y - 2)}" text-anchor="middle" class="tw-name" pointer-events="none">${esc(z.name.en)}</text>`;
      h += `<text x="${r1(c.x)}" y="${r1(c.y + 7)}" text-anchor="middle" class="tw-small" fill="#c9d6e6" pointer-events="none">C${crit} · ${esc((ZONE_TYPES[z.type] || '').split(' ')[0])}</text>`;
      if (st !== 'clear') h += `<text x="${r1(c.x)}" y="${r1(c.y + 16)}" text-anchor="middle" class="tw-small tw-bold" fill="${st === 'inside' ? C.HIGH : C.MEDIUM}" pointer-events="none">${st === 'inside' ? 'DRONE INSIDE' : 'DRONE NEAR'} · ${esc(who.join(', '))}</text>`;
      if (sel) h += `<polygon points="${pts}" fill="none" stroke="#fff" stroke-width="1" stroke-dasharray="3 2" pointer-events="none"/>`;
    });
    // corner handles of the zone or boundary being edited (Admin)
    const ep = editPoly();
    if (ep && twin.mode === 'select' && can('zone.edit')) ep.forEach((p, i) => { h += `<circle cx="${r1(p.x)}" cy="${r1(p.y)}" r="4.5" class="tw-handle" data-v="${i}"/>`; });
    // cameras and acoustic sensors: coverage and Online / Offline status (simulated sensors)
    S.sensors.cams.forEach(cm => {
      const on = sensorOnline(cm.id), col = on ? C.accent : C.HIGH, a1 = (cm.heading - cm.fov / 2) * Math.PI / 180, a2 = (cm.heading + cm.fov / 2) * Math.PI / 180;
      h += `<path d="M${cm.x} ${cm.y}L${r1(cm.x + cm.range * Math.cos(a1))} ${r1(cm.y + cm.range * Math.sin(a1))}A${cm.range} ${cm.range} 0 0 1 ${r1(cm.x + cm.range * Math.cos(a2))} ${r1(cm.y + cm.range * Math.sin(a2))}Z" fill="${col}" fill-opacity="${on ? 0.035 : 0.06}" stroke="${col}" stroke-opacity=".25" stroke-width=".6" pointer-events="none"/>`;
      h += `<rect x="${cm.x - 3.5}" y="${cm.y - 3.5}" width="7" height="7" fill="${col}" pointer-events="none"/><text x="${cm.x + 6}" y="${cm.y - 4}" class="tw-small tw-bold" fill="${col}" pointer-events="none">${cm.id.toUpperCase()} · ${on ? 'ONLINE' : 'OFFLINE'}</text>`;
    });
    S.sensors.mics.forEach(mc => {
      const on = sensorOnline(mc.id), col = on ? C.accent : C.HIGH;
      h += `<circle cx="${mc.x}" cy="${mc.y}" r="${mc.range}" fill="none" stroke="${col}" stroke-opacity=".22" stroke-dasharray="2 3" stroke-width=".6" pointer-events="none"/><circle cx="${mc.x}" cy="${mc.y}" r="3.2" fill="${col}" pointer-events="none"/><text x="${mc.x + 5}" y="${mc.y + 2.5}" class="tw-small tw-bold" fill="${col}" pointer-events="none">${mc.id === 'micA' ? 'NODE A' : 'NODE B'} · ${on ? 'ONLINE' : 'OFFLINE'}</text>`;
    });
    // drone tracks: trajectory, position, ID, risk marker
    S.tracks.forEach(tr => {
      if (S.t < tr.t0 || !tr.detected || !tr.samples.length) return;
      const col = trackColor(tr), lv = tr.cls !== 'drone' ? null : tr.score ? tr.score.level : 'LOW';
      h += `<polyline points="${tr.samples.filter((_, i) => i % 2 === 0).map(s => `${r1(s.x)},${r1(s.y)}`).join(' ')}" fill="none" stroke="${col}" stroke-width="1.2" stroke-opacity="${tr.done ? 0.35 : 0.85}" pointer-events="none"/>`;
      const p = tr.pos;
      if (tr.score && tr.score.eta !== null && tr.score.eta > 0 && lv !== 'LOW' && !tr.done) { const c = SK.centroid(tr.score.best.zone.poly); h += `<line x1="${r1(p.x)}" y1="${r1(p.y)}" x2="${r1(c.x)}" y2="${r1(c.y)}" stroke="${C.HIGH}" stroke-opacity=".6" stroke-dasharray="2 2" pointer-events="none"/>`; }
      if (tr.cls === 'drone') {
        if (lv === 'HIGH') h += `<circle cx="${r1(p.x)}" cy="${r1(p.y)}" r="9" fill="none" stroke="${col}" stroke-opacity=".6"/>`;
        h += `<circle cx="${r1(p.x)}" cy="${r1(p.y)}" r="5" fill="${col}" stroke="#08121c" stroke-width="1.2" data-tid="${tr.id}" class="tw-track"/>`;
        if (tr.id === S.selectedId) h += `<circle cx="${r1(p.x)}" cy="${r1(p.y)}" r="12" fill="none" stroke="#fff" stroke-width=".8"/>`;
        const au = authState(tr).state, txt = `${tr.label} · ${tr.auth === 'PENDING' || tr.auth === 'CONFIRMED' ? (tr.auth === 'CONFIRMED' ? 'AUTHORISED' : 'POSSIBLE MATCH') : lv}${au === 'UNAUTHORISED' ? ' · UNAUTHORISED' : ''}`;
        const lx = Math.min(SITE.w - txt.length * 4.4 - 4, p.x + 9), ly = Math.max(10, p.y - 8);
        h += `<rect x="${r1(lx - 2)}" y="${r1(ly - 8)}" width="${r1(txt.length * 4.4 + 6)}" height="11" rx="2" fill="#08121c" fill-opacity=".85" pointer-events="none"/><text x="${r1(lx + 1)}" y="${r1(ly)}" class="tw-small tw-bold" fill="${col}" pointer-events="none">${esc(txt)}</text>`;
      } else h += `<path d="M${r1(p.x - 3)} ${r1(p.y - 1.5)}L${r1(p.x)} ${r1(p.y + 1)}L${r1(p.x + 3)} ${r1(p.y - 1.5)}" fill="none" stroke="${col}" pointer-events="none"/>`;
    });
    if (SEC) h += SEC.twinOverlay(C, r1); // v5.2: beacon GPS vs observed position
    // zone being drawn
    const dp = twin.mode === 'draw' ? twin.draft : pendingPoly || [];
    if (dp.length) {
      h += `<polyline points="${ptsAttr(dp)}${pendingPoly ? ' ' + r1(dp[0].x) + ',' + r1(dp[0].y) : ''}" fill="${pendingPoly ? C.accent : 'none'}" fill-opacity=".2" stroke="${C.accent}" stroke-width="1.4" stroke-dasharray="4 3" pointer-events="none"/>`;
      dp.forEach((p, i) => { h += `<circle cx="${r1(p.x)}" cy="${r1(p.y)}" r="3.5" fill="${C.accent}" pointer-events="none"/><text x="${r1(p.x + 5)}" y="${r1(p.y - 4)}" class="tw-small" fill="${C.accent}" pointer-events="none">${i + 1}</text>`; });
    }
    h += `<line x1="${SITE.w - 70}" y1="${SITE.h - 30}" x2="${SITE.w - 20}" y2="${SITE.h - 30}" stroke="#9fb0c4"/><text x="${SITE.w - 57}" y="${SITE.h - 33}" class="tw-small" fill="#9fb0c4">≈ 50 m</text>`;
    h += `<path d="M${SITE.w - 12} 44L${SITE.w - 16} 54L${SITE.w - 8} 54Z" fill="#9fb0c4"/><text x="${SITE.w - 14.5}" y="41" class="tw-small" fill="#9fb0c4">N</text>`;
    h += `<text x="6" y="${SITE.h - 6}" class="tw-small" fill="#9fb0c4">${esc(SITE.layoutNote || 'Demo layout')} · site coordinates · tracks: SIMULATION</text>`;
    setHTML(svg, h);
  }
  function svgPoint(svg, e) {
    const m = svg.getScreenCTM(); if (!m) return { x: 0, y: 0 };
    const pt = new DOMPoint(e.clientX, e.clientY).matrixTransform(m.inverse());
    return { x: Math.max(0, Math.min(SITE.w, Math.round(pt.x))), y: Math.max(0, Math.min(SITE.h, Math.round(pt.y))) };
  }
  function setTwinMode(mode) {
    if (mode === 'draw' && !need('zone.edit')) return;
    twin.mode = mode; twin.draft = [];
    if (mode === 'draw') { editZoneId = null; pendingPoly = null; showZoneForm(false); }
    $$('#twinMode [data-mode]').forEach(b => b.setAttribute('aria-pressed', b.dataset.mode === mode ? 'true' : 'false'));
    updateTwinTools(); renderTwin(true);
  }
  function updateTwinTools() {
    const drawing = twin.mode === 'draw';
    $('#twinFinish').hidden = !drawing; $('#twinFinish').disabled = twin.draft.length < 3; $('#twinCancel').hidden = !drawing;
    $('#twinHint').textContent = drawing ? (twin.draft.length ? `${twin.draft.length} corner${twin.draft.length > 1 ? 's' : ''}. Keep clicking, then Finish zone (3 or more corners).` : 'Click on the map to place the first corner of the new zone.')
      : editZoneId === BOUNDARY_ID ? 'Drag the corner handles to move the protected site boundary.'
      : can('zone.edit') ? 'Click a zone to edit it; drag its corner handles to reshape it. Click a drone to select it.' : 'Click a zone to see its details. Drones and their tracks are shown relative to the zones.';
    $('#twinSvg').classList.toggle('drawing', drawing);
  }
  function finishDraft() {
    if (twin.draft.length < 3) return;
    pendingPoly = twin.draft.slice(); twin.draft = []; twin.mode = 'select';
    $$('#twinMode [data-mode]').forEach(b => b.setAttribute('aria-pressed', b.dataset.mode === 'select' ? 'true' : 'false'));
    editZoneId = null; showZoneForm(true, null); updateTwinTools(); renderTwin(true);
  }
  const FAIL_TESTS = { cam1: ['cover', 'Cover lens'], micA: ['power', 'Cut power'] };
  function renderSetup() {
    setHTML($('#zoneList'), S.zones.map(z => `<tr class="click${z.id === editZoneId ? ' sel' : ''}" data-zone="${z.id}"><td><span style="color:${critColor(z.c)}">■</span> ${esc(z.name.en)} <span class="muted">${esc(z.name.mr)}</span></td><td>${esc(ZONE_TYPES[z.type] || '—')}</td><td class="num">${z.c}</td><td class="num">${z.buffer} m</td></tr>`).join(''));
    setHTML($('#sensorTable'), ['cam1', 'cam2', 'micA', 'micB'].map(id => {
      const h = S.health[id], on = h.state === 'HEALTHY', ft = FAIL_TESTS[id];
      return `<tr><td>${sensorName(id)}<div class="faint">${id.startsWith('cam') ? (id === 'cam1' ? 'simulated picture' : 'simulated, no picture') : 'simulated audio level'}</div></td>
        <td><span class="pill lv-${on ? 'LOW' : 'HIGH'}"><span class="dot"></span>${on ? 'ONLINE' : 'OFFLINE'}</span>${h.why ? `<div class="muted small">${esc(h.why)}</div>` : ''}</td>
        <td data-roles="Admin"${S.role === 'Admin' ? '' : ' hidden'}>${ft ? `<button class="btn small attack" data-perm="sensor.test" data-fail="${ft[0]}" aria-pressed="${S.attacks[ft[0]]}">${S.attacks[ft[0]] ? 'Restore' : ft[1]}</button>` : '<span class="faint">—</span>'}</td></tr>`;
    }).join(''));
    if (document.activeElement !== $('#siteInput')) $('#siteInput').value = S.siteName;
    $('#siteSavedAt').textContent = S.savedAt ? `Last saved in this browser at ${S.savedAt.toLocaleTimeString()}.` : 'Not saved yet.';
  }
  function editBoundary() {
    if (!need('zone.edit')) return;
    if (twin.mode === 'draw') setTwinMode('select');
    editZoneId = editZoneId === BOUNDARY_ID ? null : BOUNDARY_ID; pendingPoly = null; showZoneForm(false);
    $('#twinBoundary').textContent = editZoneId === BOUNDARY_ID ? 'Done editing boundary' : 'Edit site boundary';
    updateTwinTools(); renderTwin(true);
  }
  function editZone(id) {
    editZoneId = id; pendingPoly = null; if (twin.mode === 'draw') setTwinMode('select');
    $('#twinBoundary').textContent = 'Edit site boundary'; updateTwinTools();
    const z = zoneById(id); showZoneForm(true, z); renderTwin(true);
  }
  function showZoneForm(show, z) {
    $('#zoneFields').hidden = !show; $('#zoneActions').hidden = !show; $('#zoneFormHint').hidden = show;
    $('#zDelete').hidden = !editZoneId || editZoneId === BOUNDARY_ID;
    if (show) {
      $('#zNameEn').value = z ? z.name.en : ''; $('#zNameMr').value = z ? z.name.mr : '';
      $('#zType').value = z ? (z.type || 'infrastructure') : 'restricted';
      $('#zC').value = String(z ? z.c : 3); $('#zBuf').value = z ? z.buffer : 30; $('#zBufV').textContent = $('#zBuf').value + ' m';
      if (!z) $('#zNameEn').focus();
    }
    dirty.setup = true;
  }
  function saveZone() {
    const c = +$('#zC').value, buffer = +$('#zBuf').value, type = $('#zType').value, en = $('#zNameEn').value.trim() || 'New zone', mr = $('#zNameMr').value.trim() || en;
    if (editZoneId && editZoneId !== BOUNDARY_ID) { const z = zoneById(editZoneId); Object.assign(z, { c, buffer, type, name: { en, mr, hi: z.name.hi || mr } }); toast(`Zone "${en}" updated · criticality ${c}`); }
    else if (pendingPoly) { S.zones.push({ id: 'z' + Date.now().toString(36), type, c, buffer, R0: 50, poly: pendingPoly, name: { en, mr, hi: mr } }); toast(`Zone "${en}" added · criticality ${c}`); }
    access('zone saved: ' + en);
    pendingPoly = null; editZoneId = null; showZoneForm(false); dirty.setup = true; persist(); renderTwin(true);
  }
  function exportSite() {
    saveFile(`skykavach-site-${isoDate(new Date())}.json`, JSON.stringify({ type: 'skykavach-site', v: 5, exportedUtc: new Date().toISOString(), note: 'Demo layout, approximate metres (site coordinates)', siteName: S.siteName, boundary: S.boundary, zones: S.zones, sensors: S.sensors, registry: S.registry }, null, 1), 'application/json');
  }
  async function importSite(file) {
    let d; try { d = JSON.parse(await file.text()); } catch (e) { toast('That file is not valid JSON.'); return; }
    if (!d || d.type !== 'skykavach-site') { toast('Not a SkyKavach site file.'); return; }
    const z = cleanZones(d.zones); if (!z) { toast('The file has no valid zones.'); return; }
    S.zones = z; if (typeof d.siteName === 'string' && d.siteName) S.siteName = d.siteName.slice(0, 60);
    const bd = cleanPoly(d.boundary); if (bd) S.boundary = bd;
    if (Array.isArray(d.registry)) S.registry = cleanRegistry(d.registry);
    $('#siteName').textContent = S.siteName; editZoneId = null; pendingPoly = null; showZoneForm(false);
    access('imported site file'); toast(`Site loaded: ${S.zones.length} zones, ${S.registry.length} registry entries`);
    persist(); dirty.all = true; dirty.setup = true; renderTwin(true);
  }

  /* ---------------- Dashboard ---------------- */
  function renderDashboard() {
    const sl = siteLevel();
    const drones = S.tracks.filter(t => t.detected && !t.done && t.cls === 'drone'), others = S.tracks.filter(t => t.detected && !t.done && t.cls !== 'drone');
    const byLv = { HIGH: 0, MEDIUM: 0, LOW: 0 }; drones.forEach(t => { byLv[t.score ? t.score.level : 'LOW']++; });
    const auth = drones.filter(t => authState(t).state === 'AUTHORISED').length, unauth = drones.filter(t => authState(t).state === 'UNAUTHORISED').length;
    const open = S.incidents.filter(i => !i.decision);
    const offline = ['cam1', 'cam2', 'micA', 'micB'].filter(id => !sensorOnline(id)).length;
    const statusWord = drones.length ? `${drones.length} DRONE${drones.length > 1 ? 'S' : ''} DETECTED` : 'MONITORING';
    setHTML($('#ovStatus'), `<div class="eyebrow">Detection status</div><div class="tile-big tile-mid" style="color:${drones.length ? COLORS[sl.lv === 'ATTACK' ? 'HIGH' : sl.lv] || COLORS.LOW : COLORS.LOW}">${statusWord}</div>
      <div class="muted small">${esc(S.siteName)}<br>Input <b>SIMULATION</b> · video detector not connected${offline ? `<br><span class="bad">${offline} sensor${offline > 1 ? 's' : ''} offline</span>` : ''}</div>`);
    setHTML($('#ovTracks'), `<div class="eyebrow">Active drone observations</div><div class="tile-big">${drones.length}</div>
      <div class="muted small">${auth} authorised · ${unauth} unauthorised · ${drones.length - auth - unauth} unverified${others.length ? `<br>${others.length} other object${others.length > 1 ? 's' : ''} (birds) shown, not scored` : ''}</div>`);
    setHTML($('#ovThreat'), `<div class="eyebrow">Threat levels now</div>
      <div class="row" style="margin:6px 0"><span class="pill lv-HIGH">HIGH ${byLv.HIGH}</span><span class="pill lv-MEDIUM">MEDIUM ${byLv.MEDIUM}</span><span class="pill lv-LOW">LOW ${byLv.LOW}</span></div>
      <div class="muted small">${open.length} incident${open.length === 1 ? '' : 's'} awaiting review · ${S.incidents.length} recorded</div>
      <button class="btn small" data-goto="threat" style="margin-top:6px">Threat details →</button>`);
    setHTML($('#ovSensors'), `<div class="eyebrow">Cameras and sensors</div><ul class="senslist">${['cam1', 'cam2', 'micA', 'micB'].map(id => { const on = sensorOnline(id); return `<li><span>${sensorName(id)}</span><span class="muted">simulated</span><span class="pill lv-${on ? 'LOW' : 'HIGH'}">${on ? 'ONLINE' : 'OFFLINE'}</span></li>`; }).join('')}
      <li><span>Real cameras / RTSP</span><span class="muted">hardware</span><span class="pill lv-NORMAL">NOT CONNECTED</span></li></ul>`);
    setHTML($('#ovSecure'), SEC.dashboardTile());
    const imp = S.alerts.filter(a => !a.info && IMPORTANT.includes(a.type)).slice(0, 6);
    setHTML($('#ovAlerts'), imp.length ? imp.map(a => alertItem(a, false)).join('') : '<p class="muted">No alerts. Run a scenario from Drone Detection &amp; Tracking.</p>');
    setHTML($('#ovIncidents'), S.incidents.length ? S.incidents.slice(0, 5).map(i => `<tr class="click" data-inc="${esc(i.id)}"><td class="mono">${esc(i.id)}</td><td class="mono">D${i.day} ${esc((i.siteTime || '').slice(0, 5))}</td><td>${esc(zoneName(zoneById(i.zoneId)))}</td><td><span class="pill lv-${i.level}">${i.level}</span></td><td>${i.decision ? esc(i.decision) : '<span class="warn">Awaiting review</span>'}</td></tr>`).join('') : '<tr><td colspan="5" class="muted">No incidents yet. A MEDIUM or HIGH alert opens one.</td></tr>');
  }

  /* ---------------- Module 2: Threat Intelligence (TISE 2.0, registry, repeat observations) ---------------- */
  let intelFor = null;
  function renderThreat() {
    const list = S.tracks.filter(t => t.detected && t.cls === 'drone');
    let tr = selectedTrack(); if (tr && tr.cls !== 'drone') tr = list[0];
    setHTML($('#trackSel'), list.length ? list.map(t => `<button class="chip${tr && t.id === tr.id ? ' on' : ''}" data-pick="${t.id}">${esc(t.label)} <span class="pill lv-${t.score ? t.score.level : 'LOW'}">${t.score ? t.score.level : '…'}</span>${t.done ? ' <span class="faint">ended</span>' : ''}</button>`).join('') : '');
    const body = $('#intelBody');
    if (!tr || !tr.score) { intelFor = null; setHTML(body, '<p class="muted">No drone observed yet. Run a scenario from <b>Drone Detection &amp; Tracking</b>. All observations in this build are SIMULATION.</p>'); }
    else {
      if (intelFor !== tr.id) { intelFor = tr.id; body._h = null; body.innerHTML = '<div id="ixHead"></div><div id="ixAuth" class="ixblock"></div><div id="ixFactors" class="ixblock"></div><div id="ixReasons" class="ixblock"></div><div id="ixAction"></div>'; }
      const ex = explainFor(tr), b = tr.score.best, z = b.zone, au = authState(tr), lv = tr.score.level;
      setHTML($('#ixHead'), `<div class="threat-head"><div class="bigLevel" style="color:${COLORS[lv]}">${lv}</div>
        <div class="muted" style="font-size:13px;line-height:1.5">${esc(tr.label)} · <span class="src-badge small-badge">SIMULATION</span><br>Threat score <b class="mono">${tr.score.ts.toFixed(2)}</b> of 1.00 · peak ${tr.maxTs.toFixed(2)}</div></div>
        <div class="tsbar"><div class="fill" style="width:${tr.score.ts * 100}%;background:${COLORS[lv]}"></div><div class="mark" style="left:30%"></div><div class="mark" style="left:60%"></div></div>
        <div class="reason">${esc(ex.summary)}</div>
        <dl class="kv ctx"><dt>Observed behaviour</dt><dd>${esc(behaviourName(tr.pat.label))} <span class="faint">(${tr.pat.label}, steadied over 3.5 s)</span></dd>
        <dt>Relevant zone</dt><dd>${esc(zoneName(z))} · ${esc(ZONE_TYPES[z.type] || '')} · criticality ${b.C}</dd>
        <dt>Distance to zone edge</dt><dd>${b.d < 1 ? 'over the zone' : '≈ ' + Math.round(b.d) + ' m'} (alert distance ${z.buffer} m)</dd>
        <dt>Time within alert range</dt><dd>${Math.round(b.dwell)} s</dd>
        <dt>Heading</dt><dd>${b.d <= z.buffer ? 'inside the alert distance' : ['ORBIT', 'HOVER'].includes(tr.pat.label) ? 'circling or hovering nearby (counts as facing the zone)' : tr.score.eta !== null && tr.score.eta > 0 ? 'towards the zone, ≈ ' + Math.round(tr.score.eta) + ' s away' : 'not closing on the zone'}</dd>
        <dt>Site posture</dt><dd>${esc(tr.score.posture.replace('_', ' '))}</dd></dl>
        <p class="note">Distances and times come from a simulated track on a demo layout and are approximate.</p>`);
      const opts = S.registry.map(e => `<option value="${esc(e.id)}"${(S.matchPick || tr.regId || tr.permitId) === e.id ? ' selected' : ''}>${esc(e.id)} · ${esc(e.droneId)} · ${esc(zoneName(zoneById(e.zoneId)))}</option>`).join('');
      setHTML($('#ixAuth'), `<h3>Authorisation</h3><div class="row" style="margin:6px 0">${authPill(tr)}</div>${SEC.authNote(tr)}
        ${au.entry ? `<div class="muted small">Matched to <b>${esc(au.entry.id)}</b>: ${esc(au.entry.droneId)}, ${esc(au.entry.operator)}, ${esc(au.entry.purpose)}</div><ul class="steps-list">${au.checks.map(c => `<li><span class="${c.ok ? 'ok' : 'bad'}">${c.ok ? '✓' : '✗'}</span><span>${esc(c.label)} <span class="faint">${esc(c.detail)}</span></span></li>`).join('')}</ul>`
          : au.suggestion ? `<div class="small">Place and time fit approved flight <b>${esc(au.suggestion.id)}</b> (${esc(au.suggestion.operator)}). Confirm only after checking with the operator or on camera.</div>`
          : '<div class="muted small">No registry entry matched. UNVERIFIED does not mean hostile: it means no approval is on record for this observation.</div>'}
        <div class="row" style="margin-top:8px">${S.registry.length ? `<select class="compact" id="matchSel" data-perm="registry.match">${opts}</select><button class="btn small primary" data-perm="registry.match" data-match="${tr.id}">Match to entry</button>` : '<span class="muted small">Registry is empty.</span>'}${tr.regId ? `<button class="btn small" data-perm="registry.match" data-unmatch="${tr.id}">Clear match</button>` : ''}</div>`);
      setHTML($('#ixFactors'), `<h3>TISE 2.0 factors</h3><div class="tablewrap"><table class="factors"><thead><tr><th>Factor</th><th class="num">Value</th><th>What it means</th><th>For this track</th></tr></thead><tbody>
        ${ex.factors.map(f => `<tr><td><b>${f.k}</b> · ${esc(f.name)}<div class="faint">${esc(f.range)}</div></td><td class="num">${(+f.v).toFixed(2)}</td><td class="muted">${esc(f.meaning)}</td><td>${esc(f.text)}</td></tr>`).join('')}
        ${SEC.threatNote(tr)}<tr><td><b>Score</b></td><td class="num">${tr.score.ts.toFixed(2)}</td><td class="muted" colspan="2">S = C × P × D × H × M × K = ${b.S.toFixed(2)}${tr.score.integrity ? ` × I ${tr.score.integrity.I}` : ''}; score = min(1, S ÷ 3). MEDIUM from 0.30, HIGH from 0.60 (prototype thresholds).</td></tr></tbody></table></div>`);
      setHTML($('#ixReasons'), `<div class="grid-2"><div><h3>Raising the risk</h3>${ex.raising.length ? `<ul class="reasons up">${ex.raising.map(r => `<li>${esc(r)}</li>`).join('')}</ul>` : '<p class="muted small">Nothing significant.</p>'}</div>
        <div><h3>Keeping it lower</h3>${ex.lowering.length ? `<ul class="reasons down">${ex.lowering.map(r => `<li>${esc(r)}</li>`).join('')}</ul>` : '<p class="muted small">Nothing significant.</p>'}</div></div>`);
      setHTML($('#ixAction'), `<div class="reason action"><b>Recommended for human review:</b> ${esc(ex.action)}<div class="muted small" style="margin-top:4px">SkyKavach gives a recommendation. It does not decide whether a drone is hostile or what its operator intends.</div></div>`);
    }
    drawChart($('#chart'), tr && tr.score ? tr.history : null, tr && tr.label);
    renderRegistry(); renderVisits();
  }
  function renderRegistry() {
    setHTML($('#regList'), S.registry.length ? S.registry.map(e => `<tr><td class="mono">${esc(e.id)}<div class="faint">${esc(e.droneId)}</div></td><td>${esc(e.operator)}<div class="faint">${esc(e.purpose || '')}</div></td><td>${esc(zoneName(zoneById(e.zoneId)))}</td><td class="mono">${esc(e.date)}<br>${esc(e.from)}–${esc(e.to)}</td><td><span class="pill lv-${e.status === 'Approved' ? 'AUTH' : e.status === 'Pending' ? 'MEDIUM' : 'NORMAL'}">${esc(e.status)}</span></td>
      <td><div class="row"><button class="btn small" data-perm="registry.edit" data-regtoggle="${esc(e.id)}">${e.status === 'Approved' ? 'Revoke' : 'Approve'}</button><button class="btn small danger" data-perm="registry.edit" data-regdel="${esc(e.id)}">Delete</button></div></td></tr>`).join('') : '<tr><td colspan="6" class="muted">No approved flights.</td></tr>');
    setHTML($('#rZone'), S.zones.map(z => `<option value="${esc(z.id)}">${esc(z.name.en)}</option>`).join(''));
    if (!$('#rDate').value) $('#rDate').value = isoDate(siteDate());
  }
  function addRegistryEntry() {
    if (!need('registry.edit')) return;
    const e = { id: 'AUTH-' + String(Math.max(114, ...S.registry.map(x => +String(x.id).replace(/\D/g, '') || 0)) + 1), droneId: $('#rDrone').value.trim(), operator: $('#rOp').value.trim(), purpose: $('#rPurpose').value.trim(),
      zoneId: $('#rZone').value, date: $('#rDate').value, from: $('#rFrom').value, to: $('#rTo').value, status: $('#rStatus').value };
    const probs = SK.validateRegistryEntry(e, S.zones);
    if (probs.length) { $('#rErr').textContent = probs.join('. ') + '.'; return; }
    $('#rErr').textContent = ''; S.registry.push(e); ['#rDrone', '#rOp', '#rPurpose'].forEach(sel => { $(sel).value = ''; });
    access('registry entry added', e.id); toast(`Approved flight ${e.id} added`); persist(); dirty.all = true; renderRegistry();
  }
  async function importRegistry(file) {
    let d; try { d = JSON.parse(await file.text()); } catch (e) { toast('That file is not valid JSON.'); return; }
    const list = d && (d.type === 'skykavach-registry' ? d.entries : d.type === 'skykavach-site' ? d.registry : null);
    if (!Array.isArray(list)) { toast('Not a SkyKavach registry file.'); return; }
    const clean = cleanRegistry(list), skipped = list.length - clean.length;
    const ids = new Set(S.registry.map(e => e.id)); clean.forEach(e => { if (ids.has(e.id)) e.id = e.id + '-I'; S.registry.push(e); });
    toast(`Imported ${clean.length} entr${clean.length === 1 ? 'y' : 'ies'}${skipped ? `, skipped ${skipped} invalid` : ''}`); access('imported registry file'); persist(); renderRegistry();
  }

  /* ---------------- Module 4: Incidents & Evidence ---------------- */
  function miniMap(traj, zoneId) {
    let h = `<svg viewBox="0 0 ${SITE.w} ${SITE.h}" class="minimap" role="img" aria-label="Zones and recorded trajectory"><rect width="${SITE.w}" height="${SITE.h}" fill="${COLORS.land}"/>`;
    S.zones.forEach(z => { h += `<polygon points="${ptsAttr(z.poly)}" fill="${critColor(z.c)}" fill-opacity="${z.id === zoneId ? 0.4 : 0.15}" stroke="${critColor(z.c)}" stroke-width="${z.id === zoneId ? 2 : 0.8}"/>`; });
    if (traj && traj.length > 1) { h += `<polyline points="${traj.map(q => `${q[1]},${q[2]}`).join(' ')}" fill="none" stroke="#fff" stroke-width="1.6"/>`; const q = traj[traj.length - 1]; h += `<circle cx="${q[1]}" cy="${q[2]}" r="4" fill="#fff"/>`; }
    return h + `<text x="6" y="${SITE.h - 6}" font-size="9" fill="#9fb0c4">Simulated trajectory · approximate positions</text></svg>`;
  }
  function renderIncidents() {
    setHTML($('#incList'), S.incidents.length ? S.incidents.map(i => { const ev = evidenceStatus(i); return `<tr class="click${i.id === S.selectedInc ? ' sel' : ''}" data-inc="${esc(i.id)}"><td class="mono">${esc(i.id)}</td><td class="mono">${esc(i.siteDate || '')}<br>${esc((i.siteTime || '').slice(0, 8))}</td><td class="mono">${esc(i.track)}</td><td>${esc(zoneName(zoneById(i.zoneId)))}</td><td><span class="pill lv-${i.level}">${i.level}</span></td><td>${i.decision ? esc(i.decision) : '<span class="warn">Awaiting review</span>'}</td><td class="${ev.cls}">${ev.text}</td></tr>`; }).join('')
      : '<tr><td colspan="7" class="muted">No incidents yet. A MEDIUM or HIGH threat alert opens one automatically.</td></tr>');
    const inc = S.incidents.find(i => i.id === S.selectedInc), el = $('#incDetail');
    if (!inc) { setHTML(el, '<p class="muted">Select an incident.</p>'); renderEvidenceCard(null); return; }
    const z = zoneById(inc.zoneId);
    const draft = S.decDraft && S.decDraft.id === inc.id ? S.decDraft : { id: inc.id, decision: '', note: '' };
    setHTML(el, `<header><h2>${esc(inc.id)} · ${esc(inc.kind)} <span class="src-badge small-badge">${esc(inc.source || 'SIMULATION')}</span></h2>
      <div class="row"><button class="btn small primary" data-increport="${esc(inc.id)}" data-perm="evidence.export">Incident report</button><button class="btn small" data-incjson="${esc(inc.id)}" data-perm="evidence.export">Export JSON</button></div></header>
      <div class="incgrid"><dl class="kv">
        <dt>Date · time</dt><dd>${esc(inc.siteDate || '')} ${esc(inc.siteTime || '')} <span class="faint">(simulation clock)</span></dd>
        <dt>Track</dt><dd>${esc(inc.track)}</dd>
        <dt>Zone</dt><dd>${z ? `${esc(z.name.en)} · ${esc(ZONE_TYPES[z.type] || '')} · C${z.c}` : '—'}</dd>
        <dt>Threat level</dt><dd><span class="pill lv-${inc.level}">${inc.level}</span>${inc.score !== undefined ? ` peak score ${inc.score}` : ''}</dd>
        <dt>Behaviour</dt><dd>${esc(behaviourName(inc.behaviour))}</dd>
        <dt>Authorisation</dt><dd>${esc(inc.auth || '—')}</dd>
      </dl>${inc.trajectory ? miniMap(inc.trajectory, inc.zoneId) : ''}</div>
      <div class="eyebrow" style="margin-top:10px">Threat explanation</div>
      <div class="reason">${esc(inc.explanation || '')}${inc.reasons && inc.reasons.length ? `<ul class="reasons up">${inc.reasons.map(r => `<li>${esc(r)}</li>`).join('')}</ul>` : ''}</div>
      ${SEC.incidentBlock(inc)}${inc.action ? `<div class="reason action"><b>Recommended for human review:</b> ${esc(inc.action)}</div>` : ''}
      <div class="eyebrow" style="margin-top:10px">Operator decision and note</div>
      ${inc.decision ? `<div class="reason decided"><b>${esc(inc.decision)}</b> · by ${esc(inc.decidedBy)} at ${esc(inc.decidedAt)}${inc.note ? `<div class="muted small">${esc(inc.note)}</div>` : ''}</div>`
        : `<div class="decide" role="radiogroup" aria-label="Operator decision">${SK.DECISIONS.map(d => `<label class="decopt"><input type="radio" name="dec" value="${esc(d)}"${draft.decision === d ? ' checked' : ''} data-perm="incident.decide"><span>${esc(d)}</span></label>`).join('')}</div>
          <label class="field" style="margin-top:6px">Note (optional)<textarea id="decNote" rows="2" maxlength="300" data-perm="incident.decide">${esc(draft.note)}</textarea></label>
          <div class="row" style="margin-top:6px"><button class="btn small primary" data-decide="${esc(inc.id)}" data-perm="incident.decide">Record decision</button><span class="muted small">Decided by a person. SkyKavach does not decide intent.</span></div>`}
      <div class="eyebrow" style="margin-top:10px">Timeline</div>
      <ol class="timeline">${inc.log.map(l => `<li><span class="mono">${esc(l.siteTime)}</span> ${esc(l.event)}${l.by ? ' · ' + esc(l.by) : ''}</li>`).join('')}</ol>`);
    renderEvidenceCard(inc);
  }
  /** Evidence panel for the selected incident: capture, SHA-256, signature, verification, tamper demo. */
  function renderEvidenceCard(inc) {
    const el = $('#evidenceCard');
    if (!inc) { setHTML(el, '<header><h2>Evidence</h2></header><p class="muted">Select an incident.</p>'); return; }
    const ev = evidenceStatus(inc), c = inc.capsuleId && S.capsules.find(x => x.payload.capsuleId === inc.capsuleId);
    if (!c) {
      setHTML(el, `<header><h2>Evidence · ${esc(inc.id)}</h2><span class="${ev.cls}">${ev.text}</span></header>
        <p class="muted small">HIGH alerts capture evidence automatically 15 s after the alert. For other incidents, capture it while the session is running: the last 30 s of simulated camera frames, the trajectory, the threat explanation and sensor status are hashed and signed.</p>
        <button class="btn small primary" data-incseal="${esc(inc.id)}" data-perm="evidence.seal">Capture evidence now</button>`);
      return;
    }
    const p = c.payload;
    setHTML(el, `<header><h2>Evidence · ${esc(p.capsuleId)}</h2><span class="${ev.cls}">${ev.text}</span></header>
      <div class="row"><button class="btn small primary" data-incverify="${esc(inc.id)}" data-perm="evidence.verify">Verify</button>
        <button class="btn small danger" data-tamper="${esc(inc.id)}" data-perm="evidence.tamper" data-roles="Admin"${S.role === 'Admin' ? '' : ' hidden'}>${c.original ? 'Restore original' : 'Tamper test: change one byte'}</button></div>
      <div class="filmstrip" style="margin-top:8px">${p.frames.filter((_, i) => i % 3 === 0).map(f => f ? `<img src="${f}" alt="simulated camera frame">` : '').join('') || '<span class="muted">no frames</span>'}</div>
      <dl class="kv" style="margin-top:8px"><dt>Captured</dt><dd>Day ${p.siteDay} ${esc(p.siteTime)} · UTC ${esc(p.utc)}</dd>
        <dt>Contents</dt><dd>${p.frames.length} simulated frames, ${p.track ? p.track.points.length + ' trajectory points, ' : ''}threat explanation, sensor status</dd>
        <dt>SHA-256</dt><dd class="hash">${c.hash}</dd><dt>ECDSA P-256</dt><dd class="hash">${c.signature.slice(0, 48)}…</dd>
        <dt>Signing key</dt><dd>${esc(c.cert.fingerprint.slice(0, 16))}… · demo key in this browser</dd></dl>
      <div id="incVerifyOut"></div>`);
    if (c.verifyView) showVerify($('#incVerifyOut'), c.verifyView.r);
  }
  async function verifyCapsuleUI(c) {
    const r = await SK.verifyCapsule(c, S.device && S.device.cert.fingerprint);
    c.lastVerify = r.ok; c.verifyView = { r }; access('verified', c.payload.capsuleId);
    dirty.incidents = true; return c.lastVerify;
  }
  function incidentExport(inc) {
    const c = inc.capsuleId && S.capsules.find(x => x.payload.capsuleId === inc.capsuleId);
    return { type: 'skykavach-incident', v: 5, exportedUtc: new Date().toISOString(), note: 'Prototype record from SIMULATED input. Tamper-evident capsule (SHA-256 + ECDSA P-256) signed with a demo browser key: not a trusted device identity, not secure storage, not automatically admissible.',
      incident: inc, capsule: c ? { version: c.version, payload: c.payload, hash: c.hash, signature: c.signature, cert: c.cert } : null,
      actions: S.access.filter(a => a.item === inc.id || (c && a.item === c.payload.capsuleId)).slice(0, 50) };
  }
  function openIncidentReport(inc) {
    const z = zoneById(inc.zoneId), c = inc.capsuleId && S.capsules.find(x => x.payload.capsuleId === inc.capsuleId), ev = evidenceStatus(inc);
    const html = `<div class="report"><h2>SkyKavach incident report · ${esc(inc.id)}</h2>
      <p><b>${esc(S.siteName)}</b> · ${esc(SITE.id)} · source: <b>${esc(inc.source || 'SIMULATION')}</b> (prototype demonstration, not a real event)</p>
      <table><tbody>
      <tr><th>Incident</th><td>${esc(inc.id)} · ${esc(inc.kind)}</td></tr>
      <tr><th>Date and time</th><td>${esc(inc.siteDate || '')} ${esc(inc.siteTime || '')} (simulation clock) · record created ${esc(inc.createdUtc || '')} UTC</td></tr>
      <tr><th>Track</th><td>${esc(inc.track)}</td></tr>
      <tr><th>Zone</th><td>${z ? esc(`${z.name.en} / ${z.name.mr} · ${ZONE_TYPES[z.type] || ''} · criticality ${z.c}`) : '—'}</td></tr>
      <tr><th>Risk level</th><td>${esc(inc.level)}${inc.score !== undefined ? ` (peak threat score ${inc.score})` : ''}</td></tr>
      <tr><th>Observed behaviour</th><td>${esc(behaviourName(inc.behaviour))}</td></tr>
      <tr><th>Risk explanation</th><td>${esc(inc.explanation || '')}${inc.reasons && inc.reasons.length ? '<br>' + inc.reasons.map(esc).join('; ') : ''}</td></tr>
      ${inc.factors ? `<tr><th>TISE 2.0 factors</th><td>${Object.entries(inc.factors).map(([k, v]) => `${k} = ${v}`).join(', ')}</td></tr>` : ''}
      ${inc.security ? `<tr><th>Drone security event</th><td>Drone ${esc(inc.security.droneId)} · ${esc((inc.security.categories || []).join(', '))}<br>Verification: ${esc(inc.security.verification)} · integrity ${esc(inc.security.integrityClass)} (${esc(inc.security.headline)})<br>GPS discrepancy: ${inc.security.gpsDiscrepancyM !== null && inc.security.gpsDiscrepancyM !== undefined ? esc(inc.security.gpsDiscrepancyM + ' m (tolerance ' + inc.security.toleranceM + ' m)') : 'not measured'}<br>Anomalies: ${esc((inc.security.anomalies || []).join('; ') || 'none')}${inc.tise ? `<br>TISE 2.0: ${inc.tise.tiseOnly} alone, ${inc.tise.withIntegrity} with integrity factor ×${inc.tise.integrityFactor}` : ''}<br><i>Simulated beacon link and simulated camera-derived position.</i></td></tr>` : ''}
      <tr><th>Recommended action</th><td>${esc(inc.action || '—')}</td></tr>
      <tr><th>Authorisation status</th><td>${esc(inc.auth || '—')}</td></tr>
      <tr><th>Operator decision</th><td>${inc.decision ? `${esc(inc.decision)} · ${esc(inc.decidedBy)} at ${esc(inc.decidedAt)}${inc.note ? ' · ' + esc(inc.note) : ''}` : 'Awaiting review'}</td></tr>
      <tr><th>Evidence</th><td>${esc(ev.text)}${c ? `<br>Capsule ${esc(c.payload.capsuleId)} · SHA-256 <span style="font-family:monospace;font-size:11px;word-break:break-all">${c.hash}</span><br>Signed with demo key ${esc(c.cert.fingerprint)}` : ''}</td></tr>
      <tr><th>Timeline</th><td>${inc.log.map(l => `${esc(l.siteTime)} ${esc(l.event)}${l.by ? ' (' + esc(l.by) + ')' : ''}`).join('<br>')}</td></tr>
      </tbody></table>
      ${inc.trajectory ? `<h3>Recorded trajectory (simulated, approximate)</h3><div style="max-width:520px">${miniMap(inc.trajectory, inc.zoneId)}</div>` : ''}
      <h3>About the evidence</h3><p>The evidence capsule is <b>tamper-evident</b>: its SHA-256 hash and ECDSA P-256 signature show whether its content changed after capture. It is not secure storage and is not automatically admissible in court. In this prototype the signing key is generated in the browser and is not a trusted device identity.</p>
      <p style="font-size:11px;color:#56687c">SkyKavach detects, assesses and alerts only. It never jams, spoofs or disables a drone. Risk scores are prototype design choices supporting a human decision; they do not establish intent.</p></div>`;
    openModal(`Incident report · ${inc.id}`, html, [
      { label: 'Save report (.html)', fn: () => saveFile(`${inc.id}-report.html`, `<!doctype html><meta charset="utf-8"><title>${inc.id} report</title><body style="font-family:'Noto Sans Devanagari',system-ui,sans-serif;max-width:860px;margin:24px auto">${html}</body>`, 'text/html') },
      { label: 'Save JSON', fn: () => saveFile(`${inc.id}.json`, JSON.stringify(incidentExport(inc), null, 1), 'application/json') }]);
    access('opened incident report', inc.id);
  }

  /* ---------------- modal, toast, files ---------------- */
  function openModal(title, html, actions) {
    $('#modalTitle').textContent = title; $('#modalBody').innerHTML = html;
    $('#modalActions').innerHTML = '';
    (actions || []).concat([{ label: 'Close', fn: closeModal }]).forEach(a => { const b = document.createElement('button'); b.className = 'btn small' + (a.label === 'Close' ? '' : ' primary'); b.textContent = a.label; b.onclick = a.fn; $('#modalActions').appendChild(b); });
    $('#modal').hidden = false;
  }
  function closeModal() { $('#modal').hidden = true; }
  function toast(msg) { const d = document.createElement('div'); d.textContent = msg; $('#toast').appendChild(d); setTimeout(() => d.remove(), 3800); }
  let downloadsNS;
  async function saveFile(name, text, mime) {
    try {
      if (downloadsNS === undefined) downloadsNS = window.claude && window.claude.use ? await window.claude.use('downloads') : null;
      if (downloadsNS) { await downloadsNS.save({ filename: name, data: new Blob([text], { type: mime }) }); toast('Saved ' + name); return; }
    } catch (e) { if (e && e.code) { toast('Save cancelled'); return; } }
    try { const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([text], { type: mime })); a.download = name; document.body.appendChild(a); a.click(); a.remove(); toast('Saved ' + name); }
    catch (e) { toast('Saving files is not available here'); }
  }

  /* ---------------- guided demo (autopilot) ----------------
   * Final combined demo (v5.2): the pitch-script order plus everything the earlier demo showed.
   * Dashboard → passing drone and birds → suspicious orbiting (LOW → MEDIUM → HIGH, buzzer + spoken alert)
   * → Threat Intelligence → incident decision, evidence PASS / FAIL and the evidence report (Print / Save as PDF)
   * → authorised drone (registry match → AUTHORISED → UNAUTHORISED) → Secure Drone Identity (VERIFIED)
   * → Integrity & Spoofing (CAUTION → HIGH RISK) → Site Digital Twin gap → CRITICAL compromise
   * → sensor failure (buzzer) → closing. It drives the existing features with the same actions a person would use.
   * Alert tone and spoken alerts are switched on for the demo and restored afterwards; the simulation keeps running. */
  let demo = null;
  async function guidedDemo() {
    if (demo) { demo.stop = true; return; }
    const ctl = demo = { stop: false };
    const btn = $('#demoBtn'); btn.textContent = '■ Stop demo';
    const cap = $('#demoCaption');
    const wait = ms => new Promise((res, rej) => { const t0 = performance.now(); const tick = () => { if (ctl.stop) return rej('stop'); if (performance.now() - t0 >= ms) return res(); setTimeout(tick, 100); }; tick(); });
    const until = async (cond, maxMs = 60000) => { const t0 = performance.now(); while (!cond()) { if (ctl.stop) throw 'stop'; if (performance.now() - t0 > maxMs) return false; await wait(150); } return true; };
    const total = 12, startedAt = performance.now();
    let n = 0;
    const clock = () => { const s = Math.round((performance.now() - startedAt) / 1000); return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`; };
    /** caption: step title, what is happening, and the key point to say out loud */
    const say = (title, line, key) => { cap.hidden = false; cap.innerHTML = `<b>${n}/${total} · ${esc(title)}</b><span>${esc(line)}</span>${key ? `<em>${esc(key)}</em>` : ''}<i style="width:${Math.round(n / total * 100)}%"></i><small>Guided demo · ${clock()}</small>`; };
    const step = (title, line, key) => { n++; say(title, line, key); };
    const speedTo = v => { S.speed = v; $$('#speedSeg [data-speed]').forEach(x => x.setAttribute('aria-pressed', +x.dataset.speed === v ? 'true' : 'false')); };
    const prevRole = S.role, prevVoice = speaker.mode, prevSound = S.sound;
    const asRole = r => { S.role = r; applyRoleUI(); };
    const drone = () => S.tracks.find(t => t.cls === 'drone');
    const lang = () => SKVoice.LANG_NAME[S.lang];
    try {
      S.running = true; $('#playBtn').textContent = '❚❚';
      Object.keys(S.attacks).forEach(k => { S.attacks[k] = false; });
      asRole('Admin');
      // buzzer and spoken alerts are part of the story: switch them on for the demo
      if (!S.sound) setSound(true);
      if (speaker.mode === 'off') { speaker.mode = 'high'; const vm = $('#voiceMode'); if (vm) vm.value = 'high'; updateVoiceChip(); }

      // 1. Dashboard
      setView('dashboard'); speedTo(1);
      step('Dashboard', 'The SkyKavach command centre for a demo water treatment plant: detection status, threat levels, cameras and sensors, alerts and incidents on one screen.',
        'Input is SIMULATION today; the scoring, cryptography and detection logic are real code.');
      await wait(9000);

      // 2. Detection and tracking: passing drone and birds
      setView('detection'); speedTo(4); runScenario(SCENARIOS.find(x => x.id === 'transit'));
      step('Detection & tracking', 'Every object gets a box, class, confidence and track ID. Birds are shown but not scored. A drone just passing far from critical zones stays LOW.',
        'The pipeline panel is honest: YOLO and ByteTrack are not connected yet.');
      await wait(9000);

      // 3. Live threat: suspicious orbiting
      runScenario(SCENARIOS.find(x => x.id === 'orbit'));
      step('Live threat: suspicious orbiting', 'A drone enters and circles the Water Intake, the most critical zone (criticality 3).', 'Threat level now: LOW.');
      await until(() => drone() && drone().score && drone().score.level !== 'LOW', 60000);
      say('Live threat: suspicious orbiting', 'It keeps staying near a critical zone, so the risk keeps rising.', 'Threat level now: MEDIUM.');
      await until(() => drone() && drone().score && drone().score.level === 'HIGH', 90000);
      say('Live threat: suspicious orbiting', `HIGH alert: the buzzer sounds and the guard hears the alert in ${lang()}. Guards are not always looking at a screen.`,
        'Spoken alerts in English, Hindi and Marathi.');
      await wait(11000);

      // 4. Why is it HIGH? Explainable TISE 2.0
      S.selectedId = drone() && drone().id; setView('threat');
      step('Threat Intelligence: why HIGH?', 'TISE 2.0 looks at six things: how critical the zone is, how close the drone is, how long it stays, where it is heading, how it behaves (circling scores higher) and the site alert level.',
        'Every factor is explained in plain words.');
      await wait(9000);
      say('Threat Intelligence: why HIGH?', 'The drone is UNVERIFIED (not in the approved-flight registry), which does not mean hostile. A recommended action is given to the guard.',
        'A person decides. SkyKavach never jams, spoofs or shoots down a drone.');
      await wait(7000);

      // 5. Incident, decision, evidence and the report
      await until(() => S.incidents.some(i => i.capsuleId), 30000);
      const inc = S.incidents.find(i => i.capsuleId && !i.decision) || S.incidents.find(i => i.capsuleId) || S.incidents[0];
      if (inc) { S.selectedInc = inc.id; dirty.incidents = true; }
      setView('incidents');
      step('Incidents & Evidence', 'The HIGH alert opened an incident by itself and captured evidence: track, reasons and camera frames, sealed with a SHA-256 hash and an ECDSA signature.',
        'The operator records a decision and a note.');
      await wait(3500);
      if (inc && !inc.decision) decideIncident(inc, 'Confirmed security concern', 'Demo: activity verified on camera by the security team');
      await wait(3000);
      const c = inc && S.capsules.find(x => x.payload.capsuleId === inc.capsuleId);
      if (c) {
        await verifyCapsuleUI(c); renderPanels();
        say('Incidents & Evidence', 'Verify: the hash and signature match.', 'PASS: unchanged since it was captured.');
        await wait(5000);
        toggleTamper(c); await verifyCapsuleUI(c); renderPanels();
        say('Incidents & Evidence', 'Now just one byte of the evidence is changed, and it is verified again.', 'FAIL: nobody can quietly edit the evidence later.');
        await wait(6000);
        toggleTamper(c); await verifyCapsuleUI(c); renderPanels();
        openIncidentReport(inc);
        say('Incident report', 'A complete incident report with the evidence details, ready to Print or Save as PDF for the control room or police.', 'One click: Print / Save as PDF.');
        await wait(6000); closeModal();
      } else await wait(3000);

      // 6. Authorised drone: registry match, then leaves its zone
      setView('detection'); speedTo(4); runScenario(SCENARIOS.find(x => x.id === 'authorised'));
      step('Authorised drone', 'An inspection drone flies in its approved zone and time. SkyKavach suggests a match with the approved-flight registry and a person confirms it.',
        'Result: AUTHORISED, so no alarm.');
      await until(() => drone() && drone().auth === 'PENDING', 30000); await wait(2000);
      if (drone() && drone().auth === 'PENDING') matchTrack(drone(), drone().permitId);
      S.selectedId = drone() && drone().id; setView('threat');
      await until(() => drone() && drone().regId && drone().auth === 'VOID', 60000);
      say('Authorised drone', 'The same drone now leaves its approved zone.', 'Now UNAUTHORISED: permission is checked all the time, not just once.');
      await wait(5000);

      // 7. Secure Drone Identity: signed beacons
      setView('secure'); speedTo(2);
      step('Secure Drone Identity', 'A camera cannot read a drone’s registration. So every authorised drone has its own secret key and signs a beacon every second: ID, position, time and a one-time number.',
        'SkyKavach checks each beacon against the public key in the registry.');
      await SEC.runScenario(SKDATA.SEC_SCENARIOS.find(x => x.id === 'sec-hijack'));
      const sd = () => S.sec.drones[SKDATA.SECURE_DRONE.droneId];
      await until(() => sd() && sd().last && sd().last.status === 'VERIFIED', 15000);
      await wait(4000);
      say('Secure Drone Identity', 'All checks pass: registered drone, correct key, valid signature, fresh message, not a replay, inside its approved zone.',
        'Result: VERIFIED. Change one number and the signature fails; resend an old message and it is caught as a replay.');
      await wait(7000);

      // 8. Integrity & Spoofing: the USP (real-time speed so each stage can be read)
      setView('integrity'); speedTo(1);
      const cls = () => (sd() && sd().prevClass) || 'NORMAL';
      step('Integrity & Spoofing: our USP', 'But what if the drone is genuine, with a valid signature, and its GPS is spoofed or someone takes control? Its messages are still perfectly signed.',
        'So we compare where the drone SAYS it is with where the camera SEES it.');
      await wait(5000);
      await until(() => cls() !== 'NORMAL', 40000);
      say('Integrity & Spoofing: our USP', 'The reported GPS no longer matches the camera position. The graph shows the gap growing past the tolerance line.', 'CAUTION: one mismatch alone never raises the alarm, so no false alarms.');
      await wait(6000);
      await until(() => cls() === 'HIGH RISK' || cls() === 'CRITICAL', 30000);
      say('Integrity & Spoofing: our USP', 'The GPS mismatch repeated 3 beacons in a row.', 'HIGH RISK: possible GPS spoofing.');
      await wait(6000);

      // 9. Site Digital Twin: claimed vs real position (while the GPS is still being spoofed)
      setView('twin');
      step('Site Digital Twin', 'The diamond is where the drone CLAIMS to be (its signed GPS). The drone marker is where the camera really SEES it. The gap is shown in metres.',
        'Identity verified, flight not trustworthy.');
      await wait(9000);

      // 10. Potential compromise of an authorised drone
      await until(() => cls() === 'CRITICAL', 30000);
      setView('integrity');
      step('Integrity: potential compromise', 'GPS mismatch, an impossible jump and a replayed message all point the same way. Every reason is listed, with a recommended action for a person.',
        'CRITICAL: Potential Friendly Drone Compromise.');
      await wait(12000);

      // 11. Sensor failure
      setView('twin'); S.attacks.cover = true; S.attacks.power = true; dirty.setup = true;
      step('Sensor self-check', 'Camera 1 is covered and acoustic node A loses power (simulated). SkyKavach notices each sensor going OFFLINE.',
        'Two failures within 30 seconds: high-priority alert with buzzer.');
      await until(() => Object.values(S.health).some(h => h.state === 'ATTACK'), 25000); await wait(6000);
      Object.keys(S.attacks).forEach(k => { S.attacks[k] = false; }); dirty.setup = true;

      // 12. Closing (the simulation keeps running, so anything you start afterwards is detected live)
      setView('dashboard'); speedTo(1);
      step('SkyKavach in one line', 'Is this drone a threat to this site? Is it really who it claims to be? Can we trust where it says it is? SkyKavach answers all three, and a person makes the decision.',
        'Identity authenticity ≠ flight trustworthiness. SkyKavach checks both.');
      await wait(12000);
      cap.innerHTML = '<b>Demo complete</b><span>Detect and track, assess the threat with site context, verify authorisation and identity, check flight integrity, keep tamper-evident evidence, alert in three languages. SkyKavach never jams, spoofs or disables a drone. Next milestone: YOLO + ByteTrack on real video.</span>';
      await wait(6000);
    } catch (e) { /* stopped */ }
    finally {
      cap.hidden = true; demo = null; btn.textContent = '▶ Guided demo'; speedTo(1); asRole(prevRole);
      Object.keys(S.attacks).forEach(k => { S.attacks[k] = false; }); dirty.setup = true;
      S.running = true; $('#playBtn').textContent = '❚❚'; // keep live: new drones and scenarios are detected after the demo
      if (speaker.mode !== prevVoice) { speaker.mode = prevVoice; const vm = $('#voiceMode'); if (vm) vm.value = prevVoice; updateVoiceChip(); }
      if (S.sound !== prevSound) setSound(prevSound, true);
      saveVoiceSettings();
    }
  }

  /* ---------------- wiring ---------------- */
  // older links (#overview, #live, #setup, #evidence) still open the matching section
  const VIEW_ALIAS = { overview: 'dashboard', live: 'detection', setup: 'twin', evidence: 'incidents' };
  function setView(v) {
    v = VIEW_ALIAS[v] || v;
    if (!document.getElementById('view-' + v)) v = 'dashboard';
    curView = v;
    $$('#tabs [role=tab]').forEach(b => b.setAttribute('aria-selected', b.dataset.view === v ? 'true' : 'false'));
    $$('main > section.view').forEach(s => { s.hidden = s.id !== 'view-' + v; });
    Object.keys(dirty).forEach(k => { dirty[k] = true; });
    if (v === 'twin') { updateTwinTools(); renderTwin(true); }
    renderPanels();
    try { history.replaceState(null, '', '#' + v); } catch (e) { location.hash = v; }
  }
  function wire() {
    COLORS.LOW = css('--low'); COLORS.MEDIUM = css('--med'); COLORS.HIGH = css('--high'); COLORS.ATTACK = css('--attack'); COLORS.ANOMALY = css('--attack');
    COLORS.AUTH = css('--auth'); COLORS.accent = css('--accent'); COLORS.muted = css('--muted'); COLORS.land = css('--land'); COLORS.water = css('--water'); COLORS.road = css('--road'); COLORS.tree = css('--tree');
    $$('#tabs [role=tab]').forEach(b => b.onclick = () => setView(b.dataset.view));
    // demonstration scenarios (SIMULATION)
    $('#scenarios').innerHTML = SCENARIOS.map(sc => `<button data-sc="${sc.id}" data-perm="demo.control"><b>${esc(sc.name)}</b><span>${esc(sc.expect)}</span></button>`).join('');
    $$('[data-sc]').forEach(b => b.onclick = () => { if (!need('demo.control')) return; $$('[data-sc]').forEach(x => x.setAttribute('aria-pressed', 'false')); b.setAttribute('aria-pressed', 'true'); S.reconRun = 0; runScenario(SCENARIOS.find(s => s.id === b.dataset.sc)); });
    $$('#speedSeg [data-speed]').forEach(b => b.onclick = () => { S.speed = +b.dataset.speed; $$('#speedSeg [data-speed]').forEach(x => x.setAttribute('aria-pressed', x === b ? 'true' : 'false')); });
    $('#playBtn').onclick = () => { S.running = !S.running; $('#playBtn').textContent = S.running ? '❚❚' : '▶'; $('#playBtn').setAttribute('aria-label', S.running ? 'Pause' : 'Play'); };
    // settings: alert text language and alert sound
    const setLang = l => { S.lang = l; speaker.lang = l; speaker.voiceURI = ''; $$('#langSeg [data-lang]').forEach(x => x.setAttribute('aria-pressed', x.dataset.lang === l ? 'true' : 'false')); Object.keys(dirty).forEach(k => { dirty[k] = true; }); renderPanels(); window.SKI18N.set(l); populateVoices(); updateVoiceChip(); };
    $$('#langSeg [data-lang]').forEach(b => b.onclick = () => { setLang(b.dataset.lang); saveVoiceSettings(); });
    $('#soundBtn').onclick = () => setSound(!S.sound);
    $('#voiceMode').onchange = e => { speaker.mode = e.target.value; if (speaker.mode === 'off') { speaker.stop(); $('#voiceNote').textContent = 'Spoken alerts are off.'; } else $('#voiceNote').textContent = `Spoken alerts on (${SKVoice.MODES[speaker.mode].toLowerCase()}) in ${SKVoice.LANG_NAME[S.lang]}.`; updateVoiceChip(); saveVoiceSettings(); };
    $('#voiceSel').onchange = e => { speaker.voiceURI = e.target.value; saveVoiceSettings(); testVoice(); };
    $('#testVoiceBtn').onclick = testVoice;
    $('#voiceChip').onclick = () => { $('#settingsMenu').open = true; };
    try { const v = JSON.parse(localStorage.getItem(VOICE_KEY) || 'null'); if (v) { if (SKVoice.LANGS.includes(v.lang)) setLang(v.lang); if (SKVoice.MODES[v.mode]) speaker.mode = v.mode; speaker.voiceURI = v.voiceURI || ''; $('#voiceMode').value = speaker.mode; if (v.sound) setSound(true, true); } } catch (e) { /* ignore */ }
    populateVoices(); updateVoiceChip();
    // role switch (demo only)
    $('#loginForm').addEventListener('submit', e => {
      e.preventDefault();
      S.userName = $('#loginName').value.trim() || 'User';
      S.role = (document.querySelector('#roleCards input:checked') || {}).value || 'Guard';
      access('signed in as ' + S.role, null, S.userName + ' (' + S.role + ')');
      $('#login').hidden = true;
      applyRoleUI(); toast(`Welcome, ${S.userName} (${S.role})`);
    });
    $('#userChip').onclick = () => { $('#loginName').value = S.userName; $('#login').hidden = false; $('#loginName').focus(); };
    $('#demoBtn').onclick = () => { if (demo || need('demo.control')) guidedDemo(); };
    // Site Digital Twin: select / drag corners / draw zone / edit boundary (Admin)
    const tsvg = $('#twinSvg');
    $$('#twinMode [data-mode]').forEach(b => b.onclick = () => setTwinMode(b.dataset.mode));
    $('#twinBoundary').onclick = editBoundary;
    $('#twinFinish').onclick = finishDraft;
    $('#twinCancel').onclick = () => setTwinMode('select');
    tsvg.addEventListener('pointerdown', e => {
      const p = svgPoint(tsvg, e);
      if (twin.mode === 'draw') { twin.draft.push(p); updateTwinTools(); renderTwin(true); return; }
      const hd = e.target.closest('[data-v]');
      if (hd && editPoly() && can('zone.edit')) { twin.drag = { v: +hd.dataset.v }; tsvg.setPointerCapture(e.pointerId); e.preventDefault(); return; }
      const tk = e.target.closest('[data-tid]'); if (tk) { S.selectedId = +tk.dataset.tid; dirty.all = true; renderTwin(true); return; }
      const zn = e.target.closest('[data-zid]'); if (zn) editZone(zn.dataset.zid);
    });
    tsvg.addEventListener('pointermove', e => { if (!twin.drag) return; const poly = editPoly(); if (!poly) return; poly[twin.drag.v] = svgPoint(tsvg, e); renderTwin(true); });
    const endDrag = () => {
      if (!twin.drag) return; twin.drag = null;
      const z = zoneById(editZoneId), what = editZoneId === BOUNDARY_ID ? 'Site boundary' : z ? `Zone "${z.name.en}"` : 'Shape';
      toast(`${what} reshaped`); access(`${what} reshaped`); persist(); renderTwin(true);
    };
    tsvg.addEventListener('pointerup', endDrag); tsvg.addEventListener('pointercancel', endDrag);
    tsvg.addEventListener('dblclick', e => { if (twin.mode === 'draw') { e.preventDefault(); if (twin.draft.length > 3) twin.draft.pop(); finishDraft(); } });
    $('#zType').onchange = () => { if (!editZoneId && pendingPoly) $('#zC').value = { restricted: '3', infrastructure: '2', public: '1' }[$('#zType').value]; };
    $('#siteInput').oninput = e => { if (!can('zone.edit')) return; S.siteName = e.target.value || SITE.name; $('#siteName').textContent = S.siteName; persist(); };
    $('#siteExport').onclick = exportSite;
    $('#siteImport').onchange = e => { const f = e.target.files[0]; e.target.value = ''; if (f && need('zone.edit')) importSite(f); };
    $('#siteReset').onclick = () => {
      if (!need('zone.edit')) return;
      S.zones = clone(ZONES); S.boundary = clone(SITE.boundary); S.registry = clone(REGISTRY); S.siteName = SITE.name; $('#siteName').textContent = S.siteName;
      editZoneId = null; pendingPoly = null; showZoneForm(false); toast('Demo site and registry restored'); access('restored demo site'); persist(); dirty.all = true; dirty.setup = true; renderTwin(true);
    };
    $('#zBuf').oninput = () => { $('#zBufV').textContent = $('#zBuf').value + ' m'; };
    $('#zSave').onclick = () => { if (need('zone.edit')) saveZone(); };
    $('#zCancel').onclick = () => { pendingPoly = null; editZoneId = null; showZoneForm(false); renderTwin(true); };
    $('#zDelete').onclick = () => { if (!editZoneId || editZoneId === BOUNDARY_ID || !need('zone.edit')) return; const z = zoneById(editZoneId); S.zones = S.zones.filter(x => x.id !== editZoneId); const used = S.registry.filter(e => e.zoneId === z.id).length; toast(`Zone "${z.name.en}" deleted${used ? ` · ${used} registry entr${used > 1 ? 'ies' : 'y'} now point to a missing zone` : ''}`); access('zone deleted: ' + z.name.en); editZoneId = null; showZoneForm(false); persist(); renderTwin(true); };
    // Authorised Drone Registry
    $('#rAdd').onclick = addRegistryEntry;
    $('#rExport').onclick = () => saveFile(`skykavach-registry-${isoDate(new Date())}.json`, JSON.stringify({ type: 'skykavach-registry', v: 5, exportedUtc: new Date().toISOString(), entries: S.registry }, null, 1), 'application/json');
    $('#rImport').onchange = e => { const f = e.target.files[0]; e.target.value = ''; if (f && need('registry.edit')) importRegistry(f); };
    // incidents and evidence
    $('#incExportAll').onclick = () => { if (need('evidence.export')) saveFile(`skykavach-incidents-${isoDate(new Date())}.json`, JSON.stringify({ type: 'skykavach-incidents', v: 5, exportedUtc: new Date().toISOString(), note: 'Prototype records from SIMULATED input', incidents: S.incidents.map(incidentExport) }, null, 1), 'application/json'); };
    $('#verifyFile').onchange = async e => {
      const f = e.target.files[0]; if (!f) return;
      try {
        const d = JSON.parse(await f.text()), cap = d && d.type === 'skykavach-incident' ? d.capsule : d;
        if (!cap || !cap.payload || !cap.cert) throw new Error('no capsule');
        const r = await SK.verifyCapsule(cap, S.device && S.device.cert.fingerprint); showVerify($('#verifyFileOut'), r); access('verified external file', cap.payload.capsuleId);
      } catch (err) { $('#verifyFileOut').innerHTML = '<p class="bad">That file has no SkyKavach evidence capsule.</p>'; }
      e.target.value = '';
    };
    $('#modal').addEventListener('click', e => { if (e.target.id === 'modal') closeModal(); });
    document.addEventListener('keydown', e => { if (e.key === 'Escape') closeModal(); });
    window.addEventListener('hashchange', () => { const v = VIEW_ALIAS[location.hash.slice(1)] || location.hash.slice(1); if (document.getElementById('view-' + v) && v !== curView) setView(v); });
    // actions on buttons rendered inside panels
    document.addEventListener('click', e => {
      const t = e.target.closest('[data-goto],[data-inc],[data-pick],[data-match],[data-unmatch],[data-regtoggle],[data-regdel],[data-increport],[data-incjson],[data-incverify],[data-incseal],[data-decide],[data-tamper],[data-feedack],[data-zone],[data-fail],[data-input],[data-say]'); if (!t) return;
      if (t.disabled) return;
      const d = t.dataset, incOf = id => S.incidents.find(i => i.id === id), capOf = inc => inc && S.capsules.find(x => x.payload.capsuleId === inc.capsuleId);
      if (d.track) S.selectedId = +d.track;
      if (d.goto) { setView(d.goto); return; }
      if (d.inc) { S.selectedInc = d.inc; dirty.incidents = true; if (curView !== 'incidents') setView('incidents'); else renderPanels(); return; }
      if (d.pick) { const tr = S.tracks.find(x => x.id === +d.pick); S.selectedId = +d.pick; S.matchPick = null; dirty.all = true; if (curView === 'detection' && tr && tr.cls === 'drone') setView('threat'); else renderPanels(); return; }
      if (d.zone) { editZone(d.zone); return; }
      if (d.input) { const m = SK.INPUT_MODES[d.input]; if (m && !m.available) toast(`${m.label}: ${m.note}`); return; }
      if (d.fail) { if (!need('sensor.test')) return; S.attacks[d.fail] = !S.attacks[d.fail]; toast(`Simulated failure test: ${d.fail === 'cover' ? 'Camera 1 lens covered' : 'Acoustic node A power cut'} ${S.attacks[d.fail] ? 'ON' : 'off (recovers after two clean checks)'}`); access('sensor failure test ' + d.fail + (S.attacks[d.fail] ? ' on' : ' off')); dirty.setup = true; renderPanels(); return; }
      if (d.say) { const a = S.alerts.find(x => x.id === +d.say); if (a) speakAlert(a, true); return; }
      if (d.feedack) { if (need('alert.ack')) ackAlert(S.alerts.find(x => x.id === +d.feedack), S.role); renderPanels(); return; }
      if (d.match) { if (!need('registry.match')) return; const tr = S.tracks.find(x => x.id === +d.match), sel = $('#matchSel'); if (tr && sel) matchTrack(tr, sel.value); return; }
      if (d.unmatch) { if (!need('registry.match')) return; const tr = S.tracks.find(x => x.id === +d.unmatch); if (tr) { pushFeed('INFO', `${tr.label}: registry match ${tr.regId} cleared by ${S.role}. UNVERIFIED.`, tr); tr.regId = null; tr.auth = 'VOID'; S.matchPick = null; renderPanels(); } return; }
      if (d.regtoggle) { if (!need('registry.edit')) return; const en = regById(d.regtoggle); if (en) { en.status = en.status === 'Approved' ? 'Revoked' : 'Approved'; access(`registry ${en.status.toLowerCase()}`, en.id); persist(); renderRegistry(); } return; }
      if (d.regdel) { if (!need('registry.edit')) return; S.registry = S.registry.filter(x => x.id !== d.regdel); access('registry entry deleted', d.regdel); toast(`Approved flight ${d.regdel} deleted`); persist(); renderRegistry(); return; }
      if (d.increport) { if (need('evidence.export')) openIncidentReport(incOf(d.increport)); return; }
      if (d.incjson) { const inc = incOf(d.incjson); if (inc && need('evidence.export')) { access('exported incident', inc.id); saveFile(`${inc.id}.json`, JSON.stringify(incidentExport(inc), null, 1), 'application/json'); } return; }
      if (d.incseal) { sealIncident(incOf(d.incseal)); return; }
      if (d.incverify) { const inc = incOf(d.incverify), c = capOf(inc); if (c && need('evidence.verify')) verifyCapsuleUI(c).then(ok => { toast(`${inc.id} evidence: ${ok ? 'unchanged since capture (PASS)' : 'does NOT match what was signed (FAIL)'}`); renderPanels(); }); return; }
      if (d.tamper) { toggleTamper(capOf(incOf(d.tamper))); return; }
      if (d.decide) { const inc = incOf(d.decide), pick = document.querySelector('#incDetail input[name=dec]:checked'); if (!pick) { toast('Choose a decision first.'); return; } decideIncident(inc, pick.value, ($('#decNote') || {}).value); S.decDraft = null; renderPanels(); }
    });
    document.addEventListener('change', e => { if (e.target.name === 'dec') { S.decDraft = { id: S.selectedInc, decision: e.target.value, note: ($('#decNote') || {}).value || '' }; } if (e.target.id === 'matchSel') S.matchPick = e.target.value; });
    document.addEventListener('input', e => { if (e.target.id === 'decNote') { S.decDraft = Object.assign(S.decDraft && S.decDraft.id === S.selectedInc ? S.decDraft : { id: S.selectedInc, decision: '' }, { note: e.target.value }); } });
  }

  async function boot() {
    const restored = loadSaved();
    SEC = window.SKSecureApp({ S, SK, $, esc, setHTML, toast, need, access, persist, pushFeed, dispatch, spawn, siteTime, siteDate, isoDate, nowClock, hourOf, zoneById, zoneName,
      sensorOnline, camCanSee, showScenInfo, markDirty: () => { Object.keys(dirty).forEach(k => { dirty[k] = true; }); } });
    wire(); SEC.wire();
    window.SKI18N.start();
    setView(location.hash.slice(1) || 'dashboard');
    $('#siteName').textContent = S.siteName;
    $('#login').hidden = false; setTimeout(() => { try { $('#loginName').select(); } catch (e) { /* ignore */ } }, 50);
    // warm up the sensor-health baselines with a few clean frames
    for (let i = 0; i < 8; i++) { renderCam(); const m = SK.frameMetrics(camRaw.getContext('2d').getImageData(0, 0, 320, 180).data, 320, 180); S.camBase.ent.push(m.entropy); S.camBase.var.push(m.variance); if (!S.camRef) S.camRef = structureThumb(); }
    for (let i = 0; i < 12; i++) micTick();
    try { S.device = await getDevice(); } catch (e) { toast('Signing unavailable in this browser'); }
    if (restored) toast(`Restored from this browser: ${S.zones.length} zones, ${S.registry.length} approved flights, ${S.incidents.length} incidents`);
    dirty.incidents = true;
    requestAnimationFrame(loop);
    // exposed for the browser tests and debugging
    window.SKAPP = { S, runScenario: id => runScenario(SCENARIOS.find(s => s.id === id)), setView, ackAlert, guidedDemo, can, decideIncident, matchTrack, sealIncident, verifyCapsuleUI, toggleTamper, saveNow, renderPanels, authState, scoreOnce: () => scoreTick(), speaker, speakAlert, SEC, setSpeed: v => { S.speed = v; } };
    applyRBAC();
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot); else boot();
})();
