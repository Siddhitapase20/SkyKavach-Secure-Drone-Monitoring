/* SkyKavach spoken alerts (v5.1, security alerts added in v5.2): English, Hindi and Marathi.
 *
 * How a message is spoken, in order:
 *   1. the voice the operator picked in Settings,
 *   2. otherwise the best native voice the browser has for that language (natural / neural voices first:
 *      Microsoft Edge has Marathi "Aarohi" / "Manohar" and Hindi "Swara" / "Madhur"),
 *   3. otherwise a recorded native clip from dist/voices/<lang>/<key>.mp3 (made once with make_voices.py;
 *      build.py lists the clips that exist in window.SKVOICE_CLIPS, so a clip that was never recorded is not fetched),
 *   4. otherwise the alert is shown on screen only, and the reason is reported.
 * A Marathi alert is never read by a Hindi or English voice, and a Hindi alert never by a Marathi or English voice.
 *
 * Pure parts (phrase keys, phrase list, voice choice) run in Node for tests and for tools_phrases.js.
 */
(function (root) {
  'use strict';
  const V = {};
  V.LANGS = ['en', 'hi', 'mr'];
  V.LANG_NAME = { en: 'English', hi: 'Hindi', mr: 'Marathi' };
  V.MODES = { off: 'Off', high: 'High-priority alerts', all: 'All alerts' };
  V.SECURITY_TYPES = ['IDENTITY', 'BADSIG', 'SPOOF', 'REPLAY', 'COMPROMISE', 'RESTRICTED']; // v5.2 secure-drone alerts
  V.HIGH_PRIORITY = ['HIGH', 'ATTACK', 'RECON', 'SPOOF', 'COMPROMISE', 'RESTRICTED'];
  V.SPOKEN_TYPES = ['HIGH', 'MEDIUM', 'ATTACK', 'ANOMALY', 'RECON'].concat(V.SECURITY_TYPES);

  /** Should an alert of this type be spoken in this mode? */
  V.shouldSpeak = (type, mode) => mode === 'all' ? V.SPOKEN_TYPES.includes(type) : mode === 'high' ? V.HIGH_PRIORITY.includes(type) : false;

  /** Clip key for an alert. Keys match the files written by make_voices.py. */
  V.phraseKey = function (type, opts) {
    opts = opts || {};
    if (type === 'HIGH' || type === 'MEDIUM') return `${type}_${opts.zoneId || 'generic'}_${opts.pattern || 'UNKNOWN'}`;
    if (type === 'ANOMALY') return `offline_${opts.sensor || 'generic'}`;
    if (type === 'ATTACK') return 'attack';
    if (type === 'RECON') return 'recon';
    if (type === 'RESTRICTED') return `sec_RESTRICTED_${opts.zoneId || 'generic'}`;
    if (V.SECURITY_TYPES.includes(type)) return `sec_${type}`;
    return null;
  };

  const fill = (s, m) => s.replace(/\{(\w+)\}/g, (_, k) => m[k] !== undefined ? m[k] : '');
  /** Spoken sentence for an alert, in one language. data = window.SKDATA (or require('./data.js')). */
  V.sentence = function (data, lang, type, opts) {
    const T = data.T; opts = opts || {};
    if (type === 'HIGH' || type === 'MEDIUM') {
      const z = (data.ZONES.find(x => x.id === opts.zoneId) || { name: T.genericZone }).name;
      return fill((type === 'HIGH' ? T.voiceHigh : T.voiceMed)[lang], { zone: z[lang] || z.en, pattern: (T.pattern[opts.pattern] || T.pattern.UNKNOWN)[lang] });
    }
    if (type === 'ANOMALY') return fill(T.offlineVoice[lang], { sensor: (T.sensorNames[opts.sensor] || T.sensorNames.generic)[lang] });
    if (type === 'ATTACK') return T.attackVoice[lang];
    if (type === 'RECON') return T.reconVoice[lang];
    if (type === 'RESTRICTED') { const z = (data.ZONES.find(x => x.id === opts.zoneId) || { name: T.genericZone }).name; return fill(T.secVoice.RESTRICTED[lang], { zone: z[lang] || z.en }); }
    if (V.SECURITY_TYPES.includes(type)) return T.secVoice[type][lang];
    return '';
  };

  /** Every phrase that can be spoken, for recording clips: [{lang, key, text}]. */
  V.phraseList = function (data, langs) {
    const out = [], zones = data.ZONES.map(z => z.id).concat(['generic']);
    (langs || V.LANGS).forEach(lang => {
      ['HIGH', 'MEDIUM'].forEach(type => zones.forEach(zoneId => Object.keys(data.T.pattern).forEach(pattern =>
        out.push({ lang, key: V.phraseKey(type, { zoneId, pattern }), text: V.sentence(data, lang, type, { zoneId, pattern }) }))));
      Object.keys(data.T.sensorNames).forEach(sensor => out.push({ lang, key: V.phraseKey('ANOMALY', { sensor }), text: V.sentence(data, lang, 'ANOMALY', { sensor }) }));
      ['ATTACK', 'RECON'].forEach(type => out.push({ lang, key: V.phraseKey(type), text: V.sentence(data, lang, type) }));
      V.SECURITY_TYPES.filter(x => x !== 'RESTRICTED').forEach(type => out.push({ lang, key: V.phraseKey(type), text: V.sentence(data, lang, type) }));
      data.ZONES.filter(z => z.type === 'restricted').map(z => z.id).concat(['generic']).forEach(zoneId =>
        out.push({ lang, key: V.phraseKey('RESTRICTED', { zoneId }), text: V.sentence(data, lang, 'RESTRICTED', { zoneId }) }));
    });
    return out;
  };

  const norm = l => String(l || '').toLowerCase().replace('_', '-');
  /** Higher is better: natural/neural voices first, then Google voices, then exact xx-IN locale. */
  V.voiceScore = (v, lang) => (/natural|neural|online/i.test(v.name) ? 20 : 0) + (/google/i.test(v.name) ? 10 : 0) + (norm(v.lang) === lang + '-in' ? 3 : 0);
  /** Voices that speak exactly this language (never a different language), best first. */
  V.voicesFor = (voices, lang) => (voices || []).filter(v => norm(v.lang).split('-')[0] === lang).sort((a, b) => V.voiceScore(b, lang) - V.voiceScore(a, lang));
  /** Decide how to speak. Returns {how:'voice', voice} | {how:'clip', fallback: voice|null} | {how:'none'}. */
  V.choose = function (voices, lang, pickedURI, hasClip) {
    const list = V.voicesFor(voices, lang);
    const picked = pickedURI ? list.find(v => v.voiceURI === pickedURI) : null;
    if (picked) return { how: 'voice', voice: picked };
    const best = list[0];
    if (best && (V.voiceScore(best, lang) >= 10 || lang === 'en')) return { how: 'voice', voice: best };
    if (hasClip) return { how: 'clip', fallback: best || null };
    if (best) return { how: 'voice', voice: best };
    return { how: 'none' };
  };

  /* ---------------- browser speaker ---------------- */
  /** Creates the speaker used by the dashboard. opts.onChange(status) is called whenever the status line changes. */
  V.createSpeaker = function (opts) {
    const sp = { mode: 'off', lang: 'en', voiceURI: '', status: 'Spoken alerts are off.', last: null, clipBase: 'voices', onChange: opts && opts.onChange };
    let voices = [], clip = null, speakingPriority = 0, queue = [], token = 0;
    /** One sentence finished (or timed out): play the next queued alert, if any. */
    const done = t => { if (t !== token) return; speakingPriority = 0; const next = queue.shift(); if (next) sp.speak(next[0], next[1], next[2], true); };
    const hasSynth = typeof window !== 'undefined' && 'speechSynthesis' in window;
    const setStatus = s => { sp.status = s; if (sp.onChange) sp.onChange(s); };
    sp.loadVoices = () => { try { voices = hasSynth ? speechSynthesis.getVoices() || [] : []; } catch (e) { voices = []; } return voices; };
    if (hasSynth) { sp.loadVoices(); try { speechSynthesis.addEventListener('voiceschanged', () => { sp.loadVoices(); if (sp.onVoices) sp.onVoices(); }); } catch (e) { /* older browsers */ } }
    sp.voicesFor = lang => V.voicesFor(voices, lang || sp.lang);
    const sayWith = (voice, text, prio) => {
      try {
        const u = new SpeechSynthesisUtterance(text); u.voice = voice; u.lang = voice.lang; u.rate = 0.95;
        const t = ++token;
        u.onend = () => done(t); u.onerror = () => done(t);
        setTimeout(() => done(t), 2500 + text.length * 110); // safety net if the browser never reports the end
        speechSynthesis.cancel(); speakingPriority = prio;
        setTimeout(() => { try { speechSynthesis.resume(); speechSynthesis.speak(u); } catch (e) { /* ignore */ } }, 60);
        setStatus(`Speaking ${V.LANG_NAME[sp.lang]} with ${voice.name}.`);
        return true;
      } catch (e) { setStatus('Speech failed in this browser; alert shown on screen only.'); return false; }
    };
    /** Speak text (already in sp.lang). key = clip key or null. prio: 2 high-priority, 1 other. force = speak even if mode is off (Test voice). */
    sp.speak = function (text, key, prio, force) {
      prio = prio || 1;
      sp.last = { lang: sp.lang, text, key, at: Date.now(), how: null };
      if (!force && sp.mode === 'off') { sp.last.how = 'off'; return 'off'; }
      if (speakingPriority > prio) { sp.last.how = 'skipped'; return 'skipped'; } // never cut off a more urgent alert
      // an equally urgent alert waits for the current sentence instead of cutting it off (at most 3 waiting)
      if (speakingPriority && speakingPriority === prio && !force) { if (queue.length < 3) queue.push([text, key, prio]); sp.last.how = 'queued'; return 'queued'; }
      if (!voices.length) sp.loadVoices();
      const clips = (typeof window !== 'undefined' && window.SKVOICE_CLIPS) || [];
      const choice = V.choose(voices, sp.lang, sp.voiceURI, !!key && clips.includes(`${sp.lang}/${key}`));
      sp.last.how = choice.how;
      if (choice.how === 'voice') { sp.last.voice = choice.voice.name; sayWith(choice.voice, text, prio); return 'voice'; }
      const noVoice = () => {
        if (choice.fallback) { sp.last.how = 'voice'; sp.last.voice = choice.fallback.name; sayWith(choice.fallback, text, prio); return; }
        sp.last.how = 'none'; speakingPriority = 0;
        setStatus(`No ${V.LANG_NAME[sp.lang]} voice in this browser and no recorded clip. Open in Microsoft Edge, or run make_voices.py once to record clips. Alert shown on screen.`);
      };
      if (choice.how === 'clip') {
        try {
          if (clip) clip.pause();
          clip = new Audio(`${sp.clipBase}/${sp.lang}/${key}.mp3`);
          clip.onerror = noVoice;
          const t = ++token;
          clip.onended = () => done(t);
          speakingPriority = prio;
          clip.play().then(() => setStatus(`Playing recorded ${V.LANG_NAME[sp.lang]} clip.`)).catch(noVoice);
        } catch (e) { noVoice(); }
        return 'clip';
      }
      noVoice(); return 'none';
    };
    sp.stop = () => { queue = []; token++; try { if (hasSynth) speechSynthesis.cancel(); if (clip) clip.pause(); } catch (e) { /* ignore */ } speakingPriority = 0; };
    return sp;
  };

  if (typeof module !== 'undefined' && module.exports) module.exports = V; else root.SKVoice = V;
})(typeof window !== 'undefined' ? window : globalThis);
