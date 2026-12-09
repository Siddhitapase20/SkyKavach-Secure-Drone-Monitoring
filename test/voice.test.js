// Run: node test/voice.test.js   (tests for src/voice.js: spoken alerts in English, Hindi and Marathi)
const V = require('../src/voice.js');
const D = require('../src/data.js');
let pass = 0, fail = 0;
const ok = (c, m) => { if (c) pass++; else { fail++; console.log('FAIL:', m); } };

// which alerts are spoken
ok(!V.shouldSpeak('HIGH', 'off'), 'off speaks nothing');
ok(V.shouldSpeak('HIGH', 'high') && V.shouldSpeak('ATTACK', 'high') && V.shouldSpeak('RECON', 'high') && !V.shouldSpeak('MEDIUM', 'high') && !V.shouldSpeak('ANOMALY', 'high'), 'high-priority mode');
ok(['HIGH', 'MEDIUM', 'ATTACK', 'ANOMALY', 'RECON'].every(t => V.shouldSpeak(t, 'all')) && !V.shouldSpeak('INFO', 'all') && !V.shouldSpeak('AUTH', 'all'), 'all mode speaks alerts, not info lines');

// sentences in three languages
const en = V.sentence(D, 'en', 'HIGH', { zoneId: 'intake', pattern: 'ORBIT' });
const hi = V.sentence(D, 'hi', 'HIGH', { zoneId: 'intake', pattern: 'ORBIT' });
const mr = V.sentence(D, 'mr', 'HIGH', { zoneId: 'intake', pattern: 'ORBIT' });
ok(/Water Intake/.test(en) && /circling/.test(en) && /high/i.test(en), 'English HIGH sentence: ' + en);
ok(hi.includes('जल इनटेक') && hi.includes('चक्कर') && hi.includes('उच्च'), 'Hindi HIGH sentence: ' + hi);
ok(mr.includes('पाणी इनटेक') && mr.includes('घिरट्या') && mr.includes('उच्च'), 'Marathi HIGH sentence: ' + mr);
ok(!/[A-Za-z]{4,}/.test(mr.replace('ETA', '')) && !/[A-Za-z]{4,}/.test(hi), 'Hindi and Marathi sentences contain no English words');
ok(V.sentence(D, 'mr', 'ANOMALY', { sensor: 'cam1' }).includes('कॅमेरा एक'), 'Marathi sensor-offline sentence');
ok(V.sentence(D, 'hi', 'ATTACK') && V.sentence(D, 'mr', 'RECON') && V.sentence(D, 'en', 'MEDIUM', { zoneId: 'generic', pattern: 'HOVER' }), 'attack, repeat and medium sentences exist');
ok(!/same drone|hostile|malicious/i.test(V.phraseList(D, ['en']).map(p => p.text).join(' ')), 'no spoken claim of identity or intent');

// clip keys and phrase list
ok(V.phraseKey('HIGH', { zoneId: 'intake', pattern: 'ORBIT' }) === 'HIGH_intake_ORBIT' && V.phraseKey('ANOMALY', { sensor: 'micA' }) === 'offline_micA' && V.phraseKey('INFO') === null, 'clip keys');
const list = V.phraseList(D);
const per = 2 * (D.ZONES.length + 1) * Object.keys(D.T.pattern).length + Object.keys(D.T.sensorNames).length + 2
  + 5 + D.ZONES.filter(z => z.type === 'restricted').length + 1; // v5.2 security alerts
ok(list.length === 3 * per, `phrase list covers every zone, behaviour, sensor and alert in 3 languages (${list.length})`);
ok(new Set(list.map(p => p.lang + '/' + p.key)).size === list.length, 'clip keys are unique');
ok(list.every(p => p.text && !p.text.includes('{')), 'every phrase is filled in');

// v5.2 security alerts
ok(V.SECURITY_TYPES.every(t => V.SPOKEN_TYPES.includes(t)) && ['SPOOF', 'COMPROMISE', 'RESTRICTED'].every(t => V.shouldSpeak(t, 'high')) && !V.shouldSpeak('REPLAY', 'high') && V.shouldSpeak('REPLAY', 'all'), 'security alerts: spoken, spoofing/compromise/restricted are high priority');
ok(V.sentence(D, 'mr', 'SPOOF').includes('जीपीएस स्पूफिंग') && V.sentence(D, 'hi', 'COMPROMISE').includes('छेड़छाड़') && /GPS spoofing/.test(V.sentence(D, 'en', 'SPOOF')), 'spoofing and compromise sentences in 3 languages');
ok(V.sentence(D, 'mr', 'RESTRICTED', { zoneId: 'chlorine' }).includes('क्लोरीन उतराई जागा') && V.phraseKey('RESTRICTED', { zoneId: 'chlorine' }) === 'sec_RESTRICTED_chlorine', 'restricted-zone sentence names the zone');
ok(V.LANGS.every(l => V.SECURITY_TYPES.every(t => V.sentence(D, l, t, { zoneId: 'chlorine' }).length > 20)), 'every security alert has a sentence in every language');
ok(!/hijack|hostile|attacker is/i.test(V.SECURITY_TYPES.map(t => V.sentence(D, 'en', t)).join(' ')), 'security sentences make no claim of hijack or intent');

// voice choice: never the wrong language
const voices = [
  { name: 'Microsoft Swara Online (Natural) - Hindi (India)', lang: 'hi-IN', voiceURI: 'swara' },
  { name: 'Google US English', lang: 'en-US', voiceURI: 'gus' },
  { name: 'Microsoft Aarohi Online (Natural) - Marathi (India)', lang: 'mr-IN', voiceURI: 'aarohi' },
  { name: 'Basic Marathi', lang: 'mr_IN', voiceURI: 'basicmr' }];
ok(V.choose(voices, 'mr', '', true).voice.voiceURI === 'aarohi', 'Marathi uses the natural Marathi voice first');
ok(V.choose(voices, 'hi', '', true).voice.voiceURI === 'swara', 'Hindi uses the Hindi voice');
ok(V.choose(voices, 'mr', 'swara', true).voice.voiceURI === 'aarohi', 'a Hindi voice picked earlier is never used for Marathi');
ok(V.choose(voices, 'mr', 'basicmr', true).voice.voiceURI === 'basicmr', 'operator-picked Marathi voice is respected');
const noMr = voices.filter(v => !v.lang.startsWith('mr'));
ok(V.choose(noMr, 'mr', '', true).how === 'clip', 'no Marathi voice: recorded clip, not a Hindi or English voice');
ok(V.choose(noMr, 'mr', '', false).how === 'none', 'no Marathi voice and no clip: text only');
const basicOnly = [{ name: 'Basic Marathi', lang: 'mr-IN', voiceURI: 'b' }];
const c = V.choose(basicOnly, 'mr', '', true);
ok(c.how === 'clip' && c.fallback.voiceURI === 'b', 'a basic voice is the fallback when a natural clip exists');
ok(V.choose([{ name: 'x', lang: 'en-GB', voiceURI: 'x' }], 'en', '', true).how === 'voice', 'any English voice is fine for English');
ok(V.voicesFor(voices, 'mr').length === 2 && V.voicesFor(voices, 'm').length === 0, 'voice filter matches the language exactly');

// v5.2: speaker queue with a fake browser speech engine (an equally urgent alert must not cut off the current one)
(async () => {
  const spoken = [];
  let current = null;
  global.SpeechSynthesisUtterance = function (text) { this.text = text; };
  const synth = { getVoices: () => [{ name: 'Aarohi', lang: 'mr-IN', voiceURI: 'a' }], addEventListener() {}, resume() {},
    cancel() { if (current) spoken.push({ text: current.text, cut: true }); current = null; },
    speak(u) { current = u; } };
  global.window = { speechSynthesis: synth }; global.speechSynthesis = synth;
  const finish = () => { const u = current; current = null; spoken.push({ text: u.text, cut: false }); u.onend(); };
  const tick = ms => new Promise(r => setTimeout(r, ms));
  const sp = V.createSpeaker({}); sp.mode = 'high'; sp.lang = 'mr';
  sp.speak('compromise', 'sec_COMPROMISE', 2); await tick(80);
  ok(sp.speak('high alert', 'HIGH_x', 2) === 'queued', 'equally urgent alert is queued while one is speaking');
  ok(current && current.text === 'compromise', 'the first alert keeps speaking');
  finish(); await tick(80);
  ok(current && current.text === 'high alert', 'queued alert plays after the first finishes');
  finish(); await tick(20);
  ok(spoken.every(s => !s.cut) && spoken.map(s => s.text).join() === 'compromise,high alert', 'nothing was cut off');
  sp.speak('medium one', 'MEDIUM_x', 1); await tick(80);
  ok(sp.speak('urgent', 'sec_SPOOF', 2) === 'voice' && spoken.some(s => s.text === 'medium one' && s.cut), 'a more urgent alert still interrupts a less urgent one');
  sp.speak('a', 'k', 2); sp.speak('b', 'k', 2); sp.stop(); await tick(80);
  ok(!current || current.text !== 'b', 'stop clears waiting alerts');
  delete global.window; delete global.speechSynthesis;
  console.log(`${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})();
