/* SkyKavach demo site, sensors, scenarios and language strings.
 * Demo layout is fictional: "Site 7 · Water Treatment Plant". Units: metres. Map 480 x 300 m.
 */
(function (root) {
  'use strict';
  const sq = (x0, y0, x1, y1) => [{ x: x0, y: y0 }, { x: x1, y: y0 }, { x: x1, y: y1 }, { x: x0, y: y1 }];

  const SITE = {
    id: 'SITE-7', name: 'Site 7 · Water Treatment Plant', nameMr: 'साइट ७ · जलशुद्धीकरण केंद्र',
    w: 480, h: 300, river: { y0: 0, y1: 34 }, road: { y0: 278, y1: 296 },
    trees: [{ x0: 170, y0: 56, x1: 250, y1: 112 }], treeHeight: 15,
    landmark: 'Pole P-1', startClock: 22 * 3600 + 40 * 60, startDate: '2026-10-30',
    boundary: sq(14, 38, 466, 274), layoutNote: 'Demo layout, fictional site. Positions in approximate metres.',
    // demo geo-reference of the map's top-left corner (fictional site; used only to give simulated beacons GPS coordinates)
    geo: { lat: 21.1500, lon: 79.0800, note: 'Demo geo-reference, fictional site' }
  };

  // criticality 3 = red, 2 = orange, 1 = green. buffer = alert distance from the edge.
  // type: 'restricted' (no-entry security area), 'infrastructure' (sensitive plant), 'public' (normal / visitor area).
  const ZONES = [
    { id: 'intake', type: 'infrastructure', c: 3, buffer: 30, R0: 50, poly: sq(298, 36, 352, 82), name: { en: 'Water Intake', mr: 'पाणी इनटेक', hi: 'जल इनटेक' } },
    { id: 'transformer', type: 'infrastructure', c: 3, buffer: 30, R0: 50, poly: sq(56, 60, 132, 122), name: { en: 'Transformer Yard', mr: 'ट्रान्सफॉर्मर यार्ड', hi: 'ट्रांसफॉर्मर यार्ड' } },
    { id: 'chlorine', type: 'restricted', c: 2, buffer: 25, R0: 50, poly: sq(400, 118, 452, 170), name: { en: 'Chlorine Unloading Bay', mr: 'क्लोरीन उतराई जागा', hi: 'क्लोरीन अनलोडिंग बे' } },
    { id: 'filters', type: 'infrastructure', c: 2, buffer: 20, R0: 50, poly: sq(250, 150, 362, 228), name: { en: 'Filter Beds', mr: 'फिल्टर बेड', hi: 'फ़िल्टर बेड' } },
    { id: 'admin', type: 'public', c: 1, buffer: 10, R0: 50, poly: sq(160, 188, 230, 248), name: { en: 'Admin Block', mr: 'प्रशासकीय इमारत', hi: 'प्रशासनिक भवन' } },
    { id: 'carpark', type: 'public', c: 1, buffer: 10, R0: 50, poly: sq(28, 200, 130, 262), name: { en: 'Car Park', mr: 'वाहनतळ', hi: 'पार्किंग' } }
  ];

  const SENSORS = {
    cams: [
      { id: 'cam1', name: 'Camera 1 (north sky)', x: 240, y: 286, heading: -90, fov: 92, range: 270 },
      { id: 'cam2', name: 'Camera 2 (west sky)', x: 18, y: 24, heading: 35, fov: 74, range: 230 }
    ],
    mics: [
      { id: 'micA', name: 'Acoustic Node A', x: 332, y: 104, range: 150 },
      { id: 'micB', name: 'Acoustic Node B', x: 104, y: 164, range: 150 }
    ]
  };

  /* Authorised Drone Registry: demo entry (fictional). A camera cannot read a drone's ID, so the
   * system only suggests a possible match; the operator confirms it. */
  const REGISTRY = [
    { id: 'AUTH-114', droneId: 'DEMO-UA-0114', operator: 'MSEDCL line inspection team (demo)', purpose: 'Transformer yard inspection',
      zoneId: 'transformer', date: '2026-10-30', from: '22:30', to: '23:45', status: 'Approved', uin: 'DEMO-UIN-0114', keyStatus: 'NONE' }
  ];

  const T = {
    level: {
      LOW: { en: 'LOW', mr: 'कमी धोका', hi: 'कम ख़तरा' },
      MEDIUM: { en: 'MEDIUM', mr: 'मध्यम धोका', hi: 'मध्यम ख़तरा' },
      HIGH: { en: 'HIGH', mr: 'उच्च धोका', hi: 'उच्च ख़तरा' }
    },
    pattern: {
      TRANSIT: { en: 'passing through', mr: 'पार जात आहे', hi: 'गुज़र रहा है' },
      HOVER: { en: 'hovering', mr: 'एका जागी थांबला आहे', hi: 'एक जगह मंडरा रहा है' },
      ORBIT: { en: 'circling', mr: 'घिरट्या घालत आहे', hi: 'चक्कर लगा रहा है' },
      SURVEY: { en: 'surveying in a grid', mr: 'परिसराचे सर्वेक्षण करत आहे', hi: 'क्षेत्र का सर्वेक्षण कर रहा है' },
      APPROACH: { en: 'approaching', mr: 'जवळ येत आहे', hi: 'पास आ रहा है' },
      DESCENT: { en: 'descending', mr: 'खाली उतरत आहे', hi: 'नीचे उतर रहा है' },
      MANOEUVRE: { en: 'manoeuvring', mr: 'हालचाल करत आहे', hi: 'घूम रहा है' },
      UNKNOWN: { en: 'just detected', mr: 'नुकताच आढळला', hi: 'अभी दिखा' }
    },
    posture: {
      NORMAL: { en: 'NORMAL', mr: 'सामान्य', hi: 'सामान्य' },
      ELEVATED: { en: 'ELEVATED', mr: 'वाढीव सतर्कता', hi: 'बढ़ी सतर्कता' },
      HIGH_ALERT: { en: 'HIGH ALERT', mr: 'उच्च सतर्कता', hi: 'उच्च सतर्कता' }
    },
    // alert message templates: shown on screen and spoken by src/voice.js
    // spoken-only phrases (src/voice.js); short and calm, for guards
    genericZone: { en: 'a protected area', mr: 'संरक्षित क्षेत्र', hi: 'संरक्षित क्षेत्र' },
    sensorNames: {
      cam1: { en: 'Camera 1', mr: 'कॅमेरा एक', hi: 'कैमरा एक' },
      cam2: { en: 'Camera 2', mr: 'कॅमेरा दोन', hi: 'कैमरा दो' },
      micA: { en: 'Acoustic node A', mr: 'ध्वनी नोड ए', hi: 'ध्वनि नोड ए' },
      micB: { en: 'Acoustic node B', mr: 'ध्वनी नोड बी', hi: 'ध्वनि नोड बी' },
      generic: { en: 'A sensor', mr: 'एक सेन्सर', hi: 'एक सेंसर' }
    },
    offlineVoice: {
      en: 'Attention. {sensor} is offline. Please check it.',
      mr: 'लक्ष द्या. {sensor} बंद आहे. कृपया तपासा.',
      hi: 'ध्यान दें। {sensor} बंद है। कृपया जाँच करें।'
    },
    attackVoice: {
      en: 'Warning. Multiple sensors are offline. Check the site now.',
      mr: 'सावधान! अनेक सेन्सर बंद आहेत. त्वरित साइट तपासा.',
      hi: 'सावधान! कई सेंसर बंद हैं। तुरंत साइट की जाँच करें।'
    },
    // v5.2 secure-drone spoken alerts. Wording says "possible" / "potential": nothing is claimed as proven.
    secVoice: {
      IDENTITY: {
        en: 'Attention. A drone with an unknown or unauthorised identity is near the site. Please verify on camera.',
        mr: 'लक्ष द्या. अज्ञात किंवा अनधिकृत ओळख असलेला ड्रोन साइटजवळ आहे. कृपया कॅमेऱ्यावर तपासा.',
        hi: 'ध्यान दें। अज्ञात या अनधिकृत पहचान वाला ड्रोन साइट के पास है। कृपया कैमरे पर जाँच करें।'
      },
      BADSIG: {
        en: 'Attention. A drone message failed the security signature check. Please investigate.',
        mr: 'लक्ष द्या. ड्रोनच्या संदेशाची सुरक्षा स्वाक्षरी तपासणी अयशस्वी झाली. कृपया चौकशी करा.',
        hi: 'ध्यान दें। ड्रोन के संदेश की सुरक्षा हस्ताक्षर जाँच विफल हुई। कृपया जाँच करें।'
      },
      SPOOF: {
        en: 'Warning. Possible GPS spoofing. The authorised drone\'s reported position does not match the camera. Contact the operator.',
        mr: 'इशारा. संभाव्य जीपीएस स्पूफिंग. अधिकृत ड्रोनने सांगितलेले स्थान कॅमेऱ्याशी जुळत नाही. ऑपरेटरशी संपर्क साधा.',
        hi: 'चेतावनी। संभावित जीपीएस स्पूफिंग। अधिकृत ड्रोन की बताई गई स्थिति कैमरे से मेल नहीं खाती। ऑपरेटर से संपर्क करें।'
      },
      REPLAY: {
        en: 'Attention. Replay attack detected. Old drone messages were sent again and have been rejected.',
        mr: 'लक्ष द्या. रीप्ले हल्ला आढळला. ड्रोनचे जुने संदेश पुन्हा पाठवले गेले आणि ते नाकारले आहेत.',
        hi: 'ध्यान दें। रीप्ले हमला पकड़ा गया। ड्रोन के पुराने संदेश दोबारा भेजे गए और अस्वीकार कर दिए गए।'
      },
      COMPROMISE: {
        en: 'Warning. Potential compromise of an authorised drone. Several security checks failed. Call the operator and inform the control room now.',
        mr: 'इशारा. अधिकृत ड्रोनशी छेडछाड झाल्याची शक्यता. अनेक सुरक्षा तपासण्या अयशस्वी झाल्या. ऑपरेटरला फोन करा आणि नियंत्रण कक्षाला त्वरित कळवा.',
        hi: 'चेतावनी। अधिकृत ड्रोन से छेड़छाड़ की आशंका। कई सुरक्षा जाँच विफल हुईं। ऑपरेटर को फ़ोन करें और नियंत्रण कक्ष को तुरंत सूचित करें।'
      },
      RESTRICTED: {
        en: 'Warning. A drone has entered the restricted zone {zone}. Inform the control room.',
        mr: 'इशारा. ड्रोन प्रतिबंधित क्षेत्र {zone} मध्ये शिरला आहे. नियंत्रण कक्षाला कळवा.',
        hi: 'चेतावनी। ड्रोन प्रतिबंधित क्षेत्र {zone} में घुस गया है। नियंत्रण कक्ष को सूचित करें।'
      }
    },
    reconVoice: {
      en: 'Attention. Similar unapproved drone visits keep recurring near the site. Please review.',
      mr: 'लक्ष द्या. साइटजवळ सारख्या अनधिकृत ड्रोन भेटी वारंवार होत आहेत. कृपया तपासणी करा.',
      hi: 'ध्यान दें। साइट के पास मिलती-जुलती अनधिकृत ड्रोन विज़िट बार-बार हो रही हैं। कृपया जाँच करें।'
    },
    voiceHigh: {
      en: 'Warning. A drone is {pattern} near {zone}. Threat level high. Inform the control room.',
      mr: 'सावधान! {zone} जवळ ड्रोन {pattern}. धोका पातळी उच्च. कृपया नियंत्रण कक्षाला कळवा.',
      hi: 'सावधान! {zone} के पास ड्रोन {pattern}। ख़तरे का स्तर उच्च। कृपया कंट्रोल रूम को सूचित करें।'
    },
    voiceMed: {
      en: 'Drone {pattern} near {zone}. Threat level medium.',
      mr: '{zone} जवळ ड्रोन {pattern}. धोका पातळी मध्यम.',
      hi: '{zone} के पास ड्रोन {pattern}। ख़तरे का स्तर मध्यम।'
    },
    attack: {
      en: 'Sensor under attack. {sensors} disabled. Check the site now.',
      mr: 'सेन्सरवर हल्ला! {sensors} निकामी केले आहेत. त्वरित तपासणी करा.',
      hi: 'सेंसर पर हमला! {sensors} निष्क्रिय किए गए। तुरंत जाँच करें।'
    },
    anomaly: {
      en: '{sensors} is not seeing normally ({why}).',
      mr: '{sensors} नीट दिसत नाही ({why}).',
      hi: '{sensors} ठीक से नहीं देख रहा ({why})।'
    },
    recon: {
      en: 'Possible repeat observation: {n} similar unapproved drone visits in 7 days near {zone}. Review needed. Site posture raised to ELEVATED.',
      mr: 'टेहळणीचा नमुना: ७ दिवसांत {zone} जवळ {n} सारख्या ड्रोन भेटी. साइटची सतर्कता वाढवली.',
      hi: 'टोही पैटर्न: 7 दिनों में {zone} के पास {n} समान ड्रोन विज़िट। साइट सतर्कता बढ़ाई गई।'
    },
  };

  /* Scenarios (SIMULATION): each returns track specs. t0 = seconds after scenario start.
   * Object class (drone / bird) and confidence are written here: there is no real classifier in this prototype. */
  const SCENARIOS = [
    { id: 'transit', explain: 'A drone crosses the corner of the site in a straight line, far from anything critical, while three birds fly across.', watch: 'the birds are shown but not scored; the drone stays LOW because it is heading away and only passing through (M = 0.6).', name: 'Passing drone and birds', expect: 'Drone stays LOW · birds not scored', tracks: () => [
      { cls: 'drone', conf: 0.88, size: 'S', t0: 0, start: { x: -10, y: 262, alt: 70 }, segs: [{ to: { x: 490, y: 236 }, speed: 11 }], seed: 11 },
      { cls: 'bird', conf: 0.8, size: 'S', t0: 2, start: { x: -10, y: 120, alt: 25 }, segs: [{ to: { x: 490, y: 90 }, speed: 12 }], seed: 62, jitter: 1.5 },
      { cls: 'bird', conf: 0.78, size: 'S', t0: 3, start: { x: -10, y: 130, alt: 27 }, segs: [{ to: { x: 490, y: 102 }, speed: 12 }], seed: 63, jitter: 1.5 },
      { cls: 'bird', conf: 0.75, size: 'S', t0: 2.5, start: { x: -10, y: 112, alt: 22 }, segs: [{ to: { x: 490, y: 82 }, speed: 12 }], seed: 64, jitter: 1.5 }] },
    { id: 'orbit', explain: 'A small drone flies in and keeps circling the water intake, a critical zone.', watch: 'dwell time (D) builds up while it circles, so the score climbs LOW → MEDIUM → HIGH. At HIGH an incident opens and evidence is sealed.', name: 'Suspicious orbiting', expect: 'LOW → MEDIUM → HIGH · dwell time', tracks: () => [
      { cls: 'drone', conf: 0.91, size: 'S', t0: 0, start: { x: 490, y: 10, alt: 45 }, segs: [{ to: { x: 400, y: 52 }, speed: 9 }, { orbit: { x: 325, y: 59 }, r: 62, turns: 4, speed: 6.5 }, { to: { x: 490, y: -10 }, speed: 10 }], seed: 21 }] },
    { id: 'descent', explain: 'A drone flies straight to the transformer yard, hovers above it and comes down low.', watch: 'approaching (heading H = 1), then hovering over the yard and descending (behaviour weight 1.5), so it goes HIGH quickly.', name: 'Approach and hover', expect: 'Approaching → hovering → descent · heading', tracks: () => [
      { cls: 'drone', conf: 0.9, size: 'M', t0: 0, start: { x: 250, y: 300, alt: 60 }, segs: [{ to: { x: 96, y: 92 }, speed: 8 }, { hover: 15 }, { descend: 12, rate: 1.5 }, { hover: 15 }, { climb: 50, rate: 3 }, { to: { x: -10, y: 20 }, speed: 10 }], seed: 41 }] },
    { id: 'authorised', explain: 'An inspection drone flies over the transformer yard during approval AUTH-114, then leaves and circles the intake.', watch: 'it is suggested as a possible registry match. Confirm it in Threat Intelligence: AUTHORISED. When it leaves its approved zone it becomes UNAUTHORISED and is scored like any drone.', name: 'Authorised inspection', expect: 'AUTHORISED, then UNAUTHORISED', tracks: () => [
      { cls: 'drone', conf: 0.9, size: 'M', t0: 0, start: { x: 60, y: 140, alt: 35 }, segs: [{ hover: 6 }, { to: { x: 140, y: 140 }, speed: 3 }, { to: { x: 140, y: 50 }, speed: 3 }, { to: { x: 50, y: 50 }, speed: 3 }, { hover: 10 }, { to: { x: 250, y: 120 }, speed: 5 }, { orbit: { x: 325, y: 59 }, r: 60, turns: 2, speed: 6 }], seed: 51, permitHint: true }] },
    { id: 'recon', explain: 'A similar drone visits the intake on Day 1, Day 3 and Day 5 (the demo skips the days for you).', watch: 'the third similar unapproved visit raises a review alert (possible repeat observation, not proof of the same drone) and posture K becomes ELEVATED for 7 days.', name: 'Repeat visits (Day 1/3/5)', expect: 'Possible repeat observation on 3rd visit', recon: true, tracks: () => [
      { cls: 'drone', conf: 0.9, size: 'S', t0: 0, start: { x: 490, y: 4, alt: 45 }, segs: [{ to: { x: 395, y: 40 }, speed: 10 }, { orbit: { x: 325, y: 59 }, r: 64, turns: 1.3, speed: 8 }, { to: { x: 490, y: 4 }, speed: 12 }], seed: 81 }] }
  ];

  /* ---------------- v5.2 Secure Drone Identity: demo drone and scenarios (SIMULATION) ----------------
   * The beacon link, the drone and the "independent camera position" are all simulated. The UIN is a demo
   * value in DGCA style; it has not been checked against any official registry. */
  const SECURE_DRONE = { id: 'AUTH-201', droneId: 'DEMO-UA-0201', uin: 'DEMO-UIN-0201', model: 'Quadcopter inspection drone (demo)',
    operator: 'Plant maintenance team (demo)', purpose: 'Filter bed inspection', zoneId: 'filters', date: '2026-10-30', from: '22:00', to: '06:00',
    status: 'Approved', keyStatus: 'NONE', maxSpeedMps: 15, beacon: true };
  // beacon-equipped drones are confirmed only by their signed beacon, never by a place-and-time guess
  REGISTRY.push(Object.assign({}, SECURE_DRONE));
  const inspectionPath = [{ to: { x: 310, y: 190 }, speed: 6 }, { to: { x: 330, y: 190 }, speed: 3 }, { to: { x: 330, y: 172 }, speed: 3 }, { to: { x: 292, y: 172 }, speed: 3 },
    { to: { x: 292, y: 208 }, speed: 3 }, { to: { x: 330, y: 208 }, speed: 3 }, { hover: 10 }, { to: { x: 310, y: 190 }, speed: 3 }, { hover: 15 }, { to: { x: 300, y: 262 }, speed: 6 }];
  const secTrack = (segs, seed) => ({ cls: 'drone', conf: 0.9, size: 'M', t0: 0, start: { x: 300, y: 262, alt: 30 }, segs, seed }); // launch point just south of the filter beds, inside the approved area
  // script times are seconds after the scenario starts; the drone sends one signed beacon per second
  const SEC_SCENARIOS = [
    { id: 'sec-normal', n: 1, name: 'Normal authorised drone', expect: 'VERIFIED · NORMAL',
      explain: 'The registered inspection drone flies over the filter beds and sends a signed beacon every second.',
      watch: 'every beacon passes all checks (registered, key, signature, fresh, new nonce and sequence, zone and time) and its GPS agrees with the camera-derived position. It counts as AUTHORISED by cryptographic identity.',
      track: () => secTrack(inspectionPath, 301), script: {} },
    { id: 'sec-forged', n: 2, name: 'Forged or modified beacon', expect: 'INVALID SIGNATURE',
      explain: 'Someone captures a real beacon, changes its position and re-sends it without the drone\'s private key. Later a beacon claims an ID that is not registered.',
      watch: 'the altered beacon fails the ECDSA check (INVALID SIGNATURE, a security anomaly to investigate, not proof of intent); the unregistered ID is UNKNOWN DRONE. Genuine beacons keep verifying.',
      track: () => secTrack(inspectionPath, 302), script: { tamper: [15, 30], unknown: [24] } },
    { id: 'sec-spoof', n: 3, name: 'GPS spoofing', expect: 'VERIFIED identity + POSSIBLE GPS SPOOFING',
      explain: 'The genuine drone keeps signing its beacons, but from 25 s its GPS reports a position drifting away at 3 m/s while the camera still sees it over the filter beds.',
      watch: 'the signature stays valid (identity VERIFIED), but the Haversine distance between reported GPS and the camera-derived position exceeds the tolerance for 3 beacons in a row: Possible GPS Spoofing.',
      track: () => secTrack(inspectionPath, 303), script: { spoof: { from: 25, rate: 3, cap: 70, dir: { x: -0.8, y: -0.6 } } } },
    { id: 'sec-replay', n: 4, name: 'Replay attack', expect: 'REPLAY DETECTED',
      explain: 'A recorded, genuinely signed beacon is sent again (twice), and later a 40-second-old beacon is re-sent.',
      watch: 'the copies have valid signatures, but their nonce and sequence number were already used: REPLAY DETECTED and rejected. The old one is outside the 5 s freshness window: EXPIRED BEACON.',
      track: () => secTrack(inspectionPath, 304), script: { replay: [{ at: 14, back: 3 }, { at: 22, back: 2 }], stale: [{ at: 42, first: true }] } },
    { id: 'sec-hijack', n: 5, name: 'Potential friendly drone compromise', expect: 'NORMAL → CAUTION → HIGH RISK → CRITICAL',
      explain: 'The verified drone starts its inspection. From 22 s its signed beacons report a position drifting west while the camera still sees it over the filter beds; then a position jump, a replayed beacon, and the drone flies into the chlorine bay (restricted), where its beacon again reports its true position.',
      watch: 'identity stays VERIFIED, but a confirmed position mismatch, impossible movement and a replay corroborate each other: Potential Friendly Drone Compromise (NORMAL → CAUTION → HIGH RISK → CRITICAL), then a Restricted Zone Violation. TISE removes the authorised exemption and adds the integrity factor. No camera covers the chlorine bay, so there the position cannot be cross-checked.',
      track: () => secTrack([{ to: { x: 310, y: 190 }, speed: 6 }, { to: { x: 330, y: 190 }, speed: 3 }, { to: { x: 330, y: 172 }, speed: 3 }, { to: { x: 292, y: 172 }, speed: 3 }, { to: { x: 292, y: 190 }, speed: 3 }, { to: { x: 426, y: 144 }, speed: 6 }, { hover: 40 }, { to: { x: 490, y: 140 }, speed: 8 }], 305),
      script: { spoof: { from: 22, until: 62, rate: 5, cap: 80, dir: { x: -1, y: 0 } }, jump: [{ at: 48, dx: 230, dy: -60 }], replay: [{ at: 52, back: 2 }] } }
  ];

  const D = { SITE, ZONES, SENSORS, REGISTRY, T, SCENARIOS, SECURE_DRONE, SEC_SCENARIOS };
  if (typeof module !== 'undefined' && module.exports) module.exports = D; else root.SKDATA = D;
})(typeof window !== 'undefined' ? window : globalThis);
