# SkyKavach v5 — feature reduction report

Built from v4 (`SkyKavach_v4_final.zip`, kept unchanged). Dependency analysis done before deleting anything: see `REDUCTION_NOTES.md`.
`src/engine.js` is byte-for-byte unchanged, and every retained scenario gives the same TISE scores as v4.

## Removed

| # | Feature | Notes |
| --- | --- | --- |
| 1 | Sky calendar and kite-season alert hold | Hold block removed from the alert decision; the rest of the decision is unchanged |
| 2 | Shift handover brief | |
| 3 | Guard labels (drone / bird / kite) | |
| 4 | Kavach Drill | |
| 5 | Proof-of-Watch | |
| 6 | Daily Merkle seal | Merkle functions stay in `engine.js` (covered by engine tests), unused by the UI |
| 7 | Red team / blind-spot testing | `redTeam` stays in `engine.js` (tested), unused by the UI |
| 8 | Power-line / canal mesh (AEGL) | `aeglPair` / `aeglWLS` stay in `engine.js` (tested), unused by the UI |
| 9 | Sensor placement suggestions | Part of the red-team tool |
| 10 | Night posture scheduling | |
| 11 | Guard phone simulation | |
| 12 | Escalation timers (supervisor at 60 s, police at 120 s) and SMS outbox | |
| 13 | Decoy drone scenario and detector | |
| 14 | SOP and alert-contact management | |
| 15 | User management: permission matrix, sign-in list, audit-log dashboard | An internal action log remains and is included in incident JSON exports |
| 16 | ~~Spoken voice alerts~~ **Restored in v5.1** as its own module (`src/voice.js`), see below | Alert tone kept as well |
| 17 | Notification channel configuration | |
| 18 | Privacy-mask and retention dashboards | The camera picture is still blurred below the horizon at a fixed setting |
| 19 | Custom drone flight-path drawing | |
| 20 | Extra demo controls: 8× speed, laser glare, camera turn and microphone flood attacks, kite and survey scenarios | |
| — | Manual site posture control | K factor stays in TISE; it is raised automatically only by a repeat-observation review alert |
| — | Advanced evidence addenda (signed acknowledgement chain) | Decisions and notes are stored in the incident record |
| — | Incident replay, capsule-only bilingual report, separate capsule list | Folded into the incident's evidence panel and incident report |
| — | Duplicate canvas site map on the live page | The SVG Site Digital Twin is now the only site map |
| — | Advanced tools page, Supervisor and Police roles, zone time windows in the UI | Engine still supports time windows |

## Retained

TISE 2.0 scoring and LOW / MEDIUM / HIGH; explainable factors and reasons; behaviour analysis with smoothing; Authorised Drone Registry with zone, date, time and status checks;
repeat suspicious observations; recommended human response; alert generation; Site Digital Twin zones, editing, criticality, alert boundaries and site-aware scoring;
simulated camera and acoustic sensor health; incident recording and history; operator decision and note; evidence capture with SHA-256 and ECDSA P-256; verification and tamper test;
incident report and JSON export; independent file check; local persistence; simulation mode; alert-text languages (English, Marathi, Hindi); guided demo.

## Simplified

| Area | v4 | v5 |
| --- | --- | --- |
| Navigation | 5 sections + Advanced tools (11 panels) | 5 sections: Dashboard, Detection & Tracking, Threat Intelligence, Site Digital Twin, Incidents & Evidence |
| Roles | Guard, Supervisor, Admin, Police | Guard, Admin |
| Scenarios | 8 | 5: passing drone and birds, suspicious orbiting, approach and hover, authorised inspection, repeat visits |
| Speed controls | Pause, 1×, 2×, 4×, 8× | Pause, 1×, 4× |
| Sensor attacks | 5 attack buttons + restore | 2 failure tests (Camera 1 lens, node A power) in the Digital Twin sensor table |
| Sensor status | HEALTHY / ANOMALY / ATTACK | ONLINE / OFFLINE |
| Authorisation states | AUTHORISED / OUTSIDE APPROVAL / UNVERIFIED | AUTHORISED / UNAUTHORISED / UNVERIFIED |
| Evidence interface | Capsule list, capsule detail, replay, Merkle seal, addenda | One evidence panel per incident: capture, verify, tamper test, export |
| Settings | Language, sound, voice menu, test voice | Language (text and voice), spoken alerts mode, voice, Test voice, alert tone |
| Code size | `app.js` 1,889 lines, build 288 KB | `app.js` 1,351 lines, build 223 KB |

## Added (within scope)

- `src/detection.js`: the data contract for a future YOLO + ByteTrack service, detection validation, grouping by track ID, a pinhole camera-ray model for front, side, oblique and upward views, and resampling for TISE. Image and site coordinates are kept separate; a site position needs a range from another sensor. Tested, not connected to a detector.
- Detection pipeline status panel and input selector (Simulation active; uploaded video and CCTV/RTSP shown as not connected).
- Image-plane track trails and track IDs in the simulated camera view; tracked-object table with pixel and metre positions in separate columns.
- Editable protected-site boundary; cameras and sensors with coverage and Online / Offline on the Digital Twin; approved-flight areas on the map.

## Test results (run on 8 Dec 2026)

| Suite | Result |
| --- | --- |
| `node test/engine.test.js` | 43 passed, 0 failed |
| `node test/intel.test.js` | 29 passed, 0 failed |
| `node test/detection.test.js` (new) | 27 passed, 0 failed |
| `node test/scenarios.check.js` | 5 scenarios run; scores identical to v4 |
| `python test/e2e.py --demo` (rewritten for v5) | 64 passed, 0 failed (63 checks + guided demo), no console errors |

Tests removed: the v4 browser checks for features that no longer exist (Supervisor and Police roles, Advanced tools). Their replacements cover the same functions in the new layout. No unit test was removed.

## v5.1: spoken alerts restored (English, Hindi, Marathi)

Restored at the team's request because a guard watching a site does not always watch the screen.

* New module `src/voice.js` (tested by `test/voice.test.js`, 23 tests). `app.js` only calls it.
* Settings: *Spoken alerts* Off / High-priority alerts (HIGH, multi-sensor failure, repeat visits) / All alerts; voice picker filtered to the chosen language; **Test voice**. Off by default. Saved per browser.
* Spoken: HIGH and MEDIUM alerts (zone + behaviour + threat level + action), sensor offline (which sensor), multiple sensors offline, repeat unapproved visits. Wording makes no claim about identity or intent.
* Every alert in the feed has a 🔊 replay button. Top-bar chip shows voice state and language.
* A high-priority sentence is never cut off by a lower-priority one; the siren plays first, then the sentence.
* Voice choice: same-language browser voice → recorded clip (only clips that exist; `build.py` embeds the list) → text only with a reason. Never a voice of another language.
* `tools_phrases.js` writes `dist/voices/phrases.json` (357 sentences); `make_voices.py` records them with Microsoft neural voices (Aarohi, Swara; Neerja for English with `--en`) and rebuilds. Clips are not included in this ZIP: recording needs internet access, which the build machine did not have.
* Browser checks added: default off, Marathi test voice, automatic Marathi alert, Hindi replay, English replay, no wrong-language voice, no console errors.

## v5.2: Secure Drone Identity & Integrity Monitoring

New: `src/identity.js`, `src/integrity.js`, `src/secure-app.js`, `test/identity.test.js` (30), `test/integrity.test.js` (40), `docs/SECURE_IDENTITY.md`.
Changed (targeted hook-ins): `src/app.js`, `src/body.html`, `src/styles.css`, `src/data.js`, `src/voice.js`, `build.py`, `test/voice.test.js` (+5), `test/e2e.py` (+28 checks), README, TISE.md, DEMO_SCRIPT.md.
Unchanged: `src/engine.js` (TISE 2.0 maths), the original five detection scenarios (scores identical to v5.1).

* Two new sections: **Secure Drone Identity** and **Integrity & Spoofing** (navigation now has 7 entries).
* Registry entries can carry a demo UIN, model, public key, key fingerprint, key status and max speed. Demo drone AUTH-201 / DEMO-UA-0201 added.
  Beacon-equipped drones are confirmed only by their signed beacon, never by the place-and-time suggestion.
* Six new alert types (IDENTITY, BADSIG, SPOOF, REPLAY, COMPROMISE, RESTRICTED), spoken in English, Hindi and Marathi; they open
  *Drone security event* incidents and HIGH-priority ones are sealed as evidence with the signed beacon metadata.
* New Admin-only permissions: `identity.manage` (register, keys, revoke), `security.config` (tolerances).
* Browser test "Five sections in the navigation" updated to the seven sections required by v5.2.
* Dashboard gains a fifth tile: secure drone identity summary.
