# v5 feature reduction — dependency notes

Written before any code was removed. Records which shared code the removed features touch,
so the reduction cannot break TISE 2.0, the Site Digital Twin or the evidence functions.

## Must stay (core chains)

**TISE chain (every 0.5 s, `scoreTick` in app.js)**
`trackConfidence` (uses `SK.fuse`, sensor health weights, `camCanSee`, `camHeading`) → detected flag →
`SK.classifyPattern` + `SK.smoothLabel` → `SK.scoreTrack` with zones and posture K from `effectivePosture` →
`decideAlert` → `dispatch` → `upsertIncident`.

**Twin chain:** `renderTwin` needs `critColor`, `trackColor`, `zoneStatuses`, `authState`, `COLORS`.
`critColor` and `trackColor` live next to the canvas map code that is being removed, so they must be kept when that code goes.

**Sensor health chain:** `healthCheck` reads pixel metrics from the drawn camera picture (`camRaw` from `renderCam`) and mic
levels from `micTick`. The camera picture must keep rendering even after other camera visuals are removed, or Camera 1 can never go offline.

**Evidence chain:** `sealPending` → `SK.sealCapsule` (SHA-256 over canonical JSON + ECDSA P-256) → incident link → `verifyCapsuleUI` → `SK.verifyCapsule`.
`getDevice` keeps the demo key in local storage so capsules verify after reload.

**Engine (`src/engine.js`) is not edited.** It also contains functions whose UI is being removed
(`redTeam`, `detectProb`, `aeglPair`, `aeglWLS`, `merkleRoot`, `merkleProof`, `verifyProof`). They are covered by the
43 engine unit tests, so they stay in the engine as unused library code rather than deleting tests.

## Removed features and what they touched

| Feature | Code it touches | Safe-removal note |
| --- | --- | --- |
| Sky calendar, kite hold | `skyPeriodActive`, `S.skyCal`, a hold block inside `decideAlert`, `tr.held` in renderers | Remove only the hold block in `decideAlert`; the rest of the alert decision stays |
| Guard labels | `labelAlert`, `S.labels`, phone label buttons, `alert.label` permission | Phone-only UI |
| Shift handover | `openHandover` | Leaf |
| Kavach Drill | `runDrill`, `finishDrill`, `drillTick`, `DRILL` alert type, `ackAlert` calls `finishDrill` | Remove the call in `ackAlert` |
| Proof-of-Watch | `S.pow`, `S.powLogs`, a block in `healthCheck` | Remove only that block in `healthCheck` |
| Merkle seal | `S.anchors`, `renderAnchors`, anchor button | Engine functions stay (tested) |
| Red team, blind spots, sensor placement | `runRedTeam`, `drawRedTeam`, `rtSensors` | Engine functions stay (tested) |
| Power-line mesh (AEGL) | `drawAegl`, `AEG` | Engine functions stay (tested) |
| Night posture, manual posture | `S.nightSchedule`, `S.manualPosture`, `logPosture`, `S.postureLog` | `effectivePosture` must stay: it supplies K. After removal K is NORMAL, or ELEVATED for 7 days after a repeat-observation review alert |
| Guard phones | `renderPhones`, `phoneHTML`, `ringPhone` (called from `dispatch`) | Remove the call in `dispatch` |
| Escalation timers, SMS | `ladderTick`, `prefixEsc`, `smsOut`, `S.sms` | `a.ladder` is also written into evidence capsules as the acknowledgement list: keep a minimal ladder (raised, acknowledged) |
| Decoy scenario | `checkDecoy`, `S.decoyFlags`, `DECOY` type, decoy text in data.js | Called from `scoreTick` and `drawMap`: remove both calls |
| SOP management | `S.sop`, SOP form; SOP steps were only shown on guard phones | Leaf after phones go |
| User management, audit dashboard | RBAC matrix, sign-in list, audit log table | `access()` is called in 31 places; keep it as an internal action log included in exports, remove only its dashboard |
| Voice | speech synthesis, voice menu, recorded clips, `make_voices.py`, `tools_phrases.js` | Removed in v5, **restored in v5.1** as `src/voice.js` (see V5_CHANGES.md) |
| Privacy and retention dashboard | horizon slider, retention select, `S.frameMeta`, `S.purged` | `maskBelowHorizon` and `S.horizon` stay at a fixed value: evidence frames are still blurred below the horizon |
| Custom flight drawing | `S.cf`, `cfFly`, `cfUpdate`, map click handler | Leaf |
| Speed and demo clutter | speed buttons, laser, turn and mic-flood attacks | `camHeading` and `micTick` read `attacks.turn`, `micFlood`, `micMute`: simplify those reads |
| Canvas live map, incident replay | `drawMap`, `drawBase`, `drawSensors`, `prepCanvas`, `drawReplay`, `canvasPoint` | The SVG Site Digital Twin becomes the only site map. Keep `critColor`, `trackColor`, `withAlpha` (used by the twin and the score chart) |
| Evidence addenda | `addAddendum`, `verifyAddenda`, addenda queue, addenda field in saved capsules | Operator decisions are recorded in the incident record instead. Capsule verification (`SK.verifyCapsule`) is unaffected |
| Capsule-only bilingual report | `openReport` | Replaced by the incident report |

## Renamed

- Authorisation state `OUTSIDE APPROVAL` becomes `UNAUTHORISED` (an approval exists but this observation breaks its zone, date, time or status). The three states are AUTHORISED, UNAUTHORISED and UNVERIFIED.
- Sensor states shown as ONLINE / OFFLINE (internally the health monitor still has HEALTHY / ANOMALY / ATTACK).
- Roles: Guard and Admin only.
