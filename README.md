# SkyKavach

**Drone detection, tracking, site-aware threat assessment and verifiable incident evidence for critical infrastructure.**
Team DRISHTI4VAYU · SEVA First Innovation Challenge 2026 · Secure Drones, Counter-Drone Systems and Critical-Infrastructure Surveillance.

SkyKavach detects, identifies, tracks, assesses and alerts. It does **not** jam, spoof, hack or physically disable drones.

**v5.2 – Secure Drone Identity & Integrity Monitoring:** authorised drones prove who they are with ECDSA-signed identity beacons,
and SkyKavach checks whether their reported GPS can be trusted (possible spoofing, replay, impossible movement, potential compromise
of an authorised drone). Details: `docs/SECURE_IDENTITY.md`.

> **Prototype status: drone observations are SIMULATION.** No video detector, camera stream or acoustic hardware is connected.
> YOLO detection and ByteTrack tracking are the next milestone; the interface they will use is defined and tested (`docs/INTEGRATION.md`).
> The threat engine (TISE 2.0), behaviour analysis, registry checks and SHA-256 / ECDSA evidence are real code running on the simulated input.

## Run it (Windows, macOS, Linux)

No install and no server: it is one HTML file.

1. Unzip the project.
2. Open `skykavach\dist\index.html` in Microsoft Edge or Chrome (double-click it on Windows).
3. Choose a role and click **Open dashboard**. **Admin** can do everything; **Guard** monitors and records incidents.
4. Go to **Drone Detection & Tracking** and click a demo scenario, or press **▶ Guided demo** for a 2-minute walkthrough.

Zones, registry entries, incidents and evidence are saved in that browser's local storage. Use the JSON export buttons to move them.

## The four modules

| Section | What it does |
| --- | --- |
| **Dashboard** | Detection status, active drone observations, threat-level summary, camera and sensor status, recent important alerts, recent incidents |
| **Drone Detection & Tracking** (Module 1) | Detection pipeline status (YOLO and ByteTrack shown as not connected), input selector (Simulation; uploaded video and CCTV/RTSP not connected), simulated camera view with boxes, class, confidence, track IDs and image-plane trails, tracked-object table with image (pixel) and site (metre) positions kept separate, 5 demo scenarios, alerts |
| **Threat Intelligence** (Module 2) | TISE 2.0 LOW / MEDIUM / HIGH with every factor explained, behaviour (hovering, approaching, orbiting and other suspicious movement), relevant zone, recommended human response, score over time; Authorised Drone Registry with AUTHORISED / UNAUTHORISED / UNVERIFIED; repeat suspicious observations |
| **Site Digital Twin** (Module 3) | 2D map of the protected site: boundary, Restricted / Sensitive / Public zones with criticality and alert boundaries, cameras and sensors with Online / Offline status, drone tracks; create, edit, reshape and delete zones; simulated sensor failure tests; save, export, import |
| **Secure Drone Identity** (v5.2) | Registry of beacon-equipped drones with demo UIN, public key and key status; Register Demo Drone, Generate Identity Keys (ECDSA P-256, private key non-extractable), Start / Stop Beacon Simulation, Verify Beacon, Revoke; every verification check shown (VERIFIED, INVALID SIGNATURE, UNKNOWN DRONE, REPLAY DETECTED, EXPIRED BEACON, UNAUTHORISED ZONE, REVOKED IDENTITY); 5 security scenarios |
| **Integrity & Spoofing** (v5.2) | Reported GPS vs. independent (simulated camera-derived) position with Haversine distance and configurable tolerance, impossible speed, sudden jumps, geofence vs. permission violations, replays; NORMAL / CAUTION / HIGH RISK / CRITICAL with the indicators behind it; event timeline; detection settings |
| **Incidents & Evidence** (Module 4) | Incident history, operator decision and note, evidence capture (SHA-256 + ECDSA P-256), verification, tamper test, report and JSON export, check an exported file |

**Spoken alerts (English, हिंदी, मराठी).** Open **Settings**: pick the alert language, set *Spoken alerts* to *High-priority alerts* or *All alerts*,
and press **Test voice**. New alerts are then read aloud in that language (for example
"सावधान! पाणी इनटेक जवळ ड्रोन घिरट्या घालत आहे. धोका पातळी उच्च. कृपया नियंत्रण कक्षाला कळवा."), and every alert has a 🔊 button to replay it.
The 🔊 chip in the top bar shows whether voice is on. A Marathi alert is only ever read by a Marathi voice, never by a Hindi or English one:

1. the browser's own voice for that language (Microsoft Edge on Windows has natural Hindi and Marathi voices; Chrome on Windows usually has Hindi but no Marathi);
2. otherwise a recorded clip, if you have recorded them (below);
3. otherwise the alert stays text-only and Settings says why.

To record natural clips for every alert once (needs internet):
`pip install edge-tts` then `python make_voices.py` (Windows: `py -m pip install edge-tts`, `py make_voices.py`).
It writes `dist/voices/mr/` and `dist/voices/hi/` (357 phrases in total across the three languages; add `--en` for English clips) and rebuilds the page.
Commit `dist/voices/` to deploy the clips on Render.

Roles are a **demo role switch**, not secure authentication.

## Architecture

```mermaid
flowchart LR
  V["Video / RTSP input<br/>(not connected)"] -.-> Y["YOLO detection<br/>(not connected)"] -.-> B["ByteTrack tracking<br/>(not connected)"] -.-> D
  SIM["SIMULATION<br/>scripted scenarios"] --> D["detection.js<br/>image ↔ site interface"]
  D --> C["Behaviour analysis<br/>engine.js + intel.js"]
  Z["Site Digital Twin<br/>zones, criticality, sensors"] --> S
  C --> S["TISE 2.0<br/>engine.js scoreTrack"]
  R["Authorised Drone Registry<br/>intel.js"] --> X
  S --> X["Explanation, recommended action<br/>intel.js"] --> A["Alert"] --> I["Incident + evidence<br/>SHA-256 + ECDSA P-256"] --> E["Report / JSON export"]
```

| File | Role |
| --- | --- |
| `src/engine.js` | Geometry, behaviour classification, TISE 2.0 scoring, sensor fusion and health metrics, repeat-visit similarity, evidence crypto. **Unchanged since v3.** |
| `src/intel.js` | Explanation of a score, recommended actions, label smoothing, registry checks |
| `src/identity.js`, `src/integrity.js`, `src/secure-app.js` | v5.2: signed beacons and verification; spoofing and compromise indicators; the two security sections and their integration |
| `src/detection.js` | New in v5: detector/tracker data contract, image-to-ray conversion for any camera angle, resampling. Not connected to a detector yet |
| `src/data.js` | Demo site, zones, sensors, registry entry, 5 scenarios, alert text and spoken sentences (3 languages) |
| `src/voice.js` | Spoken alerts: which alerts speak, sentence building, voice choice (same language only), recorded-clip fallback |
| `tools_phrases.js`, `make_voices.py` | List every spoken sentence (`dist/voices/phrases.json`); record them as clips with edge-tts |
| `src/app.js` | The dashboard |
| `src/body.html`, `src/styles.css`, `src/i18n.js` | Layout, theme, alert-text language (English, Marathi, Hindi) |
| `build.py` | Joins the files above into `dist/index.html` |
| `docs/` | `SECURE_IDENTITY.md` (v5.2), `TISE.md` scoring, `INTEGRATION.md` detector interface, `DEMO_SCRIPT.md`, `V5_CHANGES.md`, `REDUCTION_NOTES.md` |

## Rebuild and test

Requires Node.js 18+ and Python 3.9+ (on Windows use `py` if `python` is not found).

```
python build.py                   # writes dist/index.html
node test/engine.test.js          # 43 engine tests
node test/intel.test.js           # 29 tests: explanations, registry, smoothing
node test/detection.test.js       # 27 tests: detector interface, camera rays, zone criticality
node test/voice.test.js           # 28 tests: spoken sentences (incl. security alerts), clip keys, voice never in the wrong language
node test/identity.test.js        # 30 tests: key pairs, signatures, forged / unknown / expired / replayed / revoked beacons
node test/integrity.test.js       # 40 tests: Haversine, discrepancy, consecutive rule, speed, jumps, geofence, replay, compromise, TISE factor
node test/scenarios.check.js      # replays every scenario through the engine
pip install playwright
python -m playwright install chromium
python test/e2e.py                # 99 browser checks (about 5 minutes)
python test/e2e.py --demo         # also runs the guided demo
```

## Deploy on Render

The app is a static site. Commit the source and the rebuilt `dist/index.html` to the GitHub repository connected to Render and push;
Render redeploys. For a new static site: build command empty (because `dist/` is committed), publish directory `dist`.

## Limitations
- v5.2 security modules: the drone, its beacon radio link and the independent camera-derived position are **simulated**. Keys are generated in the browser; UINs are demo values not checked with DGCA. See `docs/SECURE_IDENTITY.md`.

- Drone observations, object classes (drone or bird) and confidence come from scripted scenarios. There is no trained detector, no tracker and no real camera input.
- Site positions are simulation ground truth on a fictional layout in approximate metres. With real video, one camera gives only a direction; a range from a second sensor is needed.
- Sensor Online / Offline states come from checks on a simulated camera picture and simulated microphone levels.
- TISE thresholds (0.30, 0.60) and weights are prototype design choices, not validated probabilities.
- Repeat observations are similar visits, not proof that the same physical drone returned.
- Evidence is tamper-evident, not secure storage, and not automatically admissible in court. The signing key is a demo key in the browser.
- Roles and permissions are checked in the browser only.
