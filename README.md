# SkyKavach 🛡️

**Drone detection, threat intelligence, secure drone identity and verifiable incident evidence for critical infrastructure.**

Team **DRISHTI4VAYU** · SEVA First Innovation Challenge 2026
Problem statement: **Secure Drones, Counter-Drone Systems and Critical-Infrastructure Surveillance**

🔗 **Live demo:** https://skykavach-secure-drone-monitoring.onrender.com (best in Microsoft Edge; the free server may take 30–60 s to wake up)
📂 **Code:** https://github.com/Siddhitapase20/SkyKavach-Secure-Drone-Monitoring

**Try it in 1 minute:** open the live demo → enter your name → choose **Admin** → press **▶ Guided demo**. It walks through every feature by itself in about 3½ minutes, with buzzer and spoken alerts (choose मराठी / हिंदी / EN in **Settings** first).

> **Prototype status:** drone observations, the drone beacon radio link and camera positions are **SIMULATION**.
> The threat engine (TISE 2.0), behaviour analysis, drone identity cryptography (ECDSA P-256), GPS-spoofing detection
> and SHA-256 / ECDSA evidence are **real code** running on that simulated input.
> Real-video detection (YOLO + ByteTrack) is the next milestone; its interface is already defined and tested.

SkyKavach **detects, identifies, tracks, assesses and alerts**. It never jams, spoofs, hacks, intercepts or physically disables a drone. Every response is a recommendation for a human operator.

---

## Table of contents

1. [The problem](#the-problem)
2. [Our solution](#our-solution)
3. [Features](#features)
4. [How it works](#how-it-works)
5. [Architecture](#architecture)
6. [Quick start](#quick-start)
7. [Demo scenarios](#demo-scenarios)
8. [Spoken alerts in English, Hindi and Marathi](#spoken-alerts-in-english-hindi-and-marathi)
9. [Build and test](#build-and-test)
10. [Deploy on Render](#deploy-on-render)
11. [Project structure](#project-structure)
12. [Security, privacy and ethics](#security-privacy-and-ethics)
13. [Limitations](#limitations)
14. [Roadmap](#roadmap)

---

## The problem

Small drones are cheap, easy to fly and hard to see. Water treatment plants, substations, chemical storage, industrial estates
and other critical sites need to know three things quickly:

1. **Is there a drone, and is it a problem for *this* site?** A drone over a car park is routine; one circling a water intake is not.
2. **Is it an authorised drone, and can we prove it?** Matching by place and time is only a guess. Anyone can claim to be an inspection drone.
3. **Even if it is authorised, can we trust where it says it is?** A genuine drone can have its GPS spoofed or its control taken over.

On top of that, guards are often away from the screen and work in Marathi or Hindi, and any incident needs a record that can be checked later.

## Our solution

SkyKavach is a single-page command centre with three layers of protection:

| Layer | Question it answers | How |
| --- | --- | --- |
| **Detect & assess** | Is this drone a threat to this site? | Tracking, behaviour analysis and the **TISE 2.0** site-aware threat score with plain-language explanations |
| **Identity** | Is this really the authorised drone? | **ECDSA-signed identity beacons** verified against public keys in the drone registry |
| **Integrity** | Can we trust its reported position? | Reported GPS compared with an independent camera-derived position, plus speed, jump, geofence and replay checks |

Every alert can open an **incident** with an operator decision and a **tamper-evident evidence capsule** (SHA-256 + ECDSA P-256).
Alerts are **spoken in English, Hindi or Marathi**.

> **Key idea:** *identity authenticity ≠ flight trustworthiness.* A valid signature proves who sent the message, not that the GPS position inside it is true. SkyKavach checks both.

---

## Features

The app has a Dashboard plus six sections.

| Section | What it does |
| --- | --- |
| **Dashboard** | Detection status, active drones, threat-level summary, cameras and sensors, secure-identity summary, recent alerts and incidents |
| **Drone Detection & Tracking** | Detection pipeline status (YOLO and ByteTrack shown as *not connected*), simulated camera view with boxes, class, confidence and track IDs, tracked-object table (image pixels and site metres kept separate), 5 demo scenarios, live alert feed |
| **Threat Intelligence** | TISE 2.0 LOW / MEDIUM / HIGH with every factor explained, behaviour (hovering, approaching, orbiting, descending…), relevant zone, recommended human action, score over time; Authorised Drone Registry (AUTHORISED / UNAUTHORISED / UNVERIFIED); repeat-visit detection |
| **Site Digital Twin** | 2D map of the site: boundary, Restricted / Sensitive / Public zones with criticality and alert distances, cameras and sensors with Online / Offline status, drone tracks, beacon GPS vs observed position; draw, edit and delete zones; sensor failure tests; JSON import / export |
| **Secure Drone Identity** | Registry of beacon-equipped drones (demo UIN, public key, key status); Register Demo Drone, Generate Identity Keys, Start / Stop Beacon Simulation, Verify Beacon, Revoke Identity; full verification checklist per beacon; beacon log; 5 security scenarios |
| **Integrity & Spoofing** | Reported GPS vs independent position (Haversine distance, configurable tolerance), impossible speed, sudden jumps, geofence vs permission violations, replays; NORMAL / CAUTION / HIGH RISK / CRITICAL with the exact indicators behind it; event timeline; configurable detection settings |
| **Incidents & Evidence** | Incident history, operator decision and note, evidence capture (SHA-256 + ECDSA P-256), verification, one-byte tamper test, HTML report and JSON export, check an exported file |

Also included:

- **Two roles:** Guard (monitor, acknowledge, decide, verify) and Admin (everything, including zones, registry, keys and tolerances). This is a demo role switch, not secure login.
- **Sensor self-checks:** a covered camera lens or a lost acoustic node goes OFFLINE and raises an alert; two failures within 30 s raise a "multiple sensors offline" alert.
- **Three languages:** interface text and spoken alerts in English, Hindi and Marathi.
- **Guided demo:** a hands-free 3½-minute walkthrough of every feature, with on-screen explanations, buzzer and spoken alerts: detection and birds, suspicious orbiting LOW → MEDIUM → HIGH, explainable TISE 2.0, incident decision, evidence PASS → FAIL and the PDF report, authorised → unauthorised drone, signed drone identity, GPS spoofing up to *Potential Friendly Drone Compromise*, the site map, and sensor failure. The simulation keeps running afterwards.
- **Saved in the browser:** zones, registry, incidents and evidence persist in local storage; everything exports to JSON.

---

## How it works

### 1. TISE 2.0: site-aware threat scoring

For each drone and each zone:

```
S = C × P × D × H × M × K          threat score = min(1, S ÷ 3)
```

| Factor | Meaning | Range |
| --- | --- | --- |
| **C** Zone criticality | how important the zone is (set in the Digital Twin) | 1 to 3 |
| **P** Proximity | 1 inside the zone's alert distance, falling with distance | 0 to 1 |
| **D** Dwell time | how long the drone stayed nearby | 0 to 1 |
| **H** Heading | flying towards the zone, hovering or circling counts fully | 0 to 1 |
| **M** Behaviour | passing 0.6 · hovering 1.0 · approaching 1.2 · circling / survey 1.3 · descending 1.5 | 0.6 to 1.5 |
| **K** Site posture | normal 1.0 · elevated 1.25 · high alert 1.5 | 1.0 to 1.5 |

**MEDIUM from 0.30, HIGH from 0.60.** The highest-scoring zone decides the level. Every factor is shown with a plain-language reason
and a recommended human action. Thresholds are prototype design choices, not validated probabilities. Details: [`docs/TISE.md`](docs/TISE.md).

### 2. Secure drone identity (signed beacons)

- Each authorised drone has its own **ECDSA P-256 key pair** (WebCrypto). The private key is **non-extractable** and lives only in the
  simulated drone. Only the public key and its fingerprint are stored in the registry. Drone keys are separate from the evidence-signing key.
- Once per second the drone sends a signed beacon:

```json
{
  "payload": {
    "v": 1, "droneId": "DEMO-UA-0201", "uin": "DEMO-UIN-0201",
    "latitude": 21.1478, "longitude": 79.0829, "altitude": 30,
    "timestamp": 1793380830300, "nonce": "0fdcc7da850dcef277f8110d", "sequenceNumber": 547
  },
  "keyId": "da01e5e4d458f98b",
  "signature": "<base64 ECDSA-SHA256 signature>"
}
```

- SkyKavach verifies, in order:

| Check | If it fails |
| --- | --- |
| Drone is in the registry | UNKNOWN DRONE |
| Key active, registration not revoked | REVOKED IDENTITY |
| Registered key, matching UIN, valid ECDSA signature | INVALID SIGNATURE |
| Timestamp within 5 s | EXPIRED BEACON |
| Nonce never seen, sequence number increasing | REPLAY DETECTED |
| Inside approved zone | UNAUTHORISED ZONE |
| Approved date, time and status | OUTSIDE PERMISSION PERIOD |
| All passed | **VERIFIED** |

An invalid signature is treated as a **security anomaly to investigate**, never as proof of hostile intent.

### 3. GPS spoofing and potential compromise detection

| Check | Rule (all values configurable) |
| --- | --- |
| **Position discrepancy** | Haversine distance between reported GPS and the camera-derived position > tolerance = 20 + 2·√(5² + 8²) ≈ 39 m. One mismatch = CAUTION; **3 in a row** = *Possible GPS Spoofing* |
| **No calibration** | Without camera calibration, or when no camera sees the drone, the check shows **UNAVAILABLE**. Positions are never invented |
| **Low confidence** | Camera confidence below 0.5 = **UNCERTAIN**, not counted |
| **Impossible speed / jump** | Between consecutive verified beacons, with a GPS-noise allowance and the drone's own speed limit |
| **Geofence** | Restricted-zone entry = security indicator; leaving the approved zone = **permission violation** (kept separate from spoofing) |
| **Replay** | Replayed and stale beacons from the identity check |

| Integrity class | Meaning |
| --- | --- |
| NORMAL | Identity verified, no anomalies |
| CAUTION | A minor or unconfirmed inconsistency |
| HIGH RISK | Confirmed GPS mismatch, impossible movement, restricted-zone entry or repeated replays |
| CRITICAL | Verified identity **plus** several independent indicators: *Potential Friendly Drone Compromise* |

**Integration with TISE 2.0:** the original engine is unchanged. A separate, visible integrity factor is applied on top
(NORMAL ×1.0, CAUTION ×1.15, HIGH RISK ×1.5, CRITICAL ×2.0). A verified authorised drone is exempt from threat alerts
until a navigation or geofence problem appears or its verified beacons stop. Details: [`docs/SECURE_IDENTITY.md`](docs/SECURE_IDENTITY.md).

### 4. Tamper-evident evidence

When a HIGH or security alert fires, SkyKavach seals an evidence capsule: track, scores, reasons, sensor health, simulated camera frames
(ground blurred for privacy) and, for security events, the signed beacon and its verification checks.
The capsule is hashed with **SHA-256** and signed with **ECDSA P-256**. Change one byte and verification **FAILS**.
It is tamper-evident; it is not secure storage and is not automatically admissible in court.

---

## Architecture

```mermaid
flowchart LR
  V["Video / RTSP input<br/>(future)"] -.-> Y["YOLO detection<br/>(future)"] -.-> B["ByteTrack<br/>(future)"] -.-> DET
  SIM["SIMULATION<br/>scripted scenarios"] --> DET["detection.js<br/>detector interface"]
  DET --> BEH["Behaviour analysis<br/>engine.js + intel.js"]
  TWIN["Site Digital Twin<br/>zones, criticality, sensors"] --> TISE
  BEH --> TISE["TISE 2.0<br/>engine.js"]
  DRONE["Simulated drone<br/>signed beacons"] --> ID["identity.js<br/>signature, freshness, replay"]
  REG["Drone registry<br/>public keys"] --> ID
  ID --> IG["integrity.js<br/>spoofing, movement, geofence"]
  CAM["Independent position<br/>(simulated camera)"] --> IG
  IG --> TISE
  TISE --> AL["Alerts + voice<br/>EN · HI · MR"]
  IG --> AL
  AL --> INC["Incident + evidence<br/>SHA-256 + ECDSA"] --> REP["Report / JSON export"]
```

**Tech stack:** plain JavaScript (no framework, no backend, no database), Web Crypto API, Web Speech API, SVG and Canvas,
Python build script, Node.js unit tests, Playwright browser tests. The whole app builds into **one HTML file** that runs offline
(except web fonts) and is hosted as a static site.

---

## Quick start

No install and no server.

Use the live demo, https://skykavach-secure-drone-monitoring.onrender.com, or run it offline:

1. Download or clone this repository.
2. Open `dist/index.html` in **Microsoft Edge** or Chrome (double-click on Windows).
3. Enter a name, choose **Admin** and click **Open dashboard**.
4. Try:
   - **▶ Guided demo** (top bar) for a 2-minute walkthrough, or
   - **Drone Detection & Tracking** → a demo scenario, or
   - **Secure Drone Identity** → a security scenario.

Tip: use the speed control (2× or 4×) to shorten scenarios.

---

## Demo scenarios

### Counter-drone scenarios (Drone Detection & Tracking)

| Scenario | What happens | Expected result |
| --- | --- | --- |
| Passing drone and birds | Drone crosses a corner of the site; three birds fly past | Birds shown but not scored; drone stays LOW |
| Suspicious orbiting | Drone keeps circling the water intake (critical zone) | LOW → MEDIUM → HIGH; incident and evidence |
| Approach and hover | Drone flies to the transformer yard, hovers and descends | HIGH quickly (approach + descent) |
| Authorised inspection | Registered inspection drone, then leaves its approved zone | AUTHORISED, then UNAUTHORISED |
| Repeat visits (Day 1/3/5) | Similar unapproved visits on three days | Possible repeat-observation alert on the 3rd visit |

### Secure drone scenarios (Secure Drone Identity)

| # | Scenario | Expected result |
| --- | --- | --- |
| 1 | Normal authorised drone | VERIFIED · NORMAL · treated as AUTHORISED |
| 2 | Forged or modified beacon | INVALID SIGNATURE; unregistered ID → UNKNOWN DRONE; genuine beacons keep verifying |
| 3 | GPS spoofing | Identity VERIFIED + **Possible GPS Spoofing** with the measured discrepancy |
| 4 | Replay attack | REPLAY DETECTED ×2 and EXPIRED BEACON; all rejected |
| 5 | Potential friendly drone compromise | NORMAL → CAUTION → HIGH RISK → **CRITICAL**, then Restricted Zone Violation |

After a security scenario, open **Integrity & Spoofing**, **Site Digital Twin**, **Threat Intelligence** and **Incidents & Evidence**
to follow the same event across the system. A full presenter script is in [`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md).

---

## Spoken alerts in English, Hindi and Marathi

**Settings** → choose the language (मराठी / हिंदी / EN) → *Spoken alerts*: **High-priority** or **All** → **Test voice**.
Every alert in the feed also has a 🔊 replay button.

Example (Marathi): *"सावधान! पाणी इनटेक जवळ ड्रोन घिरट्या घालत आहे. धोका पातळी उच्च. कृपया नियंत्रण कक्षाला कळवा."*

A Marathi alert is only read by a Marathi voice, never by a Hindi or English one. The app tries, in order:

1. the browser's own voice for that language (**Microsoft Edge** has natural Hindi and Marathi voices),
2. a recorded clip, if you recorded them,
3. otherwise text only, with the reason shown in Settings.

**Record natural clips once (needs internet):**

```bash
pip install edge-tts        # Windows: py -m pip install edge-tts
python make_voices.py       # Windows: py make_voices.py   (add --en for English clips)
```

This writes `dist/voices/hi/` and `dist/voices/mr/` and rebuilds the page. Commit `dist/voices/` to deploy the clips.

---

## Build and test

Requires **Node.js 18+** and **Python 3.9+** (on Windows use `py` if `python` is not found).

```bash
python build.py                    # builds dist/index.html from src/

node test/engine.test.js           # 43 tests: geometry, behaviour, TISE 2.0, sensor fusion, evidence crypto
node test/intel.test.js            # 29 tests: explanations, registry checks, label smoothing
node test/detection.test.js        # 27 tests: detector interface, camera rays, zone criticality
node test/voice.test.js            # 34 tests: spoken sentences in 3 languages, voice selection, alert queue
node test/identity.test.js         # 30 tests: key pairs, signatures, forged / unknown / expired / replayed / revoked beacons
node test/integrity.test.js        # 40 tests: Haversine, spoofing rule, speed, jumps, geofence, compromise, TISE factor
node test/scenarios.check.js       # replays every detection scenario through the engine

pip install playwright
python -m playwright install chromium
python test/e2e.py                 # 99 browser checks (about 5 minutes)
python test/e2e.py --demo          # also runs the guided demo (105 checks)
```

**Current results:** 203 unit tests and 105 browser checks pass with no console errors.

---

## Deploy on Render

SkyKavach is a static site.

1. Push this repository to GitHub (including the built `dist/` folder).
2. On Render: **New → Static Site** → connect the repository.
3. **Build command:** leave empty (`dist/` is committed). **Publish directory:** `dist`.
4. Every push to the connected branch redeploys automatically. After a deploy, press **Ctrl+F5** in the browser to load the new version.

---

## Project structure

```
skykavach/
├── README.md
├── build.py              # joins src/ into dist/index.html (and lists recorded voice clips)
├── make_voices.py        # records spoken alerts as MP3 clips with edge-tts (optional)
├── tools_phrases.js      # writes dist/voices/phrases.json (every spoken sentence)
├── src/
│   ├── engine.js         # geometry, behaviour, TISE 2.0, sensor fusion, evidence crypto
│   ├── intel.js          # explanations, recommended actions, registry checks
│   ├── detection.js      # detector / tracker interface for future YOLO + ByteTrack
│   ├── identity.js       # drone identity keys, signed beacons, verification
│   ├── integrity.js      # GPS spoofing, movement, geofence, replay, risk classes
│   ├── data.js           # demo site, zones, sensors, registry, scenarios, language text
│   ├── voice.js          # spoken alerts (EN / HI / MR)
│   ├── i18n.js           # interface translation
│   ├── secure-app.js     # Secure Drone Identity + Integrity & Spoofing sections
│   ├── app.js            # dashboard application
│   ├── body.html
│   └── styles.css
├── test/                 # unit tests (Node) and browser tests (Playwright)
├── docs/
│   ├── TISE.md           # threat scoring in detail
│   ├── SECURE_IDENTITY.md# identity, spoofing detection, integration, limitations
│   ├── INTEGRATION.md    # interface for the real detector and tracker
│   ├── DEMO_SCRIPT.md    # presenter script and likely questions
│   ├── V5_CHANGES.md
│   └── REDUCTION_NOTES.md
└── dist/
    ├── index.html        # the built app (open this)
    ├── skykavach.html
    └── voices/           # phrases.json (+ recorded clips if you made them)
```

---

## Security, privacy and ethics

- **No offensive capability.** No jamming, spoofing, interception, takeover or neutralisation. Recommendations only; a person decides.
- **No intent claims.** Scores describe risk to a site, not what an operator intends. "UNVERIFIED" does not mean hostile.
- **Careful wording.** "Possible GPS spoofing" and "potential compromise", never "hijacked", and never from a single observation.
- **Private keys stay private.** Drone private keys are non-extractable, kept only in memory and never stored, logged or exported.
- **Privacy.** Ground areas in simulated camera frames are blurred before being stored as evidence.
- **Honest labels.** All simulated data is marked **SIMULATION** in the interface.

---

## Limitations

- Drone observations, object classes and confidence come from scripted scenarios. There is **no trained detector and no real camera input** yet.
- The drone, its beacon radio link and the "independent camera-derived position" are **simulated**. This is not real Remote ID.
- Linking a beacon to a camera track is given by the scenario; a real system needs direction finding or time-of-arrival.
- Keys are generated in the browser for demonstration (lost on reload by design). A real drone would keep its key in a secure element.
- UINs are demo identifiers in DGCA style; they are **not** checked against DGCA or Digital Sky.
- The site is a fictional layout in approximate metres with a demo geo-reference.
- Thresholds, tolerances and weights are prototype design choices, not validated values.
- Roles are a demo switch, not authentication. Data lives in one browser's local storage.
- Evidence is tamper-evident, not secure storage; the demo signing key is not a trusted device identity.

---

## Roadmap

| Phase | Plan |
| --- | --- |
| **1. Real detection** | YOLO drone/bird detector and ByteTrack tracking on recorded and live video (RTSP), with measured precision and recall, plugged into the existing interface |
| **2. Real identity and sensing** | Remote ID / RF receiver, drone keys in a hardware secure element, calibrated multi-camera geolocation, acoustic and RF sensor fusion |
| **3. Pilot and scale** | Pilot at one critical site, multi-site control room, secure backend storage and authentication, integration with Digital Sky and site security procedures |

---

## Team

**DRISHTI4VAYU** · Ramdeobaba University (RBU), Nagpur · SEVA First Innovation Challenge 2026

| Member | Role |
| --- | --- |
| Dhanshree Mungle | Team lead · AI / ML |
| Siddhi Tapase | Embedded & IoT nodes |
| Madhulika Deshpande | Security & evidence |
| Mansi Jain | Dashboard & UX |

*SkyKavach is a hackathon prototype for demonstration and evaluation. It is not certified for operational security use.*
