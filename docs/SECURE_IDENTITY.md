# SkyKavach v5.2: Secure Drone Identity and Integrity Monitoring

Two modules added on top of v5.1. Everything in them runs on **simulated** input: the drone, its radio link and the "independent
camera-derived position" are simulated. The cryptography and the detection logic are real code.

> **Identity authenticity ≠ flight-behaviour trustworthiness.** A valid signature proves the beacon was signed with the drone's
> registered key. It does not prove the GPS position inside the beacon is true. Module 1 answers *who is this drone?*,
> Module 2 answers *can we trust where it says it is?*

## Architecture

```mermaid
flowchart LR
  subgraph DR["Simulated drone (drone side)"]
    K["ECDSA P-256 key pair<br/>private key non-extractable"] --> SG["Signer<br/>canonical JSON → signature"]
  end
  SG -- "signed beacon (SIMULATED link)" --> V
  ATK["Demo attacks<br/>modify · replay · stale · unknown ID · GPS spoof"] -.-> V
  subgraph GS["SkyKavach (ground side)"]
    REG["Drone registry<br/>public key, UIN, zone, period, key status"] --> V["identity.js<br/>verifyBeacon"]
    V --> IGM["integrity.js<br/>position, movement, geofence, replay"]
    CAM["Independent position<br/>SIMULATED camera-derived<br/>(only with calibration)"] --> IGM
    IGM --> TISE["TISE 2.0 score × integrity factor I<br/>(engine.js unchanged)"]
    IGM --> AL["Alerts + spoken alerts<br/>EN · HI · MR"] --> INC["Incident + evidence capsule<br/>SHA-256 + ECDSA (device key)"]
    IGM --> TW["Site Digital Twin overlay<br/>reported GPS vs observed"]
  end
```

| File | Role |
| --- | --- |
| `src/identity.js` (new) | Drone-side signer, canonical beacon format, verification engine, replay memory |
| `src/integrity.js` (new) | Haversine, geo-reference, spoofing / movement / geofence / replay indicators, risk class, TISE contribution |
| `src/secure-app.js` (new) | The two dashboard sections, beacon simulation, 5 scenarios, registry/twin/incident/evidence/voice wiring |
| `src/data.js` | Demo drone `AUTH-201` (`DEMO-UA-0201`), 5 security scenarios, demo geo-reference, spoken sentences |
| `src/voice.js` | 6 new spoken alert types in English, Hindi, Marathi |
| `src/app.js` | Small hook-ins only: scoring, alerts, incidents, evidence payload, twin, threat view, permissions |
| `src/engine.js` | **Unchanged.** TISE 2.0 weights and thresholds are the same |

## Module 1: cryptographic identity

**Keys.** *Generate Identity Keys* creates an ECDSA P-256 key pair with the browser's WebCrypto API. The private key is created
**non-extractable** and lives only inside the simulated drone's signer object (a JavaScript closure). It is never copied into
dashboard state, logs, exports, localStorage or the registry; a browser test checks this. Only the public key (65-byte raw,
base64) and its fingerprint (first 16 hex of SHA-256) are registered. These identity keys are separate from the evidence-signing
device key. Because the private key is kept only in memory, a page reload loses it by design; the registry then shows the old
public key and the operator generates new keys (a key rotation).

**Beacon.** One per second:

```json
{ "payload": { "v": 1, "droneId": "DEMO-UA-0201", "uin": "DEMO-UIN-0201", "latitude": 21.1478, "longitude": 79.0829,
               "altitude": 30, "timestamp": 1793380830300, "nonce": "0fdcc7da850dcef277f8110d", "sequenceNumber": 547 },
  "keyId": "da01e5e4d458f98b", "signature": "<base64 r||s, 64 bytes>" }
```

The signature covers `canonical(payload)`: JSON with sorted keys, numbers rounded first (lat/lon 7 decimals, altitude 1 decimal,
timestamp whole ms). Signer and verifier call the same `normalise` and `serialise` functions, so the bytes always match.

**Verification**, in this order (every check is listed for the operator):

| Check | Fails as |
| --- | --- |
| Drone ID is in the registry | UNKNOWN DRONE |
| Identity key active, registration not revoked | REVOKED IDENTITY |
| Beacon names the registered key, UIN matches, ECDSA signature valid | INVALID SIGNATURE |
| Timestamp within the freshness window (5 s, configurable; 2 s future skew) | EXPIRED BEACON |
| Nonce not seen before, sequence number higher than the last accepted | REPLAY DETECTED |
| Inside the approved zone (existing registry check) | UNAUTHORISED ZONE |
| Approved date, time and status (existing registry check) | OUTSIDE PERMISSION PERIOD |
| all of the above | **VERIFIED** |

Rejected beacons never update the replay memory, so a forged message cannot poison it. An invalid signature is reported as a
security anomaly to investigate, never as proof of hostile intent. A drone whose fresh beacons are VERIFIED is treated as
AUTHORISED; beacon-equipped drones are **not** matched by the older place-and-time guess.

## Module 2: GPS spoofing and potential compromise

The site map uses metres. A demo geo-reference (fictional site) turns them into latitude/longitude so beacons carry GPS;
distances between GPS points use the **Haversine** formula.

| Indicator | Rule (all thresholds configurable in *Detection settings*) |
| --- | --- |
| Position discrepancy | Haversine(reported, observed) > tolerance, where tolerance = max discrepancy + k·√(σGPS² + σcamera²) = 20 + 2·√(5² + 8²) ≈ 38.9 m. One or two in a row = CAUTION ("unconfirmed"); **3 in a row** = Possible GPS Spoofing |
| Independent position | Only when camera-to-world calibration is available and an online camera sees the drone. Otherwise **UNAVAILABLE** (no camera position is invented). Detection confidence below 0.5 = **UNCERTAIN**: neither counts nor clears |
| Impossible speed | distance / Δt between consecutive *accepted* beacons > drone's max speed + GPS-noise allowance (k·σ·√2 / Δt). Not computed for Δt < 0.5 s or when time goes backwards |
| Sudden jump | change between consecutive beacons > max jump (80 m) + noise allowance |
| Geofence | Inside a restricted zone (reported or camera-observed) = security indicator. Outside the approved zone = **permission violation**, kept separate from spoofing |
| Replay / stale / forged | From Module 1. Two replays within 30 s = HIGH RISK |

**Risk class** (indicators count for 30 s):

| Class | When |
| --- | --- |
| NORMAL | identity verified, no indicators |
| CAUTION | any minor indicator: one unconfirmed mismatch, permission violation, one replay or bad signature |
| HIGH RISK | confirmed position mismatch, impossible movement, restricted-zone entry, repeated replays or bad signatures |
| CRITICAL | identity **verified** + a navigation problem (position or movement) + at least one more independent category (movement, geofence, replay): **Potential Friendly Drone Compromise** |

The monitor shows exactly which indicators caused the class, the discrepancy calculation and a human-only recommended response.
Wording is always "possible" / "potential": a single mismatch never confirms spoofing, and nothing claims a hijack.

## Integration

* **TISE 2.0.** After `engine.js` scores a track, a separate integrity factor *I* is applied: S′ = S × I with NORMAL 1.0, CAUTION 1.15,
  HIGH RISK 1.5, CRITICAL 2.0, then the same thresholds (MEDIUM 0.30, HIGH 0.60). I = 1 returns the engine score unchanged.
  The Threat Intelligence view shows both "TISE alone" and "with integrity". A verified authorised drone is exempt from TISE alerts,
  but the exemption is removed when there is a navigation or geofence problem, or when no verified beacon arrived in the last few seconds.
* **Registry.** Each entry can hold UIN (demo), model, public key, key fingerprint, key status (NONE / ACTIVE / REVOKED), max speed.
  Existing zone, date and time checks are reused for the UNAUTHORISED ZONE / OUTSIDE PERMISSION PERIOD statuses.
* **Site Digital Twin.** A diamond marks the beacon's reported GPS position, a dashed line joins it to the camera-tracked drone,
  labelled with the difference in metres and the integrity class.
* **Incidents.** Security alerts open incidents of kind *Drone security event* with drone ID, categories, verification status,
  GPS discrepancy, anomalies, TISE values and recommended response.
* **Evidence.** HIGH-priority security alerts and invalid signatures are sealed with the existing SHA-256 + ECDSA capsule, which
  now includes the last beacon (payload, key ID, signature), its verification checks, the integrity snapshot and the tolerances.
  Public data only.
* **Voice.** New spoken alerts in English, Hindi and Marathi: unknown or unauthorised identity, invalid signature, possible GPS
  spoofing, replay attack, potential compromise of an authorised drone, restricted-zone entry. Spoofing, compromise and
  restricted-zone entry are high-priority. They use the existing voice settings, replay button and same-language rule.

## Demonstration (Secure Drone Identity → Demonstration scenarios)

Log in as **Admin**. Set the speed to 4× for a shorter demo. Each scenario uses the demo drone `DEMO-UA-0201` (approval AUTH-201,
filter beds) and generates its keys automatically if needed.

| # | Scenario | What happens | Expected |
| --- | --- | --- | --- |
| 1 | Normal authorised drone | Inspection flight, one signed beacon per second | VERIFIED · NORMAL · track AUTHORISED · twin Δ a few metres |
| 2 | Forged or modified beacon | At 15 s and 30 s a captured beacon's latitude is changed; at 24 s a beacon from an unregistered key claims `DEMO-UA-9999` | INVALID SIGNATURE, UNKNOWN DRONE; genuine beacons keep verifying |
| 3 | GPS spoofing | From 25 s the reported GPS drifts 3 m/s away (max 70 m) while the camera sees the drone over the filter beds | Identity VERIFIED + Possible GPS Spoofing; CAUTION then HIGH RISK |
| 4 | Replay attack | At 14 s and 22 s genuine signed beacons are re-sent; at 42 s a 41-second-old beacon is re-sent | REPLAY DETECTED ×2, EXPIRED BEACON; all rejected |
| 5 | Potential friendly drone compromise | Spoofed drift from 22 s, a position jump at 48 s, a replay at 52 s, then the drone flies into the chlorine bay (restricted) | NORMAL → CAUTION → HIGH RISK → CRITICAL, then Restricted Zone Violation; TISE exemption removed |

Then open **Integrity & Spoofing** (table, assessment, timeline), **Site Digital Twin** (overlay), **Threat Intelligence**
(integrity factor) and **Incidents & Evidence** (security incident, verify the capsule).

Controls on the Secure Drone Identity page: Register Demo Drone, Generate Identity Keys, Start / Stop Beacon Simulation,
Verify Beacon (re-checks the latest signature without accepting it twice), Revoke Demo Identity. In *Detection settings* set
*Camera-to-world calibration* to *Not available* to see position verification become UNAVAILABLE instead of guessing.

## Limitations (simulation vs. real hardware)

* No real drone, radio, Remote ID receiver or GPS is connected. The beacon link is a function call inside the browser.
* The "independent position" is the simulated track position plus noise, standing in for a calibrated camera. Real camera
  geolocation needs intrinsic/extrinsic calibration, a range or altitude estimate and a trained detector (next milestone).
* A real deployment must associate a beacon with a camera track (for example by direction finding or time of arrival).
  In the simulation the scenario states which track sends which beacon.
* Private keys are generated in the browser for demonstration. A real drone would keep its key in a secure element and
  enrol it with the authority; the UIN here is a demo value and is not checked against DGCA.
* The 30 s indicator window, tolerances and class weights are prototype design choices, not validated values.
* SkyKavach never jams, spoofs, intercepts or takes over a drone. All responses are recommendations for a person.
