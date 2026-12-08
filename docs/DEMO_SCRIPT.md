# SkyKavach v5 — 5-minute demonstration

**Before you start**
- Open `dist/index.html` in Edge or Chrome, full screen. Choose **Admin** and click **Open dashboard**.
- Site Digital Twin → **Restore demo site**, so you start clean.
- Voice: **Settings → Spoken alerts: High-priority alerts**, language **मराठी** (or हिंदी), press **Test voice** with the speakers on. Use Microsoft Edge: it has natural Marathi and Hindi voices. If you recorded clips with `make_voices.py`, any browser works.
- Backup: the **Guided demo** button plays the whole story by itself in about 2 minutes.
- Say once, early: *"Drone observations in this prototype are simulated. Detection with YOLO and ByteTrack is the next milestone. The threat engine, registry checks and evidence cryptography are real code."*

| Time | Section | Do | Say |
| --- | --- | --- | --- |
| 0:00–0:30 | **Dashboard** | Point at the detection status, threat levels and sensor tile (NOT CONNECTED for real cameras) | "A security officer needs to know: is a drone here, is it a problem for this site, and what should I do." |
| 0:30–1:10 | **Drone Detection & Tracking** | Show the pipeline (YOLO, ByteTrack: not connected). Run **Passing drone and birds** at 4× | "Each object gets a box, class, confidence and track ID in image coordinates. Birds are shown but not scored. The drone passes far away and stays LOW." |
| 1:10–1:40 | **Site Digital Twin** | Point at restricted / sensitive / public zones, alert boundaries, cameras ONLINE | "Risk depends on where the drone is. A drone over the car park is routine; one near a restricted control building is not." |
| 1:40–2:40 | **Detection → Suspicious orbiting**, then **Threat Intelligence** | Wait for HIGH, then open the threat view | "It circles the water intake, a criticality-3 zone. Here is why it is HIGH: every factor, what it means, and a recommended action for a person. It is UNVERIFIED, not hostile. We never decide intent." When the HIGH alert speaks in Marathi: "The guard at the gate hears the alert in their own language, without looking at the screen." |
| 2:40–3:40 | **Incidents & Evidence** | Select the incident, choose *Confirmed security concern*, add a note, **Record decision**. **Verify** → PASS. **Tamper test** → **Verify** → FAIL. Restore | "The alert opened an incident and captured evidence, hashed with SHA-256 and signed with ECDSA. Change one byte and verification fails. It is tamper-evident, not secure storage, and the key is a demo key in the browser." |
| 3:40–4:30 | **Detection → Authorised inspection**, then **Threat Intelligence** | When "possible match AUTH-114" appears, **Match to entry** → AUTHORISED. Wait until it becomes UNAUTHORISED | "A camera can't read a registration, so we suggest a match from zone, date and time and a person confirms. Outside its approved zone it becomes UNAUTHORISED and is scored like any drone." |
| 4:30–5:00 | **Site Digital Twin → Cameras and sensors** | **Cover lens** on Camera 1 | "If a camera fails, it goes OFFLINE and raises an alert. Next step: a real detector on real video, with measured accuracy." |

**v5.2 add-on: secure drones (about 3 minutes, Admin, speed 4×)**

| Do | Say |
| --- | --- |
| **Secure Drone Identity → 1. Normal authorised drone**. Open the selected drone: key fingerprint, latest beacon, all checks ✓ | "Each authorised drone has its own ECDSA key. It signs a beacon every second: position, time, a one-time nonce and a sequence number. We verify it against the registered public key. The private key never leaves the drone." |
| **2. Forged beacon** | "Change one number in a captured beacon and the signature fails. We call it an anomaly to investigate, not an attack verdict." |
| **4. Replay attack** | "A recorded genuine beacon sent again has a valid signature but a used nonce and sequence number: rejected." |
| **5. Potential compromise**, then **Integrity & Spoofing** and **Site Digital Twin** | "The identity stays valid, but the GPS it reports disagrees with what the camera sees, it jumps, someone replays its messages and it enters the chlorine bay. Signature authenticity is not flight trustworthiness. The integrity class goes NORMAL → CAUTION → HIGH RISK → CRITICAL and every step says why. The guard hears it in Marathi." |
| **Threat Intelligence** | "TISE 2.0 is unchanged; integrity is a separate, visible factor on top." |

Say once: *"The drone, its radio link and the camera position are simulated in this prototype; the cryptography and detection logic are real."*

**Likely questions**

- *Does it detect real drones?* Not yet. The detector and tracker interface is defined and tested (`docs/INTEGRATION.md`); the trained model is the next milestone.
- *Can it tell a bird from a drone?* Not in this build: classes come from the scenario. A trained detector would provide them.
- *How accurate is the score?* The thresholds are design choices, not validated probabilities. Every factor is explained and a person decides.
- *Is the evidence court-proof?* No claim is made. It is tamper-evident; secure storage and a hardware key are future work.
- *Is the login secure?* No, it is a demo role switch.
- *Is this real Remote ID?* No. It is our own signed beacon format to show how identity can be proven; real drones would need firmware support or a Remote ID module with signing, and a key kept in a secure element.
- *Can one GPS mismatch trigger a spoofing alarm?* No. It must exceed a noise-aware tolerance for 3 beacons in a row, with a confident camera observation.
- *Why voice in three languages?* Site guards in Maharashtra often work in Marathi or Hindi and are away from the screen. Spoken alerts are generated from the same alert data, in the chosen language only.
