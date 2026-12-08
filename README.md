# SkyKavach – Secure Drone Identity & Critical Infrastructure Surveillance

**SkyKavach** is a security-focused platform designed to help monitor drone activity around sensitive and critical infrastructure. It combines cryptographic drone identity verification, telemetry integrity checks, site-aware threat assessment, a 2D digital twin, and secure evidence handling in one interface.

<p align="center">

  **[Live Demo](https://skykavach-secure-drone-monitoring.onrender.com)**

</p>

## Problem

Unauthorized or unidentified drones near sensitive infrastructure can create security risks. Security teams need more than basic drone detection: they need ways to verify drone identity, assess suspicious telemetry, understand site-level threats, and preserve reliable incident evidence.

## Solution

SkyKavach provides an integrated monitoring and threat-assessment prototype that helps security operators evaluate drone activity and make informed decisions.

## Key Features

- **Secure Drone Identity:** Uses ECDSA P-256 digital signatures to verify drone identity and signed telemetry.
- **Telemetry Integrity Checks:** Validates message freshness, sequence numbers, and replay attempts.
- **GPS Anomaly Assessment:** Supports location-integrity checks using independent reference data when available.
- **TISE 2.0 Threat Assessment:** Evaluates drone activity using threat indicators and site context.
- **2D Digital Twin:** Provides a visual representation of drone activity around a monitored site.
- **Evidence Integrity:** Uses SHA-256 hashing and cryptographic signing to help verify evidence integrity.
- **Multilingual Voice Alerts:** Supports security notifications in English, Hindi, and Marathi.

## How It Works

```text
Drone Telemetry / Beacon
          |
          v
   Identity Verification
          |
          v
   Telemetry Integrity
          |
          v
   Threat Assessment
          |
          v
  2D Digital Twin & Alerts
          |
          v
   Security Operator
```

The platform evaluates available drone information and presents relevant security indicators to the operator. Security decisions remain human-controlled.

## Technology

- **Frontend:** HTML, CSS, JavaScript
- **Security:** ECDSA P-256, SHA-256
- **Core Modules:** Drone identity, telemetry integrity, threat assessment
- **Visualization:** 2D Digital Twin
- **Alerts:** Browser-based speech notifications
- **Build:** Python

## Project Structure

```text
skykavach/
├── src/
│   ├── app.js
│   ├── detection.js
│   ├── engine.js
│   ├── identity.js
│   ├── integrity.js
│   ├── intel.js
│   ├── secure-app.js
│   ├── voice.js
│   └── styles.css
├── test/
├── docs/
├── dist/
├── build.py
├── make_voices.py
└── README.md
```

## Current Prototype Status

SkyKavach is a working software prototype with a deployed web demonstration.

The current prototype includes secure identity verification, telemetry integrity checks, threat assessment, digital-twin visualization, evidence-integrity mechanisms, and voice alerts.

**Implementation note:** Drone detection inputs are simulated where applicable. Live CCTV-based drone detection and real-time YOLO/ByteTrack integration are planned enhancements, not claimed as completed capabilities.

## Future Scope

- Real-time drone detection using YOLO and ByteTrack with camera feeds.
- Multi-sensor data fusion for improved situational awareness.
- Enhanced GPS integrity validation using independent positioning references.
- Calibrated 3D digital-twin visualization and geospatial mapping.
- Edge AI deployment and multi-site monitoring.

## Demo

**Live Application:** https://skykavach-secure-drone-monitoring.onrender.com

## Team

**DRISHTI4VAYU**

Developed for the **SEVA Innovation Challenge**.

---

*SkyKavach aims to make drone security more verifiable, explainable, and site-aware.*
