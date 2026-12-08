# Integrating a real detector and tracker

**Status: not implemented.** SkyKavach v5 runs on simulated drone tracks. This document describes the interface a future
YOLO + ByteTrack service must use, so it can be added without changing the threat engine, the Site Digital Twin or the evidence module.

```
Video input (file or RTSP) → YOLO detection → ByteTrack tracking → [src/detection.js] → behaviour analysis → Site Digital Twin context → TISE → alert → incident and evidence
```

Everything to the right of `src/detection.js` already exists and is tested. Everything to the left does not exist yet.

## 1. Detection records (what the detector + tracker must output)

One record per object per processed frame:

```json
{ "t": 12.5, "cameraId": "cam1", "trackId": 7, "cls": "drone", "conf": 0.82, "bbox": [612, 140, 24, 16] }
```

| Field | Meaning |
| --- | --- |
| `t` | Seconds from the start of the video or stream |
| `cameraId` | Which camera (must match a camera configured on the site) |
| `trackId` | ID from the tracker (ByteTrack); must stay the same for one object across frames |
| `cls` | `drone`, `bird`, `aircraft` or `other` (only `drone` is threat-scored) |
| `conf` | Detector confidence, 0 to 1 |
| `bbox` | `[x, y, w, h]` in **image pixels** (x right, y down) |

`SK.validateDetection(record, {w, h})` checks a record. `SK.tracksFromDetections(records)` groups them by `trackId`
into image-only tracks (box centres over time, majority class, mean confidence). Invalid records are skipped and counted.

## 2. Image coordinates are not site coordinates

A detector measures pixels. The threat engine needs approximate metres on the site plan. These are kept separate on purpose.

- `SK.imageToRay(px, py, camera)` turns a pixel into a direction from the camera. It uses a pinhole model with the camera's
  position, yaw, pitch and horizontal field of view, so it works for **front, side, oblique and upward-looking** cameras,
  not only top-down views. Roll is assumed to be zero.
- One camera gives only a direction to an airborne drone, never a distance. `SK.imageToSite(px, py, camera, rangeM)` returns a
  site position **only when a range is supplied** by another source (a second camera, an acoustic node or radar). Without a range it returns `null`, and the track stays image-only.
- `SK.resampleTrack(points)` turns timed site positions into the 0.5 s samples that `classifyPattern` and `scoreTrack` expect.
  Gaps longer than 3 s are not filled in.

Camera description used by these functions:

```json
{ "id": "cam1", "x": 240, "y": 286, "z": 6, "yaw": -90, "pitch": 10, "hfov": 92, "w": 1920, "h": 1080 }
```

`x, y` are site metres (x east, y south), `z` is mounting height, `yaw` uses the engine convention (0 = east, 90 = south, −90 = north).

## 3. What still has to be built

1. A detector trained or fine-tuned for small drones (for example on the Anti-UAV dataset), with precision and recall measured on held-out sequences.
2. A tracker (ByteTrack) producing stable `trackId`s.
3. A range source for site positions (two calibrated cameras or acoustic triangulation) and camera calibration.
4. A small service that reads a video file or RTSP stream and emits detection records, plus a dashboard input that consumes them.

Until then, the dashboard's input selector shows UPLOADED VIDEO and CCTV / RTSP as **not connected**, and simulated detections are always labelled SIMULATION.

Licence note: Ultralytics YOLO is AGPL-3.0. Use it only if the project is open source, or choose an Apache-licensed detector.
