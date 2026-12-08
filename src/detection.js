/* SkyKavach detection and tracking interface (v5).
 *
 * Integration point for a FUTURE video pipeline:  video → YOLO detection → ByteTrack tracking → this module → TISE.
 * Nothing here runs a detector. These are pure, tested functions that define the data a detector/tracker must supply
 * and convert it for the threat engine.
 *
 * Two coordinate systems are kept apart on purpose:
 *  - IMAGE coordinates: pixels in one camera frame (x right, y down). This is all a detector can measure.
 *  - SITE coordinates: approximate metres on the site plan (x east, y south, alt up), used by the Digital Twin and TISE.
 * A single camera gives only a DIRECTION (a ray) to an airborne drone, whatever the camera angle (front, side, oblique or
 * looking up). A site position needs a range from another source (second camera, acoustic node, radar). Without a range,
 * imageToSite() returns null and the track stays image-only.
 */
(function (root) {
  'use strict';
  const SK = (typeof module !== 'undefined' && module.exports) ? require('./engine.js') : root.SK;

  /** Detection record a detector + tracker must produce, one per object per frame:
   *  { t: seconds, cameraId, trackId, cls: 'drone'|'bird'|'aircraft'|'other', conf: 0..1, bbox: [x, y, w, h] in pixels } */
  SK.DETECTION_FIELDS = ['t', 'cameraId', 'trackId', 'cls', 'conf', 'bbox'];
  SK.INPUT_MODES = {
    SIMULATION: { label: 'SIMULATION', available: true, note: 'Scripted drone paths. Detection confidence and object class come from the scenario file.' },
    UPLOADED_VIDEO: { label: 'UPLOADED VIDEO', available: false, note: 'Needs the YOLO + ByteTrack detection service, not implemented in this prototype.' },
    LIVE_CCTV: { label: 'CCTV / RTSP', available: false, note: 'No camera stream is connected in this prototype.' }
  };

  /** Check one detection record. Returns a list of problems (empty = valid). */
  SK.validateDetection = function (d, frame) {
    const p = [];
    if (!d || typeof d !== 'object') return ['not an object'];
    if (typeof d.t !== 'number' || !isFinite(d.t) || d.t < 0) p.push('t must be seconds >= 0');
    if (d.trackId === undefined || d.trackId === null || d.trackId === '') p.push('trackId required');
    if (typeof d.cls !== 'string' || !d.cls) p.push('cls required');
    if (typeof d.conf !== 'number' || d.conf < 0 || d.conf > 1) p.push('conf must be 0..1');
    if (!Array.isArray(d.bbox) || d.bbox.length !== 4 || !d.bbox.every(v => typeof v === 'number' && isFinite(v)) || d.bbox[2] <= 0 || d.bbox[3] <= 0) p.push('bbox must be [x, y, w, h] with w, h > 0');
    else if (frame && (d.bbox[0] < 0 || d.bbox[1] < 0 || d.bbox[0] + d.bbox[2] > frame.w || d.bbox[1] + d.bbox[3] > frame.h)) p.push('bbox outside the frame');
    return p;
  };

  /** Group per-frame detections into tracks by trackId (the tracker's job is to keep IDs stable).
   *  Returns [{ trackId, cls (majority), conf (mean), image: [{t, cx, cy, w, h, conf}] sorted by time }]. Invalid records are skipped and counted. */
  SK.tracksFromDetections = function (detections, frame) {
    const by = new Map(); let skipped = 0;
    (detections || []).forEach(d => {
      if (SK.validateDetection(d, frame).length) { skipped++; return; }
      const k = String(d.trackId);
      if (!by.has(k)) by.set(k, []);
      const [x, y, w, h] = d.bbox;
      by.get(k).push({ t: d.t, cx: x + w / 2, cy: y + h / 2, w, h, conf: d.conf, cls: d.cls });
    });
    const tracks = [...by.entries()].map(([trackId, pts]) => {
      pts.sort((a, b) => a.t - b.t);
      const votes = {}; pts.forEach(p => { votes[p.cls] = (votes[p.cls] || 0) + 1; });
      const cls = Object.keys(votes).sort((a, b) => votes[b] - votes[a])[0];
      return { trackId, cls, conf: pts.reduce((s, p) => s + p.conf, 0) / pts.length, image: pts.map(({ cls: _c, ...rest }) => rest) };
    });
    return { tracks, skipped };
  };

  /** Pinhole camera ray. cam: {x, y, z (height m), yaw (deg, engine convention: 0 = east, 90 = south),
   *  pitch (deg, 0 = level, +90 = looking straight up), hfov (deg), w, h (pixels)}. Roll is assumed 0.
   *  Returns a unit direction {dx, dy, dz} in site axes (x east, y south, z up). Works for front, side, oblique and upward views. */
  SK.imageToRay = function (px, py, cam) {
    const r = Math.PI / 180, yaw = cam.yaw * r, pitch = (cam.pitch || 0) * r;
    const f = (cam.w / 2) / Math.tan(cam.hfov * r / 2);
    const a = (px - cam.w / 2) / f, b = (py - cam.h / 2) / f;
    const fwd = [Math.cos(pitch) * Math.cos(yaw), Math.cos(pitch) * Math.sin(yaw), Math.sin(pitch)];
    const right = [-Math.sin(yaw), Math.cos(yaw), 0];
    const down = [Math.sin(pitch) * Math.cos(yaw), Math.sin(pitch) * Math.sin(yaw), -Math.cos(pitch)];
    const v = [0, 1, 2].map(i => fwd[i] + a * right[i] + b * down[i]);
    const n = Math.hypot(v[0], v[1], v[2]);
    return { dx: v[0] / n, dy: v[1] / n, dz: v[2] / n };
  };

  /** Site position along a camera ray, ONLY when a range in metres is known from another source. Otherwise null. */
  SK.imageToSite = function (px, py, cam, rangeM) {
    if (!(typeof rangeM === 'number' && rangeM > 0)) return null;
    const d = SK.imageToRay(px, py, cam);
    return { x: cam.x + d.dx * rangeM, y: cam.y + d.dy * rangeM, alt: (cam.z || 0) + d.dz * rangeM };
  };

  /** Resample timed site positions [{t, x, y, alt}] to the 0.5 s samples that classifyPattern/scoreTrack expect.
   *  Linear interpolation; gaps longer than maxGap seconds are not bridged. */
  SK.resampleTrack = function (pts, step = 0.5, maxGap = 3) {
    const s = (pts || []).filter(p => p && [p.t, p.x, p.y].every(v => typeof v === 'number' && isFinite(v))).sort((a, b) => a.t - b.t);
    const out = [];
    if (s.length < 2) return s.map(p => ({ t: p.t, x: p.x, y: p.y, alt: p.alt || 0 }));
    let j = 0;
    for (let t = s[0].t; t <= s[s.length - 1].t + 1e-9; t += step) {
      while (j < s.length - 2 && s[j + 1].t < t) j++;
      const a = s[j], b = s[j + 1];
      if (b.t - a.t > maxGap && t > a.t && t < b.t) continue;
      const u = b.t === a.t ? 0 : Math.max(0, Math.min(1, (t - a.t) / (b.t - a.t)));
      out.push({ t: +t.toFixed(3), x: a.x + (b.x - a.x) * u, y: a.y + (b.y - a.y) * u, alt: (a.alt || 0) + ((b.alt || 0) - (a.alt || 0)) * u });
    }
    return out;
  };

  /** Project a site point into a camera image (used by the SIMULATION view to draw boxes). Returns {px, py} or null if behind the camera. */
  SK.siteToImage = function (pt, cam) {
    const r = Math.PI / 180, yaw = cam.yaw * r, pitch = (cam.pitch || 0) * r;
    const v = [pt.x - cam.x, pt.y - cam.y, (pt.alt || 0) - (cam.z || 0)];
    const fwd = [Math.cos(pitch) * Math.cos(yaw), Math.cos(pitch) * Math.sin(yaw), Math.sin(pitch)];
    const right = [-Math.sin(yaw), Math.cos(yaw), 0];
    const down = [Math.sin(pitch) * Math.cos(yaw), Math.sin(pitch) * Math.sin(yaw), -Math.cos(pitch)];
    const dot = (p, q) => p[0] * q[0] + p[1] * q[1] + p[2] * q[2];
    const zc = dot(v, fwd); if (zc <= 0.01) return null;
    const f = (cam.w / 2) / Math.tan(cam.hfov * r / 2);
    return { px: cam.w / 2 + f * dot(v, right) / zc, py: cam.h / 2 + f * dot(v, down) / zc };
  };

  if (typeof module !== 'undefined' && module.exports) module.exports = SK;
})(typeof window !== 'undefined' ? window : globalThis);
