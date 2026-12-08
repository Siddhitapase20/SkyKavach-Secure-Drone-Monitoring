// Run: node test/detection.test.js   (tests for src/detection.js: the detector/tracker integration interface)
const SK = require('../src/detection.js');
require('../src/intel.js');
let pass = 0, fail = 0;
const ok = (c, m) => { if (c) pass++; else { fail++; console.log('FAIL:', m); } };
const near = (a, b, tol, m) => ok(Math.abs(a - b) <= tol, `${m}: got ${a}, want ${b}±${tol}`);

// detection record validation
const good = { t: 1.2, cameraId: 'cam1', trackId: 7, cls: 'drone', conf: 0.82, bbox: [100, 50, 20, 12] };
ok(SK.validateDetection(good, { w: 1280, h: 720 }).length === 0, 'valid detection');
ok(SK.validateDetection({ ...good, conf: 1.4 }).length === 1, 'conf out of range rejected');
ok(SK.validateDetection({ ...good, bbox: [0, 0, 0, 5] }).length === 1, 'zero-width box rejected');
ok(SK.validateDetection({ ...good, bbox: [1270, 0, 20, 5] }, { w: 1280, h: 720 }).length === 1, 'box outside frame rejected');
ok(SK.validateDetection({ ...good, trackId: undefined }).length === 1, 'missing trackId rejected');

// grouping detections into tracks by tracker ID (image coordinates only)
const dets = [
  { t: 0, trackId: 1, cls: 'drone', conf: 0.8, bbox: [10, 10, 10, 10] }, { t: 0.5, trackId: 1, cls: 'drone', conf: 0.9, bbox: [20, 10, 10, 10] },
  { t: 1, trackId: 1, cls: 'bird', conf: 0.4, bbox: [30, 10, 10, 10] }, { t: 0, trackId: 2, cls: 'bird', conf: 0.7, bbox: [300, 200, 8, 4] },
  { t: 0.5, trackId: 2, cls: 'bird', conf: 'x', bbox: [300, 200, 8, 4] }];
const g = SK.tracksFromDetections(dets);
ok(g.tracks.length === 2 && g.skipped === 1, 'two tracks, one invalid record skipped');
const t1 = g.tracks.find(t => t.trackId === '1');
ok(t1.cls === 'drone' && t1.image.length === 3 && t1.image[2].cx === 35, 'majority class and box centres');
near(t1.conf, 0.7, 1e-9, 'mean confidence');
ok(!('x' in t1.image[0]) && !('alt' in t1.image[0]), 'image track has no site coordinates');

// camera rays for different perspectives (site axes: x east, y south, z up; yaw 0 = east, -90 = north)
const cam = { x: 0, y: 0, z: 2, yaw: -90, pitch: 0, hfov: 90, w: 1000, h: 600 };
let r = SK.imageToRay(500, 300, cam); near(r.dx, 0, 1e-9, 'front view centre dx'); near(r.dy, -1, 1e-9, 'front view centre looks north');
r = SK.imageToRay(1000, 300, cam); near(Math.atan2(r.dx, -r.dy) * 180 / Math.PI, 45, 1e-6, 'right edge is 45° right of north (hfov 90)');
r = SK.imageToRay(500, 0, cam); ok(r.dz > 0, 'top of the image points upward');
r = SK.imageToRay(500, 300, { ...cam, pitch: 90 }); near(r.dz, 1, 1e-9, 'upward-looking camera centre points straight up');
r = SK.imageToRay(500, 300, { ...cam, yaw: 0, pitch: 30 }); near(Math.asin(r.dz) * 180 / Math.PI, 30, 1e-6, 'oblique camera centre is 30° up');
ok(SK.imageToSite(500, 300, cam) === null, 'no range: no site position (one camera gives only a direction)');
const p = SK.imageToSite(500, 300, cam, 100); near(p.y, -100, 1e-9, 'with a 100 m range: 100 m north'); near(p.alt, 2, 1e-9, 'level ray keeps camera height');
// round trip site -> image -> ray
const target = { x: 40, y: -120, alt: 35 }, ocam = { ...cam, pitch: 15 };
const im = SK.siteToImage(target, ocam), back = SK.imageToSite(im.px, im.py, ocam, Math.hypot(40, -120, 33));
near(back.x, 40, 1e-6, 'round trip x'); near(back.y, -120, 1e-6, 'round trip y'); near(back.alt, 35, 1e-6, 'round trip altitude');
ok(SK.siteToImage({ x: 0, y: 50, alt: 2 }, cam) === null, 'point behind the camera is not projected');

// resampling feeds the unchanged engine
const pts = [{ t: 0, x: 0, y: 0, alt: 40 }, { t: 2, x: 20, y: 0, alt: 40 }, { t: 10, x: 30, y: 0, alt: 40 }];
const rs = SK.resampleTrack(pts, 0.5, 3);
ok(rs.length === 6 && rs[4].x === 20 && rs[5].t === 10 && rs[5].x === 30, 'gap longer than 3 s is not bridged (no invented points inside it)');
near(SK.resampleTrack(pts.slice(0, 2))[1].x, 5, 1e-9, 'linear interpolation');
const line = SK.resampleTrack(Array.from({ length: 41 }, (_, i) => ({ t: i, x: i * 10, y: 150, alt: 60 })));
ok(SK.classifyPattern(line.slice(-120), []).label === 'TRANSIT', 'resampled track classifies with the existing engine');

// zone criticality changes the score (site context reaches TISE)
const sq = (x0, y0, x1, y1) => [{ x: x0, y: y0 }, { x: x1, y: y0 }, { x: x1, y: y1 }, { x: x0, y: y1 }];
const score = c => SK.scoreTrack({ pos: { x: 325, y: 95 }, vel: { x: 0, y: 0 }, dwell: { z: 120 } }, { zones: [{ id: 'z', c, buffer: 30, R0: 50, poly: sq(300, 40, 350, 80) }], posture: 'NORMAL', pattern: { label: 'HOVER', m: 1 }, dt: 0 });
ok(score(3).ts > score(2).ts && score(2).ts > score(1).ts, 'higher zone criticality gives a higher threat score');
near(score(3).ts / score(1).ts, 3, 1e-9, 'criticality scales the score linearly (before the cap)');

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
