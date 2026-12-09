"""SkyKavach v5 browser end-to-end test.

Setup once:   pip install playwright   then   python -m playwright install chromium
Run:          python test/e2e.py            (about 3 minutes)
              python test/e2e.py --demo     (also runs the full guided demo, about 3 more minutes)

Opens dist/index.html (build it first with `python build.py`). Works on Windows, macOS and Linux.
Prints one line per check and exits with code 1 if any check fails.
"""
import asyncio, json, pathlib, sys, tempfile
from playwright.async_api import async_playwright

ROOT = pathlib.Path(__file__).resolve().parent.parent
URL = (ROOT / 'dist' / 'index.html').as_uri()
SHOTS = pathlib.Path(tempfile.gettempdir()) / 'skykavach-e2e'
results = []
REMOVED_WORDS = ['Kavach Drill', 'Proof-of-Watch', 'Merkle', 'Red Team', 'Blind-spot', 'Handover', 'Sky calendar', 'Decoy',
                 'Guard phone', 'Night schedule', 'Posture:', 'Advanced tools', 'power-line', 'Draw path', 'Fly it', 'Retention']


def check(cond, name, detail=''):
    results.append((bool(cond), name))
    print(('PASS ' if cond else 'FAIL ') + name + (f'  [{detail}]' if detail and not cond else ''))


async def login(pg, name, role):
    if await pg.evaluate("document.querySelector('#login').hidden"):
        await pg.click('#userChip')
    await pg.fill('#loginName', name)
    await pg.click(f'#roleCards input[value={role}]', force=True)
    await pg.click('#loginForm button[type=submit]')
    await pg.wait_for_timeout(300)


async def run_until(pg, js, timeout_s=90):
    for _ in range(int(timeout_s * 4)):
        if await pg.evaluate(js):
            return True
        await pg.wait_for_timeout(250)
    return False

DRONE = "SKAPP.S.tracks.find(t=>t.cls==='drone')"


async def main(with_demo):
    SHOTS.mkdir(exist_ok=True)
    async with async_playwright() as p:
        browser = await p.chromium.launch()
        ctx = await browser.new_context(viewport={'width': 1440, 'height': 950}, accept_downloads=True)
        pg = await ctx.new_page()
        errors = []
        pg.on('pageerror', lambda e: errors.append('page: ' + str(e)))
        pg.on('console', lambda m: errors.append('console: ' + m.text) if m.type == 'error' else None)
        ev = pg.evaluate
        await pg.goto(URL); await pg.wait_for_timeout(800)
        await ev("localStorage.clear()"); await pg.reload(); await pg.wait_for_timeout(800)
        check(await ev("typeof SKAPP === 'object' && !document.querySelector('#login').hidden"), 'Application launches and shows the role switch')

        # ---- navigation, roles, removed features
        tabs = "[...document.querySelectorAll('#tabs button')].filter(b=>!b.hidden).map(b=>b.dataset.view).join(',')"
        roles = await ev("[...document.querySelectorAll('#roleCards input')].map(i=>i.value).join(',')")
        check(roles == 'Guard,Admin', 'Only two roles: Guard and Admin', roles)
        await login(pg, 'Test Admin', 'Admin')
        check(await ev(tabs) == 'dashboard,detection,threat,twin,secure,integrity,incidents', 'Seven sections in the navigation (four modules + two v5.2 security modules + Dashboard)', await ev(tabs))
        for v in ['dashboard', 'detection', 'threat', 'twin', 'incidents']:
            await pg.click(f'#tabs [data-view={v}]'); await pg.wait_for_timeout(250)
            vis = await ev(f"!document.querySelector('#view-{v}').hidden && [...document.querySelectorAll('main > section.view')].filter(s=>!s.hidden).length===1")
            check(vis, f'Navigation: {v} opens alone')
        text = await ev("document.body.innerText")
        found = [w for w in REMOVED_WORDS if w.lower() in text.lower()]
        check(not found, 'No visible references to removed features', found)
        check(await ev("document.querySelectorAll('#speedSeg button').length") == 3, 'Simulation speed reduced to pause, 1x, 4x')
        check(await ev("!document.querySelector('#map') && !document.querySelector('#cfDraw')"), 'Custom flight drawing and duplicate canvas map removed')

        # ---- Module 1: detection and tracking (simulation)
        await ev("SKAPP.setView('detection')"); await pg.wait_for_timeout(300)
        pipe = await ev("document.querySelector('#pipeline').innerText")
        check('YOLO' in pipe and 'ByteTrack' in pipe and pipe.count('NOT CONNECTED') >= 2, 'Pipeline shows YOLO and ByteTrack as NOT CONNECTED')
        await pg.click('#inputMode [data-input=UPLOADED_VIDEO]'); await pg.wait_for_timeout(200)
        check(await ev("SKAPP.S.inputMode") == 'SIMULATION', 'Unavailable video input cannot be selected (no fake video mode)')
        await ev("SKAPP.S.speed = 4"); await pg.click('#scenarios [data-sc=transit]')
        ok = await run_until(pg, "SKAPP.S.tracks.some(t=>t.cls==='bird' && t.detected) && SKAPP.S.tracks.some(t=>t.cls==='drone' && t.detected)", 20)
        check(ok, 'Simulated drone and birds detected')
        ok = await run_until(pg, "SKAPP.S.tracks.some(t => t.img)", 20)
        check(ok, 'Tracked objects get image (pixel) coordinates from the camera view')
        await run_until(pg, "document.querySelectorAll('#trackTable tr[data-pick]').length >= 2", 10)
        rows = await ev("document.querySelectorAll('#trackTable tr[data-pick]').length")
        check(rows >= 2, 'Track table lists tracked objects with IDs', rows)
        check(await ev("SKAPP.S.tracks.filter(t=>t.cls==='bird').every(t=>!t.score)"), 'Birds are not threat-scored')
        await run_until(pg, "SKAPP.S.tracks.length && SKAPP.S.tracks.filter(t=>t.cls==='drone').every(t => t.done)", 30)
        mx = await ev(f"{DRONE}.maxTs")
        check(mx < 0.3, 'Passing drone stays LOW', mx)
        await pg.screenshot(path=str(SHOTS / 'detection.png'), full_page=True)

        # ---- Module 2: TISE threat assessment and alerts
        await ev("SKAPP.runScenario('orbit')")
        ok = await run_until(pg, f"({DRONE}||{{}}).score?.level === 'HIGH'", 60)
        check(ok, 'Suspicious orbiting reaches HIGH')
        check(await ev("SKAPP.S.alerts.some(a=>a.type==='MEDIUM') && SKAPP.S.alerts.some(a=>a.type==='HIGH')"), 'MEDIUM and HIGH alerts generated')
        ok = await run_until(pg, f"SKAPP.S.incidents.some(i => i.track === {DRONE}.label && i.capsuleId)", 30)
        check(ok, 'HIGH alert records an incident and captures evidence')
        await ev(f"SKAPP.S.selectedId = {DRONE}.id; SKAPP.setView('threat')"); await pg.wait_for_timeout(600)
        check(await ev("document.querySelectorAll('#ixFactors table.factors tbody tr').length") == 7, 'All TISE factors (C, P, D, H, M, K) and the score are shown')
        txt = await ev("document.querySelector('#intelBody').innerText")
        check('High risk' in txt and 'Water Intake' in txt and 'Orbiting' in txt, 'Explanation names level, zone and behaviour')
        check('UNVERIFIED' in txt and 'does not mean hostile' in txt, 'Unmatched drone is UNVERIFIED, not hostile')
        check('Recommended for human review' in txt and 'does not decide whether a drone is hostile' in txt, 'Recommended human response is given')
        # zone criticality changes the live threat score
        await ev("SKAPP.S.running = false")
        before = await ev(f"[{DRONE}.score.best.zone.id, {DRONE}.score.best.C, {DRONE}.score.best.S]")
        await ev("SKAPP.setView('twin')"); await pg.click('#zoneList tr[data-zone=intake]'); await pg.wait_for_timeout(200)
        await pg.select_option('#zC', '1'); await pg.click('#zSave'); await pg.wait_for_timeout(200)
        await ev("SKAPP.scoreOnce()")
        intake = await ev(f"{DRONE}.score.perZone.find(r => r.zone.id === 'intake')")
        check(before[0] == 'intake' and before[1] == 3 and intake['C'] == 1 and intake['S'] < before[2] * 0.5, 'Lowering zone criticality 3 → 1 lowers the threat score', f"{before} -> C={intake['C']} S={intake['S']:.2f}")
        await pg.click('#zoneList tr[data-zone=intake]'); await pg.select_option('#zC', '3'); await pg.click('#zSave')
        await ev("SKAPP.S.running = true")
        await pg.screenshot(path=str(SHOTS / 'threat.png'), full_page=True)

        # ---- spoken alerts in English, Hindi and Marathi
        await pg.click('#settingsMenu > summary'); await pg.wait_for_timeout(150)
        check(await ev("document.querySelector('#voiceMode').value") == 'off', 'Spoken alerts are off by default')
        await pg.click('#langSeg [data-lang=mr]'); await pg.select_option('#voiceMode', 'all'); await pg.wait_for_timeout(200)
        check('मराठी' in await ev("document.querySelector('#voiceChip').textContent"), 'Voice indicator shows Marathi')
        await pg.click('#testVoiceBtn'); await pg.wait_for_timeout(1200)
        last = await ev("SKAPP.speaker.last")
        check(last['lang'] == 'mr' and 'पाणी इनटेक' in last['text'] and 'उच्च' in last['text'], 'Test voice speaks the Marathi alert sentence', last.get('text', ''))
        vlang = await ev("(()=>{const l=SKAPP.speaker.last; if(!l.voice) return 'none'; const v=speechSynthesis.getVoices().find(x=>x.name===l.voice); return v? v.lang : 'unknown';})()")
        check(vlang == 'none' or vlang.lower().startswith('mr'), 'Marathi is never read by a Hindi or English voice', vlang)
        if last['how'] == 'none':
            check('Marathi' in await ev("document.querySelector('#voiceNote').textContent"), 'Without a Marathi voice or clip the reason is shown, alert stays on screen')
        await pg.click('#settingsMenu > summary')
        await ev("SKAPP.runScenario('orbit')")
        ok = await run_until(pg, "SKAPP.S.alerts.some(a => a.type === 'MEDIUM' && a.t >= SKAPP.S.t - 120) && SKAPP.speaker.last && SKAPP.speaker.last.key && SKAPP.speaker.last.key.startsWith('MEDIUM_')", 40)
        check(ok and await ev("SKAPP.speaker.last.lang") == 'mr', 'A new MEDIUM alert is spoken automatically in Marathi')
        await ev("document.querySelector('#langSeg [data-lang=hi]').click()")
        await ev("SKAPP.setView('detection')"); await pg.wait_for_timeout(500)
        await pg.click('#feed [data-say]'); await pg.wait_for_timeout(600)
        last = await ev("SKAPP.speaker.last")
        check(last['lang'] == 'hi' and ('इनटेक' in last['text'] or 'ड्रोन' in last['text']), 'Replay button speaks an alert in Hindi', last.get('text', ''))
        await ev("document.querySelector('#langSeg [data-lang=en]').click()")
        await pg.click('#feed [data-say]'); await pg.wait_for_timeout(400)
        check('drone' in (await ev("SKAPP.speaker.last.text")).lower(), 'English spoken alert')
        await ev("document.querySelector('#voiceMode').value='off'; document.querySelector('#voiceMode').dispatchEvent(new Event('change'))")
        await run_until(pg, f"SKAPP.S.incidents.some(i => i.capsuleId)", 30)

        # ---- Module 4: incident decision and evidence
        await ev("SKAPP.setView('incidents')")
        inc_id = await ev("SKAPP.S.incidents.find(i => i.capsuleId).id")
        await pg.click(f'#incList tr[data-inc="{inc_id}"]'); await pg.wait_for_timeout(300)
        await pg.click('#incDetail [data-decide]'); await pg.wait_for_timeout(200)
        check(await ev(f"!SKAPP.S.incidents.find(i=>i.id==='{inc_id}').decision"), 'Decision needs an option chosen first')
        await pg.click('#incDetail input[value="Confirmed security concern"]', force=True)
        await pg.fill('#decNote', 'Verified on camera (test)')
        await pg.click('#incDetail [data-decide]'); await pg.wait_for_timeout(400)
        inc = await ev(f"SKAPP.S.incidents.find(i=>i.id==='{inc_id}')")
        check(inc['decision'] == 'Confirmed security concern' and inc['note'] == 'Verified on camera (test)', 'Operator decision and note recorded')
        await pg.click('#evidenceCard [data-incverify]'); await pg.wait_for_timeout(800)
        check('PASS' in await ev("document.querySelector('#incVerifyOut').innerText"), 'SHA-256 + ECDSA verification passes')
        await pg.click('#evidenceCard [data-tamper]'); await pg.wait_for_timeout(200)
        await pg.click('#evidenceCard [data-incverify]'); await pg.wait_for_timeout(800)
        check('FAIL' in await ev("document.querySelector('#incVerifyOut').innerText"), 'Changing one byte makes verification FAIL')
        await pg.click('#evidenceCard [data-tamper]'); await pg.wait_for_timeout(200)
        await pg.click('#evidenceCard [data-incverify]'); await pg.wait_for_timeout(800)
        check('PASS' in await ev("document.querySelector('#incVerifyOut').innerText"), 'Restored evidence verifies again')
        async with pg.expect_download() as d:
            await pg.click('#incDetail [data-incjson]')
        exp_path = await (await d.value).path()
        data = json.loads(pathlib.Path(exp_path).read_text(encoding='utf-8'))
        check(data['incident']['id'] == inc_id and data['capsule']['hash'] and data['incident']['decision'], 'Incident JSON export has incident, decision and evidence')
        await pg.set_input_files('#verifyFile', exp_path); await pg.wait_for_timeout(800)
        check('PASS' in await ev("document.querySelector('#verifyFileOut').innerText"), 'Exported file verifies independently')
        forged = json.loads(pathlib.Path(exp_path).read_text(encoding='utf-8')); forged['capsule']['payload']['zone'] = 'carpark'
        fpath = SHOTS / 'forged.json'; fpath.write_text(json.dumps(forged))
        await pg.set_input_files('#verifyFile', str(fpath)); await pg.wait_for_timeout(800)
        check('FAIL' in await ev("document.querySelector('#verifyFileOut').innerText"), 'Edited exported file fails verification')
        await pg.click('#incDetail [data-increport]'); await pg.wait_for_timeout(300)
        async with pg.expect_download() as d:
            await pg.click('#modalActions button:first-child')
        html = pathlib.Path(await (await d.value).path()).read_text(encoding='utf-8')
        check('tamper-evident' in html and 'not secure storage' in html and 'not automatically admissible' in html and 'SIMULATION' in html, 'Incident report is honest about evidence and input')
        await ev("document.querySelector('#modal').hidden = true")

        # ---- registry: authorised, unauthorised, unverified
        await ev("SKAPP.setView('threat')"); await pg.wait_for_timeout(200)
        await pg.click('#regFormBox > summary')
        await pg.click('#rAdd'); await pg.wait_for_timeout(200)
        check('required' in await ev("document.querySelector('#rErr').textContent"), 'Registry form rejects an incomplete entry')
        await pg.fill('#rDrone', 'UA-TEST-9'); await pg.fill('#rOp', 'Test survey team'); await pg.fill('#rPurpose', 'Roof survey')
        await pg.select_option('#rZone', 'filters'); await pg.click('#rAdd'); await pg.wait_for_timeout(300)
        check(await ev("SKAPP.S.registry.some(e => e.droneId === 'UA-TEST-9')"), 'Admin adds an approved flight')
        await ev("SKAPP.setView('detection'); SKAPP.runScenario('authorised')")
        ok = await run_until(pg, f"({DRONE}||{{}}).auth === 'PENDING'", 20)
        check(ok, 'Possible registry match suggested from zone, date and time')
        check(await ev(f"SKAPP.authState({DRONE}).state") == 'UNVERIFIED', 'A suggestion alone stays UNVERIFIED')
        await ev("SKAPP.setView('threat')"); await pg.wait_for_timeout(500)
        await pg.select_option('#matchSel', 'AUTH-114'); await pg.click('#ixAuth [data-match]'); await pg.wait_for_timeout(300)
        check(await ev(f"SKAPP.authState({DRONE}).state") == 'AUTHORISED', 'Confirmed match inside approved zone and time = AUTHORISED')
        ok = await run_until(pg, f"SKAPP.authState({DRONE}).state === 'UNAUTHORISED'", 60)
        check(ok, 'Leaving the approved zone = UNAUTHORISED')
        ok = await run_until(pg, f"({DRONE}||{{}}).alerted && Object.keys({DRONE}.alerted).length > 0", 60)
        check(ok, 'Unauthorised drone is scored and alerts like any drone')

        # ---- Module 3: Site Digital Twin
        await ev("SKAPP.S.running = false; SKAPP.setView('twin')"); await pg.wait_for_timeout(400)
        n0 = await ev("SKAPP.S.zones.length")
        box = await (await pg.query_selector('#twinSvg')).bounding_box()
        await pg.click('#twinMode [data-mode=draw]')
        for fx, fy in [(0.08, 0.5), (0.18, 0.5), (0.18, 0.62), (0.08, 0.62)]:
            await pg.mouse.click(box['x'] + box['width'] * fx, box['y'] + box['height'] * fy); await pg.wait_for_timeout(80)
        await pg.click('#twinFinish')
        await pg.fill('#zNameEn', 'Control Building'); await pg.select_option('#zType', 'restricted')
        check(await ev("document.querySelector('#zC').value") == '3', 'Choosing Restricted suggests criticality 3')
        await pg.click('#zSave'); await pg.wait_for_timeout(300)
        z = await ev("SKAPP.S.zones.find(z => z.name.en === 'Control Building')")
        check(await ev("SKAPP.S.zones.length") == n0 + 1 and z and z['type'] == 'restricted' and len(z['poly']) == 4, 'Zone created on the 2D map')
        await pg.click('#zoneList tr[data-zone=admin]'); await pg.wait_for_timeout(200)
        await pg.select_option('#zType', 'restricted'); await pg.select_option('#zC', '2'); await pg.click('#zSave'); await pg.wait_for_timeout(200)
        a = await ev("SKAPP.S.zones.find(z => z.id === 'admin')")
        check(a['c'] == 2 and a['type'] == 'restricted', 'Zone type and criticality edited')
        await pg.click('#zoneList tr[data-zone=admin]'); await pg.wait_for_timeout(300)
        before = await ev("JSON.stringify(SKAPP.S.zones.find(z => z.id === 'admin').poly[0])")
        hb = await (await pg.query_selector('#twinSvg [data-v="0"]')).bounding_box()
        await pg.mouse.move(hb['x'] + hb['width'] / 2, hb['y'] + hb['height'] / 2); await pg.mouse.down()
        await pg.mouse.move(hb['x'] - 30, hb['y'] - 20, steps=5); await pg.mouse.up(); await pg.wait_for_timeout(300)
        check(before != await ev("JSON.stringify(SKAPP.S.zones.find(z => z.id === 'admin').poly[0])"), 'Zone boundary reshaped by dragging a corner')
        await pg.click('#twinBoundary'); await pg.wait_for_timeout(200)
        b0 = await ev("JSON.stringify(SKAPP.S.boundary[0])")
        hb = await (await pg.query_selector('#twinSvg [data-v="0"]')).bounding_box()
        await pg.mouse.move(hb['x'] + hb['width'] / 2, hb['y'] + hb['height'] / 2); await pg.mouse.down()
        await pg.mouse.move(hb['x'] + 25, hb['y'] + 15, steps=5); await pg.mouse.up(); await pg.wait_for_timeout(300)
        check(b0 != await ev("JSON.stringify(SKAPP.S.boundary[0])"), 'Protected site boundary edited')
        await pg.click('#twinBoundary')
        await pg.click('#zoneList tr[data-zone=carpark]'); await pg.wait_for_timeout(200)
        await pg.click('#zDelete'); await pg.wait_for_timeout(200)
        check(not await ev("SKAPP.S.zones.some(z => z.id === 'carpark')"), 'Zone deleted')
        svg = await ev("document.querySelector('#twinSvg').innerHTML")
        check('CAM1 · ONLINE' in svg and 'NODE A · ONLINE' in svg, 'Cameras and sensors shown on the map with Online status')
        # sensor failure alerts
        await ev("SKAPP.S.running = true; SKAPP.S.speed = 4")
        await pg.click('#sensorTable [data-fail=cover]')
        ok = await run_until(pg, "SKAPP.S.health.cam1.state !== 'HEALTHY'", 30)
        check(ok and await ev("SKAPP.S.alerts.some(a => a.type === 'ANOMALY')"), 'Covered camera goes OFFLINE with a sensor alert')
        await pg.click('#sensorTable [data-fail=power]')
        ok = await run_until(pg, "SKAPP.S.alerts.some(a => a.type === 'ATTACK')", 40)
        check(ok, 'Two sensors offline within 30 s raise a high-priority alert')
        check('OFFLINE' in await ev("document.querySelector('#twinSvg').innerHTML"), 'Offline sensor shown on the Digital Twin')
        await pg.click('#sensorTable [data-fail=cover]'); await pg.click('#sensorTable [data-fail=power]')
        ok = await run_until(pg, "Object.values(SKAPP.S.health).every(h => h.state === 'HEALTHY')", 40)
        check(ok, 'Sensors return ONLINE after restore')
        await pg.screenshot(path=str(SHOTS / 'twin.png'), full_page=True)
        async with pg.expect_download() as d:
            await pg.click('#siteExport')
        site_file = await (await d.value).path()
        site = json.loads(pathlib.Path(site_file).read_text(encoding='utf-8'))
        check(site['type'] == 'skykavach-site' and site['boundary'] and len(site['zones']) == n0, 'Site exported with zones, boundary and sensors')

        # ---- Guard role permissions
        await login(pg, 'Test Guard', 'Guard')
        await ev("SKAPP.setView('twin')"); await pg.wait_for_timeout(300)
        check(await ev("document.querySelector('.twin-tools').hidden && document.querySelector('#zSave').disabled"), 'Guard cannot draw or edit zones')
        check(await ev("document.querySelector('#regFormBox').hidden"), 'Guard cannot edit the registry')
        check(await ev("SKAPP.can('incident.decide') && SKAPP.can('evidence.verify') && SKAPP.can('alert.ack')"), 'Guard can record incidents, verify evidence and acknowledge alerts')
        check(await ev("!SKAPP.can('identity.manage') && !SKAPP.can('security.config') && SKAPP.can('demo.control')"), 'Guard cannot register drones, change keys or tolerances')
        await login(pg, 'Test Admin', 'Admin')

        # ---- persistence
        await pg.wait_for_timeout(600)
        counts = await ev("[SKAPP.S.zones.length, SKAPP.S.registry.length, SKAPP.S.incidents.length, SKAPP.S.capsules.length, JSON.stringify(SKAPP.S.boundary)]")
        cap = await ev(f"SKAPP.S.incidents.find(i=>i.id==='{inc_id}').capsuleId")
        await pg.reload(); await pg.wait_for_timeout(1500)
        await login(pg, 'Test Admin', 'Admin')
        counts2 = await ev("[SKAPP.S.zones.length, SKAPP.S.registry.length, SKAPP.S.incidents.length, SKAPP.S.capsules.length, JSON.stringify(SKAPP.S.boundary)]")
        check(counts == counts2, 'Zones, boundary, registry, incidents and evidence persist after reload', f'{counts[:4]} vs {counts2[:4]}')
        check(await ev(f"SKAPP.verifyCapsuleUI(SKAPP.S.capsules.find(c=>c.payload.capsuleId==='{cap}'))"), 'Evidence still verifies after reload')
        await ev("SKAPP.setView('twin')"); await pg.click('#siteReset'); await pg.wait_for_timeout(300)
        check(await ev("SKAPP.S.zones.length") == 6, 'Restore demo site')
        await pg.set_input_files('#siteImport', site_file); await pg.wait_for_timeout(500)
        check(await ev("SKAPP.S.zones.some(z => z.name.en === 'Control Building')"), 'Site JSON imported')

        # ---- v5.2 Secure Drone Identity + Integrity & Spoofing monitor
        SECD = "SKAPP.S.sec.drones['DEMO-UA-0201']"
        STR = "SKAPP.S.tracks.find(t=>t.secDrone && !t.done)"
        async def sec_run(sc):
            seq = await ev("SKAPP.S.alertSeq")
            await ev("SKAPP.S.running = true; SKAPP.S.speed = 8; SKAPP.setView('secure')"); await pg.wait_for_timeout(200)
            await pg.click(f'#secScenarios [data-secsc={sc}]'); await pg.wait_for_timeout(300)
            return seq
        alerts_since = lambda seq, t: ev(f"SKAPP.S.alerts.filter(a => a.id >= {seq} && a.type === '{t}').length")
        await ev("SKAPP.setView('secure')"); await pg.wait_for_timeout(300)
        check('REGISTERED DRONES' in (await ev("document.querySelector('#secKpis').innerText")).upper(), 'Secure Drone Identity dashboard shows identity counters')
        await pg.select_option('#secDroneSel', 'DEMO-UA-0201'); await pg.click('#secKeys'); await pg.wait_for_timeout(400)
        e = await ev("SKAPP.S.registry.find(e=>e.droneId==='DEMO-UA-0201')")
        check(e['keyStatus'] == 'ACTIVE' and len(e['publicKey']) == 88 and len(e['keyId']) == 16, 'Generate Identity Keys registers an ECDSA P-256 public key')
        await ev("SKAPP.saveNow()")
        leak = await ev("(() => { const ls = Object.keys(localStorage).map(k => localStorage.getItem(k)).join(' '); const st = JSON.stringify({ reg: SKAPP.S.registry, sec: Object.values(SKAPP.S.sec.drones).map(d => ({ log: d.log, b: d.lastBeacon, c: d.captured })) }); return [/\"d\"\s*:/.test(st), /privateKey/i.test(ls + st), SKAPP.SEC.signerCount()]; })()")
        check(leak[0] is False and leak[1] is False and leak[2] >= 1, 'Private keys never appear in dashboard state, registry or localStorage', leak)

        seq = await sec_run('sec-normal')
        ok = await run_until(pg, f"{STR} && {STR}.auth === 'CONFIRMED' && {SECD}.last.status === 'VERIFIED' && {SECD}.ig.last.posStatus === 'AGREES'", 60)
        check(ok, 'Scenario 1: signed beacon VERIFIED, GPS agrees with camera, drone AUTHORISED by identity')
        check(await ev(f"SKAPP.SEC.drone('DEMO-UA-0201').ig.last.class") == 'NORMAL' and await alerts_since(seq, 'HIGH') == 0, 'Scenario 1: integrity NORMAL, no alerts')
        await ev("SKAPP.setView('twin')"); await pg.wait_for_timeout(400)
        check('GPS beacon DEMO-UA-0201' in await ev("document.querySelector('#twinSvg').innerHTML"), 'Digital Twin shows beacon GPS position against the observed track')
        await pg.screenshot(path=str(SHOTS / 'twin_secure.png'), full_page=True)
        await ev("SKAPP.setView('secure')"); await pg.click('#secVerify'); await pg.wait_for_timeout(400)
        check('VALID' in await ev("document.querySelector('#secRecheck').innerText"), 'Verify Beacon re-checks the latest signature against the registered key')
        check('ECDSA P-256 signature valid' in await ev("document.querySelector('#secDetail').innerText"), 'Every verification check is listed for the operator')

        seq = await sec_run('sec-forged')
        ok = await run_until(pg, f"{SECD}.log.some(l => l.status === 'INVALID SIGNATURE') && SKAPP.S.alerts.some(a => a.id >= {seq} && a.type === 'IDENTITY')", 60)
        check(ok and await alerts_since(seq, 'BADSIG') >= 1, 'Scenario 2: modified beacon rejected (INVALID SIGNATURE); unregistered ID is UNKNOWN DRONE')
        await run_until(pg, f"{SECD}.log[0].status === 'VERIFIED' && {SECD}.log[0].t > {SECD}.log.find(l => l.status === 'INVALID SIGNATURE').t", 20)
        check(await ev(f"{SECD}.log[0].status") == 'VERIFIED', 'Scenario 2: genuine beacons keep verifying after the forgery')

        seq = await sec_run('sec-spoof')
        ok = await run_until(pg, f"SKAPP.S.alerts.some(a => a.id >= {seq} && a.type === 'SPOOF')", 80)
        snap = await ev(f"(() => {{ const d = {SECD}; return {{ v: d.lastAccepted.res.status, labels: d.ig.last.labels, dm: d.ig.last.discrepancyM, tol: d.ig.last.tolM, cls: d.ig.history.map(h => h.cls) }}; }})()")
        check(ok and snap['v'] == 'VERIFIED' and 'Possible GPS Spoofing' in snap['labels'] and snap['dm'] > snap['tol'], 'Scenario 3: VERIFIED identity + POSSIBLE GPS SPOOFING with measured discrepancy', snap['dm'])
        check(snap['cls'].index('CAUTION') < snap['cls'].index('HIGH RISK'), 'Scenario 3: a single mismatch is only CAUTION; spoofing needs consecutive mismatches')
        tr = await ev(f"(() => {{ const t = SKAPP.S.tracks.find(t => t.secDrone); return {{ auth: t.auth, I: t.score.integrity.I, tise: t.score.tise.ts, ts: t.score.ts }}; }})()")
        check(tr['auth'] == 'VOID' and tr['I'] == 1.5 and tr['ts'] > tr['tise'], 'TISE 2.0: integrity factor ×1.5 added on top, authorised exemption removed', tr)
        await ev("SKAPP.setView('threat')"); await pg.wait_for_timeout(500)
        check('Security integrity' in await ev("document.querySelector('#intelBody').innerText"), 'Threat Intelligence explains the security-integrity contribution')

        seq = await sec_run('sec-replay')
        ok = await run_until(pg, f"{SECD}.log.filter(l => l.status === 'REPLAY DETECTED').length >= 2 && {SECD}.log.some(l => l.status === 'EXPIRED BEACON')", 80)
        check(ok and await alerts_since(seq, 'REPLAY') >= 1, 'Scenario 4: replayed beacons REPLAY DETECTED, old beacon EXPIRED, both rejected')
        check(await run_until(pg, f"{SECD}.log[0].status === 'VERIFIED'", 10), 'Scenario 4: replays do not block the genuine beacon stream')

        await ev("SKAPP.speaker.mode = 'high'; window.__spoken = []; const _s = SKAPP.speaker.speak; SKAPP.speaker.speak = (t, k, p, f) => { window.__spoken.push({ k, l: SKAPP.speaker.lang, t }); return _s(t, k, p, f); }")
        await ev("document.querySelector('#langSeg [data-lang=mr]').click()")
        seq = await sec_run('sec-hijack')
        ok = await run_until(pg, f"SKAPP.S.alerts.some(a => a.id >= {seq} && a.type === 'COMPROMISE') && SKAPP.S.alerts.some(a => a.id >= {seq} && a.type === 'RESTRICTED')", 90)
        hist = await ev(f"{SECD}.ig.history.map(h => h.cls).filter((c, i, a) => i === 0 || a[i - 1] !== c)")
        order = [hist.index(c) if c in hist else 99 for c in ['NORMAL', 'CAUTION', 'HIGH RISK', 'CRITICAL']]
        check(ok and order == sorted(order) and 99 not in order, 'Scenario 5: NORMAL → CAUTION → HIGH RISK → CRITICAL: Potential Friendly Drone Compromise + restricted zone', hist)
        spoken = await ev("window.__spoken.filter(s => s.k && s.k.startsWith('sec_'))")
        check(any(s['k'] == 'sec_COMPROMISE' and s['l'] == 'mr' and 'छेडछाड' in s['t'] for s in spoken), 'Compromise alert spoken automatically in Marathi', [s['k'] for s in spoken])
        await ev("document.querySelector('#langSeg [data-lang=hi]').click()")
        await ev("SKAPP.speakAlert(SKAPP.S.alerts.find(a => a.type === 'SPOOF'), true)")
        check(await ev("SKAPP.speaker.last.lang === 'hi' && SKAPP.speaker.last.text.includes('जीपीएस स्पूफिंग')"), 'GPS spoofing alert replays in Hindi')
        await ev("document.querySelector('#langSeg [data-lang=en]').click(); SKAPP.speaker.mode = 'off'")
        inc = await ev(f"(() => {{ const i = SKAPP.S.incidents.find(i => i.security && i.security.categories.includes('POSSIBLE COMPROMISE')); return i && {{ id: i.id, s: i.security, cap: i.capsuleId, action: i.action, tise: i.tise }}; }})()")
        check(inc and inc['s']['droneId'] == 'DEMO-UA-0201' and inc['s']['verification'] and inc['s']['anomalies'] and 'jam' in inc['action'] and inc['tise'], 'Security incident records drone, category, verification, anomalies, TISE and recommended response')
        ok = await run_until(pg, f"SKAPP.S.capsules.some(c => c.payload.security && c.payload.security.lastBeacon)", 40)
        capv = await ev("(async () => { const c = SKAPP.S.capsules.find(c => c.payload.security && c.payload.security.lastBeacon); return [await SKAPP.verifyCapsuleUI(c), JSON.stringify(c.payload).includes('\"d\":')]; })()")
        check(ok and capv[0] is True and capv[1] is False, 'Evidence capsule with signed beacon metadata verifies (SHA-256 + ECDSA); no private key inside')
        await ev("SKAPP.setView('integrity')"); await pg.wait_for_timeout(500)
        txt = await ev("document.querySelector('#view-integrity').innerText")
        check('DEMO-UA-0201' in txt and ('Potential Friendly Drone Compromise' in txt or 'CRITICAL' in txt) and 'Security event timeline' in txt, 'Integrity monitor shows the drone, indicators and timeline')
        await pg.screenshot(path=str(SHOTS / 'integrity.png'), full_page=True)

        # calibration missing → position verification unavailable, never invented
        await pg.select_option('#igCfg [data-cfg=calibration]', '0')
        await sec_run('sec-normal')
        ok = await run_until(pg, f"{SECD}.ig.last && {SECD}.ig.last.posStatus === 'UNAVAILABLE' && {SECD}.ig.last.t > SKAPP.S.t - 2", 30)
        check(ok and await ev(f"{SECD}.ig.last.discrepancyM === null && !{SECD}.ig.last.labels.includes('Possible GPS Spoofing')"), 'No camera calibration: position check UNAVAILABLE, no spoofing claim')
        await ev("SKAPP.setView('integrity')"); await pg.wait_for_timeout(200)
        await pg.select_option('#igCfg [data-cfg=calibration]', '1')
        # revoke → beacons rejected
        await ev("SKAPP.setView('secure')"); seq = await ev("SKAPP.S.alertSeq")
        await pg.click('#secRevoke')
        ok = await run_until(pg, f"{SECD}.log[0].status === 'REVOKED IDENTITY' && SKAPP.S.alerts.some(a => a.id >= {seq} && a.type === 'IDENTITY')", 20)
        check(ok, 'Revoke Demo Identity: next beacons REVOKED IDENTITY, alert raised')
        await pg.click('#secStop'); await pg.wait_for_timeout(200)
        check(await ev(f"!{SECD}.sim"), 'Stop Beacon Simulation stops beacons')
        n = await ev("SKAPP.S.registry.length"); await pg.click('#secRegister'); await pg.wait_for_timeout(200)
        newe = await ev("SKAPP.S.registry[SKAPP.S.registry.length - 1]")
        check(await ev("SKAPP.S.registry.length") == n + 1 and newe['keyStatus'] == 'NONE' and newe['beacon'], 'Register Demo Drone adds a drone with no key yet')
        await pg.click('#secKeys'); await pg.wait_for_timeout(300); await pg.click('#secStart')
        ok = await run_until(pg, f"SKAPP.S.sec.drones['{newe['droneId']}'] && SKAPP.S.sec.drones['{newe['droneId']}'].last && SKAPP.S.sec.drones['{newe['droneId']}'].last.status === 'VERIFIED'", 30)
        check(ok, 'New demo drone: keys generated, beacon simulation started and verified')
        await pg.click('#secStop')
        await ev("SKAPP.S.speed = 4")

        # ---- dashboard
        await ev("SKAPP.setView('dashboard')"); await pg.wait_for_timeout(400)
        dash = await ev("document.querySelector('#view-dashboard').innerText")
        check(all(k in dash.upper() for k in ['DETECTION STATUS', 'ACTIVE DRONE OBSERVATIONS', 'THREAT LEVELS', 'CAMERAS AND SENSORS', 'RECENT IMPORTANT ALERTS', 'RECENT INCIDENTS', 'NOT CONNECTED']), 'Dashboard shows the six essentials')
        await pg.screenshot(path=str(SHOTS / 'dashboard.png'), full_page=True)

        if with_demo:
            await ev("SKAPP.S.running = true; SKAPP.speaker.mode = 'off'; window.__spoken = []; window.__tone = []; window.__sound0 = SKAPP.S.sound")
            await ev("document.querySelector('#langSeg [data-lang=mr]').click()")
            await pg.click('#demoBtn'); steps = set(); seen_cls = set()
            for i in range(400):
                await pg.wait_for_timeout(1000)
                c = await ev("document.querySelector('#demoCaption').hidden ? '' : document.querySelector('#demoCaption').innerText")
                if c: steps.add(c.split('·')[0].strip()); seen_cls.update(k for k in ['Birds', 'LOW', 'MEDIUM', 'HIGH alert', 'PASS', 'FAIL', 'Save as PDF', 'AUTHORISED', 'UNAUTHORISED', 'VERIFIED', 'CAUTION', 'HIGH RISK', 'CRITICAL', 'CLAIMS', 'OFFLINE'] if k in c)
                if c and await ev("SKAPP.S.sound"): await ev("window.__tone.push(1)")
                if c and 'Incident report' in c and await ev("!document.querySelector('#modal').hidden"): seen_cls.add('report open')
                if i > 5 and await ev("document.querySelector('#demoCaption').hidden"): break
            check(len([s for s in steps if '/' in s]) == 12 and any(s.startswith('Demo complete') for s in steps) and i < 280, f'Guided demo plays all 12 steps in about {i} s', sorted(steps))
            check(len(seen_cls) == 16, 'Guided demo shows birds, LOW → MEDIUM → HIGH, PASS → FAIL, the PDF report, AUTHORISED → UNAUTHORISED, VERIFIED, CAUTION → HIGH RISK, the map gap, CRITICAL and sensors OFFLINE', sorted(seen_cls))
            check(len(await ev("window.__tone")) > 20, 'Alert tone (buzzer) is on during the demo')
            check(await ev("SKAPP.S.running === true && SKAPP.S.sound === window.__sound0"), 'After the demo the simulation keeps running (live detection) and the tone setting is restored')
            keys = await ev("window.__spoken.map(s => s.k + '/' + s.l)")
            check(all(any(k.startswith(x) and k.endswith('/mr') for k in keys) for x in ['HIGH_intake_ORBIT', 'sec_SPOOF', 'sec_COMPROMISE']), 'Guided demo speaks the HIGH, spoofing and compromise alerts in Marathi', keys)
            check(await ev("SKAPP.speaker.mode") == 'off', 'Spoken-alert setting restored after the demo')
            await ev("document.querySelector('#langSeg [data-lang=en]').click()")

        check(not errors, 'No page or console errors', errors[:5])
        await browser.close()
    failed = [n for ok, n in results if not ok]
    print(f'\n{len(results) - len(failed)} passed, {len(failed)} failed  (screenshots in {SHOTS})')
    sys.exit(1 if failed else 0)

asyncio.run(main('--demo' in sys.argv))
