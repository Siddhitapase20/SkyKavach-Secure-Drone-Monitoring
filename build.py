"""Builds two outputs from src/:
 dist/index.html      full standalone page (open locally or host anywhere; webcam-free, works offline except fonts)
 dist/skykavach.html  same page as content-only HTML for publishing as a Claude artifact
"""
import pathlib
src = pathlib.Path(__file__).parent / 'src'
dist = pathlib.Path(__file__).parent / 'dist'; dist.mkdir(exist_ok=True)
css = (src/'styles.css').read_text()
body = (src/'body.html').read_text()
# recorded clips that really exist (made by make_voices.py); the page only plays these, so a missing clip is never fetched
clips = sorted(f"{p.parent.name}/{p.stem}" for p in (dist / 'voices').glob('*/*.mp3') if p.stat().st_size > 0)
import json
js = f"window.SKVOICE_CLIPS = {json.dumps(clips)};\n" + '\n'.join((src/f).read_text() for f in ['engine.js', 'intel.js', 'detection.js', 'identity.js', 'integrity.js', 'data.js', 'voice.js', 'i18n.js', 'secure-app.js', 'app.js'])
head = """<title>SkyKavach Command Centre</title>
<meta name="claude:viewport-fit-sides" content="cover">
<meta name="description" content="SkyKavach: drone detection, tracking, site-aware threat assessment and verifiable incident evidence for critical infrastructure.">
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500&family=IBM+Plex+Sans:wght@400;500;600&family=Noto+Sans+Devanagari:wght@400;600&family=Rajdhani:wght@500;600;700&display=swap">
"""
content = f"{head}<style>\n{css}\n</style>\n{body}\n<script>\n{js}\n</script>\n"
(dist/'skykavach.html').write_text(content)
(dist/'index.html').write_text('<!doctype html>\n<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">\n' + content.replace(body, '') .replace('<script>', '</head><body>\n' + body + '\n<script>', 1) + '</body></html>\n')
print('built', len(content)//1024, 'KB,', len(clips), 'recorded voice clips')
import subprocess
subprocess.run(['node', str(pathlib.Path(__file__).parent / 'tools_phrases.js')], cwd=pathlib.Path(__file__).parent, check=True)
