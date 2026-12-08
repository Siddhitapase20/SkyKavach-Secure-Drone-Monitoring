"""Record every SkyKavach spoken alert as a native-voice MP3 clip (run once; needs internet).

Windows:   py -m pip install edge-tts      then   py make_voices.py
macOS/Linux: pip install edge-tts           then   python make_voices.py

Creates dist/voices/mr/*.mp3 (Marathi, Aarohi) and dist/voices/hi/*.mp3 (Hindi, Swara).
Add --en to also record English (en-IN Neerja). Existing clips are skipped, so it is safe to re-run.
The dashboard plays these clips when the browser has no natural voice for the language (for example Chrome on
Windows has no Marathi voice). Commit dist/voices/ to deploy the clips on Render.
To use male voices change VOICES to mr-IN-ManoharNeural / hi-IN-MadhurNeural / en-IN-PrabhatNeural.
Run `python build.py` first so dist/voices/phrases.json is up to date; this script rebuilds the page at the end.
"""
import asyncio, json, pathlib, sys
import edge_tts

VOICES = {'mr': 'mr-IN-AarohiNeural', 'hi': 'hi-IN-SwaraNeural', 'en': 'en-IN-NeerjaNeural'}
ROOT = pathlib.Path(__file__).parent / 'dist' / 'voices'


async def main():
    langs = {'mr', 'hi'} | ({'en'} if '--en' in sys.argv else set())
    phrases = [p for p in json.loads((ROOT / 'phrases.json').read_text(encoding='utf-8')) if p['lang'] in langs]
    done = skipped = 0
    for p in phrases:
        out = ROOT / p['lang'] / f"{p['key']}.mp3"
        out.parent.mkdir(parents=True, exist_ok=True)
        if out.exists() and out.stat().st_size > 0:
            skipped += 1
            continue
        await edge_tts.Communicate(p['text'], VOICES[p['lang']], rate='-5%').save(str(out))
        done += 1
        if done % 20 == 0:
            print(f'{done} clips recorded...')
    print(f'Done: {done} new clips, {skipped} already present, in {ROOT}')
    # rebuild so the page knows which clips now exist
    import subprocess
    subprocess.run([sys.executable, str(pathlib.Path(__file__).parent / 'build.py')], check=True)

asyncio.run(main())
