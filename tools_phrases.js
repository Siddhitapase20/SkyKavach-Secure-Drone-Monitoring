// Writes dist/voices/phrases.json: every spoken alert sentence in English, Hindi and Marathi,
// keyed exactly as src/voice.js looks clips up. Run by build.py; read by make_voices.py.
const fs = require('fs'), path = require('path');
const D = require('./src/data.js'), V = require('./src/voice.js');
const out = V.phraseList(D);
fs.mkdirSync(path.join(__dirname, 'dist', 'voices'), { recursive: true });
fs.writeFileSync(path.join(__dirname, 'dist', 'voices', 'phrases.json'), JSON.stringify(out, null, 1));
console.log(out.length, 'spoken phrases (' + V.LANGS.join(', ') + ')');
