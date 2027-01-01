"""Writes conformance/core/textwrap.jsonl: textwrap.wrap(text, width) of CPython for random texts."""
import json, random, textwrap
from pathlib import Path
rng = random.Random(7)
ALPHA = ['a', 'b', 'Z', 'é', 'ß', '1', '9', '-', '-', '--', ' ', ' ', '  ', '\t', '\n', '.', ',', '!', '?', '"', "'", '&', '_', '/', ':', '\u00a0', '\u2014', 'x-y', 'well-known', 'a--b', '-x']
out = []
for _ in range(20000):
    text = ''.join(rng.choice(ALPHA) for _ in range(rng.randrange(0, 40)))
    width = rng.randrange(1, 25)
    out.append({'text': text, 'width': width, 'lines': textwrap.wrap(text, width)})
for word in ['hello-world-wide-web', 'self-contained', 'C:/Windows/System32/notepad.exe', 'aaaa-bbbb-cccc-dddd', '---', 'a-b-c-d-e-f', '12-34-56']:
    for width in range(1, 25):
        out.append({'text': word, 'width': width, 'lines': textwrap.wrap(word, width)})
p = Path(__file__).parent.parent / 'core' / 'textwrap.jsonl'
p.write_text(''.join(json.dumps(r, ensure_ascii=False) + '\n' for r in out), encoding='utf8', newline='\n')
print(len(out))
