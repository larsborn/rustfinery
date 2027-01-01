"""
Generates differential test vectors for the AutoIt3 parser and synthesizer
(`refinery.lib.scripts.au3`), which `tests/scripts_au3.rs` compares against the Rust port in
`src/scripts/au3`.

Every distinct text input of the recorded `dau3` unit vectors (`conformance/vectors/*/dau3.jsonl`)
is parsed and printed again without any transform: `Au3Synthesizer().convert(Au3Parser(src).parse())`.
The record holds the source and either the output or the exception (class and message). Inputs on
which the reference runs out of stack are skipped: the frame budget is compared by the unit
vectors, this file compares the logic.

usage: scripts_au3_vectors.py [output.jsonl]
"""
from __future__ import annotations

import json
import sys

from pathlib import Path

from refinery.lib.scripts.au3.parser import Au3Parser
from refinery.lib.scripts.au3.synth import Au3Synthesizer


def decode(text: str) -> bytes:
    if text.startswith('t:'):
        return text[2:].encode('utf8', errors='surrogatepass')
    return bytes.fromhex(text[2:])


def main() -> None:
    here = Path(__file__).resolve().parents[1]
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else here / 'core' / 'scripts_au3.jsonl'
    sys.setrecursionlimit(10000)
    seen = set()
    sources = []
    for folder in ('act', 'stream', 'pipeline', 'extra'):
        path = here / 'vectors' / folder / 'dau3.jsonl'
        if not path.exists():
            continue
        with open(path, encoding='utf8') as stream:
            for line in stream:
                record = json.loads(line)
                if record.get('unit') != 'dau3':
                    continue
                try:
                    text = decode(record['input']).decode('utf8')
                except (UnicodeDecodeError, ValueError):
                    continue
                if text in seen:
                    continue
                seen.add(text)
                sources.append(text)
    count = 0
    with open(target, 'w', encoding='utf8', newline='\n') as out:
        for text in sources:
            row = {'src': text}
            try:
                row['out'] = Au3Synthesizer().convert(Au3Parser(text).parse())
            except RecursionError:
                continue
            except Exception as error:
                row['err'] = [type(error).__name__, str(error)]
            out.write(json.dumps(row, ensure_ascii=True))
            out.write('\n')
            count += 1
    print(F'{count} vectors written to {target}')


if __name__ == '__main__':
    main()
