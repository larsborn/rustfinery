"""
Corpus generators and question files for the installer and packer extractors xtnsis, xtpyi,
xtnuitka, xtnode, xtsf, xtiex and xtmacho. The generators live in temp/installers/ (they need
the corpus files that were built there: IExpress packages, PyInstaller builds, makensis builds,
existing uninstallers); this script runs them in order and then asks the reference for every
question file. Run from the root of the repository with the oracle interpreter:

    oracle/.venv/Scripts/python.exe -I conformance/tools/installer_vectors.py [unit ...]

Generators:
- xtmacho, xtiex, xtnode, xtsf: temp/installers/gen.py (IExpress packages are built first by
  temp/installers/iex/mksed.py, cabinets with makecab.exe)
- xtnsis: temp/installers/nsis/gen.py, gen_templates.py (makensis builds), mk.py (synthetic)
- xtpyi: temp/installers/pyi/gen.py (PyInstaller builds from temp/installers/venv)
- xtnuitka: temp/installers/nuitka/gen.py
Nothing that is generated or found is ever executed.
"""
from __future__ import annotations

import subprocess
import sys

from pathlib import Path

REPO = Path(__file__).resolve().parent.parent.parent
TEMP = REPO / 'temp' / 'installers'
PY = [sys.executable, '-I']

STEPS = {
    'xtmacho': [[str(TEMP / 'gen.py'), 'xtmacho']],
    'xtiex': [[str(TEMP / 'iex' / 'mksed.py')], [str(TEMP / 'gen.py'), 'xtiex']],
    'xtnode': [[str(TEMP / 'gen.py'), 'xtnode']],
    'xtsf': [[str(TEMP / 'gen.py'), 'xtsf']],
    'xtnsis': [[str(TEMP / 'nsis' / 'gen.py')], [str(TEMP / 'nsis' / 'mk.py')]],
    'xtpyi': [[str(TEMP / 'pyi' / 'gen.py')]],
    'xtnuitka': [[str(TEMP / 'nuitka' / 'gen.py')]],
}

QUESTIONS = {
    'xtmacho': [TEMP / 'xtmacho' / 'q.jsonl'],
    'xtiex': [TEMP / 'xtiex' / 'q.jsonl'],
    'xtnode': [TEMP / 'xtnode' / 'q.jsonl'],
    'xtsf': [TEMP / 'xtsf' / 'q.jsonl'],
    'xtnsis': [TEMP / 'nsis' / 'questions.jsonl'],
    'xtpyi': [TEMP / 'pyi' / 'q.jsonl'],
    'xtnuitka': [TEMP / 'nuitka' / 'q.jsonl'],
}


def main():
    units = sys.argv[1:] or list(STEPS)
    for unit in units:
        for step in STEPS[unit]:
            subprocess.run(PY + step, check=True, cwd=REPO)
        questions = QUESTIONS[unit]
        for q in questions:
            if q.exists():
                subprocess.run(PY + [str(REPO / 'conformance' / 'tools' / 'ask.py'), str(q)], check=True, cwd=REPO)


if __name__ == '__main__':
    main()
