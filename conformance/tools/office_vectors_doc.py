"""
Library vectors for the helpers of `xtdoc` (`convert_msi_name`, `msi_table_stream_name`),
compared by `tests/office/doc.rs`. Writes `conformance/core/office_doc_names.jsonl`, one line per
name: {"table": str, "stream": str, "decoded": str} where `stream` is msi_table_stream_name(table)
and `decoded` is convert_msi_name(table).

Run: oracle/.venv/Scripts/python.exe -I conformance/tools/office_vectors_doc.py
"""
import json
import os
import random

from refinery.units.formats.office.xtdoc import convert_msi_name, msi_table_stream_name

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, 'conformance', 'core', 'office_doc_names.jsonl')

names = ['', 'a', 'ab', 'abc', '_StringPool', '_StringData', '_Columns', '_Tables', 'Property', 'File',
    'MsiFileHash', 'Binary.custom', 'a-b', 'a b', 'x!y', '..', '._', 'caf\u00e9', '\u4840', '\u3800\u47ff\u4800\u4840\u4841',
    'Directory_Parent', 'z' * 63, 'A/B', '\x05SummaryInformation']
rng = random.Random(7)
alphabet = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._!-/ \u00e9\u3801\u4801\u4840\u47ff'
for _ in range(80):
    names.append(''.join(rng.choice(alphabet) for _ in range(rng.randint(1, 12))))
with open(OUT, 'w', encoding='utf8') as f:
    for name in names:
        f.write(json.dumps({'table': name, 'stream': msi_table_stream_name(name), 'decoded': convert_msi_name(name)}) + '\n')
print(len(names), 'vectors')
