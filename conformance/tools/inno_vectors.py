"""
Builds the benign corpus for the Inno Setup units and the InstallShield unit and writes questions
for the reference into temp/inno/q_<unit>.jsonl; run ask.py on them afterwards:

    oracle/.venv/Scripts/python.exe -I conformance/tools/inno_vectors.py [section ...]
    oracle/.venv/Scripts/python.exe -I conformance/tools/ask.py temp/inno/q_xtiss.jsonl
    oracle/.venv/Scripts/python.exe -I conformance/tools/inno_vectors.py namecheck   # after ask.py

Sections:
- xtiss: InstallShield setup streams written byte by byte (both header versions, plain and
  zlib-compressed members, flag 4 key expansion, empty names), wrapped in an MZ stub, plus
  truncations and mutations.
- xtinno: synthetic Inno Setup installers (see below), truncations and mutations of some of
  them, and the real installers of temp/inno/corpus/real rebuilt around their setup-0 (no file
  data; only `-l` and `meta/*.template` are asked).
- innopwd: compiled scripts that reveal a password (script-only mode), the real scripts of the
  real installers, broken scripts, and encrypted synthetic installers whose scripts reveal the
  right password, a wrong one, or none.
- namecheck: decodes the inputs and outputs of conformance/vectors/extra/{xtinno,innopwd}.jsonl
  into temp/inno/C/namecheck and runs temp/inno/namecheck.py over them.

Every question is asked twice in-process before it is written; questions whose two answers
differ are left out and listed in temp/inno/C/nondeterministic_<unit>.txt.

Corpus layout:
- temp/inno/writer/: the writer. `synth.py` drives the record classes of the oracle
  (`refinery.lib.inno.archive`) with a synthesizing reader so that every version-dependent record
  is written as the parser reads it; `innowriter.py` writes the rest (loader offset table in a
  minimal PE resource RCDATA/11111 or in the overlay, setup-0 with stream headers and CRC blocks,
  setup-1 chunks with store/zlib/bzip2/LZMA/LZMA2, solid groups, call filters, ARC4 (MD5/SHA1) and
  XChaCha20 (V2/V3 header) encryption with password tests, checksums by version) and checks each
  installer against the oracle; `ifpsasm.py` assembles IFPS files; `pwscripts.py` has the scripts
  for innopwd; `corpus.py` lists the installers in groups.
- temp/inno/corpus/synthetic/<group>/<name>.exe: the installers that this script wrote last, by
  group: versions (every version of `_IS_AMBIGUOUS`), oldcomp, headerid, compression, streams,
  encryption, filters, container, languages, embedded, dedup, options, records, scripts, reveal,
  mutation, real (trimmed real installers); temp/inno/corpus/synthetic/scripts/*.bin are the
  scripts for innopwd. temp/inno/corpus/synthetic/manifest.txt lists each file with the result of
  the writer's own check against the oracle.
"""
from __future__ import annotations

import hashlib
import json
import random
import struct
import sys
import zlib

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TEMP = ROOT / 'temp' / 'inno'
TEMP.mkdir(parents=True, exist_ok=True)

QUESTIONS: dict[str, list[dict]] = {}


def ask(unit: str, data: bytes, *argv: str):
    QUESTIONS.setdefault(unit, []).append({'unit': unit, 'argv': list(argv), 'input': 'h:' + data.hex()})


def flush():
    for unit, questions in QUESTIONS.items():
        with open(TEMP / F'q_{unit}.jsonl', 'w', encoding='utf8', newline='\n') as stream:
            for q in questions:
                stream.write(json.dumps(q))
                stream.write('\n')
        print(F'{unit}: {len(questions)} questions')


# --------------------------------------------------------------------------------------------
# xtiss

ISS_SEED = b'\x13\x35\x86\x07'


def iss_encrypt(plain: bytes, name: str, flag4: bool) -> bytes:
    seed = name.encode('utf8')
    key = bytes(x ^ ISS_SEED[k % 4] for k, x in enumerate(seed))
    if flag4 and key:
        key = bytes(key[k % len(key)] for k in range(1024))
    if not key:
        return plain
    out = bytearray()
    for i, p in enumerate(plain):
        v = (~p ^ key[i % len(key)]) & 0xFF
        out.append(((v >> 4) | (v << 4)) & 0xFF)
    return bytes(out)


def iss_member(version: int, name: str, body: bytes, flags: int = 0, unicode: int = 0, raw: bool = False) -> bytes:
    if not raw:
        payload = zlib.compress(body) if unicode else body
        payload = iss_encrypt(payload, name, bool(flags & 4))
    else:
        payload = body
    if version == 1:
        nb = name.encode('utf8')
        head = nb + b'\0' * (260 - len(nb))
        head += struct.pack('<II', flags, 0) + struct.pack('<I', len(payload)) + b'\0' * 8
        head += struct.pack('<H', unicode) + b'\0' * 30
    else:
        nb = name.encode('utf-16le')
        head = struct.pack('<II', len(nb), flags) + b'\0\0' + struct.pack('<I', len(payload)) + b'\0' * 8
        head += struct.pack('<H', unicode) + nb
    return head + payload


def iss_archive(version: int, members: list[bytes], count: int | None = None, stub: bytes = b'') -> bytes:
    magic = b'InstallShield\0' if version == 1 else b'ISSetupStream\0'
    if count is None:
        count = len(members)
    head = magic + struct.pack('<H', count) + bytes(range(30))
    return stub + head + b''.join(members)


MZ = b'MZ\x90\x00' + b'\0' * 60 + b'This program cannot be run in DOS mode.\r\n' + b'\0' * 32


def section_xtiss():
    rng = random.Random(0x155)
    text = b'The quick brown fox jumps over the lazy dog.\n' * 7
    binary = bytes(rng.randrange(256) for _ in range(300))
    corpus = []
    for version in (1, 2):
        for flags in (0, 4, 5):
            for unicode in (0, 1):
                members = [
                    iss_member(version, 'readme.txt', text, flags, unicode),
                    iss_member(version, 'data/bin.dat', binary, flags, unicode),
                    iss_member(version, 'empty.txt', b'', flags, 0),
                ]
                corpus.append(iss_archive(version, members, stub=MZ))
        corpus.append(iss_archive(version, [iss_member(version, '', text, 0, 0)], stub=MZ))
        corpus.append(iss_archive(version, [iss_member(version, 'Ünïcödé €.txt', text, 4, 1)], stub=MZ))
        corpus.append(iss_archive(version, [iss_member(version, 'a', b'x' * 2000, 4, 0)], stub=MZ))
        corpus.append(iss_archive(version, [], stub=MZ))
        # header count larger than the number of members
        corpus.append(iss_archive(version, [iss_member(version, 'one.txt', text)], count=3, stub=MZ))
        # bad zlib payload
        corpus.append(iss_archive(version, [iss_member(version, 'bad.z', b'not zlib data at all', 0, 1, raw=True)], stub=MZ))
    # both magics; the later one wins
    corpus.append(
        iss_archive(1, [iss_member(1, 'first.txt', text)], stub=MZ)
        + iss_archive(2, [iss_member(2, 'second.txt', text[:40])]))
    corpus.append(
        iss_archive(2, [iss_member(2, 'first.txt', text)], stub=MZ)
        + iss_archive(1, [iss_member(1, 'second.txt', text[:40])]))
    for data in corpus:
        ask('xtiss', data)
        ask('xtiss', data, '-l')
        ask('xtiss', data, '-j')
    sample = corpus[2]
    ask('xtiss', sample, 'readme.txt')
    ask('xtiss', sample, '*.dat')
    ask('xtiss', sample, '-R', '*.txt')
    # no MZ, no magic, truncations, mutations
    ask('xtiss', sample[2:])
    ask('xtiss', MZ + b'nothing here')
    ask('xtiss', b'')
    for cut in (len(MZ) + 5, len(MZ) + 15, len(MZ) + 40, len(MZ) + 300, len(sample) - 100, len(sample) - 1):
        ask('xtiss', sample[:cut])
        ask('xtiss', corpus[8][:cut])
    for k in range(12):
        m = bytearray(rng.choice(corpus))
        for _ in range(3):
            m[rng.randrange(len(MZ), len(m))] ^= 1 << rng.randrange(8)
        ask('xtiss', bytes(m))
    # odd-length UTF-16 name
    odd = iss_archive(2, [], stub=MZ)[:-0 or None]
    odd = MZ + b'ISSetupStream\0' + struct.pack('<H', 1) + bytes(30) + struct.pack('<II', 3, 0) + b'\0\0' + struct.pack('<I', 2) + bytes(8) + b'\0\0' + b'abc' + b'zz'
    ask('xtiss', odd)
    # invalid UTF-8 name in version 1
    bad = MZ + b'InstallShield\0' + struct.pack('<H', 1) + bytes(30) + b'\xff\xfe' + bytes(258) + struct.pack('<IIIQ', 0, 0, 2, 0) + bytes(32) + b'zz'
    ask('xtiss', bad)


# --------------------------------------------------------------------------------------------
# Inno Setup

WRITER = TEMP / 'writer'
SYNTHETIC = TEMP / 'corpus' / 'synthetic'
REAL = TEMP / 'corpus' / 'real'
SCRATCH = TEMP / 'C'


def _writer():
    if str(WRITER) not in sys.path:
        sys.path.insert(0, str(WRITER))
    import corpus
    import pwscripts
    return corpus, pwscripts


def _real_scripts() -> dict[str, bytes]:
    from refinery.lib.inno.archive import InnoArchive
    out = {}
    for path in sorted(REAL.glob('*.exe')):
        try:
            script = InnoArchive(bytearray(path.read_bytes())).setup_info.Header.get_script()
        except Exception:
            continue
        if script:
            out[path.stem] = bytes(script)
    return out


def _store(group: str, name: str, data: bytes, manifest: list, note: str = ''):
    folder = SYNTHETIC / group
    folder.mkdir(parents=True, exist_ok=True)
    (folder / name).write_bytes(data)
    manifest.append(F'{group}/{name}\t{len(data)}\t{note}')


def _clean_synthetic():
    if SYNTHETIC.exists():
        for path in sorted(SYNTHETIC.rglob('*'), reverse=True):
            if path.is_file():
                path.unlink()
            else:
                path.rmdir()
    SYNTHETIC.mkdir(parents=True, exist_ok=True)


def section_xtinno():
    corpus, _ = _writer()
    manifest: list[str] = []
    entries = []
    for group in (
        corpus.group_versions,
        corpus.group_compression,
        corpus.group_encryption,
        corpus.group_filters,
        corpus.group_container,
        corpus.group_languages,
        corpus.group_embedded,
        corpus.group_dedup,
        corpus.group_options,
        corpus.group_records,
    ):
        entries.extend(group())
    entries.extend(corpus.group_scripts(_real_scripts()))
    seeds = [e for e in entries if e.name in (
        'ver-4.1.6a.exe', 'ver-5.5.7u.exe', 'ver-6.4.3u.exe', 'enc-6.5.4u.exe', 'enc-5.3.9a.exe',
        'comp-6.7.3u-bzip2-solid.exe', 'filter-5.2.0a.exe', 'ver-2.0.6x.exe',
    )]
    entries.extend(corpus.group_mutations(seeds))
    for e in entries:
        note = 'ok' if not e.problems else 'oracle: ' + '; '.join(e.problems)[:200]
        _store(e.group, e.name, e.data, manifest, note)
        for argv in e.xt:
            ask('xtinno', e.data, *argv)
    for path in sorted(REAL.glob('*.exe')):
        trimmed = corpus.trim_real(path.read_bytes())
        _store('real', path.name, trimmed, manifest, 'trimmed')
        ask('xtinno', trimmed, '-l')
        if path.stem.startswith(('epson', 'pixel')):
            ask('xtinno', trimmed, 'meta/*.template')
        if path.stem.startswith(('make', 'KeePass', 'Greenshot')):
            ask('xtinno', trimmed, 'meta/files.template')
    ask('xtinno', b'')
    ask('xtinno', b'MZ' + bytes(0x2000))
    ask('xtinno', b'MZ' + bytes(100) + b'Inno Setup Setup Data (5.5.7)' + bytes(0x1000))
    (SYNTHETIC / 'manifest.txt').write_text('\n'.join(manifest) + '\n', encoding='utf8')


def section_innopwd():
    corpus, P = _writer()
    scripts: dict[str, bytes] = {}
    for u in (True, False):
        s = 'u' if u else 'a'
        scripts.update({
            F'lit-wizard-{s}': P.lit('Secret123', 'InitializeWizard', u),
            F'lit-setup-{s}': P.lit('FromSetup', 'InitializeSetup', u),
            F'lit-page-{s}': P.lit('PagePw', 'CurPageChanged', u),
            F'lit-next-{s}': P.lit('NextPw', 'NextButtonClick', u),
            F'concat-{s}': P.concat(['ab', 'cd', 'ef', '12'], u),
            F'xor-index-{s}': P.xor_loop('XorPass!', 7, u),
            F'chr-xor-{s}': P.chr_xor('ChrXor', 0x21, u),
            F'reverse-{s}': P.reverse_loop('Reversed1', u),
            F'helper-{s}': P.helper('FromHelper', u),
            F'helper-noname-{s}': P.helper('Hidden', u, None),
            F'inttostr-{s}': P.int_to_str(1234, 5, u),
            F'upper-{s}': P.uppercase('MixedCase', u),
            F'copy-{s}': P.copy_sub('Inner', u),
            F'two-{s}': P.two('first', 'second', u),
            F'shell-{s}': P.shell_execute('ShellPw', u),
            F'raise-{s}': P.raise_first('AfterRaise', u),
            F'nothing-{s}': P.nothing(u),
            F'checkpw-{s}': P.check_password('Chk', u),
            F'custommsg-{s}': P.custom_message('pw', u),
            F'loop-{s}': P.endless(u),
            F'directives-{s}': P.directives(u),
        })
    # the same ways with other passwords
    for k, pw in enumerate(('Hunter2!', 'pässwörd', 'with space', 'x', 'Ab1-' * 8)):
        for u in (True, False):
            if not u and not all(ord(c) < 0x100 for c in pw):
                continue
            s = F'{"u" if u else "a"}{k}'
            scripts.update({
                F'lit-wizard-{s}': P.lit(pw, 'InitializeWizard', u),
                F'lit-page-{s}': P.lit(pw, 'CurPageChanged', u),
                F'concat-{s}': P.concat([pw[:2], pw[2:3], pw[3:]], u),
                F'chr-xor-{s}': P.chr_xor(pw, 0x13 + k, u),
                F'reverse-{s}': P.reverse_loop(pw, u),
                F'helper-{s}': P.helper(pw, u, F'Fn{k}'),
                F'upper-{s}': P.uppercase(pw, u),
                F'copy-{s}': P.copy_sub(pw, u),
                F'two-{s}': P.two(pw[::-1], pw, u),
                F'shell-{s}': P.shell_execute(pw.replace(' ', ''), u),
                F'checkpw-{s}': P.check_password(pw, u),
            })
    scripts['lit-nonascii-u'] = P.lit('Pässwörd✓', unicode=True)
    scripts['lit-nonascii-a'] = P.lit('Pässwörd', unicode=False)
    scripts['lit-empty-u'] = P.lit('', unicode=True)
    scripts['lit-space-u'] = P.lit('  spaced out  ', unicode=True)
    scripts['lit-long-u'] = P.lit('L' * 300, unicode=True)
    for name, data in _real_scripts().items():
        scripts[F'real-{name}'] = data
    folder = SYNTHETIC / 'scripts'
    folder.mkdir(parents=True, exist_ok=True)
    for name, data in scripts.items():
        (folder / F'{name}.bin').write_bytes(data)
        ask('innopwd', data)
    # broken scripts
    base = scripts['lit-wizard-u']
    ask('innopwd', base[:27])
    ask('innopwd', base[:28])
    ask('innopwd', base[:60])
    ask('innopwd', base[:len(base) // 2])
    ask('innopwd', base[:-1])
    ask('innopwd', base[:4] + struct.pack('<I', 11) + base[8:])
    ask('innopwd', base[:4] + struct.pack('<I', 24) + base[8:])
    ask('innopwd', base[:4] + struct.pack('<I', 22) + base[8:])
    ask('innopwd', b'IFPX' + base[4:])
    ask('innopwd', b'IFPS' + bytes(24))
    rng = random.Random(0x1F95)
    for k in range(30):
        base = list(scripts.values())[k * 7 % len(scripts)]
        m = bytearray(base)
        for _ in range(2):
            m[rng.randrange(28, len(m))] ^= 1 << rng.randrange(8)
        ask('innopwd', bytes(m))
    # installers
    entries = []
    entries.extend(corpus.group_scripts(_real_scripts()))
    entries.extend(corpus.group_encryption())
    for k, e in enumerate(entries):
        # encrypted installers without a script only need a few questions
        if e.pwd and (e.group != 'encryption' or k % 6 == 0):
            ask('innopwd', e.data)
    for vs in ('5.5.7u', '6.4.0u', '4.1.6a'):
        v = corpus.V(vs)
        e = corpus._entry(F'plain-{vs}.exe', corpus.Config(version=v, files=corpus.basic_files(v)), 'plain', [])
        ask('innopwd', e.data)
    # more versions and script kinds in encrypted installers
    kinds = [
        ('lit', lambda u, pw: P.lit(pw, unicode=u)),
        ('page', lambda u, pw: P.lit(pw, 'CurPageChanged', u)),
        ('next', lambda u, pw: P.lit(pw, 'NextButtonClick', u)),
        ('copy', lambda u, pw: P.copy_sub(pw, u)),
        ('upper', lambda u, pw: P.uppercase(pw, u)),
        ('decoy', lambda u, pw: P.two(pw + '-not', pw, u)),
        ('wrong', lambda u, pw: P.lit(pw + '-wrong', unicode=u)),
        ('checkpw', lambda u, pw: P.check_password(pw, u)),
        ('cm', lambda u, pw: P.custom_message('pw', u)),
    ]
    versions = ['4.2.2a', '5.0.4a', '5.3.9a', '5.5.7u', '5.6.2a', '6.1.0u', '6.4.3u', '6.5.0u', '6.6.1u', '7.0.0.3u']
    folder = SYNTHETIC / 'pwd'
    folder.mkdir(parents=True, exist_ok=True)
    import ifpsasm
    for k, vs in enumerate(versions):
        v = corpus.V(vs)
        ifpsasm.INNO7 = v >= (7, 0, 0)
        for j, (kind, builder) in enumerate(kinds):
            pw = F'PW{k}{kind.upper()}'
            cm = [{'EncodedName': 'pw', '_raw_value': pw, '_language_index': -1}]
            cfg = corpus.Config(version=v, files=corpus.basic_files(v, k), password=pw, script=builder(v.unicode, pw),
                custom_messages=cm, languages=[corpus.LangSpec(full_messages=True)], seed=k * 16 + j)
            e = corpus._entry(F'pwd-{kind}-{vs}.exe', cfg, 'pwd', [])
            (folder / e.name).write_bytes(e.data)
            ask('innopwd', e.data)
    ifpsasm.INNO7 = False
    ask('innopwd', b'')
    ask('innopwd', b'MZ' + bytes(0x1000))


def _deterministic():
    """
    Asks every question twice and drops those whose answers differ.
    """
    sys.path.insert(0, str(ROOT / 'conformance' / 'tools'))
    from ask import ask as oracle
    SCRATCH.mkdir(parents=True, exist_ok=True)
    for unit, questions in QUESTIONS.items():
        if unit not in ('xtinno', 'innopwd'):
            continue
        kept = []
        dropped = []
        seen = set()
        for q in questions:
            key = json.dumps(q, sort_keys=True)
            if key in seen:
                continue
            seen.add(key)
            a = oracle(q)
            b = oracle(q)
            for r in (a, b):
                r.pop('id', None)
            if json.dumps(a, sort_keys=True) != json.dumps(b, sort_keys=True):
                dropped.append(q)
                continue
            kept.append(q)
        QUESTIONS[unit] = kept
        with open(SCRATCH / F'nondeterministic_{unit}.txt', 'w', encoding='utf8') as f:
            for q in dropped:
                f.write(F'{q["argv"]} {hashlib.sha256(q["input"].encode()).hexdigest()[:16]} {len(q["input"]) // 2}\n')
        print(F'{unit}: {len(dropped)} non-deterministic questions dropped')


def section_namecheck():
    import subprocess
    out = SCRATCH / 'namecheck'
    out.mkdir(parents=True, exist_ok=True)
    for path in out.glob('*'):
        path.unlink()
    files = []
    for unit in ('xtinno', 'innopwd'):
        vectors = ROOT / 'conformance' / 'vectors' / 'extra' / F'{unit}.jsonl'
        if not vectors.exists():
            continue
        with open(vectors, encoding='utf8') as stream:
            for k, line in enumerate(stream):
                record = json.loads(line)
                blobs = [record['input']] + [o['data'] for o in record['outputs']]
                if p := record.get('partial'):
                    blobs.append(p)
                blob = b''
                for b in blobs:
                    blob += bytes.fromhex(b[2:]) if b.startswith('h:') else b[2:].encode('latin1')
                blob += json.dumps(record.get('message', '')).encode() + json.dumps([o['meta'] for o in record['outputs']]).encode()
                p = out / F'{unit}-{k:05d}.bin'
                p.write_bytes(blob)
                files.append(str(p))
    hits = 0
    for k in range(0, len(files), 200):
        result = subprocess.run([sys.executable, '-I', str(TEMP / 'namecheck.py'), *files[k:k + 200]],
            capture_output=True, text=True, check=True)
        for line in result.stdout.splitlines():
            if line.startswith('HIT'):
                hits += 1
                print(line)
    print(F'namecheck: {len(files)} vectors, {hits} hits')


SECTIONS = {
    'xtiss': section_xtiss,
    'xtinno': section_xtinno,
    'innopwd': section_innopwd,
    'namecheck': section_namecheck,
}


def main():
    names = sys.argv[1:] or ['xtiss', 'xtinno', 'innopwd']
    if 'xtinno' in names:
        _clean_synthetic()
    for name in names:
        SECTIONS[name]()
    _deterministic()
    if QUESTIONS:
        flush()


if __name__ == '__main__':
    main()
