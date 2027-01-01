# Defects in the reference found while driving the published pipelines (third pass)

All reproductions use the oracle interpreter from `the repository root`
(`oracle/.venv/Scripts/python.exe -I`), with `from refinery.lib.loader import load_pipeline as L`.

## 1. `pestrip` (and every unit that loads a PE through `load_pe`) fails with an empty `ValueError` on input that is not a PE

What happens: the ISO pipeline of Cindy Xiao's post (`ef 43_85_7369_PDF.ISO | xtiso [| peek -l5 |
pestrip | peek -l5 | dump stripped/{path} ]`, catalog `pd054381e03`) aborts the whole pipeline as
soon as the image contains one file that is not a PE, and the message is empty:

    >>> b'harmless readme\n' | L('pestrip') | bytes
    failure in pestrip: exception of type ValueError

Where: `refinery/lib/lief.py:111` (`load_pe`: `if parsed := PE.parse(stream, cfg): return parsed`
followed by a bare `raise ValueError`).

Expected: an error that says what is wrong (for example `ValueError('LIEF could not parse the input
as a PE file')`), or a `RefineryPartialResult`/skip so that a frame over many extracted files does
not stop at the first non-PE. The stand-in of `pd054381e03` therefore holds only the executable.

Rust: the vectors do not contain this case (the stand-in avoids it); nothing to match.

## 2. `xtp` with several patterns depends on the hash seed (known)

The fixture vectors `f42526952270` and `f6a395bc8e19` (README `ef "**" [| xtp -n6 ipv4 socket url
email | dedup ]]`) changed when `published_fixtures.py` was run again: three runs in the same
fixture directory gave `192.0.2.10:8080` and `192.0.2.10` once, and only `192.0.2.10` twice. This is
`bugs/pattern.md` 13 (`refinery/units/pattern/xtp.py:100`, the alternation is built from a set of
enum members whose hash is that of their name). The previously recorded lines were kept (they are
listed in `conformance/divergences.json`); `temp/pub3/tools/restore_hashseed.py` does that after a
new recording.

## 3. Published pipelines that the current refinery no longer runs as written (documentation drift)

Not code defects; listed so that the documentation owners can decide. A variant vector with the
current spelling is recorded next to each published one.

- `xtvba Macros/VBA/Module1` (CyberDefenders "Obfuscated" writeup, `pb5262bf1c9`): `xtvba` is now
  `vbamc`, and `vbamc` names modules `<project>/<module>` (`Project/Module1`), so the stream path of
  the writeup selects nothing even after the rename.
- `xtjson AI_ScheduledTasks.#0` (issue 33, `pe93d44ef7b`): `xtjson` now names list items by their
  plain index (`AI_ScheduledTasks.0`); the `#0` notation selects nothing.
- `vstack ... -s=$3 $2` (jershmagersh/ungarble `scripts/vstack.sh`, `p21b9210761`, `p6426caa624`):
  `vstack` has no `-s` option any more (`unrecognized arguments: -s=...`); the stop address is now
  written as `start:stop`.
- `resub \\ \\` (G DATA RisePro post, `p2071138e2a`): under a POSIX shell the pattern is a single
  backslash, which `re` rejects (`bad escape (end of pattern)`); `cfmt` and the `rex` variable
  `offset` are the former names of `pf` and `start`.
- `pf {key:h!}` (Flare-On 10 notebook cell 93, `pacfc7b5d46`): the same failure as
  `bugs/published2.md` 1, reached here after the Blowfish brute force finds the key.

## 4. The `-h`/`--help` switch closes the output stream, so any later I/O raises `ValueError: I/O operation on closed file` (issue 105)

What happens: the help action in `refinery/lib/argparser.py:81` prints the help text and then calls
`parser.exit(0)`, which closes the standard streams. The `SystemExit` is caught upstream, so the
process does not end there; the next write to stdout/stderr then raises `ValueError: I/O operation
on closed file`. It affects every unit, not just the two pipelines that reached it
(`emit -h`, catalog `p4e5c46076f`, which is the repro in binref/refinery issue 105; and
`emit dlls/0000.dll | pemeta -tcH`, `pa64b485540`, where `-tcH` contains an `-h`).

    >>> from refinery.units.blockwise.xor import xor
    >>> try: xor.assemble('-h')
    ... except SystemExit: pass
    ... # help was printed, stream is now closed
    >>> import sys; sys.stdout.write('')
    ValueError: I/O operation on closed file.

The port prints the help and exits cleanly (`rf emit -h` and `rf pemeta -tcH` both return 0 with no
later I/O error), so these two published pipelines are driven as a reference-side bug the port does
not reproduce rather than as equality vectors.
