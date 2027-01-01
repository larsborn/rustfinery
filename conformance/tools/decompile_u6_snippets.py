"""
Compiles extra snippets for the tests of the uncompyle6 scanner port with the real compilers of
decompile_vectors.py (CPython 2.7 of GIMP, the python38.dll of an installed application): code
that the snippets of decompile_snippets.py do not have (collections of constants and variables,
mangled names in classes, print and exec statements, loops with continue in exception handlers,
the MAKE_FUNCTION variants, ...), plus a few mutations of each.

    decompile_u6_snippets.py [--py38 <python38.dll>] [--py27 <python.exe of Python 2.7>]

writes conformance/core/decompile_py27x.jsonl and decompile_py38x.jsonl with lines
{"id": ..., "input": <pyc hex>}; decompile_u6_scan_dump.py dumps what the scanners make of them.
Run with the oracle interpreter.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import sys

from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))

import decompile_vectors as dv  # noqa: E402

PY2 = [
    'x = [1, 2, 3, 4, 5, 6]\ny = (1, 2, 3, 4, 5)\nz = {1, 2, 3, 4, 5}\n',
    'x = [a, b, c, d, e, f]\ny = {a, b, c, d, e}\n',
    'def f(a, b, c, d, e):\n    return [a, b, c, d, e, 1]\n',
    'x = {1: 2, 3: 4, 5: 6, 7: 8, 9: 10}\n',
    'class Foo:\n    def __bar(self, __p):\n        self.__x = __p\n        return __y + self.__bar\n',
    'class _Under(object):\n    __slots__ = ("__a",)\n    def m(self):\n        def g():\n            return self.__q\n        return g\n',
    'print a, b,\nprint\nprint >>f, a, b\nprint >>f\nprint a,\nprint b\n',
    'exec "x = 1" in d\nexec code\nexec c in g, l\n',
    'assert x, "message"\nassert y\nraise AssertionError\n',
    'for i in x:\n    try:\n        f(i)\n    except:\n        continue\n    g()\n',
    'for i in x:\n    try:\n        f(i)\n    finally:\n        break\n',
    'while 1:\n    if a:\n        break\n    elif b:\n        continue\n    c()\nelse:\n    d()\n',
    'for i in x:\n    if i:\n        continue\n    for j in y:\n        if j:\n            break\n    else:\n        z()\n',
    'try:\n    a()\nexcept (A, B), e:\n    b(e)\nexcept C:\n    pass\nelse:\n    c()\nfinally:\n    d()\n',
    'with open(f) as g:\n    with x:\n        h(g)\n',
    'x = [i for i in y if i]\nz = {i: j for i, j in y}\nw = {i for i in y}\nv = (i for i in y)\nu = lambda a, b=1: a + b\n',
    'def f(x):\n    while x:\n        if x > 1:\n            return x\n        x -= 1\n    return 0\n',
    'x = a if b else c\ny = a and b or c\nz = not a and (b or c)\n',
    'del x[1:2], y[:3], z[4:], w[:]\nx[1:2] = y\nx[:] = z\nx[a:] = 1\nx[:b] = 2\n',
    'import a.b.c\nimport d.e as f\nfrom g.h import i, j as k\nfrom . import l\n',
    'def f():\n    x = 1\n    def g():\n        return x\n    def h(a=x):\n        return x + a\n    return g, h\n',
    'f(*a, **k)\nf(a, *b)\nf(a, b=1, **c)\nf(x, y=2)\n',
    'if a:\n    pass\nelif b:\n    x = 1\nelse:\n    y = 2\nif c:\n    return_value = 1\n',
    'def f(a):\n    if a:\n        return 1\n    elif a > 2:\n        return 2\n    return 3\n',
    'def f(x):\n    for i in x:\n        if i:\n            return i\n    else:\n        return None\n',
    'x = `a`\ny = a <> b\nz = 10L\nw = u"text"\n',
    'def f(*args, **kw):\n    global g\n    g = args\n    return kw\n',
    'while x:\n    try:\n        y()\n    except E:\n        break\n    except:\n        continue\n',
    'x = y[1, 2]\nx, y = y, x\na, (b, c) = d\na = b = c\na += 1\nx.y += 2\nx[1] += 3\n',
    'def gen():\n    yield 1\n    x = yield\n    for i in range(10):\n        yield i\n',
]

PY3 = [
    'x = [1, 2, 3, 4, 5, 6]\ny = {1, 2, 3, 4, 5}\nz = {"a": 1, "b": 2, "c": 3, "d": 4, "e": 5}\n',
    'x = [a, b, c, d, e, f]\ny = {a, b, c, d, e}\nz = {a: 1, b: 2, c: 3, d: 4, e: 5}\n',
    'def f(a, b, c, d, e):\n    return [a, b, c, d, e, "s"]\n',
    'x = f"{a!r:>{w}} {b} {c!s} {d:x}"\ny = f"{a}{b}"\n',
    'f(*a, **k)\nf(a, *b, c=1, **d)\nf(x, y=2)\nf(*a, *b)\n',
    'def f(a, b=1, *c, d, e=2, **g) -> int:\n    def h(x: int = a):\n        return a + x\n    return h\n',
    'a, *b, c = x\n*d, e = y\nf, *g = z\n',
    'class Foo:\n    def __bar(self, __p):\n        self.__x = __p\n        return __y\n',
    'for i in x:\n    try:\n        f(i)\n    except E:\n        continue\n    finally:\n        g()\n',
    'while True:\n    if a:\n        break\n    for j in y:\n        if j:\n            break\n        if k:\n            continue\n    else:\n        z()\n',
    'try:\n    a()\nexcept (A, B) as e:\n    b(e)\nexcept C:\n    pass\nelse:\n    c()\nfinally:\n    d()\n',
    'with open(f) as g, x:\n    h(g)\n',
    'async def f(x):\n    await x\n    async with y as z:\n        pass\n    async for i in x:\n        print(i)\n',
    'assert x, "message"\nassert y\nraise AssertionError\n',
    'import a.b.c\nimport d.e as f\nfrom g.h import i, j as k\nfrom . import l\n',
    'x = [i for i in y if i]\nz = {i: j for i, j in y}\nw = {i for i in y}\nv = (i for i in y)\nu = lambda a, b=1: a + b\n',
    'if (n := len(a)) > 10:\n    print(n)\nx = a if b else c\ny = a and b or c\n',
    'def f():\n    x = 1\n    def g():\n        nonlocal x\n        x = 2\n    return g\n',
    'def f(x):\n    for i in x:\n        if i:\n            return i\n    else:\n        return None\n',
    'for i in x:\n    for j in y:\n        if j:\n            break\n    else:\n        continue\n    break\n',
]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--py38', default=dv.DEFAULT_PY38)
    parser.add_argument('--py27', default=dv.DEFAULT_PY27)
    args = parser.parse_args()
    rng = random.Random(0x5CA2)
    jobs = []
    if os.path.exists(args.py27):
        jobs.append(('py27x', (2, 7), PY2, lambda s: dv.compile27(args.py27, s), dv.pyc27))
    if os.path.exists(args.py38):
        jobs.append(('py38x', (3, 8), PY3, lambda s: dv.compile38(args.py38, s), dv.pyc38))
    for name, version, snippets, compile_, pyc in jobs:
        sources = [[F'snip{k}.py', s] for k, s in enumerate(snippets)]
        out = []
        for (file_name, _), m in zip(sources, compile_(sources)):
            if m is None:
                print(F'{name}: {file_name} does not compile', file=sys.stderr)
                continue
            marshalled = bytes.fromhex(m)
            out.append(json.dumps({'id': F'{name}/{file_name}', 'input': pyc(marshalled).hex()}))
            for suffix, data in dv.mutations(marshalled, version, rng, 3):
                out.append(json.dumps({'id': F'{name}/{file_name}:{suffix}', 'input': pyc(data).hex()}))
        path = dv.OUT / F'decompile_{name}.jsonl'
        path.write_text('\n'.join(out) + '\n', encoding='utf8', newline='\n')
        print(F'{path.name}: {len(out)} files')


if __name__ == '__main__':
    main()
