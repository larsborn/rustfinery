"""
More benign Python 3.8 snippets for the stage tests of the semantic walker of the decompyle3 port
(src/decompile/decompyle3/semantics): constructs that the vectors of decompile_snippets.py do not
reach (async comprehensions, f-string specs, keyword-only defaults, annotations, calls with star
arguments, nested scopes, ...).

    decompile_semantics_snippets.py [--py38 <python38.dll>]

Writes conformance/core/decompile_sem38.jsonl ({"id", "input"} per pyc file); then

    decompile_stage_dump.py sem38 d3_38_sem

writes conformance/core/decompile_stage_d3_38_sem.jsonl. Run with the oracle interpreter.
"""
from __future__ import annotations

import argparse
import json
import sys

from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))

from decompile_vectors import BAD, DEFAULT_PY38, OUT, compile38, pyc38  # noqa: E402

SNIPPETS = [
    ('async_listcomp', "async def f(a):\n    return [x async for x in a]\n"),
    ('async_listcomp_if', "async def f(a):\n    return [x async for x in a if x]\n"),
    ('async_setcomp', "async def f(a):\n    return {x async for x in a}\n"),
    ('async_dictcomp', "async def f(a):\n    return {x: y async for x, y in a}\n"),
    ('async_genexp', "async def f(a):\n    return (x async for x in a)\n"),
    ('await_listcomp', "async def f(a):\n    return [await x for x in a]\n"),
    ('async_for_else', "async def f(a):\n    async for x in a:\n        g(x)\n    else:\n        h()\n"),
    ('async_with_as', "async def f(a):\n    async with a as b:\n        g(b)\n"),
    ('async_with_two', "async def f(a, c):\n    async with a as b, c as d:\n        g(b, d)\n"),
    ('await_nested', "async def f(a):\n    return await (await a())\n"),
    ('async_gen', "async def f(a):\n    async for x in a:\n        yield x\n"),
    ('fstring_spec', "x = f'{a:>10}'\ny = f'{b!r:^{w}}'\nz = f'{c:.{p}f}'\n"),
    ('fstring_conv', "x = f'{a!s} {b!r} {c!a}'\n"),
    ('fstring_nested', "x = f'{a} and {f\"{b}\"}'\n"),
    ('fstring_braces', "x = f'{{literal}} {a}'\n"),
    ('fstring_debug', "x = f'{a=}'\ny = f'{b=!r}'\nz = f'{c=:>5}'\nw = f'{d=} tail'\n"),
    ('fstring_expr', "x = f'{a + b} {c[0]} {d.e} {g(h)}'\n"),
    ('fstring_lambda', "x = f'{(lambda y: y)(1)}'\n"),
    ('fstring_dict', "x = f'{ {1: 2}[1] }'\n"),
    ('walrus_if', "if (n := len(a)) > 10:\n    print(n)\n"),
    ('walrus_while', "while (chunk := f.read(10)):\n    g(chunk)\n"),
    ('walrus_comp', "y = [z for x in a if (z := g(x))]\n"),
    ('walrus_stmt', "(x := 5)\n"),
    ('kwonly_defaults', "def f(a, *, b=1, c):\n    return a + b + c\n"),
    ('kwonly_star', "def f(*args, b=2, **kw):\n    return args, b, kw\n"),
    ('posonly_defaults', "def f(a, b=1, /, c=2, *, d=3):\n    return a\n"),
    ('annotations_func', "def f(a: int, b: 'str' = 'x', *c: list, d: dict = None, **e: float) -> bool:\n    return True\n"),
    ('annotations_var', "x: int = 5\ny: str\nz: list = []\n"),
    ('annotations_class', "class A:\n    x: int = 1\n    y: str\n"),
    ('call_star', "f(*a)\nf(**k)\nf(*a, **k)\nf(1, *a)\nf(1, *a, 2)\nf(x=1, **k)\nf(1, *a, x=2, **k)\n"),
    ('call_star_multi', "f(*a, *b)\nf(**a, **b)\nf(*a, *b, **c, **d)\n"),
    ('call_kw_many', "f(a, b, c=1, d=2)\ng.h(x, y=z)\n"),
    ('call_method_kw', "a.b(1, c=2)\na.b(*x)\na.b(**y)\n"),
    ('call_genexp_arg', "x = sum(i for i in a)\ny = f(i for i in a if i)\n"),
    ('call_lambda', "x = (lambda: 1)()\ny = (lambda a, b=2: a + b)(1)\n"),
    ('class_meta', "class A(B, metaclass=M):\n    pass\n"),
    ('class_kwargs', "class A(B, x=1):\n    pass\n"),
    ('class_star_bases', "class A(*bases):\n    pass\n"),
    ('class_deco_args', "@deco(1, x=2)\nclass A:\n    def f(self):\n        return 1\n"),
    ('class_nested_methods', "class A:\n    class B:\n        def g(self):\n            return 2\n    def f(self):\n        return self.B()\n"),
    ('class_closure', "def f():\n    x = 1\n    class A:\n        y = x\n    return A\n"),
    ('class_super', "class A(B):\n    def __init__(self):\n        super().__init__()\n        self.x = 1\n"),
    ('class_qualname_docstring', "class A:\n    '''Doc with \"quotes\" and \\\\ backslash'''\n    x = 1\n"),
    ('nonlocal', "def f():\n    x = 1\n    def g():\n        nonlocal x\n        x = 2\n    g()\n    return x\n"),
    ('global_func', "def f():\n    global x\n    x = 1\n"),
    ('global_unused', "global y\nx = 1\n"),
    ('global_read', "def f():\n    global x\n    return x\n"),
    ('lambda_defaults', "f = lambda a, b=1, *c, d=2, **e: (a, b, c, d, e)\n"),
    ('lambda_kwonly', "f = lambda *, a: a\n"),
    ('lambda_ifexp', "f = lambda x: x if x else -x\n"),
    ('lambda_nested', "f = lambda x: lambda y: x + y\n"),
    ('lambda_yield', "f = lambda: (yield)\n"),
    ('lambda_comp', "f = lambda a: [x for x in a]\n"),
    ('lambda_and_or', "f = lambda a, b: a and b or None\n"),
    ('dictcomp_nested', "d = {k: v for k, v in a.items() if v for _ in b}\n"),
    ('listcomp_nested', "l = [x * y for x in a for y in b if x if y]\n"),
    ('listcomp_in_func', "def f(a):\n    return [x for x in a if x > 1]\n"),
    ('setcomp_cond', "s = {x for x in a if not x}\n"),
    ('genexp_nested', "g = ((x, y) for x in a for y in b)\n"),
    ('comp_closure', "def f(a, n):\n    return [x + n for x in a]\n"),
    ('comp_closure_dict', "def f(a, n):\n    return {x: n for x in a}\n"),
    ('comp_closure_gen', "def f(a, n):\n    return (x + n for x in a)\n"),
    ('try_except_else_finally', "try:\n    a()\nexcept E as e:\n    b(e)\nexcept (F, G):\n    c()\nelse:\n    d()\nfinally:\n    e()\n"),
    ('try_in_loop', "for x in a:\n    try:\n        g(x)\n    except E:\n        continue\n    finally:\n        h()\n"),
    ('try_return_finally', "def f():\n    try:\n        return g()\n    finally:\n        h()\n"),
    ('try_except_return', "def f():\n    try:\n        return g()\n    except E:\n        return None\n"),
    ('with_multi', "with a as b, c as d:\n    g(b, d)\n"),
    ('with_tuple', "with a as (b, c):\n    g(b, c)\n"),
    ('with_nested', "with a:\n    with b:\n        g()\n"),
    ('import_rel', "from . import x\nfrom .. import y as z\nfrom .m import n\n"),
    ('import_as', "import a.b as c\nimport d.e\nimport f as g, h\n"),
    ('import_from_many', "from a import (b as c, d, e as f)\n"),
    ('import_in_func', "def f():\n    import os\n    from sys import path\n    return os, path\n"),
    ('del_many', "del a, b\ndel c[0], d.e\ndel f[1:2]\n"),
    ('chained_if', "if a < b < c:\n    g()\nif x == y != z:\n    h()\n"),
    ('assert_forms', "assert a\nassert a, 'msg'\nassert not b\nassert a and b, f(c)\n"),
    ('raise_forms', "def f():\n    raise\ndef g():\n    raise E\ndef h():\n    raise E('x') from e\n"),
    ('yield_forms', "def f():\n    yield\n    yield 1\n    x = yield 2\n    yield from g()\n    return 3\n"),
    ('generator_bogus', "def f():\n    return\n    yield\n"),
    ('docstring_special', "def f():\n    '''Line one\n\n    line \\t three \\\\n'''\n    return 1\n"),
    ('docstring_quotes', "def f():\n    \"\"\"Has ''' inside\"\"\"\n    pass\n"),
    ('docstring_raw', "def f():\n    r'''raw \\d+ string'''\n    pass\n"),
    ('module_docstring', "'''Module doc.'''\nx = 1\n"),
    ('string_escapes', "a = 'tab\\there'\nb = \"quote ' s\"\nc = 'both \\' \"'\nd = '\\x00\\x7f\\u1234'\n"),
    ('bytes_lit', "a = b'abc\\x00\\xff'\nb = b''\n"),
    ('numbers', "a = 1e100\nb = 1.5j\nc = -0.0\nd = float('inf')\ne = 0x10\nf = 10 ** 20\ng = 3 + 4j\n"),
    ('const_tuples', "a = (1, 'a', None, 2.5)\nb = ((1, 2), (3,))\nc = frozenset()\n"),
    ('star_assign', "a, *b = x\n*c, d = y\ne, *f, g = z\n"),
    ('for_unpack', "for a, (b, c) in x:\n    g(a, b, c)\n"),
    ('while_else', "while a:\n    g()\nelse:\n    h()\n"),
    ('for_else_break', "for x in a:\n    if x:\n        break\nelse:\n    h()\n"),
    ('loop_continue', "for x in a:\n    if not x:\n        continue\n    g(x)\n"),
    ('aug_attr_subscr', "a.b += 1\nc[d] -= 2\ne.f[g] *= 3\n"),
    ('bool_mix', "x = a and not b or c and (d or e)\ny = not a or not b\n"),
    ('ifexp_nested', "x = a if b else c if d else e\ny = (a if b else c) if d else e\n"),
    ('slices_more', "a = s[::-1]\nb = s[i:j:k]\nc = s[:, 1]\nd = s[..., 0]\ne = s[1:2, ::3]\n"),
    ('unpack_literals', "a = [*x, *y]\nb = (*x, *y)\nc = {*x, *y}\nd = {**x, **y}\ne = {'k': 1, **x}\n"),
    ('dict_multiline', "d = {\n    'a': 1,\n    'b': 2,\n}\n"),
    ('list_multiline', "l = [\n    1,\n    2,\n    3,\n]\n"),
    ('call_multiline', "f(\n    a,\n    b=1,\n)\n"),
    ('print_kw', "print(a, b, sep='', end='\\n')\n"),
    ('decorators', "@a\n@b.c(1)\ndef f():\n    pass\n"),
    ('property_setter', "class A:\n    @property\n    def x(self):\n        return self._x\n    @x.setter\n    def x(self, v):\n        self._x = v\n"),
    ('async_def_await', "async def f():\n    await g()\n    x = await h()\n    return x\n"),
    ('ifelif_chain', "if a:\n    x = 1\nelif b:\n    x = 2\nelif c:\n    x = 3\nelse:\n    x = 4\n"),
    ('ifelif_in_func', "def f(a):\n    if a == 1:\n        return 'one'\n    elif a == 2:\n        return 'two'\n    else:\n        return 'many'\n"),
    ('nested_func_defaults', "def f(a=[], b={}, c=(1, 2)):\n    def g(x=a):\n        return x\n    return g\n"),
    ('closure_cell', "def f():\n    x = 1\n    return lambda: x\n"),
    ('empty_func', "def f():\n    pass\nclass A:\n    pass\n"),
    ('subscript_tuple', "x = a[1, 2]\na[1, 2] = 3\ndel a[1, 2]\n"),
    ('attr_const', "x = (1).real\ny = 'a'.join(b)\n"),
    ('power_neg', "x = 2 ** -1\ny = (-2) ** 2\nz = -(2 ** 2)\n"),
    ('compare_not', "x = not a == b\ny = not (a is b)\n"),
    ('return_tuple', "def f():\n    return 1, 2\ndef g():\n    return (yield)\n"),
    ('exec_locals', "def f():\n    return locals()\n"),
    ('starred_call_tuple', "f(*(1, 2))\nf(*(1,), **{'a': 1})\n"),
    ('listcomp_ifelse', "l = [x if x else y for x in a]\n"),
    ('dictcomp_func', "def f(a):\n    return {k: v for k, v in a}\n"),
    ('setcomp_func', "def f(a):\n    return {x for x in a if x}\n"),
    ('genexp_func', "def f(a):\n    return list(x for x in a)\n"),
    ('try_except_as_pass', "try:\n    a()\nexcept E as e:\n    pass\n"),
    ('try_bare_reraise', "try:\n    a()\nexcept:\n    b()\n    raise\n"),
    ('return_in_with', "def f():\n    with a as b:\n        return b\n"),
    ('break_in_try', "while 1:\n    try:\n        break\n    finally:\n        g()\n"),
]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--py38', default=DEFAULT_PY38)
    args = parser.parse_args()
    sources = [(name + '.py', src) for name, src in SNIPPETS]
    compiled = compile38(args.py38, sources)
    lines = []
    for (name, _), m in zip(SNIPPETS, compiled):
        if m is None:
            print(F'does not compile: {name}', file=sys.stderr)
            continue
        data = pyc38(bytes.fromhex(m))
        if any(b in data.lower() for b in BAD):
            continue
        lines.append(json.dumps({'id': F'sem38/{name}', 'input': data.hex()}))
    path = OUT / 'decompile_sem38.jsonl'
    path.write_text('\n'.join(lines) + '\n', encoding='utf8', newline='\n')
    print(F'{path.name}: {len(lines)} files')


if __name__ == '__main__':
    main()
