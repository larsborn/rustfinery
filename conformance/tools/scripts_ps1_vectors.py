"""
Generates differential test vectors for the PowerShell synthesizer and the canonical form
(`refinery.lib.scripts.ps1.synth`, `refinery.lib.scripts.canonical`), which `tests/scripts_ps1.rs`
compares against the Rust port in `src/scripts/ps1`.

Two kinds of rows:

- `src`: a source text, from every distinct text input of the recorded `dps1` unit vectors
  (`conformance/vectors/*/dps1*.jsonl`) and every string constant of the PowerShell test files of
  the reference (extracted with `ast`). The row holds what `Ps1Synthesizer().convert(Ps1Parser(src)
  .parse())` prints, or the exception (class and message).
- `tree`: a tree built by hand, the way a transform builds one the parser never produces: the
  hand-built trees of `test_synth.py`, the corpus with every parenthesis replaced by what it held
  and with child lists cut short (`test_fidelity.py`), and random expression trees. The tree is
  serialized as a flat list of nodes (children before their parents, a child named by its index),
  so that the Rust side rebuilds it without deep JSON nesting.

Every row that prints also holds `need`, the largest number of interpreter frames the conversion
uses below its caller (the frame of `convert` counted as one), measured with a profile hook; a
unit running with `sys.setrecursionlimit(10000)` raises `RecursionError` exactly where that runs
past what is left. `canon` is an FNV-1a hash of a serialization of `canonical(tree)`, and `rcanon`
the same for the tree read back from the output, where the reference computes them.

Strings hold every lone surrogate as U+10F800 + (code - 0xD800), like `pystr` does.

usage: scripts_ps1_vectors.py [output.jsonl]
"""
from __future__ import annotations

import ast
import dataclasses
import enum
import inspect
import json
import random
import sys
import threading

from pathlib import Path

from refinery.lib.scripts import (
    Block,
    Node,
    canonical,
    child_list_fields,
    owning_field,
    owning_list,
    set_child,
    set_child_list,
)
from refinery.lib.scripts.ps1 import model as M
from refinery.lib.scripts.ps1.parser import Ps1Parser
from refinery.lib.scripts.ps1.synth import Ps1Synthesizer

HERE = Path(__file__).resolve().parents[1]
REFTEST = Path(r'test\lib\scripts\ps1')
FILES = [
    'test_synth.py',
    'test_fidelity.py',
    'test_parser_expr.py',
    'test_parser_shape.py',
    'test_parser_stmt.py',
    'test_corruptions.py',
    'test_operators.py',
    'test_lexer.py',
    'test_ast.py',
    'corpus.py',
]
SKIP = frozenset(('offset', 'parent', 'leading_comments', 'trailing_comments', 'errors'))
MAX_FILE = 9_500_000


def pyenc(text: str) -> str:
    """Map lone surrogates like `pystr`."""
    if text.isascii():
        return text
    return ''.join(chr(0x10F800 + ord(c) - 0xD800) if 0xD800 <= ord(c) <= 0xDFFF else c for c in text)


def pydec(text: str) -> str:
    return ''.join(chr(0xD800 + ord(c) - 0x10F800) if ord(c) >= 0x10F800 else c for c in text)


def decode(text: str) -> bytes:
    if text.startswith('t:'):
        return text[2:].encode('utf8', errors='surrogatepass')
    return bytes.fromhex(text[2:])


# ----------------------------------------------------------------------------------------------
# Serialization
# ----------------------------------------------------------------------------------------------

def serialize(root: Node) -> list:
    """The tree at `root` as a flat list: each node a dict of its type and its fields."""
    nodes: list = []
    index: dict[int, int] = {}

    def value(v):
        if isinstance(v, Node):
            return visit(v)
        if isinstance(v, enum.Enum):
            return {'e': v.value}
        if isinstance(v, (list, tuple)):
            return [value(x) for x in v]
        if isinstance(v, str):
            return pyenc(v)
        if v is None or isinstance(v, bool):
            return v
        raise TypeError(type(v))

    def visit(node: Node) -> int:
        key = id(node)
        if key in index:
            return index[key]
        record = {'t': type(node).__name__}
        for f in dataclasses.fields(node):
            if f.name in SKIP:
                continue
            record[f.name] = value(getattr(node, f.name))
        index[key] = len(nodes)
        nodes.append(record)
        return index[key]

    visit(root)
    return nodes


KNOWN_TYPES = frozenset(
    ['Block'] + [name for name, v in vars(M).items() if isinstance(v, type) and issubclass(v, Node)]
)


def canon_text(value, out: list) -> None:
    if isinstance(value, tuple) and value and value[0] is enum.Enum:
        out.append(F'E{value[1]}:{value[3]};')
    elif isinstance(value, tuple) and value and isinstance(value[0], str) and value[0] in KNOWN_TYPES:
        out.append(F'N{value[0]}(')
        for k, item in enumerate(value[1:]):
            if k:
                out.append(',')
            canon_text(item, out)
        out.append(')')
    elif isinstance(value, tuple):
        out.append('S(')
        for k, item in enumerate(value):
            if k:
                out.append(',')
            canon_text(item, out)
        out.append(')')
    elif isinstance(value, bool):
        out.append('T' if value else 'F')
    elif value is None:
        out.append('n')
    elif isinstance(value, str):
        text = pyenc(value)
        out.append(F's{len(text.encode("utf8"))}:{text}')
    else:
        raise TypeError(type(value))


def fnv(text: str) -> str:
    h = 0xcbf29ce484222325
    for b in text.encode('utf8'):
        h ^= b
        h = (h * 0x100000001b3) & 0xFFFFFFFFFFFFFFFF
    return F'{h:016x}'


def canon_hash(node: Node) -> str | None:
    try:
        value = canonical(node)
    except RecursionError:
        return None
    out: list = []
    canon_text(value, out)
    return fnv(''.join(out))


# ----------------------------------------------------------------------------------------------
# Measuring
# ----------------------------------------------------------------------------------------------

def measure(fn):
    """Run `fn` and return its result (or the exception) and the deepest frame below it."""
    depth = 0
    deepest = 0

    def hook(frame, event, arg):
        nonlocal depth, deepest
        if event == 'call':
            depth += 1
            if depth > deepest:
                deepest = depth
        elif event == 'return':
            depth -= 1

    sys.setprofile(hook)
    try:
        result = fn()
        error = None
    except BaseException as e:
        result = None
        error = e
    finally:
        sys.setprofile(None)
    # The frame of `fn` is not counted: the frame of `convert` is the first one.
    return result, error, deepest - 1


LIMIT = 100000


def _stack_depth() -> int:
    f, n = sys._getframe(1), 0
    while f is not None:
        n += 1
        f = f.f_back
    return n


def _pad(k, fn):
    if k > 0:
        return _pad(k - 1, fn)
    return fn()


def threshold(tree: Node, expected: str, hint: int) -> int:
    """
    The smallest budget of frames below its caller with which `convert` prints `expected`, found
    by padding the stack under the recursion limit `LIMIT`. Where nothing deeper than the printing
    itself raises, this is the deepest frame `measure` saw; it is less where a `RecursionError` is
    caught and changes nothing, and it counts frames a profile hook does not see.
    """
    base = _stack_depth() + 1  # the frame of `fits`

    def fits(need: int) -> bool:
        k = LIMIT - base - 2 - need
        if k < 0:
            return True
        try:
            return _pad(k, lambda: Ps1Synthesizer().convert(tree)) == expected
        except RecursionError:
            return False

    low, high = max(0, hint - 16), hint + 16
    while not fits(high):
        high *= 2
    while low > 0 and fits(low):
        low //= 2
    # fits(high) and not fits(low) (or low == 0)
    if low == 0 and fits(0):
        return 0
    while high - low > 1:
        mid = (low + high) // 2
        if fits(mid):
            high = mid
        else:
            low = mid
    return high


def convert_row(row: dict, tree: Node) -> dict:
    synth = Ps1Synthesizer()
    out, error, need = measure(lambda: synth.convert(tree))
    if error is not None:
        row['err'] = [type(error).__name__, pyenc(str(error))]
        return row
    if len(out) > 20000:
        # A long output is compared by its hash, to keep the vector files small.
        row['outh'] = fnv(pyenc(out))
    else:
        row['out'] = pyenc(out)
    row['need'] = threshold(tree, out, need)
    if row['need'] != need:
        row['seen'] = need
    if (h := canon_hash(tree)) is not None:
        row['canon'] = h
    try:
        back = Ps1Parser(out).parse()
        if (h := canon_hash(back)) is not None:
            row['rcanon'] = h
    except RecursionError:
        pass
    return row


# ----------------------------------------------------------------------------------------------
# Sources
# ----------------------------------------------------------------------------------------------

def vector_sources() -> list[str]:
    result = []
    for path in sorted((HERE / 'vectors').glob('*/dps1*.jsonl')):
        with open(path, encoding='utf8') as stream:
            for line in stream:
                record = json.loads(line)
                if record.get('unit', 'dps1') != 'dps1':
                    continue
                try:
                    text = decode(record['input']).decode('utf8')
                except (UnicodeDecodeError, ValueError):
                    continue
                result.append(text)
                for output in record.get('outputs') or []:
                    data = output.get('data')
                    if isinstance(data, str):
                        try:
                            result.append(decode(data).decode('utf8'))
                        except (UnicodeDecodeError, ValueError):
                            pass
    return result


def test_constants() -> list[str]:
    result = []
    for name in FILES:
        path = REFTEST / name
        tree = ast.parse(path.read_text(encoding='utf8'), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                text = node.value
                result.append(text)
                result.append(text.strip('\n'))
                if '\n' in text:
                    result.append(inspect.cleandoc(text))
    return result


#: Nested shapes, so that the frame count is compared deep inside every kind of nesting.
DEEP = {
    'parens': lambda n: '$x = ' + '(' * n + '1' + ')' * n,
    'plus': lambda n: '$x = ' + ' + '.join(['1'] * n),
    'minus': lambda n: '$x = ' + ' - '.join(['$a'] * n) + ' * 2',
    'rassoc': lambda n: '$x = ' + '1 + (' * n + '1' + ')' * n,
    'unary': lambda n: '$x = ' + '-' * n + '1',
    'not': lambda n: '$x = ' + '-not ' * n + '$a',
    'members': lambda n: '$x' + '.a' * n,
    'calls': lambda n: '$x' + '.a()' * n,
    'statics': lambda n: '[int]' + '::a' * n,
    'blocks': lambda n: '{' * n + '}' * n,
    'ifs': lambda n: 'if ($a) {' * n + '}' * n,
    'whiles': lambda n: 'while ($a) {' * n + '}' * n,
    'subs': lambda n: '"$(' * n + ')"' * n,
    'arrays': lambda n: '@(' * n + ')' * n,
    'cmds': lambda n: 'f ' + '(f ' * n + 'x' + ')' * n,
    'index': lambda n: '$a[' * n + '0' + ']' * n,
    'casts': lambda n: '[int]' * n + '1',
    'hash': lambda n: '@{a=' * n + '1' + '}' * n,
    'numrecv': lambda n: '(' * n + '3.GetType()' + ')' * n,
    'word': lambda n: 'f (' * n + 'C:\\"$x"\\a.exe' + ')' * n,
    'wordsub': lambda n: 'C:\\x$(' + '(' * n + '1' + ')' * n + ')\\a.exe /q',
    'wordneg': lambda n: 'x$(' + '- ' * n + '1)y',
    'range': lambda n: '$x = ' + '..'.join(['1'] * n),
    'assign': lambda n: '$a = ' * n + '1',
    'pipes': lambda n: ' | '.join(['f'] * n),
    'args': lambda n: 'f ' + ' '.join(['(1)'] * n),
    'scriptblocks': lambda n: 'function f {' * n + '}' * n,
    'fns': lambda n: '& {' * n + '}' * n,
    'attrs': lambda n: 'function f { param(' + '[a(' * n + '1' + ')]' * n + '$x) }',
    'expand': lambda n: '"' + '$a' * n + '"',
    'switch': lambda n: 'switch ($a) {' * n + '}' * n,
    'trys': lambda n: 'try {' * n + '} finally {}' * n,
    'class': lambda n: 'class C { [int]$P = ' + '(' * n + '1' + ')' * n + ' }',
}


def deep_sources() -> list[str]:
    result = []
    for shape in DEEP.values():
        for n in (1, 2, 3, 7, 20, 64, 65, 200, 1000):
            result.append(shape(n))
    return result


def corpus_snippets() -> list[str]:
    import runpy
    return list(runpy.run_path(str(REFTEST / 'corpus.py'))['SNIPPETS'].values())


# ----------------------------------------------------------------------------------------------
# Trees built by hand
# ----------------------------------------------------------------------------------------------

def _numeral(spelling: str):
    statement, = Ps1Parser(F'$t = {spelling}').parse().body
    return statement.expression.value


def _write_output(value):
    return M.Ps1CommandInvocation(
        name=M.Ps1StringLiteral(value='Write-Output', raw='Write-Output'),
        arguments=[M.Ps1CommandArgument(value=value)],
    )


QUOTE_AND_ESCAPE_CHARACTERS = (
    "'", '\u2018', '\u2019', '\u201a', '\u201b', '"', '\u201c', '\u201d', '\u201e', '`', '$',
    '\x1b', '\0', '\t', '\r', '@',
)


def test_synth_trees():
    """The trees `test_synth.py` builds by hand."""
    A = M.Ps1AccessKind
    yield M.Ps1UnaryExpression(operator='-', operand=M.Ps1IntegerLiteral(raw='2147483648'), prefix=True)
    yield M.Ps1UnaryExpression(
        operator='-', operand=M.Ps1InvokeMember(object=M.Ps1RealLiteral(raw='1kb'), member='GetType'), prefix=True)
    yield M.Ps1UnaryExpression(operator='-', operand=M.Ps1BinaryExpression(
        left=M.Ps1IntegerLiteral(raw='1'), operator='+', right=M.Ps1IntegerLiteral(raw='2')), prefix=True)
    yield M.Ps1ArrayLiteral(elements=[])
    for spelling in ('3', '0xFF', '1.5', '1kb', '1L', '1e3', '10d', '-1', '-1kb'):
        yield M.Ps1InvokeMember(object=_numeral(spelling), member='GetType')
        yield M.Ps1MemberAccess(object=_numeral(spelling), member='MaxValue', access=A.STATIC)
        yield M.Ps1MemberAccess(object=_numeral(spelling), member='MaxValue')
        yield M.Ps1IndexExpression(object=_numeral(spelling), index=M.Ps1IntegerLiteral(raw='0'))
        yield M.Ps1InvokeMember(object=_numeral(spelling), member='ToString')
    for spelling in ('1', '0xFF', '1kb', '10d', '1e3', '-1', '+1', '-1.5', '-1L', '-0.0', '3', '1.5', '1L', '0'):
        yield _write_output(_numeral(spelling))
        yield _write_output(M.Ps1InvokeMember(object=_numeral(spelling), member='GetType'))
        yield _write_output(M.Ps1MemberAccess(
            object=M.Ps1InvokeMember(object=_numeral(spelling), member='GetType'), member='FullName'))
    yield _write_output(M.Ps1CastExpression(type_name='byte', operand=M.Ps1IntegerLiteral(raw='5')))
    yield _write_output(M.Ps1TypeExpression(name='byte'))
    yield _write_output(M.Ps1InvokeMember(
        object=M.Ps1TypeExpression(name='Math'), member='Max', access=A.STATIC,
        arguments=[M.Ps1IntegerLiteral(raw='2'), M.Ps1IntegerLiteral(raw='1')]))
    yield M.Ps1InvokeMember(
        object=M.Ps1TypeExpression(name='Array'), member='Reverse', access=A.STATIC,
        arguments=[M.Ps1AssignmentExpression(
            target=M.Ps1Variable(name='x'), operator='=',
            value=M.Ps1ArrayLiteral(elements=[_numeral('1'), _numeral('2')]))])
    for character in QUOTE_AND_ESCAPE_CHARACTERS:
        for value in (character, F'a{character}b', F'{character}{character}', F'x{character}\ny'):
            yield M.Ps1StringLiteral(value=value)
    for quote in ("'", '\u2019', '"', '\u201d'):
        yield M.Ps1StringLiteral(value=F'a\n{quote}@\nb')
    pair = chr(0xD83D) + chr(0xDE00)
    for value in (F'a{pair}b', F'{pair}\n', F'a{chr(0xDE00)}', F'{chr(0xDE00)}{chr(0xD83D)}', F'{chr(0xD83D)}$'):
        yield M.Ps1StringLiteral(value=value)
    yield M.Ps1CommandInvocation(name=M.Ps1ExpandableString(
        parts=[M.Ps1StringLiteral(value='C:\\'), M.Ps1Variable(name='y'), M.Ps1StringLiteral(value='\\x.exe')],
        raw='C:\\"$x"\\x.exe'))
    yield M.Ps1CommandInvocation(name=M.Ps1ExpandableString(
        parts=[M.Ps1StringLiteral(value='C:\\'), M.Ps1Variable(name='x'), M.Ps1StringLiteral(value='\\x.exe')],
        raw='C:\\"$x"\\x.exe'))
    # Unspellable and odd shapes.
    yield M.Ps1DoLoop(body=Block(body=[]), condition=None)
    yield M.Ps1IfStatement(clauses=[])
    yield M.Ps1TryCatchFinally(try_block=Block(body=[]))
    yield M.Ps1Pipeline(elements=[])
    yield M.Ps1CatchClause(types=['A'], body=Block(body=[]))
    yield M.Ps1CommandInvocation(
        name=M.Ps1StringLiteral(value='f', raw='f'),
        arguments=[M.Ps1VerbatimArgument(text='a'), M.Ps1StringLiteral(value='b', raw='b')])
    yield M.Ps1CommandInvocation(
        name=M.Ps1StringLiteral(value='f', raw='f'),
        arguments=[M.Ps1CommandArgument(value=M.Ps1VerbatimArgument(text=' a'))])
    yield M.Ps1CommandInvocation(
        name=M.Ps1StringLiteral(value='f', raw='f'),
        arguments=[M.Ps1CommandArgument(value=M.Ps1VerbatimArgument(text='a|b'))])


def strip_parentheses(root: Node) -> bool:
    changed = False
    for node in list(root.walk()):
        if not isinstance(node, M.Ps1ParenExpression) or node.expression is None:
            continue
        inner = node.expression
        if (field := owning_field(node)) is not None:
            holder, name = field
            set_child(holder, name, inner)
        elif (entry := owning_list(node)) is not None:
            holder, name = entry
            set_child_list(holder, name, [inner if item is node else item for item in getattr(holder, name)])
        else:
            continue
        changed = True
    return changed


def stripped_trees(sources):
    for source in sources:
        if len(source) > 1500:
            continue
        try:
            tree = Ps1Parser(source).parse()
            if not strip_parentheses(tree):
                continue
            while strip_parentheses(tree):
                pass
        except RecursionError:
            continue
        yield tree


def truncated_trees(sources):
    for source in sources:
        try:
            nodes = list(Ps1Parser(source).parse().walk_in_order())
        except RecursionError:
            continue
        for index, node in enumerate(nodes):
            for field, items in child_list_fields(node):
                for size in range(len(items)):
                    tree = Ps1Parser(source).parse()
                    holder = list(tree.walk_in_order())[index]
                    set_child_list(holder, field, getattr(holder, field)[:size])
                    yield tree


# Random expression trees -----------------------------------------------------------------------

NUMERALS = [
    '0', '1', '3', '10', '007', '0xFF', '0x10', '1kb', '1.5', '1e3', '10d', '1L', '-1', '+1', '-1.5',
    '-1L', '-0.0', '.5', '3.', '1.5d', '-1kb', '1_000', '0b101', '2147483648', '-2147483648', '1.e1',
    '-.5', '+0xFF', '1gb', '99999999999999999999',
]
WORDS = ['a', 'Write-Output', 'foo.exe', 'C:\\x\\y.exe', '-x', 'x-y', '.\\a', '1a', 'a:b', '*', '$', '@a', '[a]']
TEXTS = [
    '', 'a', 'abc', "it's", 'say "hi"', '\u2019q\u2019', '\u201cq\u201d', 'a`b', '$x', '$(1)', 'a\nb', 'tab\there',
    '\0', '\x1b', 'e\u0301', '\U0001F600', chr(0xD83D), chr(0xDE00), chr(0xD83D) + chr(0xDE00), "'$'", '@"', 'x\r\n',
    "a'b\"c", '\u2018', '{0}', '\x07\x08\x0b\x0c',
]
BINARY = [
    '+', '-', '*', '/', '%', '-f', '..', '-and', '-or', '-xor', '-band', '-bor', '-bxor', '-eq', '-ne', '-gt',
    '-lt', '-like', '-match', '-replace', '-join', '-split', '-is', '-as', '-in', '-contains', '-shl', '-ceq',
    '-unknown', '-AND', '-Eq',
]
UNARY = ['-', '+', '!', '-not', '-bnot', ',', '++', '--', '-split', '-join']
TYPES = ['int', 'byte', 'string', 'System.Text.Encoding', 'char[]', 'Math']
SCOPES = list(M.Ps1ScopeModifier)


class Fuzzer:
    def __init__(self, seed: int):
        self.r = random.Random(seed)

    def pick(self, items):
        return items[self.r.randrange(len(items))]

    def text(self):
        if self.r.random() < 0.3:
            return ''.join(self.pick(TEXTS) for _ in range(self.r.randrange(1, 4)))
        return self.pick(TEXTS)

    def variable(self):
        scope = self.pick(SCOPES) if self.r.random() < 0.3 else M.Ps1ScopeModifier.NONE
        return M.Ps1Variable(
            name=self.pick(['x', 'y', 'env', 'a b', '_', '?', 'true', 'null']),
            scope=scope,
            braced=self.r.random() < 0.2,
            splatted=self.r.random() < 0.1,
            drive='c' if scope is M.Ps1ScopeModifier.DRIVE else '',
        )

    def numeral(self):
        raw = self.pick(NUMERALS)
        real = any(c in raw.lower() for c in '.ekmgtpd') and not raw.lower().startswith(('0x', '+0x'))
        cls = M.Ps1RealLiteral if real else M.Ps1IntegerLiteral
        return cls(raw=raw, as_argument=self.r.random() < 0.2)

    def string(self):
        roll = self.r.random()
        value = self.text()
        if roll < 0.4:
            return M.Ps1StringLiteral(value=value)
        if roll < 0.7:
            word = self.pick(WORDS)
            return M.Ps1StringLiteral(value=word, raw=word)
        if roll < 0.85:
            return M.Ps1StringLiteral(value=value, raw=F"'{value}'")
        return M.Ps1HereString(value=value, raw=F"@'\n{value}\n'@")

    def leaf(self):
        roll = self.r.random()
        if roll < 0.3:
            return self.numeral()
        if roll < 0.55:
            return self.string()
        if roll < 0.8:
            return self.variable()
        if roll < 0.9:
            return M.Ps1TypeExpression(name=self.pick(TYPES))
        if roll < 0.95:
            return M.Ps1ExpandableString(parts=self.parts(0), raw='"x"')
        return M.Ps1ErrorNode(text=self.pick(['', '(', 'oops']), message='m')

    def parts(self, depth):
        parts = []
        for _ in range(self.r.randrange(0, 4)):
            roll = self.r.random()
            if roll < 0.4:
                parts.append(M.Ps1StringLiteral(value=self.text()))
            elif roll < 0.7:
                parts.append(self.variable())
            else:
                parts.append(M.Ps1SubExpression(body=[self.statement(depth + 1)]))
        return parts

    def member(self, depth):
        if self.r.random() < 0.85:
            return self.pick(['Length', 'GetType', 'ToString', '5', 'Max', 'MaxValue', 'Name'])
        return self.expression(depth + 1)

    def command(self, depth):
        roll = self.r.random()
        if roll < 0.5:
            word = self.pick(WORDS)
            name = M.Ps1StringLiteral(value=word, raw=word)
        elif roll < 0.6:
            word = self.pick(['C:\\"$x"\\a.exe', '.\\a"$x".exe', 'a$x', 'a$(1)b', 'a"$x"', 'a$x b'])
            parts = Ps1Parser(word).parse()
            name = None
            for node in parts.walk():
                if isinstance(node, M.Ps1CommandInvocation):
                    name = node.name
                    break
            if name is None or not isinstance(name, M.Ps1ExpandableString):
                name = M.Ps1ExpandableString(parts=self.parts(depth), raw=word)
            else:
                name.parent = None
                if self.r.random() < 0.3:
                    name.parts = self.parts(depth)
        else:
            name = self.expression(depth + 1)
        arguments = []
        for _ in range(self.r.randrange(0, 4)):
            roll = self.r.random()
            if roll < 0.6:
                arguments.append(M.Ps1CommandArgument(value=self.expression(depth + 1)))
            elif roll < 0.75:
                arguments.append(M.Ps1CommandArgument(
                    kind=M.Ps1CommandArgumentKind.NAMED, name='-Path', value=self.expression(depth + 1)))
            elif roll < 0.9:
                arguments.append(M.Ps1CommandArgument(kind=M.Ps1CommandArgumentKind.SWITCH, name='-Force'))
            else:
                arguments.append(self.expression(depth + 1))
        if self.r.random() < 0.1:
            arguments.append(M.Ps1CommandArgument(value=M.Ps1VerbatimArgument(text=self.pick(['', 'a b', 'x "|" y']))))
        redirections = []
        if self.r.random() < 0.2:
            redirections.append(M.Ps1FileRedirection(
                stream=self.pick(list(M.Ps1RedirectionStream)), target=self.expression(depth + 1),
                append=self.r.random() < 0.5))
        if self.r.random() < 0.1:
            redirections.append(M.Ps1MergingRedirection(
                from_stream=self.pick(list(M.Ps1RedirectionStream)), to_stream=M.Ps1RedirectionStream.OUTPUT))
        if self.r.random() < 0.05:
            redirections.append(M.Ps1InputRedirection(source=self.expression(depth + 1)))
        return M.Ps1CommandInvocation(
            name=name, arguments=arguments, redirections=redirections,
            invocation_operator=self.pick(['', '', '', '&', '.']))

    def expression(self, depth=0):
        if depth > 4 or self.r.random() < 0.25:
            return self.leaf()
        roll = self.r.randrange(17)
        d = depth + 1
        if roll == 0:
            return M.Ps1BinaryExpression(left=self.expression(d), operator=self.pick(BINARY), right=self.expression(d))
        if roll == 1:
            op = self.pick(UNARY)
            prefix = op not in ('++', '--') or self.r.random() < 0.5
            return M.Ps1UnaryExpression(operator=op, operand=self.expression(d), prefix=prefix)
        if roll == 2:
            return M.Ps1CastExpression(type_name=self.pick(TYPES), operand=self.expression(d))
        if roll == 3:
            return M.Ps1MemberAccess(
                object=self.expression(d), member=self.member(d),
                access=self.pick([M.Ps1AccessKind.INSTANCE, M.Ps1AccessKind.STATIC]))
        if roll == 4:
            return M.Ps1InvokeMember(
                object=self.expression(d), member=self.member(d),
                arguments=[self.expression(d) for _ in range(self.r.randrange(0, 3))],
                access=self.pick([M.Ps1AccessKind.INSTANCE, M.Ps1AccessKind.STATIC]))
        if roll == 5:
            return M.Ps1IndexExpression(object=self.expression(d), index=self.expression(d))
        if roll == 6:
            return self.command(d)
        if roll == 7:
            return M.Ps1AssignmentExpression(
                target=self.variable(), operator=self.pick(['=', '+=', '-=']), value=self.expression(d))
        if roll == 8:
            return M.Ps1ArrayLiteral(elements=[self.expression(d) for _ in range(self.r.randrange(1, 4))])
        if roll == 9:
            return M.Ps1RangeExpression(start=self.expression(d), end=self.expression(d))
        if roll == 10:
            return M.Ps1ParenExpression(expression=self.expression(d))
        if roll == 11:
            return M.Ps1SubExpression(body=[self.statement(d) for _ in range(self.r.randrange(0, 3))])
        if roll == 12:
            return M.Ps1ArrayExpression(body=[self.statement(d) for _ in range(self.r.randrange(0, 3))])
        if roll == 13:
            return M.Ps1HashLiteral(pairs=[
                (self.expression(d), self.expression(d)) for _ in range(self.r.randrange(0, 3))])
        if roll == 14:
            return M.Ps1Pipeline(elements=[
                M.Ps1PipelineElement(expression=self.expression(d)) for _ in range(self.r.randrange(1, 3))])
        if roll == 15:
            return M.Ps1ScriptBlock(body=[self.statement(d) for _ in range(self.r.randrange(0, 3))])
        return M.Ps1ExpandableString(parts=self.parts(d), raw='"x"')

    def statement(self, depth=0):
        roll = self.r.random()
        if roll < 0.7 or depth > 3:
            return M.Ps1ExpressionStatement(expression=self.expression(depth))
        d = depth + 1
        if roll < 0.75:
            return M.Ps1IfStatement(
                clauses=[(self.expression(d), Block(body=[self.statement(d)]))], else_block=Block(body=[]))
        if roll < 0.8:
            return M.Ps1ReturnStatement(pipeline=self.expression(d))
        if roll < 0.85:
            return M.Ps1BreakStatement(label=self.expression(d))
        if roll < 0.9:
            return M.Ps1SwitchStatement(
                value=self.expression(d), clauses=[(self.expression(d), Block(body=[])), (None, Block(body=[]))],
                file=self.r.random() < 0.3)
        if roll < 0.95:
            return M.Ps1ForEachLoop(variable=self.variable(), iterable=self.expression(d), body=Block(body=[]))
        return M.Ps1PropertyMember(
            modifiers=self.pick(list(M.Ps1MemberModifier)), variable=self.variable(),
            initial_value=self.expression(d))

    def tree(self):
        if self.r.random() < 0.5:
            return self.expression()
        return M.Ps1Script(body=[self.statement() for _ in range(self.r.randrange(1, 3))])


# ----------------------------------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------------------------------

class Writer:
    def __init__(self, base: Path):
        self.base = base
        self.index = 1
        self.size = 0
        self.count = 0
        self.stream = None
        self.paths = []
        self._open()

    def _open(self):
        name = self.base.stem if self.index == 1 else F'{self.base.stem}-{self.index}'
        path = self.base.with_name(F'{name}.jsonl')
        self.paths.append(path)
        self.stream = open(path, 'w', encoding='utf8', newline='\n')
        self.size = 0

    def write(self, row: dict):
        line = json.dumps(row, ensure_ascii=True) + '\n'
        if self.size + len(line) > MAX_FILE and self.size:
            self.stream.close()
            self.index += 1
            self._open()
        self.stream.write(line)
        self.size += len(line)
        self.count += 1

    def close(self):
        self.stream.close()
        # Remove splits left over from an earlier, larger run.
        k = self.index + 1
        while (stale := self.base.with_name(F'{self.base.stem}-{k}.jsonl')).exists():
            stale.unlink()
            k += 1


def main() -> None:
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / 'core' / 'scripts_ps1.jsonl'
    writer = Writer(target)
    seen: set[str] = set()
    sources: list[str] = []
    for text in [*vector_sources(), *test_constants(), *deep_sources()]:
        if text in seen or len(text) > 50000:
            continue
        seen.add(text)
        sources.append(text)
    srcrows = 0
    for text in sources:
        row = {'src': pyenc(text)}
        try:
            tree = Ps1Parser(text).parse()
        except Exception as error:
            row['err'] = [type(error).__name__, pyenc(str(error)), 'parse']
            writer.write(row)
            continue
        writer.write(convert_row(row, tree))
        srcrows += 1

    def emit(tree: Node, note: str):
        try:
            nodes = serialize(tree)
        except RecursionError:
            return
        key = json.dumps(nodes, ensure_ascii=True)
        if key in seen:
            return
        seen.add(key)
        writer.write(convert_row({'tree': nodes, 'note': note}, tree))

    for tree in test_synth_trees():
        emit(tree, 'test_synth')
    for tree in stripped_trees(sources):
        emit(tree, 'stripped')
    snippets = corpus_snippets()
    for tree in truncated_trees(snippets):
        emit(tree, 'truncated')
    fuzzer = Fuzzer(0x5EED)
    for _ in range(6000):
        emit(fuzzer.tree(), 'fuzz')
    writer.close()
    print(F'{writer.count} vectors ({srcrows} sources) written to {", ".join(str(p) for p in writer.paths)}')


if __name__ == '__main__':
    sys.setrecursionlimit(100000)
    threading.stack_size(0x8000000)
    worker = threading.Thread(target=main)
    worker.start()
    worker.join()
