"""
Dumps the lexer tables, the lexer index and the styles of Pygments into the data file that the
Rust port of the `hl` units loads (`src/units/sinks/pygments/data/pygments.json.z`), and the
Unicode tables of the regular expression engine (`src/units/sinks/pygments/ure/tables.rs`).

    oracle/.venv/Scripts/python.exe -I conformance/tools/pygments_dump.py

Every lexer class is instantiated with its default options and its processed token table
(`_tokens`, after `_process_state`) is written out: for every state the rules as
`[pattern, flags, action, new_state]`. Actions are a token type (a string like `Name.Builtin`),
`null`, `{"bygroups": [...]}`, `{"using": class or "this", "kwargs": {...}, "stack": [...]}`
or `{"custom": qualified name}` for a Python callback that is not generic. Lexers that override
the lexing methods are marked `custom`; their tables are still dumped because the hand-written
Rust ports reuse them.
"""
import json
import os
import re
import sys
import unicodedata
import zlib
import _sre
import re._casefix

import pygments
import pygments.lexers as L
import pygments.styles
import pygments.formatters
from pygments.lexers._mapping import LEXERS
from pygments.lexer import RegexLexer, ExtendedRegexLexer, DelegatingLexer, Lexer, _This
from pygments.token import _TokenType

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT_DIR = os.path.join(ROOT, 'src', 'units', 'sinks', 'pygments')

BASES = {RegexLexer, ExtendedRegexLexer, DelegatingLexer, Lexer}
METHODS = ('get_tokens_unprocessed', 'get_tokens', '_preprocess_lexer_input')


def tt(t):
    s = str(t)
    assert s == 'Token' or s.startswith('Token.'), s
    return s[6:] if s != 'Token' else ''


classes = {}      # name -> class
pending = []      # classes still to dump


def class_key(cls):
    name = cls.__name__
    other = classes.get(name)
    if other is not None and other is not cls:
        raise RuntimeError(f'two lexer classes named {name}')
    if other is None:
        classes[name] = cls
        pending.append(cls)
    return name


def jsonable(v):
    if isinstance(v, (str, int, float, bool)) or v is None:
        return v
    if isinstance(v, (list, tuple)):
        return [jsonable(x) for x in v]
    if isinstance(v, dict):
        return {str(k): jsonable(x) for k, x in v.items()}
    if isinstance(v, _TokenType):
        return {'token': tt(v)}
    raise TypeError(repr(v))


def action(a, customs):
    if a is None:
        return None
    if type(a) is _TokenType:
        return tt(a)
    q = getattr(a, '__qualname__', repr(a))
    closure = {}
    if getattr(a, '__closure__', None):
        closure = dict(zip(a.__code__.co_freevars, (c.cell_contents for c in a.__closure__)))
    if q == 'bygroups.<locals>.callback':
        return {'bygroups': [action(x, customs) for x in closure['args']]}
    if q == 'using.<locals>.callback':
        other = closure.get('_other')
        kwargs = dict(closure['kwargs'])
        gt = closure['gt_kwargs']
        res = {
            'using': 'this' if other is None or isinstance(other, _This) else class_key(other),
            'kwargs': jsonable(kwargs),
            'stack': list(gt['stack']) if 'stack' in gt else None,
        }
        return res
    customs.add(q)
    info = {'custom': q}
    try:
        info['closure'] = jsonable({k: v for k, v in closure.items() if not callable(v) or isinstance(v, _TokenType)})
    except TypeError:
        info['closure'] = None
    return info


def new_state(n):
    if n is None:
        return None
    if isinstance(n, int):
        return n
    if isinstance(n, str):
        assert n == '#push', n
        return n
    assert isinstance(n, tuple), n
    return list(n)


def dump_tokens(tokens, customs):
    states = {}
    for state, rules in tokens.items():
        out = []
        for rex, act, new in rules:
            pattern = rex.__self__
            key = (pattern.pattern, pattern.flags)
            index = pattern_index.get(key)
            if index is None:
                index = pattern_index[key] = len(pattern_list)
                pattern_list.append(list(key))
            out.append([index, action(act, customs), new_state(new)])
        key = json.dumps(out, sort_keys=True)
        index = ruleset_index.get(key)
        if index is None:
            index = ruleset_index[key] = len(ruleset_list)
            ruleset_list.append(out)
        states[state] = index
    return states


pattern_index = {}
pattern_list = []
ruleset_index = {}
ruleset_list = []


def overrides(cls):
    result = []
    for c in cls.__mro__:
        if c in BASES:
            break
        for m in METHODS + ('__init__',):
            if m in c.__dict__:
                result.append(f'{c.__name__}.{m}')
    return result


def dump_class(cls):
    info = {
        'name': cls.name,
        'aliases': list(cls.aliases),
        'filenames': list(cls.filenames),
        'alias_filenames': list(cls.alias_filenames),
        'mimetypes': list(cls.mimetypes),
        'priority': cls.priority,
        'mro': [c.__name__ for c in cls.__mro__ if c not in BASES and c is not object],
        'module': cls.__module__,
    }
    owner = None
    for c in cls.__mro__:
        if 'analyse_text' in c.__dict__:
            owner = c.__name__
            break
    info['analyse_owner'] = None if owner == 'Lexer' else owner
    ov = overrides(cls)
    info['overrides'] = ov
    method_override = [o for o in ov if not o.endswith('.__init__')]
    customs = set()
    try:
        inst = cls()
    except Exception as e:
        info['kind'] = 'custom'
        info['error'] = repr(e)
        return info
    if isinstance(inst, RegexLexer):
        info['kind'] = 'extended' if isinstance(inst, ExtendedRegexLexer) else 'regex'
        info['flags'] = cls.flags
        info['tokens'] = dump_tokens(inst._tokens, customs)
    elif isinstance(inst, DelegatingLexer) and not method_override:
        info['kind'] = 'delegating'
        info['root'] = class_key(type(inst.root_lexer))
        info['root_options'] = jsonable(inst.root_lexer.options)
        info['language'] = class_key(type(inst.language_lexer))
        info['language_options'] = jsonable(inst.language_lexer.options)
        info['needle'] = tt(inst.needle)
    else:
        info['kind'] = 'lexer'
    info['custom_callbacks'] = sorted(customs)
    info['pure'] = (not method_override) and not customs and info['kind'] != 'lexer'
    if not info['pure']:
        info['attrs'] = string_attrs(cls, inst)
    return info


def string_collection(v):
    """A set, list, tuple or dict of strings as JSON, or None. Also compiled patterns, strings,
    booleans and lexer classes, which the hand-written lexers need."""
    if isinstance(v, re.Pattern):
        return {'regex': v.pattern, 'flags': v.flags}
    if isinstance(v, (str, bool)):
        return v
    if isinstance(v, type) and issubclass(v, Lexer):
        return {'class': class_key(v)}
    if isinstance(v, (set, frozenset)) and all(isinstance(x, str) for x in v):
        return sorted(v)
    if isinstance(v, (list, tuple)) and v and all(isinstance(x, str) for x in v):
        return list(v)
    if isinstance(v, dict) and v and all(isinstance(k, str) for k in v):
        out = {}
        for k, x in v.items():
            c = string_collection(x)
            if c is None:
                return None
            out[k] = c
        return out
    return None


def string_attrs(cls, inst):
    """The collections of strings among the attributes of a lexer instance and its classes."""
    attrs = {}
    for name, v in vars(inst).items():
        c = string_collection(v)
        if c is not None:
            attrs[name] = c
    for c in cls.__mro__:
        if c in BASES:
            break
        for name, v in c.__dict__.items():
            if name in attrs or name.startswith('__') or name in (
                    'aliases', 'filenames', 'alias_filenames', 'mimetypes', 'tokens', 'name', 'url',
                    'version_added', '_example'):
                continue
            coll = string_collection(v)
            if coll is not None:
                attrs[name] = coll
    if cls.__name__ == 'Modula2Lexer':
        # the sets that `set_dialect` composes from the nested databases, for every dialect
        sets = {}
        for dialect in cls.dialects:
            other = cls()
            other.set_dialect(dialect)
            sets[dialect] = {n: sorted(getattr(other, n)) for n in MODULA2_SETS}
        attrs['_dialect_sets'] = sets
    return attrs


MODULA2_SETS = ('lexemes_to_reject', 'reserved_words', 'builtins', 'pseudo_builtins', 'adts', 'modules',
                'types', 'procedures', 'variables', 'constants')


GLOBALS = [
    ('pygments.lexers.lisp', 'scheme_keywords'),
    ('pygments.lexers.lisp', 'scheme_builtins'),
    ('pygments.lexers._scheme_builtins', 'scheme_keywords'),
    ('pygments.lexers._scheme_builtins', 'scheme_builtins'),
    ('pygments.lexers._lilypond_builtins', 'scheme_functions'),
    ('pygments.lexers._asy_builtins', 'ASYFUNCNAME'),
    ('pygments.lexers._asy_builtins', 'ASYVARNAME'),
    ('pygments.lexers._cocoa_builtins', 'COCOA_INTERFACES'),
    ('pygments.lexers._cocoa_builtins', 'COCOA_PROTOCOLS'),
    ('pygments.lexers._cocoa_builtins', 'COCOA_PRIMITIVES'),
    ('pygments.lexers._vim_builtins', 'auto'),
    ('pygments.lexers._vim_builtins', 'command'),
    ('pygments.lexers._vim_builtins', 'option'),
    ('pygments.lexers._csound_builtins', 'OPCODES'),
    ('pygments.lexers._csound_builtins', 'DEPRECATED_OPCODES'),
    ('pygments.lexers._csound_builtins', 'REMOVED_OPCODES'),
]


def dump_globals():
    import importlib
    out = {}
    for module, name in GLOBALS:
        try:
            v = getattr(importlib.import_module(module), name)
        except (ImportError, AttributeError):
            continue
        if isinstance(v, (list, tuple)) and v and all(isinstance(x, (list, tuple)) for x in v):
            v = [list(x) for x in v]
            out[f'{module}:{name}'] = v
            continue
        c = string_collection(v)
        if c is not None:
            out[f'{module}:{name}'] = c
    return out


WORD_CALLBACKS = [
    ('pygments.lexers.rebol', 'RebolLexer', 'word_callback'),
    ('pygments.lexers.rebol', 'RedLexer', 'word_callback'),
]


def dump_word_rules():
    """
    Callbacks that are a chain of `if re.match(pattern, word): yield match.start(), Token, word`
    are extracted from their source as `[pattern, token]` pairs; the `else` branch has the
    pattern `None`.
    """
    import ast
    import importlib
    import inspect
    import textwrap
    out = {}
    for module, cls_name, method in WORD_CALLBACKS:
        mod = importlib.import_module(module)
        func = getattr(getattr(mod, cls_name), method)
        tree = ast.parse(textwrap.dedent(inspect.getsource(func)))
        body = tree.body[0].body
        assert isinstance(body[0], ast.Assign) and isinstance(body[1], ast.If), cls_name
        rules = []

        def token_of(stmt):
            assert isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Yield), ast.dump(stmt)
            elts = stmt.value.value.elts
            assert len(elts) == 3 and isinstance(elts[2], ast.Name) and elts[2].id == 'word'
            return tt(eval(compile(ast.Expression(elts[1]), '<token>', 'eval'), vars(mod)))

        node = body[1]
        while True:
            test = node.test
            assert isinstance(test, ast.Call) and ast.unparse(test.func) == 're.match', ast.dump(test)
            assert len(test.args) == 2 and isinstance(test.args[1], ast.Name) and test.args[1].id == 'word'
            assert len(node.body) == 1
            rules.append([test.args[0].value, token_of(node.body[0])])
            if len(node.orelse) == 1 and isinstance(node.orelse[0], ast.If):
                node = node.orelse[0]
                continue
            assert len(node.orelse) == 1
            rules.append([None, token_of(node.orelse[0])])
            break
        out[f'{cls_name}.{method}'] = rules
    return out


def dump_styles():
    styles = {}
    for name in sorted(pygments.styles.get_all_styles()):
        f = pygments.formatters.Terminal256Formatter(style=name)
        styles[name] = {tt_name[6:] if tt_name != 'Token' else '': list(v)
                        for tt_name, v in f.style_string.items()}
    return styles


# ------------------------------------------------------------------------------------------------
# Unicode tables for the regular expression engine


def ranges(pred):
    out = []
    start = None
    for c in range(0x110000):
        if pred(c):
            if start is None:
                start = c
        elif start is not None:
            out.append((start, c - 1))
            start = None
    if start is not None:
        out.append((start, 0x10FFFF))
    return out


def mapping(func):
    out = []
    for c in range(0x110000):
        m = func(c)
        if m != c:
            out.append((c, m))
    return out


def fmt_ranges(name, doc, rs):
    lines = [f'/// {doc}', f'pub static {name}: &[(u32, u32)] = &[']
    row = []
    for a, b in rs:
        row.append(f'(0x{a:X}, 0x{b:X})')
        if len(row) == 8:
            lines.append('    ' + ', '.join(row) + ',')
            row = []
    if row:
        lines.append('    ' + ', '.join(row) + ',')
    lines.append('];')
    return '\n'.join(lines)


def upper1(c):
    u = chr(c).upper()
    return ord(u[0])


def write_tables():
    parts = [
        '//! Unicode tables for the regular expression engine of the Pygments port.',
        '//!',
        f'//! Generated by conformance/tools/pygments_dump.py from Unicode {unicodedata.unidata_version} '
        f'as CPython {sys.version_info[0]}.{sys.version_info[1]} knows it; not edited by hand.',
        '',
        fmt_ranges('ALNUM', 'Characters for which `str.isalnum` is true.', ranges(lambda c: chr(c).isalnum())),
        '',
        fmt_ranges('DECIMAL', 'Characters for which `str.isdecimal` is true.', ranges(lambda c: chr(c).isdecimal())),
        '',
        fmt_ranges('DIGIT', 'Characters for which `str.isdigit` is true.', ranges(lambda c: chr(c).isdigit())),
        '',
        fmt_ranges('SPACE', 'Characters for which `str.isspace` is true.', ranges(lambda c: chr(c).isspace())),
        '',
        fmt_ranges('ALPHA', 'Characters for which `str.isalpha` is true.', ranges(lambda c: chr(c).isalpha())),
        '',
        fmt_ranges('CASED', 'Characters for which `_sre.unicode_iscased` is true.', ranges(_sre.unicode_iscased)),
        '',
        fmt_ranges('PRINTABLE', 'Characters for which `str.isprintable` is true.', ranges(lambda c: chr(c).isprintable())),
        '',
        fmt_ranges('IDSTART', 'Characters for which `str.isidentifier` is true.', ranges(lambda c: chr(c).isidentifier())),
        '',
        fmt_ranges('IDCONT', 'Characters that can continue an identifier.', ranges(lambda c: ('a' + chr(c)).isidentifier())),
        '',
    ]
    lower = mapping(_sre.unicode_tolower)
    parts.append('/// `_sre.unicode_tolower` for every character that it changes.')
    parts.append('pub static LOWER: &[(u32, u32)] = &[')
    for i in range(0, len(lower), 8):
        parts.append('    ' + ', '.join(f'(0x{a:X}, 0x{b:X})' for a, b in lower[i:i + 8]) + ',')
    parts.append('];')
    parts.append('')
    upper = mapping(upper1)
    parts.append('/// The first character of `str.upper` for every character that it changes.')
    parts.append('pub static UPPER: &[(u32, u32)] = &[')
    for i in range(0, len(upper), 8):
        parts.append('    ' + ', '.join(f'(0x{a:X}, 0x{b:X})' for a, b in upper[i:i + 8]) + ',')
    parts.append('];')
    parts.append('')
    # full lower and upper case mappings that are not a single character, for str.lower/upper
    full = []
    for c in range(0x110000):
        lo = chr(c).lower()
        up = chr(c).upper()
        if len(lo) > 1 or len(up) > 1:
            full.append((c, lo, up))
    parts.append('/// Characters whose `str.lower` or `str.upper` is longer than one character.')
    parts.append('pub static FULLCASE: &[(u32, &str, &str)] = &[')
    for c, lo, up in full:
        parts.append(f'    (0x{c:X}, "{"".join(f"\\u{{{ord(x):x}}}" for x in lo)}", "{"".join(f"\\u{{{ord(x):x}}}" for x in up)}"),')
    parts.append('];')
    parts.append('')
    simple_lower = mapping(lambda c: ord(chr(c).lower()[0]) if len(chr(c).lower()) == 1 else c)
    parts.append('/// `str.lower` for every character that it maps to a different single character.')
    parts.append('pub static STRLOWER: &[(u32, u32)] = &[')
    for i in range(0, len(simple_lower), 8):
        parts.append('    ' + ', '.join(f'(0x{a:X}, 0x{b:X})' for a, b in simple_lower[i:i + 8]) + ',')
    parts.append('];')
    parts.append('')
    simple_upper = mapping(lambda c: ord(chr(c).upper()[0]) if len(chr(c).upper()) == 1 else c)
    parts.append('/// `str.upper` for every character that it maps to a different single character.')
    parts.append('pub static STRUPPER: &[(u32, u32)] = &[')
    for i in range(0, len(simple_upper), 8):
        parts.append('    ' + ', '.join(f'(0x{a:X}, 0x{b:X})' for a, b in simple_upper[i:i + 8]) + ',')
    parts.append('];')
    parts.append('')
    extra = sorted(re._casefix._EXTRA_CASES.items())
    parts.append('/// `re._casefix._EXTRA_CASES`.')
    parts.append('pub static EXTRA_CASES: &[(u32, &[u32])] = &[')
    for k, v in extra:
        parts.append(f'    (0x{k:X}, &[{", ".join(f"0x{x:X}" for x in v)}]),')
    parts.append('];')
    parts.append('')
    os.makedirs(os.path.join(OUT_DIR, 'ure'), exist_ok=True)
    with open(os.path.join(OUT_DIR, 'ure', 'tables.rs'), 'w', encoding='utf8', newline='\n') as f:
        f.write('\n'.join(parts))


def main():
    mapping_list = []
    for key, (module, name, aliases, filenames, mimetypes) in LEXERS.items():
        mapping_list.append([key, name, list(aliases)])
        class_key(getattr(L, key))
    # classes that only the hand-written ports use
    import importlib
    for module, name in [('pygments.lexers.sql', 'PsqlRegexLexer')]:
        class_key(getattr(importlib.import_module(module), name))
    dumped = {}
    while pending:
        cls = pending.pop(0)
        dumped[cls.__name__] = dump_class(cls)
    data = {
        'version': pygments.__version__,
        'mapping': mapping_list,
        'sorted': sorted(LEXERS),
        'lexers': dumped,
        'patterns': pattern_list,
        'rulesets': ruleset_list,
        'styles': dump_styles(),
        'globals': dump_globals(),
        'word_rules': dump_word_rules(),
    }
    raw = json.dumps(data, ensure_ascii=True, separators=(',', ':'), sort_keys=True).encode('ascii')
    os.makedirs(os.path.join(OUT_DIR, 'data'), exist_ok=True)
    with open(os.path.join(OUT_DIR, 'data', 'pygments.json.z'), 'wb') as f:
        f.write(zlib.compress(raw, 9))
    pure = sum(1 for d in dumped.values() if d.get('pure'))
    print(f'{len(dumped)} classes, {pure} pure, {len(raw)} bytes raw, written')
    if '--tables' in sys.argv:
        write_tables()
        print('tables written')


if __name__ == '__main__':
    main()
