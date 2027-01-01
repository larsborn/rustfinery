"""
Writes conformance/core/scripts_ps1_data_*.jsonl: what `refinery.lib.scripts.ps1.{dotnet, data,
patterns, ast}` compute, compared by tests/scripts_ps1_data.rs.

    oracle/.venv/Scripts/python.exe -I conformance/tools/scripts_ps1_data_vectors.py

Every row is {"f": function, "a": arguments, "r": result}. A result is encoded by `enc` (dicts as
ordered pair lists, sets sorted, type names as tagged lists) and replaced by {"sha": ...} of its
canonical JSON when that is longer than LIMIT characters; the Rust test encodes the same way.
"""
import ast as pyast
import hashlib
import json
import sys

from pathlib import Path

from refinery.lib.scripts.ps1 import data as D
from refinery.lib.scripts.ps1 import ast as A
from refinery.lib.scripts.ps1 import patterns as P
from refinery.lib.scripts.ps1.dotnet import Ps1TypeName, parse_type_name
from refinery.lib.scripts.ps1 import model as M
from refinery.lib.scripts.ps1.parser import Ps1Parser

LIMIT = 200
OUT = Path(__file__).parent.parent / 'core'


def canon(value) -> str:
    return json.dumps(value, ensure_ascii=True, separators=(',', ':'))


def enc(x):
    if x is None or isinstance(x, (bool, str)):
        return x
    if isinstance(x, int):
        return x
    if isinstance(x, float):
        raise TypeError('float')
    if isinstance(x, Ps1TypeName):
        return ['T', x.name, x.arity, [enc(a) for a in x.arguments], list(x.ranks), x.pointers, x.byref, x.assembly]
    if isinstance(x, D.OperatorOutcome):
        return ['O', enc(x.types), x.may_throw, x.may_be_null]
    if isinstance(x, D.Ps1ParameterSetLayout):
        return ['Y', enc(x.parameters), list(x.positions), enc(x.remaining), enc(x.mandatory), enc(x.piped)]
    if isinstance(x, D.CallFact):
        return ['C', x.kind.value, enc(x.owner), x.name, enc(x.arguments), x.fails, enc(x.returns), x.input]
    if isinstance(x, D.CallKind):
        return x.value
    if isinstance(x, D.MemberLookup):
        return ['M', x.value]
    if isinstance(x, dict):
        return ['D', [[enc_key(k), enc(v)] for k, v in x.items()]]
    if isinstance(x, (set, frozenset)):
        items = [enc(v) for v in x]
        items.sort(key=canon)
        return ['S', items]
    if isinstance(x, (list, tuple)):
        return [enc(v) for v in x]
    raise TypeError(type(x))


def enc_key(k):
    if isinstance(k, tuple):
        return [enc(v) for v in k]
    return enc(k)


def result(x):
    e = enc(x)
    text = canon(e)
    if len(text) > LIMIT:
        return {'sha': hashlib.sha256(text.encode('ascii')).hexdigest()}
    return e


class Writer:
    def __init__(self, name):
        self.name = name
        self.rows = []

    def add(self, f, args, value):
        self.rows.append({'f': f, 'a': args, 'r': result(value)})

    def raw(self, f, args, encoded):
        self.rows.append({'f': f, 'a': args, 'r': encoded})

    def save(self):
        path = OUT / F'scripts_ps1_data_{self.name}.jsonl'
        text = ''.join(json.dumps(r, ensure_ascii=False) + '\n' for r in self.rows)
        path.write_text(text, encoding='utf8', newline='\n')
        print(path.name, len(self.rows), len(text.encode('utf8')))


def call(function, *args):
    try:
        return function(*args)
    except Exception as error:  # noqa
        return ['E', type(error).__name__]


# -------------------------------------------------------------------------------------------------
# type spellings
# -------------------------------------------------------------------------------------------------

def type_spellings():
    names = []
    seen = set()

    def push(s):
        if s not in seen:
            seen.add(s)
            names.append(s)

    for key in D._TYPE_TABLE:
        push(key)
    for key in list(D._WMI_TYPES)[::7]:
        push(key)
        push(key.lower())
    for alias in D._ACCELERATORS:
        push(alias)
        push(alias.upper())
        push(alias.capitalize())
    for key in list(D._TYPE_TABLE)[::5]:
        push(key.lower())
        push(key.upper())
        push(key.removeprefix('System.'))
        push(F'{key}[]')
        push(F'{key}[,]')
        push(F'{key}[][]')
        push(F'{key}*')
        push(F'{key}&')
        push(F'{key}, mscorlib, Version=4.0.0.0, Culture=neutral')
    odd = [
        '', ' ', 'int', 'INT', 'Int', ' int ', 'int[]', 'int[ , ]', 'int [ ]', 'int[][,]', 'int*', 'int**', 'int&',
        'int[]*', 'int[]*&', 'int&*', 'int&&', 'int[]&', 'int*[]', 'int[', 'int]', 'int[]]', '[int]', 'int,',
        'int, ', 'int,mscorlib', 'int , mscorlib , Version=4.0.0.0', 'System.Int32, mscorlib[x]',
        'List[int]', 'list[INT]', 'System.Collections.Generic.List[int]', 'Collections.Generic.List[string]',
        'System.Collections.Generic.List`1', 'System.Collections.Generic.List`1[[System.Int32, mscorlib]]',
        'System.Collections.Generic.List`1[System.Int32]', 'System.Collections.Generic.List`2[int]',
        'System.Collections.Generic.List`1[int,string]', 'System.Collections.Generic.Dictionary[string,int]',
        'System.Collections.Generic.Dictionary`2[[System.String, mscorlib],[System.Int32, mscorlib]]',
        'System.Collections.Generic.Dictionary[string, System.Collections.Generic.List[int]]',
        'System.Collections.Generic.Dictionary[string,int][]', 'Collections.Generic.Dictionary[string,nope]',
        'System.Collections.Generic.List[int][]', 'System.Collections.Generic.List[int[]]',
        'System.Collections.Generic.List[[int]]', 'System.Collections.Generic.List[[int, x]]', 'List[]',
        'List[,]', 'List`1[]', 'Nullable[int]', 'System.Nullable`1[System.Int32]', 'System . Int32',
        'System.\tInt32', 'Sys tem.Int32', 'system.int32', 'SYSTEM.INT32', 'System.Int32 ', 'Int32', 'int32',
        '1abc', 'a..b', 'a.', '.a', 'a+b', 'a+', 'Environment+SpecialFolder', 'System.Environment+SpecialFolder',
        'a`', 'a`b', 'a`1`2', 'a`01', 'a`٣', 'List`٣', 'Ünïcödé', 'ü.ß', '_x', '_', '٣a', 'aⅫ', 'a²', 'x`1[int]',
        'ordered', 'ORDERED', 'ref', 'void', 'System.Void', 'array', 'Array', 'object[]', 'object', 'psobject',
        'pscustomobject', 'hashtable', 'scriptblock', 'type', 'regex', 'xml', 'wmi', 'wmiclass', 'adsi',
        'Win32_Process', 'win32_process', 'Win32_Process[]', 'ActionPreference',
        'Management.Automation.ActionPreference', 'System.Management.Automation.ActionPreference',
        'System.Management.Automation.ConfirmImpact', 'ConsoleColor', 'System.ConsoleColor', 'DayOfWeek',
        'System.IO.FileAttributes', 'System.Text.Encoding', 'Text.Encoding', 'text.encoding', 'math',
        'System.Math', 'convert', 'char', 'char[]', 'System.Char[]', 'byte[]', 'string[]', 'System.String',
        'System.ArraySegment`1', 'ArraySegment[byte]', 'System.Collections.IEnumerable', 'IEnumerable',
        'System.IDisposable', 'System.IComparable', 'System.ICloneable', 'System.Collections.IList',
        'System.Collections.ICollection', 'System.Collections.ArrayList', 'System.Object', 'System.ValueType',
        'System.Enum', 'System.Exception', 'System.Delegate', 'Runtime.InteropServices.Marshal',
        'runtime.interopservices.marshal', 'System.Runtime.InteropServices.Marshal', 'nope', 'System.Nope',
        'x' * 1100, 'int' + ' ' * 1100, 'List[' * 30 + 'int' + ']' * 30, '[[[]]]', '[]', ',', '*', '&',
    ]
    for s in odd:
        push(s)
    return names


INTERESTING = [
    'int', 'long', 'byte', 'string', 'char', 'bool', 'double', 'decimal', 'object', 'System.ValueType',
    'System.Enum', 'System.Array', 'array', 'int[]', 'object[]', 'string[]', 'char[]', 'int[,]', 'byte[]',
    'System.IComparable', 'System.IConvertible', 'System.Collections.IEnumerable', 'System.Collections.IList',
    'System.Collections.ICollection', 'System.ICloneable', 'System.Collections.Generic.IEnumerable`1',
    'System.Collections.Generic.List[int]', 'System.Collections.Generic.List`1', 'hashtable',
    'System.Collections.ArrayList', 'System.ConsoleColor', 'System.Management.Automation.ActionPreference',
    'System.Exception', 'System.ArgumentException', 'System.SystemException', 'System.IO.Stream',
    'System.IO.MemoryStream', 'System.IO.FileStream', 'System.IDisposable', 'scriptblock', 'type',
    'System.Reflection.MemberInfo', 'regex', 'Win32_Process', 'int*', 'int&', 'nope', 'System.Void', 'void',
    'datetime', 'System.TimeSpan', 'guid', 'System.Text.StringBuilder', 'psobject', 'System.Delegate',
    'System.MulticastDelegate', 'System.Action', 'System.Object[][]', 'xml',
]


def gen_types():
    w = Writer('types')
    spellings = type_spellings()
    views = list(D.Ps1MemberView)
    for s in spellings:
        parsed = parse_type_name(s)
        w.add('parse', [s], None if parsed is None else [parsed, str(parsed), parsed.definition, parsed.generic_definition, parsed.is_array])
        resolved = D.resolve_type(s)
        w.add('resolve', [s], None if resolved is None else [resolved, str(resolved)])
        w.add('type_facts', [s], [
            D.member_order(s), D.type_is_sealed(s), D.type_is_value_type(s), D.is_enumerable(s),
            D.type_names(s), D.is_enum(s), D.enum_storage(s), D.member_names(s),
        ])
        w.add('type_members', [s], D.type_members(s))
        w.add('view_members', [s], D.view_members(s))
        w.add('member_listing', [s], [D.member_listing(s, v) for v in views])
        if parsed is not None:
            w.add('resolve_parsed', [s], D.resolve_type(parsed))
    w.save()
    w = Writer('members')
    # members
    for key, record in list(D._TYPE_TABLE.items()) + list(D._WMI_TYPES.items())[::25]:
        members = list(record['members'])
        if key in D._WMI_TYPES:
            members = members[:4]
        probes = []
        for m in members:
            probes.append(m)
        for m in members[::4]:
            probes.append(m.lower())
            probes.append(m.upper())
        probes += ['count', 'Count', 'PSObject', 'pstypenames', 'Length', 'nope', '']
        for m in probes:
            w.add('member', [key, m], [
                D.member_record(key, m), D.canonical_member(key, m), D.resolve_member_type(key, m),
                D.static_overloads(key, m), D.instance_overloads(key, m),
            ])
        if key in D._ENUM_TABLES:
            values = record.get('enum_values') or {}
            for m in list(values) + [v.lower() for v in values] + ['nope']:
                w.add('enum_ordinal', [key, m], D.enum_ordinal(key, m))
            ordinals = sorted({int(v) for v in values.values()}) + [-1, 12345678, 2 ** 63]
            for o in ordinals:
                w.add('enum_name', [key, str(o)], D.enum_name(key, o))
    for m in ['count', 'COUNT', 'pstypenames', 'psobject', 'length', 'nope']:
        w.add('engine_member', [m], D.engine_member(m))
    w.save()
    w = Writer('types2')
    # pairs
    for a in INTERESTING:
        for b in INTERESTING:
            w.add('pair', [a, b], [D.is_type(a, b), D.is_assignable_to(a, b)])
    for s in spellings[::3]:
        r = D.resolve_type(s)
        for t in [str(r) if r else 'int', s.lower(), 'System.Object', s]:
            w.add('is_type', [s, t], D.is_type(s, t))
    w.add('collected_type_names', [], D.collected_type_names())
    # operators
    w.add('operand_witnesses', [], D.operand_witnesses())
    w.add('binary_operators', [], D.binary_operators())
    operands = list(D._OPERATORS['types']) + ['int', 'string', 'char', 'object[]', 'System.Guid', 'nope', 'int[]']
    targets = list(D._OPERATORS['targets']) + ['System.Int32', 'System.Guid', 'nope', 'System.Object[]']
    for op in list(D._OPERATORS['binary']) + ['-NOPE', '-EQ']:
        for l in operands:
            w.raw('binary_row', [op, l], [result(D.binary_outcome(op, l, r)) for r in operands])
    for op in list(D._OPERATORS['unary']) + ['-NOT', '!']:
        w.add('unary_row', [op], [D.unary_outcome(op, o) for o in operands])
    for op in list(D._OPERATORS['type_tests']) + ['-IS', '-nope']:
        for s in operands:
            w.add('type_test_row', [op, s], [D.type_test_outcome(op, s, t) for t in targets])
    for t in targets + operands:
        w.add('conversion_row', [t], [D.conversion_outcome(t, s) for s in operands])
    w.save()


def gen_commands():
    w = Writer('commands')
    names = list(D._COMMAND_TABLE)
    probes = list(names) + [n.lower() for n in names[::3]] + [n.upper() for n in names[::11]]
    probes += list(D.KNOWN_ALIAS)[::2] + ['format-hex', 'Format-Hex', 'nope', '', 'help', 'Get-Help', 'powershell']
    for name in probes:
        w.add('cmd', [name], [
            D.command(name), D.command_output_types(name), D.value_parameters(name), D.takes_an_item_path(name),
            D.scriptblock_parameters(name), D.parameter_sets(name), D.positional_scriptblock_sets(name),
            D.binds_strictly(name), D.parameter_set_layouts(name), D.takes_a_path_first(name),
        ])
    for name in names[::2]:
        module = D._COMMAND_TABLE[name]['module']
        for q in [F'{module}\\{name}', F'{module.lower()}\\{name.lower()}', F'Nope\\{name}', F'\\{name}', name,
                  F'a\\{module}\\{name}']:
            w.add('module_qualified_command', [q], D.module_qualified_command(q))
    for name in names:
        record = D._COMMAND_TABLE[name]
        written = []
        for p, info in record['parameters'].items():
            written.append(p)
            written.extend(info['aliases'])
            for k in (1, 2, 3, 4):
                written.append(p[:k].lower())
        written = list(dict.fromkeys(written)) or ['x']
        extra = [F'-{written[0]}', F'\u2013{written[0]}', F'--{written[0]}', '-', '', 'v', 'p', 'zzz', 'Ver', 'w']
        written = written + [x for x in extra if x not in written]
        w.add('abbr', [name, written], [D.abbreviated_parameter(name, x) for x in written])
        w.add('consumes', [name, written], [A.consumes_a_value(name, x) for x in written])
    w.add('abbr', ['nope', ['x']], [D.abbreviated_parameter('nope', 'x')])
    # tables
    for table in [
        'VARIABLE_TYPES', 'ALL_SCOPE_VARIABLES', 'TYPE_ACCELERATORS', 'CANONICAL_TYPE_NAMES', 'WMI_CLASS_NAMES',
        'KNOWN_ALIAS', 'KNOWN_PS_OPERATORS', 'KNOWN_PS_SWITCHES', 'KNOWN_CMDLETS', 'KNOWN_COMMAND_NAMES',
        'KNOWN_CMDLET_NAMES', 'MODULELESS_ALIASES', 'ENGINE_COMMAND_NAMES', 'CMDLET_PARAMETERS',
        'ALL_PARAMETER_NAMES', 'COMMON_PARAMETERS', 'OUT_VARIABLE_PARAMETERS', 'SESSION_VARIABLES',
        'RUNTIME_VARIABLES', 'PS1_KNOWN_VARIABLES', 'CONCRETE_GENERIC_METHODS', 'PROGRAM_NAMES', 'SHAPE_MEMBERS',
        'ENGINE_MODULES', 'PROGRAM_EXTENSIONS', 'LISTING_ENVIRONMENT_NAMES', 'REQUIRED_OUT_VARIABLE_PARAMETERS',
        'OBJ_COMMANDS', 'WMI_COMMANDS', 'TYPE_ARG_COMMANDS', 'GET_MEMBER_ALIASES', 'GET_COMMAND_ALIASES',
        'FOREACH_ALIASES', 'DOTNET_ENCODINGS', 'BUILTIN_VARIABLES', 'PS1_AUTOMATIC_VARIABLES',
        'EVENT_ACTION_VARIABLES',
    ]:
        w.add('table', [table], getattr(D, table))
    w.add('table', ['CALL_FACTS'], D.CALL_FACTS)
    for (kind, owner, name), _ in D.CALL_FACTS.items():
        for n in [name, name.upper()]:
            w.add('call_facts', [kind.value, None if owner is None else str(owner), n], D.call_facts(kind, owner, n))
    w.add('call_facts', ['static', None, 'sqrt'], D.call_facts(D.CallKind.STATIC, None, 'sqrt'))
    for s in ['a', 'A_1', '_?', '?a', 'a?b', '1', '', 'a-b', 'ä', 'a\n', 'abc?', 'a b']:
        w.add('simple_identifier', [s], D.SIMPLE_IDENTIFIER.match(s) is not None)
    for s in ['{0}', '{{}}', '{0,5}', '{0,-5:x}', '{12:N2} and {1}', '{a}', '{0:}', '{0', 'x}}y{{', '{0,a}',
              '{٣}', '{0:}}', '{1,2:abc}{3}']:
        w.add('format_pattern', [s], [[m.group(0), m.group(1), m.group(2), m.group(3)] for m in D.FORMAT_PATTERN.finditer(s)])
    w.save()


# -------------------------------------------------------------------------------------------------
# patterns
# -------------------------------------------------------------------------------------------------

PATTERNS = [
    '', '*', '?', '**', '*?', '?*', 'a', 'A', 'a*', '*a', '*a*', 'a*b', 'a*b*c', '*a*b*', 'a?c', 'a??', '???',
    'Get-*', 'get-*item*', '*-Object', 'i*e-e*', 'w`?te', 'w`rite', 'wr`?te', '`*', '`', '``', 'a`', 'a``',
    '`[a]', '[a]', '[ab]', '[a-c]', '[a-c]x', '[!x]rite', '[^x]', '[[]', '[]]', '[]a]', '[a-]', '[-a]', '[a-c-e]',
    '[z-a]', 'wr[ite', '[zz', 'zz]x', ']', 'a]b', '[`]]', '[``]', '[a`-c]', '[A-Z]', '[a-z]*', '*[0-9]',
    'ß', 'SS', 'ss', 'ſ', 's', 'S', 'K', '\u212a', 'k', 'İ', 'i', 'I', 'ı', 'Σ', 'σ', 'ς', 'ǅ', 'ǆ', 'Ǆ',
    '[ß]', '[ſ]', '[s]', '[\u212a]', '[k]', '[ı]', '[İ]', '[σ]', '[ς-σ]', '[ſ-ſ]', '[a-ſ]', '[𐐀-𐐧]', '[𐐨]',
    '𐐀', '𐐨', '[𐐀]', 'Ꭰ', 'ꭰ', '[ꭰ]', '\u1e9e', '[\u1e9e]', 'ﬀ', '[ﬀ]', '*.exe', '*.EXE', '*.e?e', '*[.]exe',
    '*x', 'calc*', 'not*pad.e*', '*`*', '?`?', 'a*`', '[a-c][x-z]*', '[!-~]', '[ -~]x', '*.ps1', '*s', '*S',
    '*.[e]xe', '[*]', '[?]', '*[a', 'Get-Ch*Item', 'g*t-c*m*n*', '*b*b*b*b*b*', 'Ω', 'ω', '[Ω]', '[ω-ω]',
]

NAMES = [
    '', 'a', 'A', 'b', 'ab', 'abc', 'aXb', 'aXbXc', 'axbxc', 'Get-ChildItem', 'get-childitem', 'Get-Item',
    'Write-Host', 'write', 'wr?te', 'w`rite', 'Where-Object', 'invoke-expression', 'iex', 'calc.exe', 'CALC.EXE',
    'notepad.exe', 'x.ps1', 'x.Ps1', '!rite', 'xrite', '*', '?', '[', ']', '`', '``', 'a`', 'zz]x', 'zzx',
    'ß', 'SS', 'ss', 'ſ', 's', 'S', 'K', '\u212a', 'k', 'İ', 'i', 'I', 'ı', 'Σ', 'σ', 'ς', 'ǅ', 'ǆ', 'Ǆ',
    '𐐀', '𐐨', 'Ꭰ', 'ꭰ', '\u1e9e', 'ﬀ', 'ff', 'FF', 'a\nb', '\n', 'Ω', 'ω', '\u2126', 'bbbbb', 'Get-Command',
    'exe', '.exe', 'X.EXE', 'xs', 'xS', 'xſ', '-', 'a-c', 'c',
]


def gen_patterns():
    w = Writer('patterns')
    for p in PATTERNS:
        w.add('is_wildcard_pattern', [p], P.is_wildcard_pattern(p))
        w.add('literal_name', [p], call(P.literal_name, p))
        for cs in (False, True):
            regex = P.wildcard_regex(p, cs)
            w.add('wildcard_match', [p, cs, NAMES], None if regex is None else [regex.match(n) is not None for n in NAMES])
        suffixes = list(D.PROGRAM_EXTENSIONS) + ['', 'x', 'S', 'ss', 'ß', 'ſ', 'K', 'k', '\u212a', 'İ', 'ı', 'σ', 'ς',
                                                 'ǅ', 'ﬀ', 'ff', 'ω', '\u2126', 'a', 'c', 'b']
        w.add('wildcard_may_end_with', [p, suffixes], [P.wildcard_may_end_with(p, s) for s in suffixes])
    w.save()


# -------------------------------------------------------------------------------------------------
# ast
# -------------------------------------------------------------------------------------------------

SNIPPETS = [
    'Get-ChildItem C:\\', 'gci -Recurse C:\\x', '& (\'f1\')', '& $(\'f1\')', '& $cmd', '. $f', '&{ $x }',
    '& { $x } ($x = \'b\')', 'iex "x"', 'global:iex $a', '& global:iex $a', "& 'global:iex' $a",
    'Microsoft.PowerShell.Utility\\Invoke-Expression $a', 'item', 'childitem', 'help', 'date', 'tpm',
    'Zq-Frob', 'Get-Zqfrob', 'using namespace System', 'Using module x',
    'New-Object System.Net.WebClient', 'New-Object -TypeName X', 'New-Object Byte[] 10', 'New-Object X (1, 2)',
    'New-Object X (1)', 'New-Object X 1 2', 'New-Object X $a', 'New-Object $t', "New-Object 'IO.MemoryStream' (,$b)",
    'Set-Variable -Scope Global x 5', 'Set-Variable x \'a\' \'b\'', 'Set-Variable -Value 5', 'Get-Item -Filter x',
    'Get-Variable -ValueOnly', 'Get-Command -N x', 'Get-Variable x -Bogus', 'Write-Output \'a\' \'b\'',
    'Set-Alias q -V Write-Output', 'Copy-Item x y -p', 'Get-Date -c', 'Remove-Item -c', 'Get-Variable @a',
    '\'x\' | zzqf', '$r = \'x\' | Get-Item', '1 | Set-Variable x', 'Set-Content -PSPath x -Value 1',
    'Get-Content -Path:x', 'Get-ChildItem -Recurse:$false', 'Get-ChildItem -Recurse:$true',
    'Get-ChildItem -Recurse:$x', 'Get-Variable -ValueOnly:$false x', 'Get-Variable -ValueOnly $false',
    'Remove-Variable -Name x', 'Remove-Variable -Na x', 'ForEach-Object -Process { 1 }', '% { $_ }',
    'Invoke-Command -ScriptBlock { 1 } -ArgumentList 2', 'Write-Host -Object', 'Write-Host -NoNewline',
    'Set-Variable -Name $n -Value $v', 'nv x 1', 'sal x y', 'function f { [Alias(\'q\', \'r\')] param() 1 }',
    'function g { [System.Management.Automation.AliasAttribute((\'a\', \'b\'), 7, 1.5)] param($x) }',
    'function h { param([Alias(\'p\')] $x) }', 'function k { [CmdletBinding()] param() begin { 1 } end { 2 } }',
    'function m { dynamicparam { } process { $_ } }', 'filter z { $_ }',
    '$x = 1', '$x += 1', '[int]$x = 5', '[string]$q = 5', '$q = [string]5', '$a, $b = 1, 2', '$a, $b = 1, 2, 3',
    '$a, $b = 1', '$b, $c = $x', '$b, $c = $x, 5', '$a, [string]$q = 1, 5', '[ValidateRange(1,5)][int]$x = 1',
    '($x) = 1', '($a, $b) = (1, 2)', '$arr[0] = 1', '$o.p = 1', '$a, $arr[0] = 1, 2', '$null = Get-Item x',
    '$Null = 1 / 0', '[void](1 / $x)', '[System.Void]$x.Foo()', '[Void]5', '$i++', '$i--', '++$i', '($i++)',
    '$x = [char]($x)', '$x, $y = $y, $x', '$x = $y = 1', 'if ($a) { 1 } elseif ($b) { 2 } else { 3 }',
    'while ($x -lt 5) { $x++ }', 'do { 1 } while ($x)', 'do { 1 } until ($x)', 'for ($i = 0; $i -lt 5; $i++) { }',
    'foreach ($x in $y) { $x }', 'switch ($x) { 1 { a } default { b } }', 'switch -regex ($x) { \'a\' { 1 } }',
    'switch -wildcard ($x) { default { 1 } }', 'switch -file x { a { 1 } }', 'switch ($x) { { $_ -gt 1 } { 2 } }',
    'try { 1 } catch [System.Exception] { 2 } finally { 3 }', 'trap { continue }', 'return 5', 'return',
    'throw "x"', 'exit 1', 'break', 'break outer', 'continue', ':outer foreach ($a in $b) { continue outer }',
    '$a -and $b', '$a -or (Get-Item x)', '$a -AND ($b + 1)', '$a -and ($b -or $c.Foo())', '{ $a -and $b }',
    '1 + 2', '1 - $x', '$a * $b', '$a / 0', '$a % 2', '$a -band 1', '$a -shl 2', '-bnot $a', '-not $a', '$a -eq 1',
    '$a -match \'x\'', '[int]\'5\'', '$x.Foo()', '$x.Foo', '$x[0]', '$($x.Foo())', '@(1 / 0)', '{ 1 / 0 }',
    '(1 / 0)', '"a$(1/0)"', '"abc"', '"a$x"', "'abc'", '@"\nx\n"@', "@'\nx\n'@", '$("x")', '$(\'a\')',
    '$($("x"))', '$($(1))', '$(1; 2)', '$()', '(("y"))', '((1))', '()', '0x10', '007', '1.50', '1e3', '2kb', '10L',
    '[Text.Encoding]::UTF8', '[System.Text.Encoding]::Unicode', '[Text.Encoding]::Latin1', '[text.encoding]::$x',
    '[Text.Encoding]::(\'utf8\')', '[Text.Encoding]::Default.GetString($b)', '[Convert]::FromBase64String($s)',
    '[scriptblock]::Create($s)', '[ScriptBlock]::create($s)', '[scriptblock]::($m)($s)', '[scriptblock]::Foo($s)',
    '[System.Management.Automation.ScriptBlock]::Create(\'x\')', '$p.GetScriptBlock()', '$sb.Invoke()',
    '$sb.InvokeReturnAsIs()', '$x.ForEach({ $_ })', '$x.Where({ $_ })', '$x.($m)()', '$x.Foo.Invoke()',
    '$ExecutionContext.InvokeCommand.GetCmdlets.Invoke(\'*w-*ct\')', '$ExecutionContext.InvokeCommand.InvokeScript($c)',
    '$ExecutionContext.SessionState.InvokeCommand.NewScriptBlock($c)', '$PSCmdlet.InvokeCommand.ExpandString($c)',
    '$ic.InvokeScript($c)', '$ExecutionContext.InvokeCommand.GetCommand(\'x\', \'All\')', '$a.InvokeCommand.Foo()',
    '$ExecutionContext.($m).InvokeScript($c)', '$ExecutionContext.InvokeCommand.($m)($c)',
    '[ref]$x', '[REF]$x', '[System.Management.Automation.PSReference]$x', '[ref]5', '$true', '$TRUE', '$global:true',
    '$env:Path', '$env:PATH = 1', '${variable:x}', '${a:b}', '$script:x', '@splat', '$_', '$PSItem',
    'Get-Item x 2>$null', 'Get-Item x | Out-Null', 'Get-Item x | Select-Object -First 1 | Out-Null',
    '$x = Get-Item x', 'if (Get-Item x) { }', '(Get-Item x)', '$(Get-Item x)', 'other $(target)',
    'if ($true) { target }', 'target', 'Get-Process | ForEach-Object { $_.Name }',
    '[int]$x.Foo', '[string][int]$x = 1', '$x = [int][string]$y', 'param($a = 1) $a', '[CmdletBinding()] param() 1',
    'begin { 1 } process { 2 } end { 3 }', 'class C { [int]$x; [void] M() { } }', 'enum E { A = 1 }',
    '"$x" | iex', 'Invoke-Expression -Command $c', 'icm { 1 }', '& (gcm iex) $x', 'Get-Command i*e-e*',
    'Set-Alias zzq Write-*', '$x -is [int]', '$x -as [string]', 'Select-String -Pattern x -Path y',
    'Test-Path C:\\x', 'Resolve-Path x', 'Out-File x', 'Set-Clipboard x', 'Set-Item function:f { 1 }',
    'Start-Sleep 1', 'Start-Sleep -s 1', 'Start-Sleep -Seconds', 'Get-Random -SetSeed 5', 'Get-Random -Max 5 -Min 1',
    'Write-Host -ForegroundColor Red x', 'Write-Host -fore Red x', 'Get-ChildItem -Path x -Filter *.txt -Recurse',
    'Copy-Item -Path a -Destination b -Force', 'Add-Member -Type NoteProperty -Name x -Value 1',
    '$x | Add-Member -MemberType NoteProperty -Name n -Value 1', 'Get-WmiObject Win32_Process',
    'Get-CimInstance -ClassName Win32_Process', 'gwmi win32_process -Filter "x"', 'New-Item -ItemType File x',
    'Get-Member', '$x | gm', 'ls -r', 'dir *.txt', 'cd ..', 'Push-Location x', 'Format-Hex x',
]


def node_index(nodes):
    return {id(n): i for i, n in enumerate(nodes)}


def ix(index, node):
    if node is None:
        return None
    return index.get(id(node), -1)


def gen_ast():
    w = Writer('ast')
    snippets = list(SNIPPETS)
    test_ast = Path(sys.argv[1]) if len(sys.argv) > 1 else Path('test/lib/scripts/ps1/test_ast.py')
    for node in pyast.walk(pyast.parse(test_ast.read_text(encoding='utf8'))):
        if isinstance(node, pyast.Constant) and isinstance(node.value, str) and 0 < len(node.value) < 300:
            if '\n    ' in node.value or node.value.startswith('\n'):
                continue
            snippets.append(node.value)
    snippets = list(dict.fromkeys(snippets))
    strings = list(dict.fromkeys(
        list(D.KNOWN_ALIAS)[::3] + list(D._COMMAND_TABLE)[::17] + [
            '', 'item', 'childitem', 'help', 'date', 'tpm', 'Zq-Frob', 'Get-Zqfrob', 'global:Get-Date',
            'global:script:Get-Date', 'local:x', 'private:x', 'GLOBAL:iex', 'env:x', 'variable:x', 'function:f',
            'a:b:c', 'Microsoft.PowerShell.Utility\\Invoke-Expression', 'x\\global:iex', 'Nope\\gci', 'a\\', '\\',
            'i*e', 'x?', 'a[b', 'a]b', 'ipmo', 'iex', 'IEX', 'gcm', '%', '?', 'foreach', 'where', ':', 'global:',
            'System.Convert', ' System . Convert ', 'SYSTEM.IO.FILE', 'system.', 'systemx', 'Env:Path',
            'variable:', 'env:', 'ß', 'İx', 'ǅ',
        ]))
    for s in strings:
        w.add('strings', [s], [
            A.has_wildcard(s), A.normalize_command_name(s), A.resolve_command_spelling(s), A.implicit_get_retry(s),
            A.normalize_type_expression(s), A.normalize_dotnet_type_name(s), A.variable_key(s),
            A.variable_table_name(s),
        ])
    for written in ['-Na', 'Na', '-name', '-NameFoo', '-', '', '\u2013na', '\u2014NAME', '-n', 'x']:
        for parameter in ['name', 'namespace', 'n', 'value', '']:
            w.add('binds_parameter', [written, parameter], A.binds_parameter(written, parameter))
    for si, src in enumerate(snippets):
        try:
            script = Ps1Parser(src).parse()
        except Exception as error:
            w.raw('snippet', [si, src], ['E', type(error).__name__])
            continue
        nodes = list(script.walk())
        w.raw('snippet', [si, src], len(nodes))
        index = node_index(nodes)

        def X(node):
            return ix(index, node)

        def XL(nodes_):
            return None if nodes_ is None else [X(n) for n in nodes_]

        for ni, node in enumerate(nodes):
            out = []

            def put(name, fn):
                try:
                    value = fn()
                except Exception as error:
                    value = ['E', type(error).__name__]
                out.append([name, value])

            put('get_body', lambda: XL(A.get_body(node)))
            put('get_named_blocks', lambda: XL(A.get_named_blocks(node)))
            put('get_param_block', lambda: X(A.get_param_block(node)))
            put('get_statement_owners', lambda: XL(A.get_statement_owners(node)) if isinstance(node, M.Ps1Code) else None)
            put('string_value', lambda: A.string_value(node))
            put('argument_text', lambda: A.argument_text(node))
            put('unwrap_parens', lambda: X(A.unwrap_parens(node)))
            put('is_builtin_variable', lambda: A.is_builtin_variable(node))
            put('is_builtin_true', lambda: A.is_builtin_variable(node, {'true'}))
            put('encoding_property', lambda: A.encoding_property(node))
            put('is_reference_cast', lambda: A.is_reference_cast(node))
            put('may_be_skipped', lambda: A.may_be_skipped_by_a_short_circuit(node))
            put('is_soft_error_source', lambda: A.is_soft_error_source(node))
            put('raises_caught', lambda: A.raises_a_caught_terminating_error(node))
            put('soft_cleared', lambda: A.is_soft_error_source(node, lambda n: isinstance(n, M.Ps1CastExpression)))
            put('is_void_cast', lambda: A.is_void_cast(node))
            put('is_null_discard', lambda: A.is_null_discard(node))
            put('writes_nothing', lambda: A.writes_nothing_as_a_statement(node))
            put('fault_operand', lambda: X(A.fault_operand(node)))
            put('point_operands', lambda: XL(A.point_operands(node)))
            put('unwrap_assignment_target', lambda: X(A.unwrap_assignment_target(node)))
            put('assignment_target_variables', lambda: XL(A.assignment_target_variables(node)))
            put('assignment_target_is_all_variables', lambda: A.assignment_target_is_all_variables(node))
            put('in_evaluation_order', lambda: XL(list(A.in_evaluation_order(node))))
            put('assignment_of', lambda: X(A.assignment_of(node)))
            put('is_piped_into', lambda: A.is_piped_into(node))
            put('stands_in_a_stream', lambda: A.stands_in_a_stream(node))
            put('is_using_statement', lambda: A.is_using_statement(node))
            if isinstance(node, M.Ps1CommandInvocation):
                put('standalone_command_statement', lambda: X(A.standalone_command_statement(node)))
                put('command_name_literal', lambda: X(A.command_name_literal(node)))
                put('get_command_name', lambda: A.get_command_name(node))
                put('resolve_command_name', lambda: A.resolve_command_name(node))
                put('resolved_command_names', lambda: list(A.resolved_command_names(node)))
                put('extract_new_object', lambda: (lambda r: None if r is None else [r[0], XL(r[1])])(A.extract_new_object(node)))
                put('extract_positional_values', lambda: XL(A.extract_positional_values(node)))
                put('extract_first_positional_string', lambda: A.extract_first_positional_string(node))
                put('is_opaque_dispatch', lambda: A.is_opaque_dispatch(node))
                put('binding_fails', lambda: A.binding_fails(node))
                command = A.resolve_command_name(node) or 'set-variable'
                put('free_positional_values', lambda: XL(A.free_positional_values(node, command)))
                parameters = ['name', 'value', 'recurse', 'valueonly', 'path', 'scope', 'force', 'n', 'literalpath',
                              'filter', 'first', 'object', 'membertype', 'nonewline']
                put('switch_setting', lambda: [A.switch_setting(node, p) for p in parameters])
                put('bound_argument_value', lambda: [X(A.bound_argument_value(node, p)) for p in parameters])
                put('bound_parameter_value', lambda: [X(A.bound_parameter_value(node, command, p)) for p in parameters])
            if isinstance(node, M.Ps1FunctionDefinition):
                put('declared_command_aliases', lambda: A.declared_command_aliases(node))
            if isinstance(node, (M.Ps1MemberAccess, M.Ps1InvokeMember)):
                put('get_member_name', lambda: A.get_member_name(node.member))
                put('member_may_be', lambda: A.member_may_be(node.member, frozenset({'foo', 'invoke'})))
            if isinstance(node, M.Ps1InvokeMember) or node.__class__.__name__ in ('Ps1MemberAccess',):
                put('is_scriptblock_create', lambda: A.is_scriptblock_create(node))
                put('may_create_a_scriptblock', lambda: A.may_create_a_scriptblock(node))
                put('is_scriptblock_invoke', lambda: A.is_scriptblock_invoke(node))
                put('is_execution_context_invoke', lambda: A.is_execution_context_invoke(node))
            if isinstance(node, M.Ps1Variable):
                put('binding_key', lambda: A.binding_key(node))
                put('stored_value', lambda: (lambda r: None if r is None else [X(r.value), r.constraint])(A.stored_value(node)))
                put('target_constraint', lambda: A.target_constraint(node))
                put('target_constraints', lambda: A.target_constraints(node))
            w.raw('node', [si, ni, type(node).__name__], out)
    w.save()


if __name__ == '__main__':
    gen_types()
    gen_commands()
    gen_patterns()
    gen_ast()
