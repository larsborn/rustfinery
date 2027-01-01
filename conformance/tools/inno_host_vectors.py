"""
Writes conformance/core/inno_host_*.jsonl: what refinery.lib.inno.{release, pathfunc, expressions,
constants, wizard, host} compute, for tests/inno_host.rs. The script-less synthetic installers of
temp/inno/E1/corpus (made by temp/inno/E1/make_corpus.py with agent C's writer) are embedded as
base64 so that the test needs no other files.
Run: oracle/.venv/Scripts/python.exe -I conformance/tools/inno_host_vectors.py

An error is {"error": [class, message]}.
"""
import base64
import json
import random
import sys

from pathlib import Path

from refinery.lib.inno import constants, expressions, pathfunc, wizard
from refinery.lib.inno.archive import InnoArchive, _archive_config
from refinery.lib.inno.emulator import IFPSEmulatorConfig
from refinery.lib.inno.host import HostSetup, SetupConstants, architecture
from refinery.lib.inno.release import SetupRelease
from refinery.lib.inno.wizard import CheckList, CheckOperation, StandIns, TextBox, TEditCharCase, WizardForm

sys.setrecursionlimit(5000)
rng = random.Random(4711)
ROOT = Path(__file__).parent.parent.parent
OUT = ROOT / 'conformance' / 'core'
CORPUS = ROOT / 'temp' / 'inno' / 'E1' / 'corpus'


class Writer:
    def __init__(self, name):
        self.name = name
        self.rows = []

    def add(self, fn, args, result):
        self.rows.append(json.dumps({'fn': fn, 'args': args, 'result': result}, ensure_ascii=False, separators=(',', ':')))

    def close(self):
        path = OUT / F'inno_host_{self.name}.jsonl'
        path.write_text(''.join(r + '\n' for r in self.rows), encoding='utf8', newline='\n')
        print(path.name, len(self.rows))


def err(e):
    return {'error': [type(e).__name__, str(e)]}


def call(fn, *args, **kwargs):
    try:
        return {'ok': fn(*args, **kwargs)}
    except RecursionError as e:
        return {'error': ['RecursionError', 'maximum recursion depth exceeded']}
    except Exception as e:
        return err(e)


# ---------------------------------------------------------------------------------------------
# release

def release_vectors(w: Writer):
    versions = [(5, 5, 0), (6, 0, 0), (6, 1, 1), (6, 4, 3), (7, 0, 0), (5, 1, 11), (6, 5, 0), (6, 6, 0)]
    for _ in range(400):
        lowest = list(rng.choice(versions))
        below = rng.choice([None, list(rng.choice(versions)), [lowest[0], lowest[1], lowest[2] + 1]])
        sources = []
        for _ in range(rng.randrange(0, 3)):
            if rng.random() < 0.3:
                sources.append(None)
            else:
                lo = list(rng.choice(versions))
                sources.append([lo, rng.choice([None, list(rng.choice(versions))])])
        queries = [list(rng.choice(versions)) for _ in range(rng.randrange(1, 5))]
        log = []

        def source(k, spec):
            def read():
                log.append(k)
                return None if spec is None else (tuple(spec[0]), None if spec[1] is None else tuple(spec[1]))
            return read
        release = SetupRelease(tuple(lowest), None if below is None else tuple(below),
                               *(source(k, s) for k, s in enumerate(sources)))
        results = []
        for q in queries:
            r = call(release.since, tuple(q))
            results.append([r, str(release), list(log)])
        w.add('release', {'lowest': lowest, 'below': below, 'sources': sources, 'queries': queries}, results)
    for code in (0x07000000, 0x87000100, 0x06050400, 0x7F7F7F7F):
        r = SetupRelease.of_compiled_code(code)
        w.add('of_compiled_code', {'code': code}, [str(r), list(r.exact or ())])
    w.add('current', {}, [str(SetupRelease.current()), SetupRelease.current().is_current])


# ---------------------------------------------------------------------------------------------
# pathfunc

PATH_PARTS = ['a', 'b.txt', '.', '..', '...', 'x.', ' ', 'c ', 'con', 'NUL.txt', 'com1', 'lpt\u00b9', 'é', 'dir',
              '\\', '\\', '/', '\\\\', ':', 'C:', 'd:', '?', '\\\\?\\', '\\\\.\\', 'server', 'share', 'UNC', '.ext',
              '..\\', 'a b', '\t', '*']
FOLDERS = ['C:\\Users\\x', 'C:\\', 'D:\\work\\sub', '\\\\srv\\share\\dir', '\\\\srv\\share', '\\\\srv', 'C:']


def random_path():
    return ''.join(rng.choice(PATH_PARTS) for _ in range(rng.randrange(0, 7)))


def pathfunc_vectors(w: Writer):
    fixed = ['', ' ', 'C:', 'C:\\', 'C:\\a\\b.txt', 'C:a', 'c:..\\x', '\\a', '\\\\', '\\\\srv', '\\\\srv\\sh',
             '\\\\srv\\sh\\', '\\\\srv\\sh\\a\\..\\..\\b', '\\\\?\\C:\\x', '\\\\.\\pipe', 'a\\b\\', 'a.\\b',
             'a\\b. . ', 'x\\con', 'x\\con.txt', 'x\\COM1:', 'a//b', '\\\\\\a', 'a\\.\\b\\..\\c', '...', 'a\\...\\b',
             'C:\\a\\b.tar.gz', '\\\\?\\UNC\\srv\\sh\\x', '\\\\.\\C:\\y', '//srv/sh/x', 'D:rel\\p']
    paths = fixed + [random_path() for _ in range(700)]
    for p in paths:
        for f in (pathfunc.PATH_FUNC_6, pathfunc.PATH_FUNC_7):
            i7 = f.inno7
            res = {
                'drive0': call(f.drive_part_length, p, False),
                'drive1': call(f.drive_part_length, p, True),
                'path0': call(f.path_part_length, p, False),
                'path1': call(f.path_part_length, p, True),
                'ext_pos': call(f.extension_position, p),
                'change_ext': call(f.change_ext, p, '.new'),
                'extract_dir': call(f.extract_dir, p),
                'extract_drive': call(f.extract_drive, p),
                'extract_ext': call(f.extract_ext, p),
                'extract_name': call(f.extract_name, p),
                'extract_path': call(f.extract_path, p),
                'normalize': call(f.normalize_slashes, p),
                'tidy_dir': call(f.tidy_up_dir_name, p),
                'tidy_group': call(f.tidy_up_group_name, p),
                'unless_root': call(f.remove_backslash_unless_root, p),
                'add': call(f.add_backslash, p),
                'remove': call(f.remove_backslash, p),
            }
            folder = rng.choice(FOLDERS)
            res['expand'] = [folder, call(f.expand, p, folder)]
            other = rng.choice(paths)
            res['relative'] = [other, call(f.extract_relative_path, p, other), call(f.extract_relative_path, other, p)]
            w.add('pathfunc', {'path': p, 'inno7': i7}, res)
        folder = rng.choice(FOLDERS)
        w.add('full_path_name', {'path': p, 'folder': folder},
              [call(pathfunc.full_path_name, p, folder), call(pathfunc.expand_file_name, p, folder)])
        tidy = pathfunc.PATH_FUNC_6.tidy_up_dir_name(p)
        w.add('valid', {'path': tidy}, [
            [call(pathfunc.valid_dir_name, tidy, u, r) for u in (False, True) for r in (False, True)],
            call(pathfunc.valid_group_name, tidy)])
    for p in ['C:\\x', 'C:\\', 'C:', 'c:\\a b\\c', '\\\\s\\h', '\\\\s', '1:\\x', 'ß:\\x', 'C:\\a\\..', 'C:\\a?',
              'C:\\a\x01', 'C:\\ a', 'C:\\a \\b', 'x' * 250, 'Grp\\Sub', 'G:r', '']:
        w.add('valid', {'path': p}, [
            [call(pathfunc.valid_dir_name, p, u, r) for u in (False, True) for r in (False, True)],
            call(pathfunc.valid_group_name, p)])


# ---------------------------------------------------------------------------------------------
# expressions

EXPR_TOKENS = ['a', 'b', 'Foo', 'x64', 'not', 'and', 'or', 'NOT', 'True', 'false', '(', ')', ',', "'s'", "'it''s'",
               '12', '99999999999', 'ExpandConstant', "ExpandConstant('{app}')", 'f(1)', "g('x', 2, true)", ' ',
               '\t', '\\', 'x\\y', '_', '$', "'open", '\0', 'win64', 'arm64', 'x86compatible', 'bogus']


class Identifier:
    def __init__(self):
        self.log = []

    def __call__(self, name, parameters):
        self.log.append([name, [p if not isinstance(p, bool) else {'bool': p} for p in parameters]])
        return (sum(map(ord, name)) + len(parameters)) % 3 != 0
        yield


def expand(text):
    return F'X({text})'
    yield


def run_generator(gen):
    try:
        next(gen)
    except StopIteration as stop:
        return {'ok': stop.value}
    except RecursionError:
        return {'error': ['RecursionError', 'maximum recursion depth exceeded']}
    except Exception as e:
        return err(e)
    return {'error': ['yielded', '']}


def gen_expr(depth=0):
    r = rng.random()
    if depth > 3 or r < 0.35:
        name = rng.choice(['a', 'b', 'Foo', 'x64', 'win64', 'arm64', 'x86compatible', 'IsAdmin', 'c_1', 'd\e'])
        if rng.random() < 0.3:
            params = [rng.choice(["'s'", '12', 'true', 'False', "ExpandConstant('{app}')", "'q''t'"]) for _ in range(rng.randrange(0, 4))]
            name = F"{name}({', '.join(params)})"
        return name
    if r < 0.5:
        return 'not ' + gen_expr(depth + 1)
    if r < 0.65:
        return '(' + gen_expr(depth + 1) + ')'
    op = rng.choice([' and ', ' or ', ' ', ' AND ', ' Or '])
    return gen_expr(depth + 1) + op + gen_expr(depth + 1)


def expressions_vectors(w: Writer):
    texts = ['', 'a', 'a and b', 'not a or b', '(a or b) and not c', 'a b c', "f('x', 1, true)", 'f(', 'f(1,)',
             "f(ExpandConstant('{app}'))", 'f(g)', 'f(1,2,3,4,5,6,7,8,9,10,11)', "'s'", 'a and', 'a)', '99999999999',
             "f(99999999999)", "f('unterminated", "f('a\nb')", 'a $ b', 'x64 or arm64', 'win64 and not x86compatible',
             'bogus', 'a\0 garbage', '((a))', 'not not a']
    texts += [''.join(rng.choice(EXPR_TOKENS) + rng.choice(['', ' ']) for _ in range(rng.randrange(1, 9))) for _ in range(1500)]
    texts += [gen_expr() for _ in range(1500)]
    for text in texts:
        for rules_name in ('CHECK', 'INSTALL', 'NAMES'):
            rules = getattr(expressions, rules_name)
            for with_expand in (False, True):
                identifier = Identifier()
                result = run_generator(expressions.evaluate(text, identifier, rules, expand if with_expand else None))
                w.add('evaluate', {'text': text, 'rules': rules_name, 'expand': with_expand},
                      {'result': result, 'log': identifier.log})
        for x64 in (False, True):
            w.add('decide', {'text': text, 'x64': x64}, call(expressions.decide, text, lambda n: architecture(n, x64)))
    for depth in (10, 100, 300):
        text = '(' * depth + 'a' + ')' * depth
        w.add('decide', {'text': text, 'x64': True, 'always': True}, call(expressions.decide, text, lambda n: True))


# ---------------------------------------------------------------------------------------------
# constants

class FakeHost:
    def __init__(self, release, admin, win64):
        self.release = release
        self.admin = admin
        self.win64 = win64
        self.log = []

    def constant(self, name, original):
        self.log.append(['constant', name, original])
        if name == 'tmp':
            raise constants.ConstantError('no tmp here')
        return F'<{name}|{original}>' if name != 'app' else 'C:\\App\\'

    def environment(self, name, has_default):
        self.log.append(['environment', name, has_default])
        return '' if name.startswith('E') else F'%{name}%'

    def registry(self, root, view, key):
        self.log.append(['registry', root, view, key])
        return 'Yes' in key

    def registry_value(self, root, view, key, value, default):
        self.log.append(['registry_value', root, view, key, value, default])
        return F'R[{value}]'

    def ini_value(self, file, section, key, default):
        self.log.append(['ini_value', file, section, key, default])
        return default or 'INI'

    def parameter(self, name, default):
        self.log.append(['parameter', name, default])
        return F'P[{name}={default}]'

    def custom_message(self, name):
        self.log.append(['custom_message', name])
        return None if name.startswith('X') else F'msg[{name}]%1/%2/%9%%'

    def format_message(self, message, arguments):
        self.log.append(['format_message', message, arguments])
        return constants.fmt_message(message, arguments)

    def drive(self, path):
        self.log.append(['drive', path])
        return F'D({path})'


RELEASES = {
    '5.5.0': lambda: SetupRelease.exactly((5, 5, 0)),
    '5.6.1': lambda: SetupRelease.exactly((5, 6, 1)),
    '6.0.0': lambda: SetupRelease.exactly((6, 0, 0)),
    '6.1.1': lambda: SetupRelease.exactly((6, 1, 1)),
    '6.4.0': lambda: SetupRelease.exactly((6, 4, 0)),
    'current': SetupRelease.current,
    'range': lambda: SetupRelease((5, 5, 0), (6, 2, 0)),
}

CONST_PARTS = ['{', '}', '{{', 'app', 'tmp', 'pf', 'autopf', 'autocf32', 'sendto', 'hwnd', 'userpf', 'cf', '\\', ',', '|',
               '%', '%41', '%4', 'reg:', 'HKLM', 'HKCU32', 'HKLM64', 'HKXX', 'Yes', 'ini:', 'param:', 'code:', 'drive:',
               'cm:', 'X', 'Msg', 'foo', 'unknown', ' ', 'a', 'Evar', 'var', 'sysnative', 'commonfonts', 'fonts']
FIXED_TEXTS = ['', 'plain', '{app}', '{app}\\x', '{app}\\\\x', '{{app}', '{app', '{}', '{\\}', '{tmp}', '{pf}', '{autopf}',
               '{autocf32}', '{autopf64}', '{sendto}', '{hwnd}', '{userpf}', '{%var}', '{%Evar|def{app}}', '{%v%41r}',
               '{%v%4r}', '{reg:HKLM\\Soft,Val|def}', '{reg:HKLM\\Yes,Val%2C|def}', '{reg:HKCU32\\Yes,V}', '{reg:HKLM64\\K,V}',
               '{reg:HKXX\\K,V}', '{reg:\\K,V}', '{reg:HKLM\\K}', '{reg:HKLM}', '{ini:f,s,k|d}', '{ini:f,s,k}', '{ini:,s,k}',
               '{ini:f,s}', '{param:p|d}', '{param:p%zz}', '{code:F|d}', '{code:F}', '{drive:{app}}', '{cm:Msg}',
               '{cm:Msg,a,b}', '{cm:Msg,1,2,3,4,5,6,7,8,9,10,11}', '{cm:X}', '{cm:Msg,{app}}', '{cm:Msg,a%2Cb}',
               '{foo}', '{unknown}', '{commonfonts}', '{fonts}', '{a{b}c}', '{a{{b}c}']


def constants_vectors(w: Writer):
    texts = FIXED_TEXTS + [''.join(rng.choice(CONST_PARTS) for _ in range(rng.randrange(1, 10))) for _ in range(1200)]
    for t in texts:
        starts = [k for k, c in enumerate(t) if c == '{']
        w.add('parse', {'text': t}, {
            'skip': [[k, constants.skip_past_constant(t, k)] for k in starts],
            'position': [[c, constants.constant_position(c, t)] for c in ',|\\%'],
            'split': [[c, list(constants.split_constant_parameter(t, c))] for c in ',|\\'],
            'decode': constants.decode_percent_escapes(t),
            'fmt': constants.fmt_message(t, ['A', 'B', 'C']),
        })
    for t in texts:
        for release_name in RELEASES:
            for admin in (False, True):
                win64 = rng.random() < 0.5
                host = FakeHost(RELEASES[release_name](), admin, win64)
                custom = {'foo': 'FOO'} if rng.random() < 0.5 else None
                with_code = rng.random() < 0.5

                def run_code(function, default):
                    host.log.append(['run_code', function, default])
                    return F'code({function},{default})'
                    yield
                result = run_generator(constants.expand_constants(t, host, custom, run_code if with_code else None))
                w.add('expand', {'text': t, 'release': release_name, 'admin': admin, 'win64': win64,
                                 'custom': custom, 'code': with_code}, {'result': result, 'log': host.log})
    for m in ['%1', '%%1', '%1%2%3', '%0', '%a', '100%', '%9', '%%%', '%1%%2']:
        w.add('fmt_message', {'text': m}, [constants.fmt_message(m, []), constants.fmt_message(m, ['x', 'y'])])


# ---------------------------------------------------------------------------------------------
# wizard

def checklist_vectors(w: Writer):
    for _ in range(500):
        cl = CheckList('L', require_radio_selection=rng.random() < 0.5)
        ops = []
        states = []
        for _ in range(rng.randrange(1, 14)):
            kind = rng.choice(['box', 'box', 'radio', 'radio', 'group', 'check', 'check', 'set', 'touch'])
            if kind == 'box':
                op = ['box', rng.randrange(0, 4), rng.random() < 0.5, rng.random() < 0.8, rng.random() < 0.5, rng.random() < 0.5]
                r = call(lambda: cl.add_check_box(op[1], op[2], op[3], op[4], op[5], len(cl)))
            elif kind == 'radio':
                op = ['radio', rng.randrange(0, 4), rng.random() < 0.5, rng.random() < 0.8]
                r = call(lambda: cl.add_radio_button(op[1], op[2], op[3], len(cl)))
            elif kind == 'group':
                op = ['group']
                r = call(cl.add_group)
            elif kind == 'check':
                op = ['check', rng.randrange(0, len(cl) + 1), rng.randrange(0, 3)]
                r = call(cl.check, op[1], CheckOperation(op[2]))
            elif kind == 'set':
                op = ['set', rng.randrange(0, len(cl) + 1), rng.random() < 0.5]
                r = call(cl.set_checked, op[1], op[2])
            else:
                op = ['touch']
                cl.known = False
                r = {'ok': None}
            if 'error' in r and r['error'][0] == 'EmulatorEndless':
                ops.append(op)
                states.append([r, None])
                break
            ops.append(op)
            snapshot = [[int(i.state), i.parent, i.run, list(i.children), i.level] for i in cl.items]
            queries = [[call(cl.checked, k), call(cl.enabled, k), call(lambda: int(cl.state(k)))] for k in range(0, len(cl) + 1)]
            states.append([r, snapshot, queries, list(cl.entries()), list(cl.unchecked_entries())])
        w.add('checklist', {'radio': cl.require_radio_selection, 'ops': ops}, states)


def wizard_vectors(w: Writer):
    texts = ['', 'a', 'a,b', ' a , b ', '"a b",c', '"a""b"', 'a,', 'a, ', ',', '""', '"unterminated', 'a\0b,c', 'a b c',
             '\t', 'é,"ü x"', ',,', 'a,,b']
    texts += [''.join(rng.choice(['a', 'b', ',', ' ', '"', '""', '\0', 'x y', '\t']) for _ in range(rng.randrange(0, 8))) for _ in range(300)]
    for t in texts:
        names = wizard.comma_strings(t)
        w.add('comma', {'text': t}, [names, wizard.comma_text(names), wizard.without_accelerators(t),
                                     wizard.same_text(t, t.upper()), wizard.same_text(t, t.swapcase())])
    for names in [[], [''], ['a'], ['a b', 'c'], ['"q"', ''], ['x,y']]:
        w.add('comma_text', {'names': names}, wizard.comma_text(names))
    for a, b in [('abc', 'ABC'), ('é', 'É'), ('a', 'b'), ('Ab', 'aB'), ('ß', 'SS'), ('', '')]:
        w.add('same_text', {'a': a, 'b': b}, wizard.same_text(a, b))
    for _ in range(300):
        init = rng.choice(['', 'Hello', 'ßtraße', None, 'aBc'])
        box = TextBox('B', 'stand', init)
        ops = []
        out = []
        for _ in range(rng.randrange(1, 10)):
            kind = rng.choice(['set', 'clear', 'case', 'touched', 'select', 'replace', 'clear_selection'])
            if kind == 'set':
                op = [kind, rng.choice(['', 'Hello', 'ẞig', 'ﬀ', 'Hello'])]
                r = box.set_text(op[1])
            elif kind == 'clear':
                op = [kind]
                r = box.clear()
            elif kind == 'case':
                op = [kind, rng.randrange(0, 3)]
                r = box.set_case(TEditCharCase(op[1]))
            elif kind == 'touched':
                op = [kind]
                r = box.touched()
            elif kind == 'select':
                op = [kind, rng.randrange(-3, 8), rng.randrange(-3, 8)]
                r = box.select(op[1], op[2])
            elif kind == 'replace':
                op = [kind, rng.choice(['', 'X', 'yz', 'ß'])]
                r = box.replace_selection(op[1])
            else:
                op = [kind]
                r = box.clear_selection()
            ops.append(op)
            out.append([r, box.known, box.text, box.selection_start, box.selection_length, box.selected_text])
        w.add('textbox', {'init': init, 'ops': ops}, out)


# ---------------------------------------------------------------------------------------------
# host

CONFIGS = {
    'archive': {},
    'x86': {'x64': False},
    'user': {'admin': False},
    'vista': {'windows_os_version': [6, 0, 6000]},
    'xp': {'windows_os_version': [5, 1, 2600]},
    'german': {'language': 'german'},
    'french_lcid': {'lcid': 0x040C, 'language': 'xx'},
    'chinese': {'lcid': 0x0804, 'language': 'xx'},
    'env': {'environment': {'PATH': 'C:\\env', 'TEMP': 'C:\\T'}},
}


def make_config(name):
    cfg = _archive_config()
    for key, value in CONFIGS[name].items():
        setattr(cfg, key, tuple(value) if isinstance(value, list) else value)
    return cfg


HOST_TEXTS = [
    '{app}', '{tmp}', '{group}', '{groupname}', '{uninstallexe}', '{language}', '{userinfoname}', '{userinfoorg}',
    '{userinfoserial}', '{commonpf}', '{commoncf}', '{dao}', '{dotnet20}', '{dotnet40}', '{commonpf64}', '{dotnet4064}',
    '{userpf}', '{usercf}', '{usersavedgames}', '{commondesktop}', '{commonprograms}', '{commonappdata}', '{autopf}',
    '{autoprograms}', '{pf}', '{cf}', '{sendto}', '{fonts}', '{%PATH}', '{%NOPE}', '{%NOPE|dflt}', '{cm:MyDir,z}',
    '{cm:mydir}', '{cm:Other}', '{cm:Missing}', '{drive:C:\\x}', '{drive:\\\\s\\h\\x}', '{reg:HKLM\\K,V|d}',
    '{ini:a,b,c|d}', '{param:x|y}', '{code:F|d}', '{src}', '{srcexe}', '{sd}', '{sys}', '{syswow64}', '{sysnative}',
    '{hwnd}', '{wizardhwnd}', '{log}', '{computername}', '{username}', '{sysuserinfoname}', '{cmd}', '{win}',
    '{localappdata}', '{userfonts}', '{commonfonts}', '{usertemplates}', '{commontemplates}', '{commonstartup}',
    '{userstartmenu}', '{commonfavorites}', '{unknown}', '{app}\\sub\\file.txt',
]


def host_vectors(w: Writer):
    for path in sorted(CORPUS.glob('*.exe')):
        data = path.read_bytes()
        w.add('installer', {'name': path.name}, base64.b64encode(data).decode())
        archive = InnoArchive(data)
        for config_name in CONFIGS:
            config = make_config(config_name)
            try:
                setup = HostSetup.of_installer(archive, config)
            except Exception as e:
                w.add('host', {'name': path.name, 'config': config_name}, err(e))
                continue
            fields = {}
            for field in ('language', 'language_name', 'restart_manager', 'always_restart', 'header_password',
                          'welcome_page_disabled', 'license_text', 'info_before_text', 'user_info_page',
                          'dir_page_disabled', 'group_page_disabled', 'ready_page_disabled', 'ready_memo_disabled',
                          'info_after_text', 'finished_page_disabled', 'admin_install_mode', 'always_use_personal_group',
                          'always_show_dir_on_ready_page', 'always_show_group_on_ready_page', 'allow_unc_path',
                          'allow_root_directory'):
                fields[field] = getattr(setup, field)
            fields['platform'] = setup.platform.value
            fields['install_mode'] = [setup.install_mode.bits64, setup.install_mode.reason]
            for d in ('uninstallable', 'uninstall_key', 'changes_environment', 'changes_associations'):
                fields[d] = list(getattr(setup, d))
            fields['messages'] = setup.messages is not None
            fields['custom'] = [setup.custom_message(n) for n in ('MyDir', 'mydir', 'MYDIR', 'Other', 'Missing')]
            fields['message'] = [setup.message(k) for k in range(-1, 300, 7)]
            from refinery.lib.inno.archive import SetupMessageName
            fields['named'] = [setup.named_message(n) for n in SetupMessageName]
            from refinery.lib.inno.emulation import InternalError
            fields['error_text'] = [setup.error_text(InternalError('why')), setup.error_text(ValueError('plain'))]
            for prop in ('page_changes_only', 'prepares_with_selection', 'registers_close_applications_resources',
                         'evaluates_change_directives', 'downloads_archives', 'download_tests_components_as_tasks',
                         'run_working_dir_always'):
                fields[prop] = call(getattr, setup, prop)
            fields['path_func'] = call(lambda: setup.path_func.inno7)
            fields['control_word'] = call(lambda: setup.runtime(__import__('refinery.lib.inno.delphi.numbers', fromlist=['x']).FormatSettings()).control_word)
            fields['release'] = str(setup.release)
            w.add('host', {'name': path.name, 'config': config_name}, fields)
            form = WizardForm(StandIns.of(config), uninstallable=setup.uninstallable.answer is not False)
            try:
                host = SetupConstants(setup, config, form)
            except Exception as e:
                w.add('constants', {'name': path.name, 'config': config_name}, err(e))
                continue
            results = []
            for text in HOST_TEXTS:
                results.append(run_generator(host.expand(text)))

                def run_code(function, default):
                    return F'code[{function}|{default}]'
                    yield
                results.append(run_generator(host.expand(text, run_code, {'unknown': 'KNOWN'})))
            w.add('constants', {'name': path.name, 'config': config_name, 'texts': HOST_TEXTS}, results)
        w.add('archive_release', {'name': path.name}, [str(archive.release), archive.setup_program_release and list(archive.setup_program_release)])


def main():
    w = Writer('release')
    release_vectors(w)
    w.close()
    w = Writer('pathfunc')
    pathfunc_vectors(w)
    w.close()
    w = Writer('expressions')
    expressions_vectors(w)
    w.close()
    w = Writer('constants')
    constants_vectors(w)
    w.close()
    w = Writer('wizard')
    checklist_vectors(w)
    wizard_vectors(w)
    w.close()
    w = Writer('host')
    host_vectors(w)
    w.close()


if __name__ == '__main__':
    main()
