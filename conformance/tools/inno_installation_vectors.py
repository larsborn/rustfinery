"""
Writes conformance/core/inno_installation*.jsonl: traces of refinery.lib.inno.installation.Installation
driven by a scripted fake ScriptHost (no emulator), for tests/inno_installation.rs.

The fake host answers every call of the script from a table keyed by the scenario and the result
type of the call, and fails some calls and expansions by counters, so that the Rust test, whose
fake host follows the same rules, reproduces the run exactly. Each record of the trace is one
interaction of the procedure with its host; the final state of the wizard and of the installed
paths closes the trace.

Corpus: installers in temp/inno/corpus/real, temp/inno/E1/corpus and temp/inno/corpus/synthetic
(by relative path; the test skips files that are missing locally). Installers without a script get
an empty script.

Run: oracle/.venv/Scripts/python.exe -I conformance/tools/inno_installation_vectors.py
"""
import json
import random
import sys

from pathlib import Path
from types import SimpleNamespace

from refinery.lib.inno import CaseInsensitiveDict
from refinery.lib.inno.archive import InnoArchive
from refinery.lib.inno.delphi.errors import DelphiException
from refinery.lib.inno.emulation import AbortEmulation
from refinery.lib.inno.emulator import IFPSEmulatorConfig
from refinery.lib.inno.host import HostSetup, machine_folders
from refinery.lib.inno.installation import (
    ArgumentKind,
    CurrentFolder,
    InstalledPaths,
    Installation,
    SetupEntries,
    installs_on,
    user_info_edit_change,
)
from refinery.lib.inno.pascal import IFPSException
from refinery.lib.inno.wizard import SetupHandler, StandIns, WizardForm

sys.setrecursionlimit(5000)
ROOT = Path(__file__).parent.parent.parent
OUT = ROOT / 'conformance' / 'core'
TEMP = 'C:\\Windows\\Temp\\IS-TEST'
SYNTHETIC_DIRS = ('records', 'scripts', 'options', 'reveal', 'pwd', 'languages', 'versions', 'real')
SCENARIOS = ('plain', 'yes', 'errors', 'interactive', 'abort', 'bare')
MAX_TRACE = 3000


def make_config(scenario):
    config = IFPSEmulatorConfig()
    config.temp_path = TEMP
    if scenario in ('interactive', 'errors'):
        config.wizard_silent = False
    return config


def answer(scenario, kind):
    if kind is None:
        return None
    yes = scenario in ('yes', 'interactive')
    if kind is ArgumentKind.Boolean:
        return yes
    if kind is ArgumentKind.Integer:
        return 1 if yes else 0
    if kind is ArgumentKind.String:
        return 'answer' if yes else ''
    return None


def arg_repr(value):
    return repr(value)


class FakeHost:

    def __init__(self, archive, ifps, config, scenario):
        self.scenario = scenario
        self.config = config
        if scenario == 'bare':
            self.setup = setup = HostSetup.of_bare_script(ifps.platform, config)
        else:
            self.setup = setup = HostSetup.of_installer(archive, config)
        self.ifps = ifps
        self.symbols = CaseInsensitiveDict()
        for pfn in ifps.functions:
            self.symbols[pfn.name] = pfn
        self.machine_folders = machine_folders(setup, config)
        self.wizard_form = WizardForm(
            StandIns.of(config),
            walked=True,
            entries_known=setup.setup_info is not None,
            uninstallable=setup.uninstallable.answer is not False,
        )
        self.wizard_form.needs_restart = setup.always_restart
        self._current_folder = CurrentFolder(setup.path_func.extract_dir(config.executable))
        self.installed = InstalledPaths(self._current_folder)
        self._file = None
        self.trace = []
        self.calls = 0
        self.expansions = 0

    def log(self, *record):
        if len(self.trace) < MAX_TRACE:
            self.trace.append(list(record))

    @property
    def current_file(self):
        return self._file

    @current_file.setter
    def current_file(self, value):
        self._file = value
        self.log('file', None if value is None else [value.destination, value.source])

    @property
    def current_folder(self):
        return self._current_folder

    @property
    def temporary_directory(self):
        return TEMP

    def _answer(self, call):
        self.calls += 1
        n = self.calls
        if self.scenario == 'errors' and n % 3 == 2:
            raise IFPSException(F'boom {n}')
        if self.scenario == 'abort' and n == 25:
            raise AbortEmulation('stopped by the fake host')
        return answer(self.scenario, call.result)

    def call_from_setup(self, function, arguments, call):
        self.log('call', function.name, [arg_repr(a) for a in arguments], str(call))
        return self._answer(call)
        yield

    def call_by_name(self, name, arguments, call):
        self.log('name', name, [arg_repr(a) for a in arguments], str(call))
        if self.symbols.get(name) is None:
            raise DelphiException('Script error: Could not call proc')
        return self._answer(call)
        yield

    def expand(self, text, custom=None):
        self.log('expand', text, None if custom is None else dict(custom))
        self.expansions += 1
        n = self.expansions
        if self.scenario == 'errors':
            if n % 10 == 4:
                raise DelphiException(F'dex {n}')
            if n % 10 == 9:
                raise NotImplementedError(F'gap {n}')
            if n % 10 == 7:
                raise IFPSException(F'ifps {n}')
        return text.replace('{app}', 'C:\\Program Files\\App').replace('{tmp}', TEMP)
        yield

    def check_time(self):
        self.log('tick')

    def registry_key_exists(self, key):
        self.log('registry', key)
        return False

    def text_changed(self, box):
        self.log('changed', box.name)
        if box.on_change is SetupHandler.UserInfoEditChange:
            yield from user_info_edit_change(self, box)


def state(host: FakeHost, installation: Installation):
    w = host.wizard_form
    return {
        'folder': w.folder,
        'group': w.group,
        'uninstaller': w.uninstaller,
        'user': [w.user_info_name, w.user_info_org, w.user_info_serial],
        'boxes': [b.text for b in (w.dir_edit, w.group_edit, w.user_info_name_edit, w.user_info_org_edit,
                                   w.user_info_serial_edit, w.password_box)],
        'flags': [w.needs_restart, w.done, w.visible, w.password_entered, w.serial_accepted, w.created],
        'current': int(w.current),
        'type_index': w.type_index,
        'components': [c.Name for c in w.components.entries()],
        'tasks': [t.Name for t in w.tasks.entries()],
        'run_list': [n for n, _ in w.run_list.entries()],
        'files': sorted(host.installed._files),
        'directories': sorted(host.installed._directories),
        'downloaded': sorted([k, v] for k, v in installation.downloaded.items()),
        'folder_now': host.current_folder.path,
    }


def corpus():
    files = []
    for path in sorted((ROOT / 'temp' / 'inno' / 'corpus' / 'real').glob('*.exe')):
        files.append(path)
    for path in sorted((ROOT / 'temp' / 'inno' / 'E1' / 'corpus').glob('*.exe')):
        files.append(path)
    for name in SYNTHETIC_DIRS:
        for path in sorted((ROOT / 'temp' / 'inno' / 'corpus' / 'synthetic' / name).glob('*.exe')):
            files.append(path)
    return files


def empty_ifps():
    return SimpleNamespace(functions=[])


def run_vectors():
    rows = []
    skipped = 0
    for path in corpus():
        rel = path.relative_to(ROOT).as_posix()
        try:
            archive = InnoArchive(path.read_bytes())
            info = archive.setup_info
            ifps = archive.ifps
        except Exception:
            skipped += 1
            continue
        if info is None:
            skipped += 1
            continue
        for scenario in SCENARIOS:
            if scenario == 'bare' and ifps is None:
                continue
            config = make_config(scenario)
            try:
                host = FakeHost(archive, ifps or empty_ifps(), config, scenario)
            except Exception as e:
                rows.append({'file': rel, 'scenario': scenario, 'setup_error': [type(e).__name__, str(e)]})
                continue
            entries = None if scenario == 'bare' else SetupEntries.of(
                info, config.windows_os_version, config.windows_sp_version)
            password = 'secret' if scenario in ('yes', 'interactive') else ''
            test = (lambda t: t == 'secret') if scenario == 'yes' else None
            installation = Installation(host, entries, password, test)
            error = None
            try:
                for event in installation.run():
                    host.log('report', str(event))
            except RecursionError:
                error = ['RecursionError', 'maximum recursion depth exceeded']
            except Exception as e:
                error = [type(e).__name__, str(e)]
            rows.append({
                'file': rel,
                'scenario': scenario,
                'script': ifps is not None,
                'trace': host.trace,
                'truncated': len(host.trace) >= MAX_TRACE,
                'error': error,
                'state': state(host, installation),
            })
    return rows, skipped


def installs_on_vectors():
    rng = random.Random(1234)
    rows = []
    def ver():
        return [rng.choice([0, 4, 5, 6, 10]), rng.choice([0, 1, 2, 3]), rng.choice([0, 1, 2600, 7600, 10240, 22000])]
    for _ in range(3000):
        low, high = ver(), (ver() if rng.random() < 0.6 else [0, 0, 0])
        lsp = [rng.choice([0, 1, 2]), rng.choice([0, 1])]
        hsp = [rng.choice([0, 1, 2]), rng.choice([0, 1])]
        os = tuple(ver())
        sp = (rng.choice([0, 1, 2, 3]), rng.choice([0, 1]))
        nt = lambda v: SimpleNamespace(Major=v[0], Minor=v[1], Build=v[2])
        rng_ = SimpleNamespace(
            Min=SimpleNamespace(NT=nt(low), ServicePackMajor=lsp[0], ServicePackMinor=lsp[1]),
            Max=SimpleNamespace(NT=nt(high), ServicePackMajor=hsp[0], ServicePackMinor=hsp[1]),
        )
        rows.append({'low': low, 'lsp': lsp, 'high': high, 'hsp': hsp, 'os': list(os), 'sp': list(sp),
                     'result': installs_on(rng_, os, sp)})
    return rows


def paths_vectors():
    rng = random.Random(99)
    rows = []
    names = ['C:\\App\\a.txt', 'C:\\App\\b.TXT', 'c:/app/sub/c.dll', 'rel\\x.ini', '\\\\srv\\share\\d.exe',
             'C:\\App\\', 'D:file.bin', 'C:\\App\\sub\\', 'C:\\App\\a.txt.bak', '..\\up.txt', 'C:\\Ä\\ö.txt']
    patterns = ['C:\\App\\*.txt', 'c:\\app\\*', 'C:\\App\\?.txt', 'C:\\App\\sub\\*.*', 'rel\\*', '\\\\srv\\share\\*',
                'C:\\App\\a*', 'C:\\Ä\\*', 'C:\\App\\[a].txt', 'C:\\App\\*.TXT']
    for _ in range(300):
        start = rng.choice(['C:\\Work', 'C:\\App', 'D:\\'])
        folder = CurrentFolder(start)
        paths = InstalledPaths(folder)
        ops = []
        for _ in range(rng.randrange(1, 8)):
            op = rng.choice(['file', 'file', 'dir', 'remove', 'cd'])
            name = rng.choice(names)
            if op == 'file':
                paths.add_file(name)
            elif op == 'dir':
                paths.add_directory(name)
            elif op == 'remove':
                paths.remove(name)
            else:
                name = rng.choice(['C:\\Work', 'C:\\App', 'D:\\'])
                folder.path = name
            ops.append([op, name])
        queries = []
        for name in names:
            queries.append(['q', name, paths.file_exists(name), paths.directory_exists(name), paths.exists(name)])
        for pattern in patterns:
            queries.append(['m', pattern, paths.files_matching(pattern)])
        rows.append({'start': start, 'ops': ops, 'queries': queries,
                     'files': sorted(paths._files), 'directories': sorted(paths._directories)})
    return rows


def write(name, rows):
    path = OUT / F'inno_installation{name}.jsonl'
    path.write_text(''.join(json.dumps(r, ensure_ascii=False, separators=(',', ':')) + '\n' for r in rows),
                    encoding='utf8', newline='\n')
    print(path.name, len(rows), path.stat().st_size)


def main():
    rows, skipped = run_vectors()
    print('skipped', skipped)
    write('', rows)
    write('_installs_on', installs_on_vectors())
    write('_paths', paths_vectors())


if __name__ == '__main__':
    main()
