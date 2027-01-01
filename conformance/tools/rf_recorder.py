"""
A pytest plugin that records what the units of the Python reference implementation do while its
own test suite runs. Two kinds of records are written, one JSON object per line:

- `act`: one unit, built from a command line, applied to one input chunk; the record holds the
  input with its meta variables and every output with its meta variables, or the error.
- `stream`: a pipeline of units built from command lines, fed one unframed input; the record holds
  the bytes that the pipeline writes.

The records are the raw material for the conformance vectors of the Rust implementation. Samples
from the test data store are never fetched: tests that need one are skipped, so that no malware
ends up in a record.
"""
from __future__ import annotations

import enum
import json
import os
import unittest

from pathlib import Path

LIMIT = 0x10000
_OUT = None
_SEEN = set()


def _sink():
    global _OUT
    if _OUT is None:
        root = Path(os.environ['RF_RECORD_DIR'])
        root.mkdir(parents=True, exist_ok=True)
        _OUT = open(root / F'rec-{os.getpid()}.jsonl', 'a', encoding='utf8')
    return _OUT


def _write(record: dict):
    line = json.dumps(record, sort_keys=True, ensure_ascii=True)
    test = os.environ.get('PYTEST_CURRENT_TEST', '').rpartition(' (')[0]
    key = hash(line)
    if key in _SEEN:
        return
    _SEEN.add(key)
    out = _sink()
    out.write(F'{{"test": {json.dumps(test)}, "record": {line}}}\n')
    out.flush()


_TEXT = frozenset(range(0x20, 0x7F)) | {0x0A}


def enc(data) -> str:
    data = bytes(data)
    if all(b in _TEXT for b in data):
        return 't:' + data.decode('ascii')
    return 'h:' + data.hex()


def plain(value, depth=0):
    if depth > 6:
        return {'?': 'deep'}
    if value is None:
        return None
    if isinstance(value, bool):
        return {'B': value}
    if isinstance(value, enum.Enum):
        return plain(value.value, depth + 1)
    if isinstance(value, int):
        return {'i': str(int(value))}
    if isinstance(value, float):
        return {'f': repr(float(value))}
    if isinstance(value, str):
        return {'s': str(value)}
    if isinstance(value, (bytes, bytearray, memoryview)):
        return {'b': enc(value)}
    if isinstance(value, (list, tuple)):
        return {'l': [plain(v, depth + 1) for v in value]}
    if isinstance(value, dict):
        return {'d': [[plain(k, depth + 1), plain(v, depth + 1)] for k, v in value.items()]}
    return {'?': type(value).__name__}


def meta_of(chunk) -> dict:
    try:
        meta = chunk.meta
    except AttributeError:
        return {}
    out = {}
    for key, value in list(meta.current.items()):
        out[str(key)] = plain(value)
    return out


class Unconvertible(Exception):
    pass


def _token(value) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        raise Unconvertible('bool as value')
    if isinstance(value, int):
        return str(value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return 'h:' + bytes(value).hex()
    if isinstance(value, enum.Enum):
        return str(value.name)
    raise Unconvertible(type(value).__name__)


def _same(a, b) -> bool:
    from refinery.lib.argformats import DelayedArgument
    if isinstance(a, DelayedArgument) or isinstance(b, DelayedArgument):
        if isinstance(a, DelayedArgument) and isinstance(b, DelayedArgument):
            return a.expression == b.expression
        return False
    if isinstance(a, (bytes, bytearray, memoryview)) and isinstance(b, (bytes, bytearray, memoryview)):
        return bytes(a) == bytes(b)
    if isinstance(a, (list, tuple)) and isinstance(b, (list, tuple)):
        return len(a) == len(b) and all(_same(x, y) for x, y in zip(a, b))
    if type(a) is not type(b):
        try:
            return bool(a == b)
        except Exception:
            return False
    try:
        return bool(a == b)
    except Exception:
        return False


class Tag:
    """
    Remembers how a unit was assembled and converts that into a pure command line on demand.
    """
    __slots__ = 'cls', 'args', 'keywords', '_argv', '_done'

    def __init__(self, cls, args, keywords):
        self.cls = cls
        self.args = args
        self.keywords = keywords
        self._done = False
        self._argv = None

    def argv(self, original_assemble) -> list[str] | None:
        if not self._done:
            self._done = True
            try:
                self._argv = self._convert(original_assemble)
            except Exception:
                self._argv = None
        return self._argv

    def _convert(self, original_assemble) -> list[str] | None:
        cls = self.cls
        given = [_token(a) for a in self.args]
        keywords = self.keywords
        if not keywords and all(isinstance(a, str) for a in self.args):
            return given
        parser = cls.argparser()
        actions = {}
        for action in parser._actions:
            inner = getattr(action, '__wrapped__', action)
            actions[inner.dest] = inner
        options = []
        positionals = []
        for dest, value in keywords.items():
            if dest in ('nesting', 'squeeze'):
                raise Unconvertible(dest)
            action = actions.get(dest)
            if action is None:
                raise Unconvertible(dest)
            kind = type(action).__name__.strip('_')
            flags = action.option_strings
            if value is None:
                continue
            if kind == 'StoreTrueAction':
                if value:
                    options.append(flags[0])
                continue
            if kind == 'StoreFalseAction':
                if not value:
                    options.append(flags[0])
                continue
            if kind == 'CountAction':
                options.extend([flags[0]] * int(value))
                continue
            if kind == 'StoreAction':
                if action.nargs in (None, '?'):
                    values = [_token(value)]
                else:
                    if isinstance(value, (str, bytes, bytearray, int)):
                        values = [_token(value)]
                    else:
                        values = [_token(v) for v in value]
                if not flags:
                    positionals.append((parser._actions.index(next(
                        a for a in parser._actions if getattr(a, '__wrapped__', a) is action)), values))
                    continue
                long = next((f for f in flags if f.startswith('--')), None)
                if len(values) != 1:
                    raise Unconvertible('multi-valued option')
                if long:
                    options.append(F'{long}={values[0]}')
                else:
                    options.append(F'{flags[0]}{values[0]}')
                continue
            raise Unconvertible(kind)
        positionals.sort()
        kwpos = [v for _, values in positionals for v in values]
        reference = vars(original_assemble(cls, *self.args, **dict(keywords)).args._argv)
        for candidate in ([*given, *kwpos, *options], [*kwpos, *given, *options]):
            try:
                rebuilt = vars(original_assemble(cls, *candidate).args._argv)
            except Exception:
                continue
            if rebuilt.keys() != reference.keys():
                continue
            if all(_same(reference[k], rebuilt[k]) for k in reference):
                return candidate
        return None


def _stage(unit, original_assemble) -> list[str] | None:
    tag = unit.__dict__.get('_rf_tag')
    if tag is None:
        return None
    argv = tag.argv(original_assemble)
    if argv is None:
        return None
    argv = list(argv)
    try:
        rebuilt = original_assemble(tag.cls, *argv).args
    except Exception:
        return None
    args = unit.args
    nesting = ''
    if argv and argv[-1].strip('[]') == '' and argv[-1]:
        nesting = argv.pop()
    extra = []
    if bool(args.reverse) != bool(rebuilt.reverse):
        if not args.reverse:
            return None
        extra.append('-R')
    for name, flag in (('lenient', '-L'), ('iff', '-F')):
        have = int(getattr(rebuilt, name, 0) or 0)
        want = int(getattr(args, name, 0) or 0)
        if want < have:
            return None
        extra.extend([flag] * (want - have))
    if bool(args.trypass) != bool(rebuilt.trypass):
        if not args.trypass:
            return None
        extra.append('-T')
    if int(args.nesting) != int(rebuilt.nesting) or bool(args.squeeze) != bool(rebuilt.squeeze):
        nesting = ''
        if args.squeeze:
            nesting += '[]'
        if args.nesting > 0:
            nesting += '[' * args.nesting
        elif args.nesting < 0:
            nesting += ']' * -args.nesting
    argv.extend(extra)
    if nesting:
        argv.append(nesting)
    return [tag.cls.name, *argv]


def install():
    from refinery.lib.frame import Chunk
    from refinery.lib.structures import MemoryFile
    from refinery.units import DelayedArgumentProxy, Unit

    import samples

    # The arguments of a unit are evaluated for the first chunk of a frame before the unit acts
    # on it, and evaluating them can change the chunk. The record of an action needs the chunk
    # as it was before that.
    before_evaluation = {}
    original_evaluate = DelayedArgumentProxy.__call__

    def evaluate(self, data):
        try:
            if not self._done:
                before_evaluation.clear()
                before_evaluation[data.uuid] = (enc(data), meta_of(data)) if len(data) <= LIMIT else None
        except Exception:
            before_evaluation.clear()
        return original_evaluate(self, data)

    DelayedArgumentProxy.__call__ = evaluate

    def no_samples(self, *a, **k):
        raise unittest.SkipTest('samples are not fetched while recording')

    samples.SampleStore.get = no_samples
    samples.SampleStore.download = no_samples
    samples.SampleStore.__getitem__ = no_samples

    raw_assemble = Unit.assemble.__func__
    original_act = Unit.act

    def original_assemble(cls, *args, **keywords):
        # The log level of a unit is a property of its class; assembling a second instance for
        # comparison must not change how the instance under test reports errors.
        logger = cls.logger
        level = logger.level
        try:
            return raw_assemble(cls, *args, **keywords)
        finally:
            logger.setLevel(level)

    original_write = Unit._write_to_stream

    def assemble(cls, *args, **keywords):
        snapshot = dict(keywords)
        unit = raw_assemble(cls, *args, **keywords)
        if unit is not None:
            unit.__dict__['_rf_tag'] = Tag(cls, tuple(args), snapshot)
        return unit

    def act(self, data):
        cls = type(self)
        if (
            '_rf_tag' not in self.__dict__
            or len(data) > LIMIT
            or cls.filter is not Unit.filter
            or cls.finish is not Unit.finish
        ):
            yield from original_act(self, data)
            return
        try:
            pristine = before_evaluation.pop(data.uuid)
        except Exception:
            pristine = (enc(data), meta_of(data))
        if pristine is None:
            yield from original_act(self, data)
            return
        record = {
            'kind': 'act',
            'unit': cls.name,
            'input': pristine[0],
            'meta': pristine[1],
            'index': data.meta.index,
            'outputs': [],
        }
        if data.path:
            record['path'] = list(data.path)
            record['view'] = list(data.view)
        stage = None
        total = 0
        failed = False
        complete = True
        try:
            stage = _stage(self, original_assemble)
        except Exception:
            stage = None
        try:
            for out in original_act(self, data):
                if stage is not None and total <= LIMIT:
                    total += len(out)
                    record['outputs'].append({'data': enc(out), 'meta': meta_of(out)})
                yield out
        except GeneratorExit:
            complete = False
            raise
        except BaseException as error:
            failed = True
            record['error'] = type(error).__name__
            record['message'] = str(error)[:300]
            partial = getattr(error, 'partial', None)
            if isinstance(partial, (bytes, bytearray, memoryview)) and len(partial) <= LIMIT:
                record['partial'] = enc(partial)
            raise
        finally:
            if complete and stage is not None and total <= LIMIT:
                record['argv'] = stage[1:]
                _write(record)

    def _write_to_stream(self, stream):
        stages = []
        unit = self
        source = None
        try:
            while isinstance(unit, Unit):
                stage = _stage(unit, original_assemble)
                if stage is None:
                    stages = None
                    break
                stages.append(stage)
                source = unit.source
                unit = source
        except Exception:
            stages = None
        data = None
        if stages and isinstance(source, MemoryFile) and isinstance(stream, MemoryFile):
            try:
                if not stream.getvalue():
                    data = bytes(source.getvalue())
            except Exception:
                data = None
        try:
            result = original_write(self, stream)
        except BaseException as error:
            if data is not None and len(data) <= LIMIT:
                _write({
                    'kind': 'stream',
                    'pipeline': stages[::-1],
                    'input': enc(data),
                    'error': type(error).__name__,
                    'message': str(error)[:300],
                })
            raise
        if data is not None and len(data) <= LIMIT:
            output = bytes(stream.getvalue())
            if len(output) <= LIMIT:
                _write({
                    'kind': 'stream',
                    'pipeline': stages[::-1],
                    'input': enc(data),
                    'output': enc(output),
                })
        return result

    Unit.assemble = classmethod(assemble)
    Unit.act = act
    Unit._write_to_stream = _write_to_stream


def pytest_configure(config):
    install()
