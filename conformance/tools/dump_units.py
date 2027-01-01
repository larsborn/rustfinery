"""
Dumps the command line interface of every unit of the Python reference implementation: the oracle
for the interface parity tests of the Rust implementation.
"""
from __future__ import annotations

import argparse
import enum
import inspect
import json
import sys

from refinery.__unit__ import UNITS
from refinery import load
from refinery.units import Unit


def type_name(t) -> str | None:
    if t is None:
        return None
    for attr in ('__qualname__', '__name__'):
        if name := getattr(t, attr, None):
            return name
    return type(t).__name__


def type_info(t) -> dict | None:
    """
    The details of an argument type that its name does not tell: numeric bounds, whether a slice
    may be a single integer, and the keywords of a partial application.
    """
    import functools
    if t is None:
        return None
    info = {}
    if type(t).__name__ == '___number':
        info['min'] = t.min
        info['max'] = t.max
    if getattr(t, '__qualname__', '') == 'Arg.Bounds.<locals>.parser':
        info['intok'] = bool(t.__closure__[0].cell_contents)
    if isinstance(t, functools.partial):
        info['partial'] = type_name(t.func)
        info['keywords'] = {k: plain(v) for k, v in t.keywords.items()}
    return info or None


def plain(value):
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        return {'bytes': bytes(value).hex()}
    if isinstance(value, enum.Enum):
        return {'enum': value.name}
    if isinstance(value, slice):
        return {'slice': [plain(value.start), plain(value.stop), plain(value.step)]}
    if isinstance(value, (list, tuple)):
        return [plain(v) for v in value]
    return {'repr': repr(value)}


def action_kind(action: argparse.Action) -> str:
    action = getattr(action, '__wrapped__', action)
    return type(action).__name__.strip('_')


def dump(name: str) -> dict:
    cls = load(name)
    if cls is None:
        raise LookupError(name)
    parser = cls.argparser()
    arguments = []
    groups = {}
    for index, group in enumerate(parser._mutually_exclusive_groups):
        for action in group._group_actions:
            groups[id(getattr(action, '__wrapped__', action))] = index
    for action in parser._actions:
        inner = getattr(action, '__wrapped__', action)
        choices = inner.choices
        arguments.append({
            'dest': inner.dest,
            'flags': list(inner.option_strings),
            'kind': action_kind(action),
            'nargs': inner.nargs,
            'type': type_name(inner.type),
            'type_info': type_info(inner.type),
            'default': plain(inner.default),
            'const': plain(inner.const),
            'choices': None if choices is None else [plain(c) for c in choices],
            'required': bool(inner.required),
            'metavar': plain(inner.metavar),
            'help': None if inner.help == argparse.SUPPRESS else inner.help,
            'group': groups.get(id(inner)),
        })
    return {
        'name': name,
        'class': cls.__name__,
        'module': cls.__module__,
        'doc': inspect.getdoc(cls),
        'reversible': bool(cls.is_reversible),
        'codec': cls.codec,
        'handles': cls.handles.__func__ is not Unit.handles.__func__,
        'filter': cls.filter is not Unit.filter,
        'finish': cls.finish is not Unit.finish,
        'filter_everything': bool(getattr(cls, 'FilterEverything', False)),
        'arguments': arguments,
    }


def main():
    out = {}
    failed = {}
    for name in sorted(UNITS):
        try:
            out[name] = dump(name)
        except Exception as error:
            failed[name] = F'{type(error).__name__}: {error}'
    json.dump({'units': out, 'failed': failed}, sys.stdout, indent=1, sort_keys=True)


if __name__ == '__main__':
    main()
