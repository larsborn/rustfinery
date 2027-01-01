"""
Generates differential test vectors for command line parsing: random command lines for every
unit, and which argument the reference implementation's parser assigns each token to.

Type conversion is switched off, so that the vectors are about the assignment of tokens to
parameters only: every value is the raw string, and a parameter that the command line does not
mention has the marker value `DEFAULT` (or `CONST` for an option given without its value).

usage: argparse_vectors.py <output.jsonl>
"""
from __future__ import annotations

import json
import random
import sys

from refinery import load
from refinery.__unit__ import UNITS

DEFAULT = '\x00DEFAULT'
CONST = '\x00CONST'

GENERIC = {'lenient', 'quiet', 'verbose', 'reverse', 'trypass', 'iff', 'nesting', 'squeeze'}

VALUES = [
    'a', 'bc', '5', '0x10', '-5', '-1.5', '-x', '--', '-', '', 'a b', 'h:00', 'x=y', '--zz', '-zz',
    '[', ']', '[]', '[[', ']]]', '[]]', '[][', '[a', '=', '-=', '--=x',
]


def command_line(rng: random.Random, parser) -> list[str]:
    options = []
    for action in parser._actions:
        inner = getattr(action, '__wrapped__', action)
        if inner.option_strings and type(inner).__name__ != 'HelpAction':
            options.append(inner)
    argv = []
    for _ in range(rng.randrange(0, 7)):
        roll = rng.randrange(10)
        if roll < 4 or not options:
            argv.append(rng.choice(VALUES))
            continue
        action = rng.choice(options)
        flag = rng.choice(action.option_strings)
        takes_value = action.nargs != 0
        style = rng.randrange(6)
        if flag.startswith('--'):
            if style == 0 and len(flag) > 4:
                flag = flag[:rng.randrange(3, len(flag))]
            if takes_value and style in (1, 2):
                argv.append(F'{flag}={rng.choice(VALUES)}')
            elif takes_value and style != 5:
                argv.extend([flag, rng.choice(VALUES)])
            else:
                argv.append(flag)
        else:
            if takes_value and style in (0, 1):
                argv.append(flag + rng.choice(VALUES))
            elif takes_value and style != 5:
                argv.extend([flag, rng.choice(VALUES)])
            elif style == 2 and len(options) > 1:
                other = rng.choice(options)
                short = [f for f in other.option_strings if not f.startswith('--')]
                argv.append(flag + short[0][1:] if short else flag)
            else:
                argv.append(flag)
    return argv


def plain(value):
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, (list, tuple)):
        return [plain(v) for v in value]
    return {'repr': repr(value)}


def vectors(rng: random.Random, name: str, count: int):
    cls = load(name)
    for _ in range(count):
        parser = cls.argparser()
        for action in parser._actions:
            inner = getattr(action, '__wrapped__', action)
            if type(inner).__name__ == 'HelpAction':
                continue
            inner.type = None
            inner.choices = None
            kind = type(inner).__name__
            if kind == '_StoreAction':
                inner.default = DEFAULT
                inner.const = CONST
            elif kind == '_AppendAction':
                inner.default = None
            elif kind == '_CountAction':
                inner.default = 0
            parser.set_defaults(**{inner.dest: inner.default})
        argv = command_line(rng, parser)
        case = {'unit': name, 'argv': argv}
        try:
            parsed = parser.parse_args_with_nesting(argv)
        except SystemExit:
            continue
        except Exception as error:
            case['error'] = str(error)[:200]
        else:
            if any(a in ('-h', '--help', '-H', '-?') for a in argv):
                continue
            namespace = vars(parsed)
            if any(key in namespace and namespace[key] not in (0, None) for key in ('help', 'H', '?')):
                continue
            case['values'] = {
                key: plain(value) for key, value in namespace.items() if key not in ('help', 'H', '?')
            }
        yield case


def main(target: str):
    rng = random.Random(0xC0FFEE)
    count = 0
    with open(target, 'w', encoding='utf8', newline='\n') as stream:
        for name in sorted(UNITS):
            if name == 'nop':
                continue
            for case in vectors(rng, name, 10):
                stream.write(json.dumps(case, sort_keys=True))
                stream.write('\n')
                count += 1
    print(F'{count} command line vectors')


if __name__ == '__main__':
    main(sys.argv[1])
