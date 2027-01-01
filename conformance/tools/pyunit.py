"""
Runs a unit of the Python reference implementation like its command line script would:
input from standard input, output to standard output.

usage: pyunit.py <unit> [arguments...]
"""
from __future__ import annotations

import sys

from refinery.lib.loader import resolve


if __name__ == '__main__':
    resolve(sys.argv[1]).run(sys.argv[2:])
