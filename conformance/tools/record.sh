#!/bin/sh
# Runs the test suite of the Python reference implementation under the recorder.
# usage: record.sh <output-dir> [pytest arguments...]
set -e
here=$(cd "$(dirname "$0")" && pwd -W 2>/dev/null || pwd)
root=$(cd "$here/../.." && pwd -W 2>/dev/null || pwd)
out=$1
shift
cd "${REFINERY:-refinery}"
RF_RECORD_DIR="$out" "$root/oracle/.venv/Scripts/python.exe" -c "
import sys
sys.path.insert(0, r'$here')
sys.path.insert(0, '.')
import pytest
sys.exit(pytest.main(['-q', '-p', 'rf_recorder', '-p', 'no:cacheprovider', '--no-header', *sys.argv[1:]]))
" "$@"
