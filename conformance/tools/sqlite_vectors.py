"""
Differential vectors for the SQL engine of the `sqlite` unit: databases built with the Python
module `sqlite3` of the oracle environment, queries against them, and what the reference unit
emits for every query (or the exception it raises).

Writes `conformance/core/sqlite_<group>.jsonl`. Every file holds lines of two kinds:

    {"db": "<name>", "input": "<hex of the database>"}
    {"db": "<name>", "query": "...", "outputs": ["<json document>", ...],
     "error": "<exception class>", "message": "<str(exception)>"}

usage: oracle/.venv/Scripts/python.exe -I conformance/tools/sqlite_vectors.py
"""
from __future__ import annotations

import json
import random
import sqlite3
import sys

from pathlib import Path

from refinery.lib.frame import Chunk
from refinery.lib.loader import resolve
from refinery.units import LogLevel

ROOT = Path(__file__).parent.parent / 'core'


def build(script: str, page_size: int | None = None, encoding: str | None = None) -> bytes:
    db = sqlite3.connect(':memory:')
    if page_size:
        db.execute(F'PRAGMA page_size={page_size}')
    if encoding:
        db.execute(F'PRAGMA encoding="{encoding}"')
    db.executescript(script)
    db.commit()
    data = db.serialize()
    db.close()
    return data


def ask(data: bytes, query: str) -> dict:
    record: dict = {'query': query, 'outputs': []}
    try:
        unit = resolve('sqlite').assemble(query)
        unit.log_level = LogLevel.DETACHED
        for out in unit.act(Chunk(data)):
            record['outputs'].append(bytes(out).decode('utf8'))
    except BaseException as error:
        record['error'] = type(error).__name__
        record['message'] = str(error)[:500]
    return record


# ---------------------------------------------------------------------------------------------
# databases
# ---------------------------------------------------------------------------------------------

DB_MAIN = '''
CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, email TEXT, age INTEGER, score REAL, note);
INSERT INTO users VALUES
    (1, 'Alice', 'alice@example.com', 25, 88.5, 'x'),
    (2, 'Bob', 'bob@example.com', 30, 72.25, NULL),
    (3, 'Charlie', 'charlie@example.com', 35, NULL, 12),
    (4, 'dave', NULL, 30, 91.0, 3.5),
    (5, 'Eve', 'eve@example.com', NULL, 60.0, x'414243'),
    (6, 'alice', 'alice2@example.com', 41, 88.5, '12'),
    (7, 'Zoë', 'zoe@example.com', 19, 77.75, 'ü'),
    (8, '', 'empty@example.com', 0, 0.0, ''),
    (9, 'Mallory', 'mallory@example.com', -5, -1.5, -7),
    (10, 'bob', 'bob@example.org', 30, 72.25, 1e100);
CREATE INDEX idx_name ON users(name);
CREATE TABLE orders (oid INTEGER PRIMARY KEY, user_id INTEGER, item TEXT, qty INTEGER, price REAL, day TEXT);
INSERT INTO orders VALUES
    (100, 1, 'apple', 3, 1.25, '2024-01-05'),
    (101, 2, 'pear', 1, 2.5, '2024-01-06'),
    (102, 1, 'plum', 10, 0.2, '2024-02-29'),
    (103, 3, 'apple', 2, 1.25, '2023-12-31'),
    (104, 9, 'kiwi', 7, 0.75, '2024-03-01'),
    (105, 11, 'fig', 1, 3.0, NULL),
    (106, 2, 'apple', 5, 1.1, '2024-01-06'),
    (107, NULL, 'lime', 4, 0.4, '2024-06-30');
CREATE INDEX idx_orders_user ON orders(user_id);
CREATE TABLE tags (user_id INTEGER, tag TEXT COLLATE NOCASE, PRIMARY KEY (user_id, tag));
INSERT INTO tags VALUES (1, 'admin'), (1, 'Dev'), (2, 'dev'), (3, 'ops'), (9, 'evil'), (9, 'Admin');
CREATE VIEW adults AS SELECT id, name, age FROM users WHERE age >= 21;
CREATE VIEW totals(uid, total) AS SELECT user_id, sum(qty * price) FROM orders GROUP BY user_id;
'''

DB_TYPES = '''
CREATE TABLE t (i INTEGER, r REAL, n NUMERIC, s TEXT, b BLOB, x, c TEXT COLLATE NOCASE, rt TEXT COLLATE RTRIM);
INSERT INTO t VALUES (1, 1, 1, 1, 1, 1, 'a', 'a');
INSERT INTO t VALUES ('2', '2', '2', '2', '2', '2', 'B', 'b  ');
INSERT INTO t VALUES ('3.0', '3.0', '3.0', '3.0', '3.0', '3.0', 'c', ' c');
INSERT INTO t VALUES ('4x', '4x', '4x', '4x', '4x', '4x', 'D', 'd');
INSERT INTO t VALUES (5.5, 5.5, 5.5, 5.5, 5.5, 5.5, 'e', 'E');
INSERT INTO t VALUES (NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
INSERT INTO t VALUES (x'3132', x'3132', x'3132', x'3132', x'3132', x'3132', 'A', 'A ');
INSERT INTO t VALUES (' 7 ', ' 7 ', ' 7 ', ' 7 ', ' 7 ', ' 7 ', 'b', 'b');
INSERT INTO t VALUES ('1e3', '1e3', '1e3', '1e3', '1e3', '1e3', 'ab', 'ab');
INSERT INTO t VALUES (9223372036854775807, 9223372036854775807, 9223372036854775807, 9223372036854775807, 9223372036854775807, 9223372036854775807, 'Ab', 'AB');
INSERT INTO t VALUES ('-0', '-0', '-0', '-0', '-0', '-0', '', '');
INSERT INTO t VALUES (0.1, 0.1, 0.1, 0.1, 0.1, 0.1, 'z', 'z');
CREATE TABLE k (key TEXT PRIMARY KEY, value) WITHOUT ROWID;
INSERT INTO k VALUES ('b', 2), ('a', 1), ('c', NULL), ('B', 'two'), ('aa', 1.5);
CREATE TABLE nums (v);
INSERT INTO nums VALUES (3), (1), (4), (1), (5), (9), (2), (6), (5), (3), (5), (NULL), (2.5), ('7'), ('x');
'''

DB_JOIN = '''
CREATE TABLE a (id INTEGER PRIMARY KEY, v TEXT);
CREATE TABLE b (id INTEGER PRIMARY KEY, a_id INTEGER, w TEXT);
CREATE TABLE c (b_id INTEGER, z INTEGER);
INSERT INTO a VALUES (1, 'one'), (2, 'two'), (3, 'three'), (4, NULL);
INSERT INTO b VALUES (10, 1, 'x'), (11, 1, 'y'), (12, 3, 'z'), (13, 5, 'q'), (14, NULL, 'n');
INSERT INTO c VALUES (10, 100), (12, 120), (12, 121), (99, 0);
'''

DB_DATES = '''
CREATE TABLE ev (id INTEGER PRIMARY KEY, ts TEXT, unix INTEGER, jd REAL, chrome INTEGER);
INSERT INTO ev VALUES
    (1, '2024-02-29 12:34:56', 1709210096, 2460370.024259259, 13352000000000000),
    (2, '1999-12-31T23:59:59.999', 946684799, 2451544.499988426, 12000000000000000),
    (3, '2000-01-01', 0, 2440587.5, 11644473600000000),
    (4, '12:00', -86400, 0.0, 0),
    (5, 'not a date', 253402300799, 5373484.4999, 20000000000000000),
    (6, '2024-13-01', 1700000000, 2459000.75, NULL),
    (7, '2024-01-31 08:00:00+02:00', 1234567890, 2454000.0, 13300000000123456),
    (8, NULL, NULL, NULL, 1);
'''

DB_MISC = '''
CREATE TABLE "weird name" ("col one" INTEGER, [col two] TEXT, `col3` REAL, "select" TEXT);
INSERT INTO "weird name" VALUES (1, 'a', 1.5, 'kw'), (2, 'b', NULL, 'kw2');
CREATE TABLE added (a INTEGER);
INSERT INTO added VALUES (1), (2);
ALTER TABLE added ADD COLUMN b TEXT DEFAULT 'dflt';
ALTER TABLE added ADD COLUMN c INTEGER DEFAULT -3;
ALTER TABLE added ADD COLUMN d REAL DEFAULT 2;
INSERT INTO added VALUES (3, 'x', 7, 0.5);
CREATE TABLE blobs (id INTEGER PRIMARY KEY, data BLOB);
INSERT INTO blobs VALUES (1, x'68656c6c6f'), (2, x''), (3, x'00ff10'), (4, x'c3a9'), (5, x'e282');
CREATE TABLE uniq (a TEXT UNIQUE, b INTEGER UNIQUE, c);
INSERT INTO uniq VALUES ('m', 3, 'c1'), ('a', 1, 'c2'), ('z', 2, 'c3'), (NULL, NULL, 'c4');
CREATE TABLE multi (x INTEGER, y TEXT, z REAL);
CREATE INDEX multi_xy ON multi(x, y);
CREATE INDEX multi_z ON multi(z DESC);
INSERT INTO multi VALUES (2, 'b', 0.5), (1, 'c', 2.5), (2, 'a', 1.5), (1, 'a', NULL), (3, 'b', 3.5), (NULL, 'q', 0.0);
CREATE TABLE empty (e);
'''

DB_UTF16 = '''
CREATE TABLE u (id INTEGER PRIMARY KEY, s TEXT, n);
INSERT INTO u VALUES (1, 'grüße', 1), (2, '日本語', 2.5), (3, '', NULL), (4, 'abc', 'x');
'''


# ---------------------------------------------------------------------------------------------
# queries
# ---------------------------------------------------------------------------------------------

EXPRESSIONS = [
    # literals and arithmetic
    "SELECT 1", "SELECT 1, 2, 3", "SELECT -1", "SELECT - 1", "SELECT +1", "SELECT 1.5", "SELECT .5", "SELECT 5.", "SELECT 1e3",
    "SELECT 1E-3", "SELECT 0x10", "SELECT 0xFFFFFFFFFFFFFFFF", "SELECT 0x7fffffffffffffff", "SELECT 0x1ffffffffffffffff",
    "SELECT 9223372036854775807", "SELECT 9223372036854775808", "SELECT -9223372036854775808", "SELECT -9223372036854775809",
    "SELECT 'abc'", "SELECT 'it''s'", "SELECT x'414243'", "SELECT X''", "SELECT NULL", "SELECT null IS NULL",
    "SELECT 1 + 2 * 3", "SELECT (1 + 2) * 3", "SELECT 7 / 2", "SELECT 7 % 3", "SELECT -7 / 2", "SELECT -7 % 3", "SELECT 7 % -3",
    "SELECT 7.0 / 2", "SELECT 7 / 2.0", "SELECT 1 / 0", "SELECT 1 % 0", "SELECT 1.0 / 0", "SELECT 5 % 0.5", "SELECT 5.5 % 2",
    "SELECT 9223372036854775807 + 1", "SELECT -9223372036854775808 - 1", "SELECT 9223372036854775807 * 2",
    "SELECT -9223372036854775808 / -1", "SELECT -9223372036854775808 % -1", "SELECT 3000000000 * 3000000000",
    "SELECT 1e308 * 10", "SELECT -1e308 * 10", "SELECT 0.0 / 0.0", "SELECT 1e308 * 10 - 1e308 * 10",
    "SELECT 0.1 + 0.2", "SELECT 1.0 - 1.0", "SELECT -0.0", "SELECT 0.0 * -1", "SELECT 1/3.0", "SELECT 2.0/3",
    "SELECT '12abc' + 1", "SELECT ' 12 ' + 1", "SELECT 'abc' + 0", "SELECT x'31' + 1", "SELECT '1e3' + 0", "SELECT '0x10' + 0",
    "SELECT '.5' + 0", "SELECT '5.' + 0", "SELECT '-' + 0", "SELECT '1.5e' + 0", "SELECT '1e400' + 0", "SELECT '-1e400' + 0",
    "SELECT '9223372036854775808' + 0", "SELECT '9223372036854775807' + 0", "SELECT '  -12.50  ' * 2", "SELECT NULL + 1",
    "SELECT -'abc'", "SELECT -'12abc'", "SELECT -NULL", "SELECT -x'31'", "SELECT - -9223372036854775808", "SELECT +'abc'",
    # bit operations
    "SELECT 5 & 3, 5 | 3, ~5, 1 << 3, 16 >> 2", "SELECT 1 << 63, 1 << 64, -1 >> 1, -1 >> 100, 1 << -1, 8 >> -1",
    "SELECT ~'5', '12abc' & 15, 2.9 | 0, -2.9 | 0, 1e30 | 0, -1e30 | 0", "SELECT NULL & 1, 1 | NULL, ~NULL",
    "SELECT 1 << 62, -8 >> 1, 1 << -64, 1 << -65, -1 << 63",
    # comparison
    "SELECT 1 = 1, 1 = 1.0, 1 == '1', '1' = 1, 1 < 'a', 'a' < x'00', NULL = NULL, NULL <> 1",
    "SELECT 1 < 2, 2 <= 2, 3 > 2, 3 >= 4, 1 != 2, 1 <> 1", "SELECT 'abc' < 'abd', 'abc' < 'ABC', 'a' < 'aa', '' < 'a'",
    "SELECT 1 IS 1, 1 IS NULL, NULL IS NULL, NULL IS NOT NULL, 1 IS NOT 2, 'a' IS 'a'",
    "SELECT 1 IS DISTINCT FROM 2, NULL IS NOT DISTINCT FROM NULL, 1 IS DISTINCT FROM NULL",
    "SELECT 'abc' = 'ABC' COLLATE NOCASE, 'abc' COLLATE NOCASE = 'ABC', 'a  ' = 'a' COLLATE RTRIM, 'a' = 'a  '",
    "SELECT x'0102' < x'0103', x'01' < x'0100', 2.5 > 2, 2 < 2.5, 9223372036854775807 < 9223372036854775808.0",
    "SELECT 9007199254740993 = 9007199254740992.0, 9007199254740993 > 9007199254740992.0",
    # logic
    "SELECT 1 AND 0, 1 OR 0, NOT 1, NOT 0, NOT NULL", "SELECT NULL AND 0, NULL AND 1, NULL OR 1, NULL OR 0, 0 AND NULL",
    "SELECT 'abc' AND 1, '1abc' AND 1, 0.5 AND 1, x'31' OR 0, 'x' OR 0", "SELECT NOT 'abc', NOT '0.0', NOT ' 1'",
    "SELECT 1 = 1 AND 2 = 2 OR 3 = 4", "SELECT NOT 1 = 2", "SELECT 1 BETWEEN 0 AND 2, 3 BETWEEN 0 AND 2, NULL BETWEEN 0 AND 1",
    "SELECT 5 NOT BETWEEN 1 AND 3, 'b' BETWEEN 'a' AND 'c', 2 BETWEEN 3 AND 1, 1 BETWEEN NULL AND 0",
    "SELECT 1 IN (1, 2), 3 IN (1, 2), NULL IN (1), 1 IN (NULL, 1), 2 IN (NULL, 1), 1 NOT IN (2, NULL), 1 IN ()",
    "SELECT 1 NOT IN (), NULL IN (), NULL NOT IN ()", "SELECT '1' IN (1), 1 IN ('1'), 'a' IN ('A'), 1.0 IN (1)",
    "SELECT 1 IN (SELECT 1), 2 IN (SELECT 1 UNION SELECT 3), NULL IN (SELECT 1), 1 IN (SELECT NULL)",
    "SELECT 3 NOT IN (SELECT 1 UNION SELECT 2)", "SELECT EXISTS (SELECT 1), EXISTS (SELECT 1 WHERE 0), NOT EXISTS (SELECT 1)",
    "SELECT (SELECT 5), (SELECT 1 WHERE 0), (SELECT 1 UNION SELECT 2)",
    "SELECT 1 ISNULL, NULL ISNULL, 1 NOTNULL, NULL NOTNULL, NULL NOT NULL, 1 IS NOT NULL",
    # CASE
    "SELECT CASE WHEN 1 THEN 'a' ELSE 'b' END", "SELECT CASE WHEN 0 THEN 'a' END", "SELECT CASE 2 WHEN 1 THEN 'one' WHEN 2 THEN 'two' END",
    "SELECT CASE NULL WHEN NULL THEN 'null' ELSE 'other' END", "SELECT CASE 'a' WHEN 'A' THEN 1 ELSE 0 END",
    "SELECT CASE WHEN NULL THEN 1 WHEN 'x' THEN 2 WHEN '3' THEN 3 END", "SELECT CASE 1 WHEN '1' THEN 'eq' ELSE 'ne' END",
    # CAST
    "SELECT CAST('1e3' AS INTEGER), CAST('12abc' AS INTEGER), CAST(' 0x10' AS INTEGER), CAST(4.0 AS NUMERIC)",
    "SELECT CAST('4.0' AS NUMERIC), CAST('1e3' AS NUMERIC), CAST('abc' AS NUMERIC), CAST(1e20 AS INTEGER)",
    "SELECT CAST('9223372036854775808' AS INTEGER), CAST(x'3132' AS INTEGER), CAST(12 AS BLOB), CAST('1.5e' AS REAL)",
    "SELECT CAST(NULL AS TEXT), CAST(1.5 AS TEXT), CAST(x'4142' AS TEXT), CAST(12 AS TEXT), CAST('x' AS BLOB)",
    "SELECT CAST(-1e20 AS INTEGER), CAST(3.99 AS INTEGER), CAST(-3.99 AS INTEGER), CAST('  -7  ' AS INTEGER)",
    "SELECT CAST(1 AS REAL), CAST('abc' AS REAL), CAST('9223372036854775808' AS NUMERIC), CAST('-0' AS REAL)",
    "SELECT CAST(5 AS VARCHAR(10)), CAST(5 AS FLOATING), CAST('5' AS foo), CAST('5.0' AS DECIMAL(10,2)), CAST('5' AS)",
    "SELECT CAST('0.000001' AS REAL), CAST('123456789012345678901234567890' AS NUMERIC), CAST('1e-400' AS REAL)",
    "SELECT typeof(CAST('2.0' AS NUMERIC)), typeof(CAST('2.5' AS NUMERIC)), typeof(CAST(2 AS REAL))",
    # concatenation and text forms of numbers
    "SELECT 'a' || 'b', 1 || 2, 1.5 || '', NULL || 'a', x'41' || x'42', typeof(x'41' || x'42')",
    "SELECT 0.1 || '', 1e15 || '', 1e14 || '', 123456789012345678.0 || '', 1e-5 || '', 3.0 || '', 2.5e-300 || ''",
    "SELECT 100.0 || '', 1e16 || '', 1.5e16 || '', 0.0001 || '', 0.00001 || '', -0.0 || '', 1e308 * 10 || ''",
    "SELECT 123.456 || '', 1.0 / 3 || '', 2.0 / 3 || '', 1e100 || '', 9.999999999999999e22 || '', 4.35 || ''",
    "SELECT 0.30000000000000004 || '', 1234567890123.45 || '', 5e-324 || '', 1.7976931348623157e308 || ''",
    # typeof
    "SELECT typeof(1), typeof(1.0), typeof('1'), typeof(x'01'), typeof(NULL), typeof(1 + 1.0), typeof('1' + 1)",
    # LIKE and GLOB
    "SELECT 'abc' LIKE 'a%', 'abc' LIKE 'A_C', 'abc' LIKE '%d%', 'abc' NOT LIKE 'a%', 'a%c' LIKE 'a\\%c' ESCAPE '\\'",
    "SELECT 1 LIKE 1, 12 LIKE '1%', NULL LIKE 'a', 'a' LIKE NULL, '' LIKE '', '' LIKE '%', 'a' LIKE ''",
    "SELECT 'ä' LIKE 'Ä', 'é' LIKE '_', 'ab' LIKE '_', 'abc' LIKE '%%%c', 'a_c' LIKE 'a_c', 'abc' LIKE 'a!_c' ESCAPE '!'",
    "SELECT 'abc' LIKE 'a%' ESCAPE '%', 'a%' LIKE 'a%%' ESCAPE '%', 'a' LIKE 'a' ESCAPE 'xy'",
    "SELECT 'abc' GLOB 'a*', 'abc' GLOB 'A*', 'abc' GLOB '?b?', 'abc' GLOB '[a-c]*', 'abc' GLOB '[^a]*', 'a]' GLOB 'a[]]'",
    "SELECT 'a-' GLOB 'a[-]', 'b' GLOB '[a-]', 'abc' GLOB '*c', 'abc' GLOB '*[c]', 'abc' GLOB 'a[bc]c', 'x' GLOB '[]x]'",
    "SELECT like('a%', 'ABC'), glob('a*', 'abc'), like('a!%', 'a%', '!'), like(NULL, 'a')",
    "SELECT 'abc' REGEXP 'a'", "SELECT 'abc' MATCH 'a'",
    # functions
    "SELECT abs(-5), abs(5), abs(-5.5), abs(NULL), abs('-3'), abs('abc'), abs(x'2d31')", "SELECT abs(-9223372036854775808)",
    "SELECT length('abc'), length('äöü'), length(x'0102'), length(123), length(1.5), length(NULL), length('')",
    "SELECT octet_length('äöü'), octet_length(12), octet_length(NULL), octet_length(x'00')",
    "SELECT lower('ABC Ä'), upper('abc ä'), lower(NULL), upper(12), lower(x'41')",
    "SELECT substr('hello', 2), substr('hello', 2, 3), substr('hello', 0), substr('hello', 0, 2), substr('hello', -2)",
    "SELECT substr('hello', 2, -1), substr('hello', -10, 3), substr(x'010203', 2), substr('héllo', 2, 2), substr('hello', 10)",
    "SELECT substr('hello', -2, 5), substr('hello', 3, -5), substr('hello', NULL), substr(NULL, 1), substring('abc', 2)",
    "SELECT substr(12345, 2, 2), substr('abc', 1.9), substr('abc', '2'), substr('abc', -1, -1), substr(x'0102', -1, 5)",
    "SELECT replace('hello', 'l', 'L'), replace('hello', '', 'x'), replace('hello', 'l', ''), replace(NULL, 'a', 'b')",
    "SELECT replace('aaa', 'aa', 'b'), replace(123, 2, 9), replace('abc', 'b', NULL), typeof(replace(12, '', 'x'))",
    "SELECT trim('  a  '), ltrim('  a  '), rtrim('  a  '), trim('xxaxx', 'x'), trim('abcba', 'ab'), trim(NULL)",
    "SELECT trim('  a  ', NULL), ltrim('äöa', 'ä'), rtrim(123, 3), trim('', 'a'), trim('aaa', '')",
    "SELECT instr('hello', 'l'), instr('hello', 'z'), instr('hello', ''), instr('', ''), instr(NULL, 'a')",
    "SELECT instr('héllo', 'l'), instr(x'010203', x'03'), instr(12345, 34), instr('abc', x'63')",
    "SELECT hex('abc'), hex(x'00ff'), hex(12), hex(1.5), hex(NULL), hex('ä'), hex('')",
    "SELECT unhex('414243'), unhex('41 42', ' '), unhex('4x'), unhex(NULL), unhex('414'), unhex('41-42', '-')",
    "SELECT quote('a''b'), quote(12), quote(1.5), quote(NULL), quote(x'0aff'), quote(1e999), quote(0.1), quote(-0.0)",
    "SELECT quote(1e100), quote(123456789.123456789), quote(1.0/3), quote('')",
    "SELECT coalesce(NULL, 2, 3), coalesce(NULL, NULL), ifnull(NULL, 'x'), ifnull(1, 2), nullif(1, 1), nullif(1, 2)",
    "SELECT coalesce(1)", "SELECT nullif('a', 'A'), iif(1, 'y', 'n'), iif(0, 'y', 'n'), iif(NULL, 'y', 'n')",
    "SELECT max(1, 2, 3), min(1, 2, 3), max(1, NULL), min('a', 'B'), max('a', 1), max(x'00', 'z'), min(1, 1.0)",
    "SELECT max(1.0, 1), min(1.0, 1), max('A', 'a' COLLATE NOCASE), min()",
    "SELECT round(1.5), round(2.5), round(-1.5), round(1.2345, 2), round(1.005, 2), round(NULL), round(1, NULL)",
    "SELECT round(-0.4), round(0.5), round(2.675, 2), round(1e20), round('1.55', 1), round(1.5, -1), round(1.5, 40)",
    "SELECT round(123.456, 1), round(0.125, 2), round(0.375, 2), round(1234567.891, 3), typeof(round(1))",
    "SELECT char(65, 66), char(), char(228), char(128512), char(-1), char(1114112), char(NULL), char(65.9)",
    "SELECT unicode('A'), unicode('ä'), unicode(''), unicode(NULL), unicode(12)",
    "SELECT zeroblob(3), typeof(zeroblob(0)), length(zeroblob(5)), zeroblob(-1)",
    "SELECT typeof(1), sqlite_version(), changes(), total_changes(), last_insert_rowid()",
    "SELECT likely(1), unlikely(2), likelihood(3, 0.5)", "SELECT likelihood(1, 2)",
    "SELECT sign(5), sign(-2.5), sign(0), sign('3'), sign('x'), sign(NULL), sign(x'01')",
    "SELECT concat('a', NULL, 1, 2.5), concat_ws('-', 'a', NULL, 'b'), concat_ws(NULL, 'a'), concat(NULL)",
    "SELECT printf('%d|%5d|%-5d|%05d|%+d|% d', 42, 42, 42, 42, 42, 42)",
    "SELECT printf('%s|%10s|%-10s|%.2s|%q|%Q|%Q|%w', 'abc', 'abc', 'abc', 'abc', 'it''s', 'x', NULL, 'a\"b')",
    "SELECT printf('%f|%.2f|%10.3f|%-10.1f|%e|%E|%g|%G', 3.14159, 3.14159, 3.14159, 3.14159, 12345.678, 0.000123, 0.0001, 1e20)",
    "SELECT printf('%x|%X|%o|%#x|%#o|%c|%%|%5.1s|', 255, 255, 8, 255, 8, 'xyz', 'abc')",
    "SELECT printf('%,d|%,d|%.3d|%i|%u', 1234567, -1234567, 5, 7, -1)",
    "SELECT printf('%.20f', 0.1), printf('%.0f', 2.5), printf('%.0f', 3.5), printf('%.1f', 0.05), printf('%.2f', 0.125)",
    "SELECT printf('%g', 100000), printf('%g', 1000000), printf('%g', 1e-5), printf('%#g', 1.5), printf('%!.3g', 2)",
    "SELECT printf('%s'), printf('%d'), printf('%5'), printf('abc%'), printf(NULL), printf('%z', 'q'), printf('%!s', 'ä')",
    "SELECT printf('%*d|%-*d|%.*f', 5, 1, 4, 2, 2, 3.14159), printf('%lld %ld', 1, 2), format('%s-%s', 1, 2)",
    "SELECT printf('%f', 1e300), printf('%e', 0), printf('%g', 0), printf('%f', -0.0), printf('%.3e', 9.9996)",
    "SELECT printf('%d', 'abc'), printf('%d', 3.9), printf('%f', '2.5x'), printf('%s', x'41'), printf('%c', '')",
    "SELECT printf('%5c|%-3c|%.3c', 'a', 'b', 'c'), printf('%+.2e', 12345), printf('%010.3f', -3.5), printf('%#.0f', 3)",
    "SELECT printf('%f', 1e999), printf('%f', -1e999), printf('%+f', 1e999), printf('%05f', 1e999), printf('%.1f', 0.95)",
    # math
    "SELECT sqrt(16), sqrt(-1), sqrt('x'), pi(), exp(1), ln(10), log(100), log10(1000), log2(8), log(2, 8)",
    "SELECT log(1, 8), log(-1), log(0), ln('e'), power(2, 10), pow(2, 0.5), mod(7, 3), mod(-7, 3), mod(7.5, 2)",
    "SELECT ceil(1.2), ceiling(-1.2), floor(1.8), floor(-1.8), trunc(1.8), trunc(-1.8), ceil(5), floor('2.5'), ceil('x')",
    "SELECT sin(0), cos(0), tan(0), asin(1), acos(1), atan(1), atan2(1, 1), sinh(1), cosh(1), tanh(1)",
    "SELECT degrees(pi()), radians(180), asinh(1), acosh(1), atanh(0.5), acos(2), typeof(ceil(1.0))",
    # date and time
    "SELECT date('2024-01-31', '+1 month'), date('2024-02-29', '+1 year'), date('2024-03-31', '-1 month')",
    "SELECT datetime('2024-01-01 12:00:00', '+1 day', '-1 hour'), time('12:34:56'), time('12:34'), time('12:34:56.789')",
    "SELECT julianday('2000-01-01'), julianday('2000-01-01 12:00'), unixepoch('1970-01-02'), unixepoch('2024-01-01 00:00:01')",
    "SELECT strftime('%Y-%m-%d %H:%M:%S', '2024-03-01 12:34:56'), strftime('%j %W %U %w %u', '2024-03-01')",
    "SELECT strftime('%s', '2024-03-01'), strftime('%f', '2024-03-01 00:00:01.5'), strftime('%J', '2000-01-01')",
    "SELECT strftime('%G %g %V', '2021-01-03'), strftime('%e|%k|%l|%I|%p|%P|%R|%T|%F', '2024-03-01 15:04:05')",
    "SELECT strftime('%Q', '2024-01-01'), strftime('%', '2024-01-01'), strftime('abc', '2024-01-01'), strftime(NULL, '2024')",
    "SELECT date(0), date(2460000.5), datetime(1700000000, 'unixepoch'), datetime(1700000000.5, 'unixepoch', 'subsec')",
    "SELECT date('2024-02-30'), date('2024-02-31'), date('2023-02-29'), date('2024-13-01'), date('2024-1-1'), date('24-01-01')",
    "SELECT datetime('2024-01-01T10:00:00Z'), datetime('2024-01-01 10:00:00+05:30'), datetime('2024-01-01 10:00:00 -01:00')",
    "SELECT date('2024-03-15', 'start of month'), date('2024-03-15', 'start of year'), datetime('2024-03-15 13:14', 'start of day')",
    "SELECT date('2024-03-15', 'weekday 0'), date('2024-03-17', 'weekday 0'), date('2024-03-15', 'weekday 7'), date('2024-03-15', 'weekday 1.5')",
    "SELECT datetime('2024-01-01', '+1.5 days'), datetime('2024-01-01', '-90 minutes'), datetime('2024-01-01', '+3600 seconds')",
    "SELECT datetime('2024-01-31', '+1 months'), date('2024-01-31', '+13 month'), date('2020-02-29', '+4 years'), date('2024-01-01', '+1.5 years')",
    "SELECT datetime('2024-01-01', '+01:30'), datetime('2024-01-01 12:00', '-12:30:15.5'), datetime('2024-01-01', '+0001-02-03')",
    "SELECT datetime('2024-01-01', '-0001-02-03 04:05:06'), datetime('2024-01-01', '+1 fortnight'), datetime('2024-01-01', 'bogus')",
    "SELECT datetime(2460000.25, 'julianday'), datetime(86400, 'unixepoch'), datetime(1e10, 'auto'), datetime(2460000, 'auto')",
    "SELECT datetime(86400, 'unixepoch', 'unixepoch'), datetime('2024-01-01', 'unixepoch'), date(-1), date(5373484.5)",
    "SELECT timediff('2024-03-01', '2024-01-15'), timediff('2024-01-15', '2024-03-01 12:00:00.5'), timediff('x', '2024-01-01')",
    "SELECT date('-0044-03-15'), date('9999-12-31', '+1 day'), julianday('-4713-11-24 12:00:00'), date('2024-06-15 25:00')",
    "SELECT datetime('2024-06-15 24:00'), time('23:59:60'), time('12:60'), datetime(' 2024-01-01 '), date('2024-01-01 junk')",
    "SELECT unixepoch('2024-01-01', 'subsec'), unixepoch(1700000000.123, 'unixepoch', 'subsec'), strftime('%s', 1700000000.5, 'unixepoch', 'subsec')",
    "SELECT date(x'323032342d30312d3031'), date(NULL), date('2024-01-01', NULL), julianday(2460000), julianday('2460000')",
    "SELECT datetime('now') IS NOT NULL",
    # errors
    "SELECT nosuch(1)", "SELECT abs(1, 2)", "SELECT abs(*)", "SELECT count(1, 2)", "SELECT max(1, 2) FILTER (WHERE 1)",
    "SELECT 1 +", "SELECT (1", "SELECT 'abc", "SELECT 12abc", "SELECT 1 2", "SELECT #", "SELECT ?", "SELECT $x",
    "SELECT :a, :a, :b", "SELECT ?3", "SELECT 1;;", "SELECT 1; SELECT 2", "SELECT 1; -- comment", "SELECT 1 /* c */ ;  /* d",
    "SELECT 1 -- trailing", "  SELECT  1  ", "select 1 as \"a b\", 2 as [c], 3 as `d`, 4 'e', 5 f", "SELECT *",
    "SELECT 1 FROM", "SELECT 1 WHERE", "SELECT", "", ";", "  ;  SELECT 1", "-- only a comment", "SELEC 1", "SELECT 1 FROM 2",
    "SELECT x'4'", "SELECT x'zz'", "SELECT 0x", "SELECT 1e", "SELECT 1 !", "SELECT 'a' COLLATE nosuch",
    "SELECT count(*) WHERE count(*) > 0", "SELECT 1 GROUP BY count(*)", "SELECT count(count(*))", "SELECT 1 HAVING 1",
    "SELECT 1 AS x WHERE x = 1", "SELECT count(*) AS c WHERE c = 1", "SELECT 1 ORDER BY 2", "SELECT 1 ORDER BY 0",
    "SELECT 1 ORDER BY -1", "SELECT 1 LIMIT 'x'", "SELECT 1 LIMIT 2.5", "SELECT 1 LIMIT NULL", "SELECT 1 LIMIT 2.0",
    "SELECT 1 LIMIT '1'", "SELECT 1 LIMIT -1 OFFSET -5", "SELECT 1 LIMIT 0", "SELECT 1 LIMIT 1 OFFSET 1",
    "SELECT 1, 2 UNION SELECT 3", "SELECT 1 UNION SELECT 2 ORDER BY 3", "SELECT 1 AS a UNION SELECT 2 ORDER BY b",
    "SELECT true, false, TRUE + 1, \"true\"", "SELECT \"abc\"", "SELECT [abc]", "SELECT `abc`", "SELECT abc",
    "SELECT t.abc", "SELECT main.t.abc", "SELECT (1, 2)", "SELECT (1, 2) = (1, 2), (1, 2) <> (1, 3)",
    "SELECT CURRENT_DATE IS NOT NULL", "SELECT random() IS NOT NULL",
    # compound and VALUES without FROM
    "SELECT 2 UNION SELECT 1", "SELECT 2 UNION ALL SELECT 1", "SELECT 1 UNION SELECT 1", "SELECT 1 INTERSECT SELECT 1",
    "SELECT 1 EXCEPT SELECT 1", "SELECT 3 EXCEPT SELECT 1", "SELECT 'b' UNION SELECT 'a' UNION SELECT 'B'",
    "SELECT 'a' COLLATE NOCASE AS x UNION SELECT 'A'", "SELECT 2 AS x UNION ALL SELECT 1 ORDER BY x",
    "SELECT 2, 'b' UNION SELECT 1, 'z' UNION SELECT 1, 'a' ORDER BY 1", "SELECT 1 UNION ALL SELECT 2 LIMIT 1 OFFSET 1",
    "SELECT NULL UNION SELECT 1 UNION SELECT 'a' UNION SELECT x'00' UNION SELECT 1.5", "SELECT 1 UNION SELECT 1.0",
    "VALUES (1, 2), (3, 4)", "VALUES (1), ('a'), (NULL)", "SELECT * FROM (VALUES (1, 2))", "SELECT column2 FROM (VALUES (1, 2), (3, 4))",
    "VALUES (1, 2), (3)", "SELECT * FROM (SELECT 1 AS a, 2 AS a, 3 AS \"A\")", "SELECT a FROM (SELECT 1 AS a, 2 AS a)",
    "WITH x(a) AS (SELECT 1 UNION ALL SELECT 2) SELECT a * 10 FROM x", "WITH x AS (SELECT 5 AS v) SELECT v, v + 1 FROM x",
    "WITH x AS (SELECT 1 AS v), y AS (SELECT v + 1 AS w FROM x) SELECT * FROM x, y",
    "SELECT count(*), sum(1), avg(2), min(3), max(4), total(5), group_concat(6)",
    "SELECT count(*) WHERE 0", "SELECT sum(1) WHERE 0, total(1) WHERE 0", "SELECT max(1) WHERE 0",
    "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 10) SELECT x FROM c",
    "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c LIMIT 5) SELECT * FROM c",
    "WITH RECURSIVE c(x) AS (SELECT 1 UNION SELECT x % 3 + 1 FROM c) SELECT x FROM c",
    "WITH RECURSIVE f(n, v) AS (SELECT 1, 1 UNION ALL SELECT n + 1, v * (n + 1) FROM f WHERE n < 15) SELECT n, v FROM f",
    "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 5) SELECT sum(x), group_concat(x) FROM c",
    "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x * 2 FROM c WHERE x < 100 LIMIT 3 OFFSET 2) SELECT x FROM c",
    "WITH RECURSIVE t(a, b) AS (VALUES (1, 'x') UNION ALL SELECT a + 1, b || 'y' FROM t WHERE a < 4) SELECT * FROM t",
    "WITH c AS (SELECT 1 UNION ALL SELECT 2 FROM c LIMIT 3) SELECT * FROM c",
    "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1, 2 FROM c WHERE x < 3) SELECT * FROM c",
]

MAIN_QUERIES = [
    "SELECT * FROM users", "SELECT * FROM users ORDER BY id", "SELECT name, email FROM users WHERE age > 25",
    "SELECT * FROM users WHERE age > 100", "SELECT * FROM users WHERE age = 30", "SELECT * FROM users WHERE age = '30'",
    "SELECT * FROM users WHERE name = 'bob'", "SELECT * FROM users WHERE name = 'Bob' COLLATE NOCASE",
    "SELECT * FROM users WHERE name LIKE 'a%'", "SELECT * FROM users WHERE name GLOB 'a*'", "SELECT * FROM users WHERE note IS NULL",
    "SELECT * FROM users WHERE note IS NOT NULL", "SELECT * FROM users WHERE email IS NULL OR age IS NULL",
    "SELECT * FROM users WHERE age BETWEEN 20 AND 30", "SELECT * FROM users WHERE age IN (19, 41, 0)",
    "SELECT * FROM users WHERE age NOT IN (30, 25)", "SELECT * FROM users WHERE id IN (3, 1, 2)", "SELECT * FROM users WHERE id > 7",
    "SELECT * FROM users WHERE id = 4", "SELECT * FROM users WHERE rowid = 4", "SELECT rowid, oid, _rowid_, * FROM users WHERE id < 3",
    "SELECT name FROM users", "SELECT name FROM users WHERE name > 'a'", "SELECT name FROM users WHERE name > 'B' AND name < 'b'",
    "SELECT id FROM users WHERE name IN ('bob', 'Alice', 'zed')", "SELECT id, name FROM users WHERE name = 'bob' OR name = 'Bob'",
    "SELECT DISTINCT name FROM users", "SELECT DISTINCT age FROM users", "SELECT DISTINCT age, score FROM users",
    "SELECT DISTINCT name COLLATE NOCASE FROM users", "SELECT count(*) FROM users", "SELECT count(note), count(age), count(DISTINCT age) FROM users",
    "SELECT sum(age), avg(age), min(age), max(age), total(age) FROM users", "SELECT sum(score), avg(score), total(score) FROM users",
    "SELECT min(name), max(name), min(note), max(note) FROM users", "SELECT group_concat(name), group_concat(name, '; ') FROM users",
    "SELECT group_concat(DISTINCT age) FROM users", "SELECT string_agg(name, '|') FROM users WHERE id < 4",
    "SELECT age, count(*) FROM users GROUP BY age", "SELECT age, count(*), group_concat(name) FROM users GROUP BY age ORDER BY 2 DESC, 1",
    "SELECT age, count(*) AS c FROM users GROUP BY age HAVING c > 1", "SELECT age, name FROM users GROUP BY age",
    "SELECT name, max(score) FROM users", "SELECT name, min(score) FROM users", "SELECT name, max(score), min(age) FROM users",
    "SELECT name, count(*) FROM users", "SELECT name, score FROM users GROUP BY score", "SELECT lower(name), count(*) FROM users GROUP BY 1",
    "SELECT lower(name) AS n, count(*) FROM users GROUP BY n ORDER BY n DESC", "SELECT name FROM users ORDER BY name",
    "SELECT name FROM users ORDER BY name COLLATE NOCASE", "SELECT name FROM users ORDER BY name DESC", "SELECT name, age FROM users ORDER BY age, name",
    "SELECT name, age FROM users ORDER BY age DESC NULLS LAST", "SELECT name, age FROM users ORDER BY age NULLS LAST",
    "SELECT name, age FROM users ORDER BY age DESC NULLS FIRST", "SELECT name FROM users ORDER BY length(name), name",
    "SELECT name FROM users ORDER BY 1 LIMIT 3", "SELECT name FROM users ORDER BY 1 LIMIT 3 OFFSET 2", "SELECT name FROM users LIMIT 2, 3",
    "SELECT name FROM users LIMIT 4", "SELECT * FROM users LIMIT 0", "SELECT name AS n FROM users ORDER BY n", "SELECT note, typeof(note) FROM users",
    "SELECT id, score * 2, age + score, name || '!', -age FROM users", "SELECT id, age / 7, age % 7, age * 1.0 / 7 FROM users",
    "SELECT id, CASE WHEN age < 21 THEN 'minor' WHEN age < 35 THEN 'adult' ELSE 'senior' END FROM users",
    "SELECT * FROM users WHERE note = 12", "SELECT * FROM users WHERE note = '12'", "SELECT * FROM users WHERE note > 10",
    "SELECT * FROM users WHERE score = 88.5", "SELECT id FROM users WHERE score > age", "SELECT id FROM users WHERE name < email",
    "SELECT id FROM users WHERE substr(email, -11) = 'example.com'", "SELECT id FROM users WHERE instr(name, 'l') > 0",
    "SELECT users.name, users.age FROM users WHERE users.id = 2", "SELECT u.name FROM users u WHERE u.id = 3", "SELECT u.name FROM users AS u ORDER BY u.id DESC",
    "SELECT Name, EMAIL FROM USERS WHERE ID = 1", "SELECT \"name\" FROM users WHERE id = 1", "SELECT [name], `email` FROM users WHERE id = 1",
    "SELECT nosuch FROM users", "SELECT users.nosuch FROM users", "SELECT x.name FROM users", "SELECT * FROM missing", "SELECT * FROM main.users LIMIT 1",
    "SELECT * FROM temp.users", "SELECT * FROM other.users",
    # joins
    "SELECT users.name, orders.item FROM users, orders WHERE users.id = orders.user_id",
    "SELECT u.name, o.item, o.qty FROM users u JOIN orders o ON u.id = o.user_id ORDER BY o.oid",
    "SELECT u.name, o.item FROM users u LEFT JOIN orders o ON u.id = o.user_id", "SELECT u.name, o.item FROM users u INNER JOIN orders o ON o.user_id = u.id",
    "SELECT u.name, o.item FROM orders o LEFT JOIN users u ON u.id = o.user_id", "SELECT u.name, count(o.oid) FROM users u LEFT JOIN orders o ON u.id = o.user_id GROUP BY u.id",
    "SELECT u.name, sum(o.qty * o.price) AS spent FROM users u JOIN orders o ON u.id = o.user_id GROUP BY u.name ORDER BY spent DESC",
    "SELECT * FROM users CROSS JOIN tags WHERE users.id = tags.user_id", "SELECT name, tag FROM users JOIN tags ON users.id = tags.user_id WHERE tag = 'ADMIN'",
    "SELECT name, tag FROM users, tags WHERE users.id = tags.user_id ORDER BY tag", "SELECT tag FROM tags", "SELECT * FROM tags WHERE tag = 'DEV'",
    "SELECT DISTINCT tag FROM tags", "SELECT tag, count(*) FROM tags GROUP BY tag", "SELECT * FROM users JOIN orders USING (id)",
    "SELECT * FROM users NATURAL JOIN orders", "SELECT id FROM users, orders", "SELECT name FROM users u1 JOIN users u2 USING (name)",
    # subqueries
    "SELECT name FROM users WHERE id IN (SELECT user_id FROM orders)", "SELECT name FROM users WHERE id NOT IN (SELECT user_id FROM orders)",
    "SELECT name FROM users WHERE id NOT IN (SELECT user_id FROM orders WHERE user_id IS NOT NULL)",
    "SELECT name, (SELECT count(*) FROM orders WHERE user_id = users.id) FROM users", "SELECT name FROM users u WHERE EXISTS (SELECT 1 FROM orders o WHERE o.user_id = u.id)",
    "SELECT name FROM users WHERE age > (SELECT avg(age) FROM users)", "SELECT * FROM (SELECT name, age FROM users WHERE age > 20) WHERE age < 35",
    "SELECT a FROM (SELECT name AS a FROM users) LIMIT 2", "SELECT * FROM (SELECT * FROM users ORDER BY age DESC LIMIT 3)", "SELECT max(c) FROM (SELECT count(*) AS c FROM orders GROUP BY user_id)",
    "SELECT * FROM adults", "SELECT * FROM adults WHERE age > 30", "SELECT name FROM adults ORDER BY name", "SELECT * FROM totals", "SELECT uid, round(total, 2) FROM totals ORDER BY total",
    "SELECT * FROM sqlite_master", "SELECT type, name FROM sqlite_master ORDER BY name", "SELECT name FROM sqlite_schema WHERE type = 'index'",
    "SELECT name, sql FROM sqlite_master WHERE type='view'", "select * from sqlite_schema where type = \"index\"", "SELECT * FROM sqlite_temp_master",
    "SELECT rowid, name FROM sqlite_master",
    # statements without output
    "DELETE FROM users", "DELETE FROM users WHERE id = 1", "DELETE FROM users WHERE nosuch = 1", "DELETE FROM missing", "DELETE FROM sqlite_master",
    "DELETE FROM adults", "UPDATE users SET name = 'x'", "UPDATE users SET nosuch = 1", "UPDATE users SET name = NULL WHERE id = 99", "BEGIN",
    "COMMIT", "ROLLBACK", "CREATE TABLE users(x)", "CREATE TABLE IF NOT EXISTS users(x)", "CREATE TABLE newt(a, b)", "CREATE TABLE sqlite_x(a)",
    "CREATE VIEW adults AS SELECT 1", "CREATE VIEW v2 AS SELECT 1", "CREATE TABLE dup(a, A)", "DROP TABLE nosuch", "DROP TABLE IF EXISTS nosuch",
    "DROP VIEW users", "DROP TABLE adults", "DROP VIEW adults", "DROP TABLE sqlite_master", "DROP INDEX nosuch", "CREATE INDEX i ON nosuch(x)",
    # pragmas
    "PRAGMA page_size", "PRAGMA page_count", "PRAGMA user_version", "PRAGMA application_id", "PRAGMA schema_version", "PRAGMA encoding",
    "PRAGMA freelist_count", "PRAGMA auto_vacuum", "PRAGMA journal_mode", "PRAGMA foreign_keys", "PRAGMA cache_size", "PRAGMA table_info(users)",
    "PRAGMA table_info('orders')", "PRAGMA table_info(tags)", "PRAGMA table_xinfo(users)", "PRAGMA index_list(users)", "PRAGMA index_list(tags)",
    "PRAGMA index_info(idx_name)", "PRAGMA table_info(nosuch)", "PRAGMA database_list", "PRAGMA main.page_count", "PRAGMA temp.page_count",
    "PRAGMA nosuch.page_count", "PRAGMA page_size = 2048", "PRAGMA user_version = 5", "PRAGMA nosuch", "PRAGMA collation_list",
    "PRAGMA synchronous", "PRAGMA temp_store", "PRAGMA locking_mode", "PRAGMA busy_timeout", "PRAGMA max_page_count", "PRAGMA table_info",
    "PRAGMA index_list", "PRAGMA compile_options",
]

TYPES_QUERIES = [
    "SELECT * FROM t", "SELECT typeof(i), typeof(r), typeof(n), typeof(s), typeof(b), typeof(x) FROM t",
    "SELECT rowid, i FROM t WHERE i = 2", "SELECT rowid FROM t WHERE i = '2'", "SELECT rowid FROM t WHERE s = 2", "SELECT rowid FROM t WHERE s = '2'",
    "SELECT rowid FROM t WHERE x = 2", "SELECT rowid FROM t WHERE x = '2'", "SELECT rowid FROM t WHERE b = '2'", "SELECT rowid FROM t WHERE n = 3",
    "SELECT rowid FROM t WHERE r = 3", "SELECT rowid FROM t WHERE i = s", "SELECT rowid FROM t WHERE i = x", "SELECT rowid FROM t WHERE s = x",
    "SELECT rowid FROM t WHERE +i = '2'", "SELECT rowid FROM t WHERE i IN ('2', '3')", "SELECT rowid FROM t WHERE s IN (2, 3)",
    "SELECT rowid FROM t WHERE x IN (2, '2')", "SELECT rowid FROM t WHERE i BETWEEN '1' AND '3'", "SELECT rowid, i FROM t WHERE i > 5",
    "SELECT rowid, s FROM t WHERE s > 5", "SELECT rowid, x FROM t WHERE x > 5", "SELECT rowid FROM t WHERE c = 'b'", "SELECT rowid FROM t WHERE c = 'B' COLLATE BINARY",
    "SELECT rowid FROM t WHERE 'b' = c", "SELECT rowid FROM t WHERE rt = 'b'", "SELECT rowid FROM t WHERE rt = 'A'", "SELECT rowid FROM t WHERE c IN ('b', 'ab')",
    "SELECT c FROM t ORDER BY c", "SELECT c FROM t ORDER BY c COLLATE BINARY", "SELECT rt FROM t ORDER BY rt", "SELECT DISTINCT c FROM t",
    "SELECT DISTINCT rt FROM t", "SELECT c, count(*) FROM t GROUP BY c", "SELECT rt, count(*) FROM t GROUP BY rt", "SELECT max(c), min(c) FROM t",
    "SELECT i FROM t ORDER BY i", "SELECT s FROM t ORDER BY s", "SELECT x FROM t ORDER BY x DESC", "SELECT b FROM t ORDER BY b",
    "SELECT i + 0, s + 0, x + 0, b + 0 FROM t", "SELECT i || '', r || '', n || '', x || '' FROM t", "SELECT sum(i), sum(s), sum(x), total(b), avg(n) FROM t",
    "SELECT count(DISTINCT i), count(DISTINCT s), count(DISTINCT c), group_concat(DISTINCT c) FROM t", "SELECT quote(i), quote(r), quote(x), quote(b) FROM t",
    "SELECT length(i), length(r), length(b), hex(r) FROM t", "SELECT CAST(x AS INTEGER), CAST(s AS REAL), CAST(i AS TEXT) FROM t",
    "SELECT * FROM k", "SELECT * FROM k WHERE key = 'b'", "SELECT * FROM k WHERE key > 'a'", "SELECT * FROM k ORDER BY value", "SELECT key FROM k",
    "SELECT rowid FROM k", "SELECT max(value), min(value), sum(value) FROM k", "SELECT v FROM nums", "SELECT v FROM nums ORDER BY v", "SELECT DISTINCT v FROM nums",
    "SELECT v, count(*) FROM nums GROUP BY v", "SELECT sum(v), total(v), avg(v), min(v), max(v), count(v), count(*) FROM nums",
    "SELECT group_concat(v), group_concat(v, '') FROM nums", "SELECT v FROM nums WHERE v > 3", "SELECT v FROM nums WHERE v > '3'", "SELECT v FROM nums WHERE v IN (1, '7')",
    "SELECT v FROM nums ORDER BY v DESC LIMIT 3", "SELECT v, rowid FROM nums ORDER BY v LIMIT 5 OFFSET 3",
    "SELECT v FROM nums UNION SELECT i FROM t", "SELECT v FROM nums INTERSECT SELECT i FROM t", "SELECT v FROM nums EXCEPT SELECT i FROM t",
    "SELECT v FROM nums UNION ALL SELECT i FROM t ORDER BY 1", "PRAGMA table_info(t)", "PRAGMA table_info(k)", "PRAGMA index_list(k)",
]

JOIN_QUERIES = [
    "SELECT * FROM a, b", "SELECT * FROM a JOIN b ON a.id = b.a_id", "SELECT * FROM a LEFT JOIN b ON a.id = b.a_id",
    "SELECT * FROM a LEFT JOIN b ON a.id = b.a_id WHERE b.id IS NULL", "SELECT * FROM a LEFT JOIN b ON a.id = b.a_id AND b.w = 'y'",
    "SELECT * FROM a LEFT JOIN b ON a.id = b.a_id LEFT JOIN c ON c.b_id = b.id", "SELECT a.v, c.z FROM a JOIN b ON b.a_id = a.id JOIN c ON c.b_id = b.id",
    "SELECT * FROM b LEFT JOIN a ON a.id = b.a_id", "SELECT a.v, count(b.id) FROM a LEFT JOIN b ON a.id = b.a_id GROUP BY a.id",
    "SELECT a.v, group_concat(b.w) FROM a LEFT OUTER JOIN b ON a.id = b.a_id GROUP BY a.v", "SELECT * FROM a CROSS JOIN c",
    "SELECT * FROM a JOIN b USING (id)", "SELECT * FROM a NATURAL JOIN b", "SELECT id FROM a JOIN b USING (id)", "SELECT id FROM a, b",
    "SELECT a.id, b.id FROM a, b WHERE a.id < 3 AND b.id > 12", "SELECT * FROM a WHERE id IN (SELECT a_id FROM b)",
    "SELECT * FROM a WHERE NOT EXISTS (SELECT 1 FROM b WHERE b.a_id = a.id)", "SELECT v, (SELECT max(w) FROM b WHERE b.a_id = a.id) FROM a",
    "SELECT * FROM a AS x JOIN a AS y ON x.id < y.id", "SELECT x.v, y.v FROM a x, a y WHERE x.id + 1 = y.id", "SELECT * FROM a JOIN b",
    "SELECT * FROM a JOIN b ON 1", "SELECT * FROM a LEFT JOIN b ON 0", "SELECT * FROM a RIGHT JOIN b ON a.id = b.a_id",
    "SELECT * FROM a FULL JOIN b ON a.id = b.a_id", "SELECT * FROM a NATURAL JOIN b USING (id)", "SELECT * FROM a JOIN b USING (nosuch)",
    "SELECT * FROM a LEFT JOIN b ON a.id = b.a_id WHERE b.w IS NOT NULL ORDER BY b.w DESC", "SELECT * FROM a, b, c WHERE a.id = b.a_id AND b.id = c.b_id",
    "SELECT count(*) FROM a, b, c", "SELECT sum(z) FROM c JOIN b ON b.id = c.b_id JOIN a ON a.id = b.a_id",
]

DATE_QUERIES = [
    "SELECT id, date(ts), time(ts), datetime(ts), julianday(ts), unixepoch(ts) FROM ev",
    "SELECT id, datetime(unix, 'unixepoch'), date(unix, 'unixepoch', 'start of month'), strftime('%Y/%m/%d %H:%M', unix, 'unixepoch') FROM ev",
    "SELECT id, datetime(jd), date(jd, '+1 day'), strftime('%J', jd) FROM ev", "SELECT id, datetime(chrome / 1000000 - 11644473600, 'unixepoch') FROM ev",
    "SELECT id, strftime('%W %j %w', ts), strftime('%s', ts) FROM ev WHERE ts IS NOT NULL", "SELECT id FROM ev WHERE date(ts) > '2000-01-01'",
    "SELECT id, datetime(unix, 'auto'), datetime(jd, 'auto'), datetime(unix, 'unixepoch', 'subsec') FROM ev",
    "SELECT id, timediff(ts, '2000-01-01') FROM ev", "SELECT min(ts), max(ts), min(unix), max(jd) FROM ev",
]

MISC_QUERIES = [
    "SELECT * FROM \"weird name\"", "SELECT \"col one\", [col two], col3, \"select\" FROM \"weird name\"", "SELECT * FROM [weird name] WHERE \"col one\" = 2",
    "SELECT `col two` FROM `weird name`", "SELECT select FROM \"weird name\"", "SELECT * FROM added", "SELECT a, b, c, d, typeof(d) FROM added",
    "SELECT * FROM added WHERE b = 'dflt'", "SELECT * FROM added WHERE c < 0", "SELECT * FROM blobs", "SELECT id, hex(data), length(data) FROM blobs",
    "SELECT data FROM blobs WHERE id = 1", "SELECT data FROM blobs WHERE id IN (1, 2, 4)", "SELECT data FROM blobs WHERE id = 3",
    "SELECT data FROM blobs WHERE id = 5", "SELECT id, data FROM blobs ORDER BY id DESC", "SELECT CAST(data AS TEXT) FROM blobs WHERE id = 3",
    "SELECT CAST(data AS TEXT) AS t FROM blobs", "SELECT 'ok', CAST(x'ff' AS TEXT), 'no'", "SELECT * FROM uniq", "SELECT a FROM uniq", "SELECT b FROM uniq",
    "SELECT c FROM uniq WHERE a > 'b'", "SELECT c FROM uniq WHERE b > 1", "SELECT a, b FROM uniq ORDER BY c DESC", "SELECT * FROM multi", "SELECT x FROM multi",
    "SELECT x, y FROM multi", "SELECT z FROM multi", "SELECT * FROM multi WHERE x = 2", "SELECT * FROM multi WHERE x = 1 AND y > 'a'", "SELECT y FROM multi WHERE x > 1",
    "SELECT * FROM multi WHERE z > 1", "SELECT * FROM multi WHERE z < 3 AND z > 0", "SELECT * FROM multi WHERE x IN (3, 1)", "SELECT * FROM multi WHERE y = 'a'",
    "SELECT x, count(*) FROM multi GROUP BY x", "SELECT DISTINCT x FROM multi", "SELECT DISTINCT y FROM multi", "SELECT * FROM multi ORDER BY x",
    "SELECT * FROM multi ORDER BY z", "SELECT count(*) FROM multi", "SELECT * FROM empty", "SELECT count(*), max(e) FROM empty", "SELECT e, count(*) FROM empty",
    "SELECT e FROM empty GROUP BY e", "SELECT * FROM empty UNION SELECT 1", "PRAGMA table_info(added)", "PRAGMA table_info(\"weird name\")",
    "PRAGMA index_list(uniq)", "PRAGMA index_list(multi)", "PRAGMA index_info(multi_xy)", "PRAGMA index_info(sqlite_autoindex_uniq_2)",
    "SELECT name, tbl_name, rootpage FROM sqlite_master WHERE type = 'index'",
]

UTF16_QUERIES = [
    "SELECT * FROM u", "SELECT s, length(s), hex(s) FROM u", "SELECT * FROM u WHERE s > 'b'", "SELECT upper(s), s || '!' FROM u",
    "PRAGMA encoding", "SELECT * FROM sqlite_master",
]

EMPTY_QUERIES = [
    "SELECT * FROM sqlite_master", "SELECT * FROM users", "SELECT 1", "PRAGMA page_count", "PRAGMA user_version", "PRAGMA encoding",
    "SELECT count(*) FROM sqlite_master", "DELETE FROM users", "PRAGMA table_info(x)",
]

GARBAGE_QUERIES = [
    "SELECT 1", "SELECT * FROM sqlite_master", "PRAGMA page_size", "PRAGMA page_count", "SELECT * FROM t", "SELEC", "SELECT 1 +",
]


def db_apps(analyze: bool = False) -> bytes:
    """Schemas like the history databases of Chrome and Firefox, with deterministic content."""
    rng = random.Random(77)
    script = [
        'CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);',
        'CREATE TABLE urls(id INTEGER PRIMARY KEY AUTOINCREMENT, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER DEFAULT 0 NOT NULL,'
        ' typed_count INTEGER DEFAULT 0 NOT NULL, last_visit_time INTEGER NOT NULL, hidden INTEGER DEFAULT 0 NOT NULL);',
        'CREATE INDEX urls_url_index ON urls (url);',
        'CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER NOT NULL, visit_time INTEGER NOT NULL, from_visit INTEGER,'
        ' transition INTEGER DEFAULT 0 NOT NULL, segment_id INTEGER, visit_duration INTEGER DEFAULT 0 NOT NULL);',
        'CREATE INDEX visits_url_index ON visits (url);',
        'CREATE INDEX visits_from_index ON visits (from_visit);',
        'CREATE INDEX visits_time_index ON visits (visit_time);',
        'CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, rev_host LONGVARCHAR, visit_count INTEGER DEFAULT 0,'
        ' hidden INTEGER DEFAULT 0 NOT NULL, typed INTEGER DEFAULT 0 NOT NULL, frecency INTEGER DEFAULT -1 NOT NULL, last_visit_date INTEGER,'
        ' guid TEXT, url_hash INTEGER DEFAULT 0 NOT NULL);',
        'CREATE INDEX moz_places_hostindex ON moz_places (rev_host);',
        'CREATE INDEX moz_places_visitcount ON moz_places (visit_count);',
        'CREATE INDEX moz_places_frecencyindex ON moz_places (frecency);',
        'CREATE INDEX moz_places_lastvisitdateindex ON moz_places (last_visit_date);',
        'CREATE UNIQUE INDEX moz_places_guid_uniqueindex ON moz_places (guid);',
        'CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, from_visit INTEGER, place_id INTEGER, visit_date INTEGER, visit_type INTEGER);',
        'CREATE INDEX moz_historyvisits_placedateindex ON moz_historyvisits (place_id, visit_date);',
        'CREATE INDEX moz_historyvisits_dateindex ON moz_historyvisits (visit_date);',
        'CREATE TABLE messages (_id INTEGER PRIMARY KEY AUTOINCREMENT, key_remote_jid TEXT NOT NULL, key_from_me INTEGER, data TEXT,'
        ' timestamp INTEGER, media_mime_type TEXT, raw_data BLOB, status INTEGER);',
        'CREATE INDEX messages_jid_id_index ON messages (key_remote_jid, _id);',
        "INSERT INTO meta VALUES ('version', '42'), ('last_compatible_version', '16'), ('mmap_status', '-1');",
    ]
    hosts = ['example.com', 'example.org', 'test.net', 'news.site', 'mail.host', 'a.b.c', 'xn--bcher-kva.example']
    words = ['Home', 'News', 'Login', 'Search', 'Über uns', 'Cart', 'Profile', 'Settings', '', 'Very long title ' * 30]
    for i in range(1, 121):
        host = rng.choice(hosts)
        url = F'https://{host}/{rng.choice(["", "a", "b/c", "index.html", "q?x=" + str(i)])}'
        title = rng.choice(words) + (F' {i}' if rng.random() < 0.5 else '')
        vc = rng.randint(0, 9)
        tc = rng.randint(0, 2)
        t = 13300000000000000 + rng.randint(0, 10 ** 12)
        hidden = rng.randint(0, 1) if rng.random() < 0.1 else 0
        script.append(F"INSERT INTO urls (url, title, visit_count, typed_count, last_visit_time, hidden) VALUES "
                      F"('{url}', '{title}', {vc}, {tc}, {t}, {hidden});")
        rev = host[::-1] + '.'
        guid = F'g{rng.randint(0, 10 ** 8):08d}'
        lv = 'NULL' if rng.random() < 0.15 else str(1700000000000000 + rng.randint(0, 10 ** 11))
        script.append(F"INSERT INTO moz_places (url, title, rev_host, visit_count, frecency, last_visit_date, guid, url_hash) VALUES "
                      F"('{url}', '{title}', '{rev}', {vc}, {rng.randint(-1, 2000)}, {lv}, '{guid}', {rng.randint(0, 2 ** 40)});")
    for i in range(1, 301):
        script.append(F"INSERT INTO visits (url, visit_time, from_visit, transition, segment_id, visit_duration) VALUES "
                      F"({rng.randint(1, 125)}, {13300000000000000 + rng.randint(0, 10 ** 12)}, {rng.randint(0, i)}, "
                      F"{rng.choice([0, 1, 805306368, 268435457])}, {rng.randint(0, 20)}, {rng.randint(0, 10 ** 7)});")
        script.append(F"INSERT INTO moz_historyvisits (from_visit, place_id, visit_date, visit_type) VALUES "
                      F"({rng.randint(0, i)}, {rng.randint(1, 125)}, {1700000000000000 + rng.randint(0, 10 ** 11)}, {rng.randint(1, 9)});")
    jids = ['491701234@s.whatsapp.net', '1555000@s.whatsapp.net', 'group-1@g.us', 'status@broadcast']
    texts = ["'hi'", "'Hallo 👋'", "'it''s ok'", "''", 'NULL', "'" + 'x' * 300 + "'"]
    for i in range(1, 81):
        data = rng.choice(texts)
        mime = rng.choice(['NULL', "'image/jpeg'", "'audio/ogg'"])
        raw = rng.choice(['NULL', "x'ffd8ffe0'", "x'68656c6c6f'"])
        script.append(F"INSERT INTO messages (key_remote_jid, key_from_me, data, timestamp, media_mime_type, raw_data, status) VALUES "
                      F"('{rng.choice(jids)}', {rng.randint(0, 1)}, {data}, {1600000000000 + rng.randint(0, 10 ** 10)}, {mime}, {raw}, {rng.randint(0, 13)});")
    if analyze:
        script.append('ANALYZE;')
    return build('\n'.join(script))


APPS_QUERIES = [
    "SELECT * FROM meta", "SELECT value FROM meta WHERE key = 'version'", "SELECT * FROM sqlite_sequence",
    "SELECT id, url, title, visit_count FROM urls", "SELECT url FROM urls", "SELECT url, title FROM urls ORDER BY last_visit_time DESC LIMIT 10",
    "SELECT url, datetime(last_visit_time / 1000000 - 11644473600, 'unixepoch') FROM urls WHERE visit_count > 5",
    "SELECT url, count(*) FROM urls GROUP BY url ORDER BY 2 DESC, 1", "SELECT * FROM urls WHERE url LIKE '%example.com%'",
    "SELECT * FROM urls WHERE url = 'https://test.net/a'", "SELECT id, title FROM urls WHERE title > 'N' AND title < 'S'",
    "SELECT u.url, v.visit_time, v.transition & 255 FROM visits v JOIN urls u ON v.url = u.id ORDER BY v.visit_time",
    "SELECT u.url, v.visit_time FROM visits v JOIN urls u ON v.url = u.id", "SELECT u.url, v.visit_time FROM urls u JOIN visits v ON v.url = u.id",
    "SELECT u.url, v.visit_time FROM urls u, visits v WHERE v.url = u.id AND u.visit_count > 7",
    "SELECT u.url, count(v.id) FROM urls u LEFT JOIN visits v ON v.url = u.id GROUP BY u.id ORDER BY count(v.id) DESC, u.id LIMIT 15",
    "SELECT * FROM visits WHERE url = 7", "SELECT * FROM visits WHERE url IN (3, 1, 2)", "SELECT id, visit_time FROM visits WHERE visit_time > 13300500000000000",
    "SELECT id FROM visits WHERE from_visit = 0", "SELECT visit_time FROM visits", "SELECT DISTINCT url FROM visits", "SELECT DISTINCT transition FROM visits",
    "SELECT max(visit_time), min(visit_time), count(*), sum(visit_duration) FROM visits", "SELECT url, max(visit_time) FROM visits GROUP BY url",
    "SELECT segment_id, count(*) FROM visits GROUP BY segment_id HAVING count(*) > 15",
    "SELECT * FROM moz_places WHERE rev_host = 'moc.elpmaxe.'", "SELECT url, title FROM moz_places ORDER BY frecency DESC LIMIT 12",
    "SELECT url, visit_count FROM moz_places WHERE visit_count > 3", "SELECT guid FROM moz_places WHERE guid > 'g5'", "SELECT id FROM moz_places WHERE last_visit_date IS NULL",
    "SELECT p.url, datetime(h.visit_date / 1000000, 'unixepoch') FROM moz_places p JOIN moz_historyvisits h ON h.place_id = p.id",
    "SELECT p.url, h.visit_date FROM moz_historyvisits h, moz_places p WHERE h.place_id = p.id AND h.visit_type = 1",
    "SELECT h.id FROM moz_historyvisits h WHERE h.place_id = 5 ORDER BY h.visit_date", "SELECT place_id, visit_date FROM moz_historyvisits WHERE place_id BETWEEN 3 AND 5",
    "SELECT rev_host, count(*) FROM moz_places GROUP BY rev_host", "SELECT DISTINCT rev_host FROM moz_places", "SELECT title, length(title) FROM moz_places WHERE length(title) > 100",
    "SELECT * FROM messages", "SELECT key_remote_jid, data FROM messages WHERE key_from_me = 1", "SELECT * FROM messages WHERE key_remote_jid = 'group-1@g.us'",
    "SELECT key_remote_jid, count(*), max(timestamp) FROM messages GROUP BY key_remote_jid", "SELECT _id, data FROM messages WHERE data IS NOT NULL AND raw_data IS NULL",
    "SELECT _id, datetime(timestamp / 1000, 'unixepoch') FROM messages ORDER BY timestamp DESC LIMIT 5", "SELECT media_mime_type, count(*) FROM messages GROUP BY 1",
    "SELECT * FROM sqlite_master WHERE type = 'table'", "SELECT name FROM sqlite_master WHERE type = 'index' ORDER BY name", "SELECT count(*) FROM sqlite_master",
    "PRAGMA table_info(urls)", "PRAGMA index_list(visits)", "PRAGMA index_list(moz_places)", "SELECT * FROM sqlite_stat1",
]


# ---------------------------------------------------------------------------------------------
# random queries (deterministic)
# ---------------------------------------------------------------------------------------------

FUZZ_VALUES = [
    'NULL', '0', '1', '-1', '2', '7', '3.5', '-0.5', '0.1', '100', '1e20', '-2.5e-3', '9223372036854775807',
    '-9223372036854775808', "''", "'a'", "'A'", "'abc'", "'ABC'", "'10'", "' 5 '", "'1e2'", "'0x1f'", "'é'",
    "'a%'", "'_b'", "'x*'", "'2024-03-01'", "x''", "x'41'", "x'3130'", 'TRUE', 'FALSE',
]
FUZZ_UNARY = ['-', '+', '~', 'NOT ']
FUZZ_BINARY = [
    '+', '-', '*', '/', '%', '||', '&', '|', '<<', '>>', '=', '==', '!=', '<>', '<', '<=', '>', '>=', 'IS', 'IS NOT',
    'AND', 'OR', 'LIKE', 'GLOB', 'NOT LIKE',
]
FUZZ_FUNCS = [
    ('abs', 1), ('length', 1), ('lower', 1), ('upper', 1), ('typeof', 1), ('quote', 1), ('hex', 1), ('coalesce', 2),
    ('ifnull', 2), ('nullif', 2), ('min', 2), ('max', 3), ('round', 1), ('round', 2), ('substr', 2), ('substr', 3),
    ('instr', 2), ('replace', 3), ('trim', 1), ('ltrim', 2), ('rtrim', 1), ('char', 1), ('unicode', 1), ('sign', 1),
    ('iif', 3), ('octet_length', 1), ('concat', 2), ('concat_ws', 3), ('unhex', 1), ('ceil', 1), ('floor', 1),
    ('sqrt', 1), ('ln', 1), ('exp', 1), ('log', 2), ('pow', 2), ('mod', 2), ('trunc', 1), ('likely', 1), ('zeroblob', 1),
    ('printf', 2), ('format', 3), ('date', 1), ('time', 1), ('julianday', 1), ('strftime', 2), ('like', 2), ('glob', 2),
]
FUZZ_TYPES = ['INTEGER', 'REAL', 'TEXT', 'BLOB', 'NUMERIC', 'INT', 'VARCHAR(5)', 'FLOAT', 'BOOLEAN']
FUZZ_FORMATS = ["'%d'", "'%s'", "'%5.2f'", "'%x'", "'%q'", "'%e'", "'%g'", "'%c'", "'%-4d|'", "'%.3s'", "'%Y-%m-%d'", "'%H:%M'"]


def fuzz_expr(rng: random.Random, depth: int, leaves) -> str:
    if depth <= 0 or rng.random() < 0.25:
        return rng.choice(leaves)
    r = rng.random()
    if r < 0.15:
        return rng.choice(FUZZ_UNARY) + fuzz_expr(rng, depth - 1, leaves)
    if r < 0.55:
        return '(' + fuzz_expr(rng, depth - 1, leaves) + ' ' + rng.choice(FUZZ_BINARY) + ' ' + fuzz_expr(rng, depth - 1, leaves) + ')'
    if r < 0.85:
        name, n = rng.choice(FUZZ_FUNCS)
        args = [fuzz_expr(rng, depth - 1, leaves) for _ in range(n)]
        if name in ('printf', 'format', 'strftime'):
            args[0] = rng.choice(FUZZ_FORMATS)
        return name + '(' + ', '.join(args) + ')'
    if r < 0.93:
        return 'CAST(' + fuzz_expr(rng, depth - 1, leaves) + ' AS ' + rng.choice(FUZZ_TYPES) + ')'
    if r < 0.97:
        return ('(' + fuzz_expr(rng, depth - 1, leaves) + ' BETWEEN ' + fuzz_expr(rng, depth - 1, leaves)
                + ' AND ' + fuzz_expr(rng, depth - 1, leaves) + ')')
    items = ', '.join(fuzz_expr(rng, depth - 1, leaves) for _ in range(rng.randint(1, 3)))
    return '(' + fuzz_expr(rng, depth - 1, leaves) + ' IN (' + items + '))'


def fuzz_expressions(count: int, seed: int) -> list[str]:
    rng = random.Random(seed)
    out = []
    for _ in range(count):
        exprs = [fuzz_expr(rng, rng.randint(1, 3), FUZZ_VALUES) for _ in range(rng.randint(1, 4))]
        out.append('SELECT ' + ', '.join(exprs))
    return out


def fuzz_table_queries(count: int, seed: int) -> list[str]:
    rng = random.Random(seed)
    columns = ['i', 'r', 'n', 's', 'b', 'x', 'c', 'rt', 'rowid']
    leaves = columns + ['1', '2', "'2'", "'b'", '3.0', 'NULL', "'A'", '0']
    out = []
    for _ in range(count):
        cols = ', '.join(fuzz_expr(rng, rng.randint(0, 2), leaves) for _ in range(rng.randint(1, 3)))
        q = F'SELECT {cols} FROM t'
        if rng.random() < 0.7:
            q += ' WHERE ' + fuzz_expr(rng, rng.randint(1, 2), leaves)
        if rng.random() < 0.5:
            q += ' ORDER BY ' + ', '.join(rng.choice(columns) + rng.choice(['', ' DESC', ' COLLATE NOCASE']) for _ in range(rng.randint(1, 2)))
        if rng.random() < 0.2:
            q += F' LIMIT {rng.randint(0, 5)}'
        out.append(q)
    for _ in range(count // 2):
        g = rng.choice(columns)
        a = rng.choice(['count(*)', 'count({})', 'sum({})', 'total({})', 'avg({})', 'min({})', 'max({})',
                        'group_concat({})', 'count(DISTINCT {})', 'max({}), min({})'])
        a = a.format(*([rng.choice(columns)] * a.count('{}')))
        q = F'SELECT {g}, {a} FROM t GROUP BY {g}'
        if rng.random() < 0.3:
            q += ' HAVING count(*) > 1'
        out.append(q)
    return out


def fuzz_plan_queries(count: int, seed: int) -> list[str]:
    """Queries whose row order depends on the index that the planner picks."""
    rng = random.Random(seed)
    tables = {
        'urls': (['id', 'url', 'title', 'visit_count', 'typed_count', 'last_visit_time', 'hidden'],
                 {'url': ["'https://test.net/a'", "'https://example.com/'", "'https://news.site/b/c'"], 'id': ['5', '17', '99'],
                  'visit_count': ['3', '7', '0'], 'typed_count': ['1', '2'], 'hidden': ['0', '1'], 'title': ["'Home'", "'News 3'", "'N'"],
                  'last_visit_time': ['13300500000000000']}),
        'visits': (['id', 'url', 'visit_time', 'from_visit', 'transition', 'segment_id', 'visit_duration'],
                   {'url': ['3', '7', '50', '120'], 'id': ['10', '150'], 'from_visit': ['0', '3', '100'], 'visit_time': ['13300500000000000'],
                    'transition': ['0', '1'], 'segment_id': ['4', '10'], 'visit_duration': ['5000000']}),
        'moz_places': (['id', 'url', 'title', 'rev_host', 'visit_count', 'frecency', 'last_visit_date', 'guid'],
                       {'rev_host': ["'moc.elpmaxe.'", "'ten.tset.'", "'c.b.a.'"], 'visit_count': ['2', '5'], 'frecency': ['100', '1000'],
                        'guid': ["'g3'", "'g6'"], 'id': ['10', '60'], 'last_visit_date': ['1700000050000000'], 'url': ["'https://a.b.c/'"],
                        'title': ["'Home'"]}),
        'moz_historyvisits': (['id', 'from_visit', 'place_id', 'visit_date', 'visit_type'],
                              {'place_id': ['3', '5', '77'], 'visit_date': ['1700000050000000'], 'visit_type': ['1', '2'], 'id': ['100'],
                               'from_visit': ['0', '7']}),
        'messages': (['_id', 'key_remote_jid', 'key_from_me', 'data', 'timestamp', 'status'],
                     {'key_remote_jid': ["'group-1@g.us'", "'1555000@s.whatsapp.net'"], 'key_from_me': ['0', '1'], '_id': ['20', '40'],
                      'timestamp': ['1605000000000'], 'status': ['3', '13'], 'data': ["'hi'"]}),
    }
    ops = ['=', '=', '>', '<', '>=', '<=', 'IN', 'BETWEEN', 'IS NULL', 'IS NOT NULL', '!=', 'LIKE']

    def pred(t, alias=''):
        cols, vals = tables[t]
        c = rng.choice([c for c in cols if c in vals])
        v = vals[c]
        op = rng.choice(ops)
        a = alias + c
        if op == 'IN':
            return F"{a} IN ({', '.join(rng.sample(v, min(len(v), rng.randint(1, 3))))})"
        if op == 'BETWEEN':
            return F'{a} BETWEEN {rng.choice(v)} AND {rng.choice(v)}'
        if op in ('IS NULL', 'IS NOT NULL'):
            return F'{a} {op}'
        if op == 'LIKE':
            return F"{a} LIKE '%e%'"
        return F'{a} {op} {rng.choice(v)}'

    out = []
    for _ in range(count):
        t = rng.choice(list(tables))
        cols = tables[t][0]
        sel = ', '.join(rng.sample(cols, rng.randint(1, 3))) if rng.random() < 0.8 else '*'
        distinct = 'DISTINCT ' if rng.random() < 0.15 else ''
        q = F'SELECT {distinct}{sel} FROM {t}'
        if rng.random() < 0.8:
            q += ' WHERE ' + ' AND '.join(pred(t) for _ in range(rng.randint(1, 3)))
            if rng.random() < 0.15:
                q += ' OR ' + pred(t)
        r = rng.random()
        if r < 0.3:
            q += ' ORDER BY ' + ', '.join(rng.choice(cols) + rng.choice(['', ' DESC']) for _ in range(rng.randint(1, 2)))
        elif r < 0.45:
            g = rng.choice(cols)
            q = F'SELECT {g}, count(*), min({rng.choice(cols)}), {rng.choice(cols)} FROM {t}' + (q.split(' FROM ' + t, 1)[1] if ' WHERE ' in q else '') + F' GROUP BY {g}'
        if rng.random() < 0.15:
            q += F' LIMIT {rng.randint(1, 8)}'
        out.append(q)
    joins = [
        ('visits v', 'urls u', 'v.url = u.id'), ('urls u', 'visits v', 'v.url = u.id'), ('moz_historyvisits h', 'moz_places p', 'h.place_id = p.id'),
        ('moz_places p', 'moz_historyvisits h', 'h.place_id = p.id'), ('visits v', 'visits w', 'w.from_visit = v.id'),
        ('urls u', 'moz_places p', 'p.url = u.url'),
    ]
    for _ in range(count // 2):
        a, b, on = rng.choice(joins)
        ta, aa = a.split()
        tb, ab = b.split()
        sel = F'{aa}.id, {ab}.id' if 'messages' not in (ta, tb) else '*'
        q = F'SELECT {sel} FROM {a} {rng.choice(["JOIN", "JOIN", ","])} {b}'
        conds = [on]
        if rng.random() < 0.6:
            conds.append(pred(rng.choice([ta, tb]) if False else ta, aa + '.'))
        if rng.random() < 0.4:
            conds.append(pred(tb, ab + '.'))
        if ',' in q.split(a, 1)[1][:3]:
            q += ' WHERE ' + ' AND '.join(conds)
        else:
            q += ' ON ' + conds[0] + (' WHERE ' + ' AND '.join(conds[1:]) if len(conds) > 1 else '')
        if rng.random() < 0.2:
            q += F' ORDER BY {aa}.id DESC'
        if rng.random() < 0.2:
            q += ' LIMIT 20'
        out.append(q)
    return out


def main():
    ROOT.mkdir(parents=True, exist_ok=True)
    databases = {
        'main': build(DB_MAIN),
        'types': build(DB_TYPES),
        'join': build(DB_JOIN),
        'dates': build(DB_DATES),
        'misc': build(DB_MISC, page_size=1024),
        'utf16': build(DB_UTF16, encoding='UTF-16le'),
        'utf16be': build(DB_UTF16, encoding='UTF-16be'),
        'blank': build('CREATE TABLE z (a);'),
        'apps': db_apps(),
        'apps_stat': db_apps(analyze=True),
        'empty': b'',
        'garbage': b'this is not a database at all, just some text. ' * 3,
    }
    groups = {
        'expr': [('blank', q) for q in EXPRESSIONS],
        'main': [('main', q) for q in MAIN_QUERIES],
        'types': [('types', q) for q in TYPES_QUERIES],
        'join': [('join', q) for q in JOIN_QUERIES],
        'dates': [('dates', q) for q in DATE_QUERIES],
        'apps': [('apps', q) for q in APPS_QUERIES] + [('apps_stat', q) for q in APPS_QUERIES],
        'fuzz_expr': [('blank', q) for q in fuzz_expressions(600, 20270101)],
        'fuzz_expr2': [('blank', q) for q in fuzz_expressions(2000, 20270111)],
        'fuzz_table2': [('types', q) for q in fuzz_table_queries(700, 20270112)],
        'fuzz_expr3': [('blank', q) for q in fuzz_expressions(4000, 999)],
        'fuzz_table3': [('types', q) for q in fuzz_table_queries(1500, 998)],
        'fuzz_plan2': [('apps', q) for q in fuzz_plan_queries(1500, 997)],
        'fuzz_plan': [('apps', q) for q in fuzz_plan_queries(500, 20270113)] + [('apps_stat', q) for q in fuzz_plan_queries(300, 20270114)],
        'fuzz_table': [('types', q) for q in fuzz_table_queries(300, 20270102)],
        'misc': [('misc', q) for q in MISC_QUERIES]
        + [('utf16', q) for q in UTF16_QUERIES]
        + [('utf16be', q) for q in UTF16_QUERIES]
        + [('empty', q) for q in EMPTY_QUERIES]
        + [('garbage', q) for q in GARBAGE_QUERIES],
    }
    for group, items in groups.items():
        path = ROOT / F'sqlite_{group}.jsonl'
        written = set()
        count = 0
        with open(path, 'w', encoding='utf8', newline='\n') as stream:
            for name, query in items:
                if name not in written:
                    stream.write(json.dumps({'db': name, 'input': databases[name].hex()}) + '\n')
                    written.add(name)
                record = ask(databases[name], query)
                record['db'] = name
                stream.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + '\n')
                count += 1
        print(F'{path.name}: {count} queries', file=sys.stderr)


if __name__ == '__main__':
    main()
