"""
Benign source snippets in many languages, used as inputs for the Pygments vectors
(`pygments_vectors.py`) and for the `hl` unit vectors.
"""

SNIPPETS = {
    'python': '''#!/usr/bin/env python3
"""Module docstring."""
import os, sys
from collections import defaultdict as dd

@decorator(arg=1)
class Point(object):
    """A point."""
    def __init__(self, x: int = 0, y=0.5e-3):
        self.x, self.y = x, y  # comment
        print(f"{x!r:>10} and {y:.2f}", 'single', b'bytes', r'raw\\d')

    async def run(self, *args, **kw) -> None:
        for i in range(0x10, 0o17, 0b11):
            if i is not None and not i in []:
                yield i ** 2 // 3 @ 4
        lambda q: q
        try:
            raise ValueError("bad")
        except (KeyError, ValueError) as e:
            pass
        finally:
            return
''',
    'javascript': '''// comment
/* block
   comment */
'use strict';
const re = /ab+c/gi, n = 0x1F + 1.5e3 - .5;
let s = `template ${n} literal`;
function greet(name = "world") {
  return 'hello ' + name + "!";
}
class Foo extends Bar {
  constructor() { super(); this.x = null; }
  get value() { return this.x ?? undefined; }
}
async () => { await fetch('/api'); };
var arr = [1, 2, 3].map(x => x * 2).filter(Boolean);
if (typeof window !== 'undefined' && arr.length >= 2) { console.log(arr); }
''',
    'c': '''#include <stdio.h>
#include "local.h"
#define MAX(a, b) ((a) > (b) ? (a) : (b))
/* multi
 * line */
typedef struct node { int value; struct node *next; } node_t;
static const char *names[] = { "alpha", "beta", NULL };
int main(int argc, char **argv) {
    unsigned long long x = 0xFFull; float f = 1.5f; double d = 2e-10;
    size_t n = sizeof(node_t); int32_t k = 'c'; bool b = true;
    for (int i = 0; i < argc; ++i) { printf("%s\\n", argv[i]); }
    if (x >= 10 && !b) goto end;
    switch (k) { case 1: break; default: return -1; }
end:
    return 0; // done
}
''',
    'cpp': '''#include <vector>
#include <string>
namespace demo {
template <typename T>
class Box final : public Base {
public:
    explicit Box(T v) : value_{v} {}
    virtual ~Box() override = default;
    constexpr auto get() const noexcept -> T { return value_; }
private:
    T value_;
};
}
int main() {
    std::vector<std::string> v{"a", "b"};
    auto lam = [&](int x) mutable { return x * 2; };
    std::cout << R"(raw string)" << u8"utf" << 42'000 << std::endl;
    nullptr; static_cast<int>(3.0); delete new int(5);
}
''',
    'csharp': '''using System;
namespace App {
    [Serializable]
    public sealed class Program : IDisposable {
        private readonly int _count = 0x10;
        public static async Task<int> Main(string[] args) {
            var s = $"Count: {args.Length}"; var v = @"C:\\path";
            foreach (var a in args) { Console.WriteLine(a?.Trim() ?? "none"); }
            return await Task.FromResult(0);
        }
        public void Dispose() { }
    }
}
''',
    'java': '''package org.example;
import java.util.*;
/** Javadoc */
public class Hello<T extends Comparable<T>> implements Runnable {
    @Override
    public void run() {
        final List<String> xs = new ArrayList<>();
        for (String s : xs) { System.out.println(s + 'c' + 1L + 2.0d); }
        synchronized (this) { throw new IllegalStateException("x"); }
    }
}
''',
    'go': '''package main

import (
\t"fmt"
\t"strings"
)

type Shape interface { Area() float64 }

func main() {
\tch := make(chan int, 3)
\tgo func() { ch <- 42 }()
\tx := map[string]int{"a": 1}
\tfmt.Println(strings.ToUpper("hi"), <-ch, x, `raw`, 'r', 0x1f, 1e9)
\tdefer fmt.Println("done")
}
''',
    'rust': '''use std::collections::HashMap;
/// Doc comment
#[derive(Debug, Clone)]
pub struct Point<'a> { name: &'a str, x: i32 }
impl<'a> Point<'a> {
    pub fn new(name: &'a str) -> Self { Self { name, x: 0x10_i32 } }
}
fn main() {
    let mut m: HashMap<String, u64> = HashMap::new();
    m.insert("k".to_string(), 1_000u64);
    match m.get("k") { Some(v) if *v > 1 => println!("{v}"), _ => {} }
    let r = r#"raw"#; let c = b'c'; let f = 1.5e3f64;
    unsafe { std::ptr::null::<u8>(); }
}
''',
    'powershell': '''# comment
<# block comment #>
param([string]$Name = "World", [int]$Count = 3)
function Get-Greeting {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$Who)
    return "Hello, $Who!"
}
$items = @(1, 2, 3) | Where-Object { $_ -gt 1 } | ForEach-Object { $_ * 2 }
$hash = @{ Key = 'Value'; Other = 0x10 }
if ($Count -ge 2 -and -not $false) { Write-Output (Get-Greeting -Who $Name) }
Get-ChildItem -Path . -Filter *.txt | Sort-Object Length
$here = @"
here-string $Name
"@
''',
    'vbnet': '''Option Explicit
' comment
Rem another comment
Public Function AddNumbers(ByVal a As Integer, ByVal b As Integer) As Integer
    Dim result As Integer
    result = a + b
    If result > 10 Then
        MsgBox "Big: " & CStr(result)
    ElseIf result < 0 Then
        result = 0
    Else
        result = result * 2
    End If
    For i = 1 To 10 Step 2
        result = result Mod 7
    Next i
    AddNumbers = result
End Function
Sub Main()
    Dim s As String: s = "text ""quoted"""
    Call AddNumbers(1, &H1F)
End Sub
''',
    'batch': '''@echo off
rem comment
:: another comment
setlocal enabledelayedexpansion
set NAME=World
if "%NAME%"=="World" (echo Hello %NAME%) else (echo Bye)
for %%f in (*.txt) do echo %%f
call :label arg1
goto :eof
:label
echo !NAME! %~1
exit /b 0
''',
    'bash': '''#!/bin/bash
# comment
set -euo pipefail
NAME="${1:-world}"
greet() { local who=$1; echo "Hello, $who"; }
for f in *.txt; do
  if [[ -f "$f" && $f != *.bak ]]; then cat "$f" | wc -l; fi
done
case "$NAME" in a*) echo a;; *) echo other;; esac
arr=(one two three); echo ${#arr[@]} $((1 + 2 * 3)) `date`
cat <<EOF
heredoc $NAME
EOF
''',
    'html': '''<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Test &amp; page</title>
  <style>body { color: #333; margin: 0 auto; }</style>
  <script>var x = 1; function f() { return x < 2; }</script>
</head>
<body class="main" id='b'>
  <!-- comment -->
  <h1>Hello</h1><p>Paragraph with <a href="https://example.com">link</a>.</p>
  <img src="a.png" alt="" />
</body>
</html>
''',
    'xml': '''<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE note SYSTEM "note.dtd">
<root xmlns:x="urn:example">
  <!-- comment -->
  <x:item id="1" name='one'>Text &lt; here</x:item>
  <empty/>
  <![CDATA[ raw <data> ]]>
  <?pi target?>
</root>
''',
    'css': '''@import url("base.css");
/* comment */
:root { --main: #ff0000; }
body > .container, #id:hover::after {
  color: rgb(255, 0, 0) !important;
  font: 12px/1.5 "Helvetica", sans-serif;
  margin: -1em auto 0;
}
@media (max-width: 600px) { .a { display: none; } }
''',
    'json': '''{
  "name": "example",
  "version": 1.5e2,
  "list": [1, -2, 3.0, true, false, null],
  "nested": {"key": "value with \\"escapes\\" \\u00e9"},
  "empty": {}
}
''',
    'sql': '''-- comment
SELECT u.id, COUNT(*) AS n, 'text' || name
FROM users u LEFT JOIN orders o ON o.user_id = u.id
WHERE u.created_at > '2020-01-01' AND u.score BETWEEN 1 AND 10
GROUP BY u.id HAVING COUNT(*) > 1 ORDER BY n DESC LIMIT 10;
CREATE TABLE t (id INTEGER PRIMARY KEY, name VARCHAR(20) NOT NULL);
INSERT INTO t VALUES (1, 'a'); /* block */
''',
    'ruby': '''# comment
require 'set'
module Greeter
  class Person < Struct.new(:name)
    attr_reader :age
    def initialize(name, age = 0)
      @name, @age = name, age
    end
    def to_s = "#{@name} (#{@age})"
  end
end
[1, 2, 3].each { |x| puts x * 2 } if true
h = { a: 1, 'b' => :sym }
puts %w[a b c].join(','), /re+gex/i =~ "rereg"
''',
    'perl': '''#!/usr/bin/perl
use strict; use warnings;
my %h = (a => 1, b => 2);
my @list = (1..10);
foreach my $k (sort keys %h) { print "$k=$h{$k}\\n"; }
if ($list[0] =~ m/^\\d+$/) { print "number\\n"; }
sub add { my ($x, $y) = @_; return $x + $y; }
print add(1, 2), "\\n";
''',
    'php': '''<?php
// comment
namespace App;
use Foo\\Bar;
function greet(string $name = "World"): string {
    return "Hello, {$name}!" . 'single';
}
class A extends B implements C {
    private static ?int $count = 0x1F;
    public function __construct(public readonly array $items = []) {}
}
$arr = ['a' => 1, "b" => 2.5];
foreach ($arr as $k => $v) { echo $k, $v, PHP_EOL; }
?>
<p>html after</p>
''',
    'lua': '''-- comment
--[[ block
comment ]]
local function fib(n)
  if n < 2 then return n end
  return fib(n - 1) + fib(n - 2)
end
local t = { a = 1, ["b"] = 2, 3 }
for k, v in pairs(t) do print(k, v) end
print(string.format("%d", fib(10)), #t, [[long string]], 0x1p4)
''',
    'yaml': '''# comment
name: example
version: 1.0
list:
  - one
  - "two"
  - 'three'
nested:
  key: value
  flag: true
multi: |
  line one
  line two
anchors: &a { x: 1 }
ref: *a
''',
    'ini': '''; comment
# another
[section]
key = value
path=C:\\Program Files\\App
[other section]
number = 42
''',
    'markdown': '''# Heading
## Sub *heading*
Some **bold** and _italic_ text with `code` and [a link](http://example.com).
- item one
- item two
1. first
2. second
> quote
```python
print("code block")
```
''',
    'makefile': '''# comment
CC ?= gcc
CFLAGS := -O2 -Wall
SRC = $(wildcard *.c)
OBJ = $(SRC:.c=.o)
all: app
app: $(OBJ)
\t$(CC) $(CFLAGS) -o $@ $^
%.o: %.c
\t$(CC) -c $< -o $@
.PHONY: clean
clean:
\trm -f *.o app
''',
    'diff': '''diff --git a/file.txt b/file.txt
index 83db48f..bf269f4 100644
--- a/file.txt
+++ b/file.txt
@@ -1,3 +1,3 @@
 unchanged
-removed line
+added line
 context
''',
    'lisp': '''; comment
(defun factorial (n)
  "Compute factorial."
  (if (<= n 1)
      1
      (* n (factorial (- n 1)))))
(let ((x 10) (y #\\a) (z "str"))
  (format t "~a ~a~%" x (list 'a :key 1.5)))
''',
    'haskell': '''module Main where
-- comment
{- block -}
import Data.List (sort)
data Tree a = Leaf | Node (Tree a) a (Tree a) deriving (Show, Eq)
main :: IO ()
main = do
  let xs = [3, 1, 2] :: [Int]
  print (sort xs) >> putStrLn "done"
  where f x = x * 2
''',
    'asm': '''; comment
section .text
global _start
_start:
    mov eax, 4          ; sys_write
    mov ebx, 1
    lea ecx, [msg]
    mov edx, len
    int 0x80
    xor eax, eax
    ret
section .data
msg db "Hello", 10, 0
len equ $ - msg
''',
    'tex': '''\\documentclass{article}
% comment
\\usepackage{amsmath}
\\begin{document}
\\section{Intro}
Text with $x^2 + y_1$ and \\textbf{bold}.
\\begin{equation} E = mc^2 \\end{equation}
\\end{document}
''',
    'text': '''This is just plain text.
It has several lines, some punctuation; and numbers 123.
Nothing special here at all.
''',
}

GENERIC = '''foo bar = 1 + 2.5e3; // c1 # c2 -- c3
if (x < 10) { print("str", 'chr'); } else return [a, b]
<tag attr="v">text</tag> $var @dec 0xFF 077 \\ "\\n" end
'''

EDGE = [
    '',
    '\n\n\n',
    'x',
    '\t a\r\nb\r',
    'ünïcödé ✓ 𝔘𝔫𝔦 Σίσυφος',
    '"unterminated',
    '/* unterminated',
    '\n  \n\t\n',
]
