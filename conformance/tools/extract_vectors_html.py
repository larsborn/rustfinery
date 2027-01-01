"""
Builds the inputs for the conformance vectors of `xthtml` and writes them as a question file for
`ask.py`. The inputs are HTML documents that real tools have written: the Python standard library
(pydoc, difflib, calendar, xml.etree), pygments, markdown-it, rich, tabulate and lxml, and
documents that are installed on this machine (the Python documentation by Sphinx, the Git
documentation by asciidoc, gtk-doc pages). Small hand-typed documents cover the edge cases of the
parser, and prefixes and random mixtures of markup cover what the parser does with incomplete
input. Only the inputs are chosen here, the expected outputs always come from the reference
implementation:

    oracle/.venv/Scripts/python.exe -I conformance/tools/extract_vectors_html.py temp/extract-html/questions
    oracle/.venv/Scripts/python.exe -I conformance/tools/ask.py temp/extract-html/questions/xthtml.jsonl

`ask.py` reads all vectors of the unit again for every question, which takes long for thousands of
questions. With `--ask`, this script asks the questions itself with the function of `ask.py` and
writes `conformance/vectors/extra/xthtml.jsonl` anew, which gives the same vectors.

Nothing is taken from the Python test data store.

usage: extract_vectors_html.py <output directory> [--ask]
"""
from __future__ import annotations

import io
import json
import random
import sys

from pathlib import Path

LIMIT = 0x10000
# Documents up to this size are also extracted entirely, which repeats their content for every
# level of nesting in the answer.
SMALL = 0x2000


class Questions:
    def __init__(self, unit: str):
        self.unit = unit
        self.rows: list[dict] = []

    def ask(self, data: bytes, *argv: str, meta: dict | None = None):
        if len(data) > LIMIT:
            raise ValueError(F'input of {len(data)} bytes for {self.unit} is too large')
        row = {'unit': self.unit, 'argv': list(argv), 'input': 'h:' + data.hex()}
        if meta:
            row['meta'] = meta
        self.rows.append(row)

    def variants(self, data: bytes, *argvs: str):
        """
        Asks for the data with each of the given command lines; a command line is one string that
        is split at spaces.
        """
        for argv in argvs:
            self.ask(data, *argv.split())

    def damaged(self, data: bytes, *argv: str):
        """
        Asks for truncated and corrupted variants of the data.
        """
        n = len(data)
        for cut in sorted({0, 1, 2, 3, 4, 7, 8, n // 4, n // 2, n - n // 4, n - 9, n - 4, n - 1}):
            if 0 <= cut < n:
                self.ask(data[:cut], *argv)
        for position in sorted({0, 1, 3, n // 3, n // 2, n - n // 3, n - 5, n - 2}):
            if 0 <= position < n:
                flipped = bytearray(data)
                flipped[position] ^= 0x5A
                self.ask(bytes(flipped), *argv)
        self.ask(data + b'trailing garbage', *argv)
        self.ask(data + bytes(7), *argv)

    def save(self, folder: Path):
        with open(folder / F'{self.unit}.jsonl', 'w', encoding='utf8', newline='\n') as out:
            for row in self.rows:
                out.write(json.dumps(row, sort_keys=True))
                out.write('\n')
        print(F'{self.unit}: {len(self.rows)} questions')


PATH_OPTIONS = [
    '', '-l', '-d', '-j', '-r', '-e', '-z', '-zz', '-P name', '-P name -l', '-P name -d', '-P size',
]

BASE = b'''<html>
    <head>
        <title>Test &nbsp;</title>
        <script>alert(9)</script>
        <woober oink=9 />
    </head>
    <body>
        <p>Paragraph 1 &#62; &#x3E;</p>
        <p>Paragraph 2</p>
        <p>Paragraph 3</p>
        <div><div>Half-Open
    </body>
    </div>
</html>'''

PAGE = b'''<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Invoice &amp; Receipt</title>
  <link rel="stylesheet" href="style.css">
  <style>
    body > p { margin: 0 }
    a[href^="http"]::after { content: " <ext>" }
  </style>
  <script type="text/javascript" src="jquery.js"></script>
  <script type="text/javascript">
    // <![CDATA[
    if (1 < 2 && document.write) { document.write("<b>bold</b>"); }
    // ]]>
  </script>
</head>
<body class="main page" id="top">
  <!-- navigation -->
  <ul id="nav">
    <li class="first"><a href="/">Home</a></li>
    <li><a href="/about" title="About us">About</a></li>
    <li class="last"><a href="/contact?x=1&amp;y=2">Contact</a></li>
  </ul>
  <h1>Heading</h1>
  <p>First paragraph with <b>bold</b>, <i>italic</i> and a<br>line break.</p>
  <p>Second paragraph &copy; 2024 &mdash; all rights reserved.</p>
  <img src="logo.png" alt="Logo" width=100 height=50>
  <form action="/search" method="get">
    <input type="text" name="q" value="">
    <input type="submit" value="Go" disabled>
  </form>
  <table border="1">
    <tr><th>Name</th><th>Value</th></tr>
    <tr><td>a</td><td>1</td></tr>
    <tr><td>b</td><td>2</td></tr>
  </table>
  <script>
    var s = "</p>";
  </script>
</body>
</html>
'''

EDGE_CASES = [
    # unclosed tags and stray end tags
    b'<p>one<p>two<p>three',
    b'<div><span>a</div></span>b',
    b'</b>x</i>',
    b'<b>x</b></b>y',
    b'<a><i>x</a></b><p>',
    b'<ul><li>1</li><li>2</li><li>3</li></ul>',
    b'<ul><li>1<li>2<li>3</ul>after',
    b'<html><body>x</body></html></html>y',
    b'</html>x',
    b'<p>x</html>y',
    b'<p>x</P >y',
    b'<p>x</p\n>y',
    b'<p>x</ p>y',
    b'<p>x</p foo="bar">y',
    b'<p>x</p/>y',
    b'<a></a b="c>d">x',
    # self-closing tags
    b'<br><br/><BR /><hr><img src="a.png"><input name=q>text',
    b'<br>text',
    b'<p><br></p>after',
    b'<br></br>x',
    b'<img><b>x</b></img>y',
    b'<wb>x',
    b'<wbr>x</wbr>y',
    b'<meta charset=utf-8><link rel=x><title>t</title>',
    b'<p/>x<p />y<p/ >z',
    b'<div/><div/><div>x</div>',
    b'<a//>t',
    b'<a/ >t',
    b'<a / b / c>t</a>',
    b'<a b=c/>t',
    b'<a b=c />t',
    b'<a b="c"/>t',
    # script and style
    b'<script>if (a<b && c>d) { x = "</div>"; }</script><p>after</p>',
    b'<script>var s = "<script>";</script >x',
    b'<SCRIPT type="text/javascript">alert(1)</SCRIPT>',
    b'<script>a</ script>b</script\n>c',
    b'<script>a</scripts>b</script>c',
    b'<script>a</script x>b</script>c',
    b'<script>unterminated <b>bold</b>',
    b'<script>a</style>b</script>c<style>d</script>e</style>f',
    b'<style>p > a { color: red; } /* </b> */</style><p>x</p>',
    b'<script/>after<b>x</b>',
    b'<script src=x />after<b>x</b>',
    b'<script>&amp;<!-- x --></script>&amp;',
    b'<script>a</\xc5\xbfcript>b</script>c',
    b'<script>a</SCR\xc4\xb0PT>b</scr\xc4\xb1pt>c</script>d',
    b'<style>a</\xc5\xbftyle>b</STYLE>c',
    b'<script>x</script><script>y</script><script>z',
    b'<script></script><style></style>',
    # comments, declarations, processing instructions
    b'<!-- comment --><p>x<!-- <b>in</b> --></p><!-- unterminated',
    b'<!--><p>x</p>',
    b'<!--->x',
    b'<!---->x',
    b'<!-- a -- > b --   >c',
    b'<!-- a --\n\t>c',
    b'<!-- a --!>c-->d',
    b'a<!--b-->c<!--d-->e',
    b'<!DOCTYPE html PUBLIC "-//W3C//DTD HTML 4.01//EN">\n<html>\n<head><title>t</title></head>\n<body>b</body>\n</html>\n',
    b'<!doctype html><title>x</title>',
    b'<!DOCTYPE',
    b'<!DOCTYPE html',
    b'<!DocType>x',
    b'<!ELEMENT br EMPTY><p>x</p>',
    b'<!>x',
    b'<! >x',
    b'<!x',
    b'<!x>y',
    b'<!-',
    b'<!--',
    b'<?xml version="1.0"?><html><body>x</body></html>',
    b'<?php echo "<b>"; ?>x',
    b'<?unterminated',
    b'<?>x',
    b'<![CDATA[<b>x</b>]]><i>y</i>',
    b'<![CDATA[x] ] >y',
    b'<![cdata[x]\n]\n>y',
    b'<![if !IE]><p>x</p><![endif]>',
    b'<![endif]-->x',
    b'<![else]>x',
    b'<![INCLUDE[ x ]]>y',
    b'<![TEMP [ x ]]>y<![RCDATA[z]]><![IGNORE[z]]>w',
    b'<![ CDATA[x]]>',
    b'<![bogus[x]]>',
    b'<![CDATA[ unterminated',
    b'<![CDATA',
    b'<![',
    b'<![if',
    b'<![if ',
    b'<![if x',
    b'<![if x]',
    b'<![if x] >y',
    b'<![1]>',
    b'<p>a<![endif',
    b'<!--[if lt IE 9]><script src="html5.js"></script><![endif]--><p>x</p>',
    b'<!--[if !IE]><!--><p>x</p><!--<![endif]-->',
    # entities and character references
    b'<p>&lt;&gt;&amp;&quot;&nbsp;&#65;&#x41;&#X41;&bogus;&a-b.c;&amp</p>',
    b'<p>a &amp b &lt;c &#62 &#x3e; &#xZ; &#; &; & x &a',
    b'a &amp b',
    b'&amp',
    b'&amp;',
    b'&',
    b'&&',
    b'a & b',
    b'a &# b; c',
    b'a &# b c',
    b'&#65',
    b'&#65 ',
    b'&#65x',
    b'&#65a;',
    b'&#x',
    b'&#x;',
    b'&#xg;',
    b'&#x41',
    b'&#x41g',
    b'&#X41;&#x41 &#x41<b>x</b>',
    b'x&y=1&z=2',
    b'x&y=1&z=2 ',
    b'&-;',
    b'&a.',
    b'&a-',
    b'&a.b',
    b'&a.b.',
    b'&a-b-;',
    b'& ;',
    b'&;x',
    b'&1;',
    b'&a1b2;&A;&a;',
    b'&amp\n&lt\t&gt<b>&quot</b>&apos>',
    b'<p>&amp;</p>&amp;<p>&lt;&gt;</p>',
    b'<br>&amp;x',
    b'x<br>&#65;y',
    b'&\xc3\xa4;x',
    b'&a\xc3\xa4;x',
    b'&#65\xc3\xa4;x',
    # attributes
    b'<a href="x.html" title=\'it"s\' data-x=1 disabled CLASS=Big id = "spaced" e="" f=\'\' g= h>t</a>',
    b'<a b="1" b="2" c=&amp;x d="&lt;&#65;&notit;&ampx&amp;&#0;&#x80;&#xD800;&#1114112;&#x110000;&#11;&unknown;">t</a>',
    b'<a b=\'unterminated>t</a>',
    b'<a b="unterminated>t</a><p>x</p>',
    b'<a b= \'unterminated>t</a><p>x</p>',
    b'<a b== \'unterminated>t</a><p>x</p>',
    b'<a b==\'un terminated>t</a><p>x</p>',
    b'<a b=="x">t</a>',
    b'<a b=   ==  x>t</a>',
    b'<a =x>t</a>',
    b'<a ==x>t</a>',
    b'<a b = \'x y\' >t</a>',
    b'<a "b"=c>t</a>',
    b'<a \'b\'>t</a>',
    b'<a\n  b="1"\n  c="2"\n>t</a>',
    b'<a b=\'1\'c=\'2\'>t</a>',
    b'<a b="1"c="2">t</a>',
    b'<a b=1>2>t</a>',
    b'<a b="x>y">t</a>',
    b'<a b=x"y c=\'z>t</a>',
    b'<a <b>x</b>',
    b'<a<b>x</b>',
    b'<a\x0bb=1>t</a>',
    b'<a\x0cb=1>t</a>',
    b'<a\x00b=1>t</a>',
    b'<a b=\x00>t</a>',
    b'<a\xc2\xa0b=1>t</a>',
    b'<a\xe2\x80\x83b=1 c=\xe2\x80\x83d>t</a>',
    b'<a\x1cb=1>t</a>',
    b'<a b\xc2\xa0=\xc2\xa0"1">t</a>',
    b'<a B\xc3\x84="\xc3\x84" \xc3\x96=1>t</a>',
    b'<a b=1 / c=2>t</a>',
    b'<a b=1/c=2>t</a>',
    b'<a b="1"/c="2">t</a>',
    b'<a b>t</a><a b=>u</a><a b="">v</a>',
    b'<a b=">t</a>\n<a c=">u</a>',
    b'<p style="color: red; margin: 0">x</p><p style=\'a\'>y</p>',
    b'<a href=http://example.com/a?b=c&d=e#f>t</a>',
    b'<a x="&amp;&lt;&gt;&quot;&apos;&nbsp;&copy;&NotEqualTilde;&fjlig;&acE;">t</a>',
    b'<a x="&ampamp; &amplt &ltx &notin; &notinva; &notx &no; &a; &; &# &#x &#xq &#12 &#x1F600; &#128512 &#x41">t</a>',
    b'<a x="&#1;&#8;&#9;&#10;&#11;&#12;&#13;&#14;&#31;&#127;&#128;&#129;&#159;&#160;&#xFDD0;&#xFFFE;&#x1FFFF;&#x10FFFF;&#xDFFF;&#99999999999999999999;">t</a>',
    b'<a x="&abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz; &lt;&abcdefghijklmnopqrstuvwxyzabcdef;">t</a>',
    b'<a x="& &&amp; &amp&amp &lt&gt &lt= &\tlt; &lt\n;">t</a>',
    # numbering of tags that repeat, nested tags of the same name
    b'<div><p>1</p><p>2</p><b>x</b><p>3</p></div><div><p>4</p></div>',
    b'<div><div><div>x</div></div></div>',
    b'<html><html><html>x</html></html></html>',
    b'<html><html>a</html><html>b</html></html>',
    b'<html><body><html>inner<b>x</b></html></body></html>',
    b'<html><head></head><body></body></html>',
    b'<html></html>',
    b'<html>',
    b'<html><html>',
    b'<p>a</p>text<p>b</p>text<p>c</p>',
    b'<a>1</a><b>2</b><a>3</a><b>4</b><c>5</c>',
    b'<a>1</a><A>2</A><a/><a>',
    # text before and after the root, indentation
    b'before<html><body>x</body></html>after',
    b'<html>x</html><html>y</html>',
    b'   \n  <html>\n  <body>\n    <p>x</p>\n  </body>\n</html>\n',
    b'\n<html><head></head><body></body></html>',
    b'  <html><head></head><body></body></html>',
    b'<!DOCTYPE html><html><head></head><body></body></html>',
    b'<!DOCTYPE html>\n<html><head></head><body></body></html>',
    b'<div>\n  <p>a</p>\n\t<p>b</p>\n  text <p>c</p>\n\n<p>d</p>\n \xc2\xa0\t<p>e</p>\r\n\r<p>f</p></div>',
    b'ab<i>x</i>',
    b'<b>x</b>yz<i>w</i>',
    b'ab&amp;<i>x</i>',
    b'<p>&lt;<b>x</b></p>',
    b'&lt;&gt;<b>x</b>',
    b'abcd<b/>efgh<i/>',
    b'<b>x</b>\n<i>y</i>\n  <u>z</u>',
    b'x\n<b>y</b>',
    b'x\n  y  <b>z</b>',
    b'\n\n\n   <b>z</b>',
    b'  <br>  <br>\n  <br>',
    b'',
    b' ',
    b'\n',
    b'plain text only\nsecond line',
    # upper case
    b'<HTML><BODY><P CLASS="X">Text</P></BODY></HTML>',
    b'<Html><Body><Script>x</SCRIPT></bODY></hTML>',
    b'<A\xc3\x84>x</a\xc3\x84>y<\xc3\xa4>z',
    b'<a\xc4\xb0>x</A\xc4\xb0>y',
    b'<a\xce\xa3>x</A\xce\xa3>y<b\xce\xa3\xce\xa3 c>',
    # bytes that are not UTF-8
    b'<p>caf\xe9</p><b t="\xff">x</b>',
    b'<p>gr\xc3\xbc\xc3\x9fe</p><b t="\xc3\xbc">\xe4\xb8\x96\xe7\x95\x8c</b>',
    b'\xef\xbb\xbf<html><body>x</body></html>',
    '<html><body>x</body></html>'.encode('utf-16'),
    '<html><body>x</body></html>'.encode('utf-16-be'),
    b'<p>\xf0\x9f\x98\x80</p>\n<b>\xf0\x9f\x98\x80</b>',
    b'\xf0\x9f\x98\x80<b>x</b>',
    b'<p>\xed\xa0\x80</p>',
    b'<p>\xc0\xaf</p><i>\x80</i>',
    b'<p>\x00\x01\x02</p>\x00<b\x00>x</b\x00>',
    # the tags of macros
    b'<macro=foo>raw <b>not parsed</b> &amp; </macro><b>after</b>',
    b'<func=exec_x>code <i> </func>z',
    b'<func=other>code <i>x</i></func>z',
    b'<func=EXEC>x<b>y</b></func>',
    b'<func=a=exec>q<i>w</i></func>',
    b'<func>q<i>w</i></func>',
    b'<FUNC=exec>q<i>w</i></FUNC>r',
    b'<macro>x<b>y</b></macro>',
    b'<macro=a/>x<b>y</b></macro>z',
    b'<macro=a b=c>x<b>y</b></MACRO>z',
    b'<macro=x>unterminated<b>',
    b'<macro=x <b>y</b></macro>z',
    b'<macro=>x<b>y</b></macro>z',
    b'<macro= x>y<b>z</b></macro>w',
    b'<macro=x>a</macro=x>b</macro>c',
    b'<macro=x>a</macro><macro=y>b</macro><p>c</p>',
    b'<macros=x>a<b>b</b></macros>',
    b'<p=x>a<b>b</b></p>',
    b'<script=x>a<b>b</b></script>',
    b'<func=exec><func=exec>x</func></func>y',
    b'<func=noexec\n>x<b>y</b></func>z',
    b'<a=b=c d=e>x</a>',
    b'<macro=x>a<b></macro',
    # the names of nodes
    b'<div tag="custom"><p tag="a/b">x</p><p>y</p><p x:tag="q r">z</p></div>',
    b'<a tag="x y">x</a><a x:tag=q>x</a><a TAG="/a/b">x</a><a tag=" [1] ">y</a><a tag="..">z</a>',
    b'<a id=1>x</a><a id=2>x</a><a name="n" class="c">y</a>',
    b'<a.b>x</a.b><c:d>y</c:d><e-f>z</e-f><g_h>w</g_h><i1>v</i1>',
    b'<a[1]>x</a[1]><b$>y</b$><c#d%e>z</c#d%e>',
    b'<a>x</a><a>y</a><a/1>z',
    # stray angle brackets and incomplete tags
    b'a < b',
    b'a <',
    b'a <3 b',
    b'<',
    b'<<',
    b'<>',
    b'< >x',
    b'</>',
    b'</>x</>',
    b'</ >',
    b'</ >x',
    b'</3>x',
    b'</3',
    b'</',
    b'</a',
    b'</a ',
    b'</a b',
    b'</\xc3\xa4>x',
    b'</a\xc3\xa4>x',
    b'<p></p\xc3\xa4>x',
    b'<a',
    b'<a ',
    b'<a b',
    b'<a b=',
    b'<a b="',
    b'<a b="c"',
    b'<a/',
    b'<a>x</a',
    b'<a>x<',
    b'<a>x</',
    b'<a>x<b',
    b'<a>x<!',
    b'<a>x<?',
    b'<a>x&',
    b'<a>x&a',
    b'<a>x&#',
    b'<a>x&#1',
    b'x<a b=\'c d>e',
    b'x<a b="c" d>e<f g=\'h',
    b'1<2<3>4<5',
    b'if (a<b) c>d',
    b'<a><b><c>',
    b'<a></b></c>',
    b'<1><a>x</a></1>',
    b'<-a>x',
    b'<_a>x',
    b'<a_b-c.d:e f>x</a_b-c.d:e>',
]

# What the attributes of a tag become when they are variables: some names are reserved, and the
# reference implementation fails for the names of its own parameters, which are not asked here.
ATTRIBUTE_CASES = [
    b'<a path=zz>x</a>',
    b'<b size=3>y</b>',
    b'<a index=1>x</a>',
    b'<a magic=1>x</a>',
    b'<a 1x=5 a-b=7 a.b=1 x:y=2 CamelCase=3 dup=1 dup=2 empty="" novalue u=" v ">z</a>',
    b'<a data=1 name=n tag=t>x</a><b data=2>y</b><b data=3 extra=4>z</b>',
    b'<a _=4 __=5 x=6 X=7 \xc3\xa4=8 \xc3\xa4b=9>z</a>',
    b'<a ext=x>y</a>',
    b'<p><a sha256=x>y</a></p><b>z</b>',
    b'<html lang=en><body class=c>x</body></html>',
    b'<html lang=en><html dir=ltr><p id=i>x</p></html></html>',
    b'<p>a</p><p>b</p><hr>',
    b'<p>a</p><p>b</p><hr>\n',
    b'<html><body><p>a</p><p>b</p><div>unclosed',
    b'hello <b>x</b>',
    b'\nhello <b>x</b>',
    b'<html><script>alert(1)',
    b'<p>AT&T',
    b'<a b="&amp;&lt;" c=\'q"r\' d=1&2>x</a>',
]


def generated_documents() -> dict[str, bytes]:
    """
    HTML documents that libraries write.
    """
    docs: dict[str, bytes] = {}

    import calendar
    cal = calendar.HTMLCalendar(calendar.MONDAY)
    docs['calendar-month'] = cal.formatmonth(2024, 2).encode('utf8')
    docs['calendar-page'] = cal.formatyearpage(2024, width=4, css='calendar.css', encoding='utf-8')

    import difflib
    old = ['one\n', 'two\n', 'three <b>\n', 'four & five\n', 'six\n']
    new = ['one\n', 'TWO\n', 'three <b>\n', 'four & 5\n', 'seven\n', 'six\n']
    differ = difflib.HtmlDiff(tabsize=4, wrapcolumn=20)
    docs['difflib-file'] = differ.make_file(old, new, 'before', 'after', context=True, numlines=1).encode('utf8')
    docs['difflib-table'] = differ.make_table(old, new, 'before', 'after').encode('utf8')

    import pydoc
    import colorsys
    html = pydoc.HTMLDoc()
    docs['pydoc-colorsys'] = html.page('colorsys', html.docmodule(colorsys)).encode('utf8')
    docs['pydoc-function'] = html.document(colorsys.rgb_to_hsv).encode('utf8')
    docs['pydoc-class'] = html.page('Questions', html.docclass(Questions)).encode('utf8')

    from xml.etree import ElementTree as ET
    root = ET.Element('html', lang='en')
    head = ET.SubElement(root, 'head')
    ET.SubElement(head, 'meta', charset='utf-8')
    ET.SubElement(head, 'title').text = 'Element <Tree> & co'
    body = ET.SubElement(root, 'body')
    for k in range(3):
        p = ET.SubElement(body, 'p', {'class': F'c{k}', 'data-n': str(k)})
        p.text = F'paragraph {k} with "quotes" & <angles>'
        ET.SubElement(p, 'br').tail = 'tail text'
    ET.SubElement(body, 'script').text = 'if (a < b && c > d) alert("x");'
    for method in ('html', 'xml'):
        out = io.BytesIO()
        ET.ElementTree(root).write(out, method=method, encoding='utf-8', short_empty_elements=True)
        docs[F'etree-{method}'] = out.getvalue()

    try:
        from pygments import highlight
        from pygments.formatters import HtmlFormatter
        from pygments.lexers import HtmlLexer, PythonLexer
        code = 'def f(a, b):\n    """doc <b>"""\n    return a < b and "x&y" > \'z\'\n'
        docs['pygments-full'] = highlight(code, PythonLexer(), HtmlFormatter(full=True, linenos='table')).encode('utf8')
        docs['pygments-inline'] = highlight(code, PythonLexer(), HtmlFormatter(noclasses=True, linenos='inline')).encode('utf8')
        docs['pygments-html'] = highlight(PAGE.decode('utf8'), HtmlLexer(), HtmlFormatter()).encode('utf8')
    except ImportError:
        pass

    try:
        from markdown_it import MarkdownIt
        text = (
            '# Title & more\n\nSome *emphasis*, **strong** and `code <b>`.\n\n'
            '- one\n- two\n  - nested\n\n> quote\n\n```python\nif a < b:\n    pass\n```\n\n'
            '| a | b |\n|---|---|\n| 1 | 2 |\n\n[link](http://example.com/?a=1&b=2 "title")\n\n'
            '![image](x.png)\n\n---\n\n<div class="raw">raw <span>html</span></div>\n\nline  \nbreak\n'
        )
        docs['markdown-it'] = MarkdownIt('commonmark').enable('table').render(text).encode('utf8')
    except ImportError:
        pass

    try:
        from rich.console import Console
        from rich.table import Table
        console = Console(record=True, width=60, file=io.StringIO(), force_terminal=True, color_system='truecolor')
        table = Table(title='Rich <table>')
        table.add_column('key')
        table.add_column('value', style='bold red')
        table.add_row('a & b', '1 < 2')
        table.add_row('link', '[link=http://example.com]example[/link]')
        console.print(table)
        console.print('[bold]bold[/bold] [italic green]italic[/italic green] plain')
        docs['rich-export'] = console.export_html().encode('utf8')
        console.print('second')
        docs['rich-inline'] = console.export_html(inline_styles=True, code_format='<pre>{code}</pre>').encode('utf8')
    except ImportError:
        pass

    try:
        from tabulate import tabulate
        rows = [['spam & eggs', 42, '<b>'], ['bacon', 0.5, None]]
        docs['tabulate-html'] = tabulate(rows, headers=['item', 'qty', 'note'], tablefmt='html').encode('utf8')
        docs['tabulate-unsafe'] = tabulate(rows, headers=['item', 'qty', 'note'], tablefmt='unsafehtml').encode('utf8')
    except ImportError:
        pass

    try:
        import lxml.html
        tree = lxml.html.fromstring(PAGE)
        docs['lxml-html'] = lxml.html.tostring(tree, doctype='<!DOCTYPE html>')
        docs['lxml-pretty'] = lxml.html.tostring(tree, pretty_print=True, encoding='utf-8')
        docs['lxml-xml'] = lxml.html.tostring(tree, method='xml')
        docs['lxml-fragment'] = lxml.html.tostring(lxml.html.fromstring('<p>one<p>two<br>three<li>x<td>y'))
    except ImportError:
        pass

    return docs


def installed_documents() -> dict[str, bytes]:
    """
    HTML documents of other programs that are installed here; they are part of the vectors once
    they were asked, so that it does not matter when a file is missing later.
    """
    import sysconfig
    docs: dict[str, bytes] = {}
    python = Path(sysconfig.get_config_var('installed_base') or sys.base_prefix) / 'Doc' / 'html'
    git = Path('C:/Program Files/Git')
    candidates = [
        python / '404.html',
        python / 'search.html',
        python / 'c-api' / 'bool.html',
        python / 'library' / 'html.parser.html',
        git / 'mingw64/share/doc/git-doc/docinfo.html',
        git / 'mingw64/share/doc/git-doc/git-credential-manager.html',
        git / 'mingw64/share/doc/git-doc/everyday.html',
        git / 'mingw64/share/doc/git-doc/git-var.html',
        git / 'usr/share/gtk-doc/html/p11-kit/config-example.html',
        git / 'usr/share/gtk-doc/html/p11-kit/devel-paths.html',
        git / 'usr/share/gtk-doc/html/p11-kit/index.html',
        Path('C:/Windows/System32/oobe/en-US/oobe_learn_more_activity_history.htm'),
        Path('C:/Windows/System32/oobe/en-US/OOBE_HELP_Opt_in_Details.htm'),
    ]
    for path in candidates:
        try:
            data = path.read_bytes()
        except OSError:
            continue
        if len(data) <= LIMIT:
            docs[path.name] = data
    return docs


def random_documents(count: int, seed: int) -> list[bytes]:
    """
    Short random mixtures of markup: they reach the corners of the parser that no document does.
    """
    tokens = [
        '<', '<', '<', '>', '>', '>', '/', '/', '=', '=', '"', "'", '&', '&', '#', ';', ';', ' ', ' ', '\n', '\t',
        '!', '-', '--', '[', ']', '?', 'a', 'b', 'p', 'x', '1', 'br', 'div', 'html', 'script', 'style', 'macro',
        'func', 'exec', 'amp', 'lt', 'x41', 'DOCTYPE', 'CDATA', 'if', 'endif', 'text', '</', '/>', '<!--', '-->',
        '<![', ']]>', '</script>', '</style>', '</macro>', '</p>', '<p>', '<b ', 'c=d', '\u00e4', '\u00a0', '\u017f',
    ]
    rng = random.Random(seed)
    docs = []
    for _ in range(count):
        length = rng.randint(1, 14)
        docs.append(''.join(rng.choice(tokens) for _ in range(length)).encode('utf8'))
    return docs


def xthtml(q: Questions):
    # the options of the unit and of all units that extract items with a path
    q.variants(BASE, *PATH_OPTIONS)
    q.variants(
        BASE, '-o', '-a', '-o -a', '-o -l', '-a -l', 'script', 'head', 'head -o', 'html/body/*', 'html/body/*.p',
        '1.p', '??*', '-l ??*', 'p', '*.p', 'body/div', 'div', 'div/div', '-o div', 'HEAD', 'Title', '-e title',
        '-z title', '-zz itl', '-r .*\\d\\.p', '-r -l ^html/[^/]+$', '-r (', 'nomatch', '-l nomatch',
        'title script', 'p p', '-x *.p', '-x head* -l', '-l -x html/*', '*/woober -a', '-j', '-j -l', '-d -o p',
        '-f {tag}', '-f {oink} -l', '-f X -l', '-f {} -l', '-f {0}{path} -l', '-f -l', '-P tag -l', '-P tag',
    )
    q.ask(BASE, '-j', meta={'path': {'s': 'documents/page.html'}})
    q.ask(BASE, '-j', '-l', meta={'path': {'s': 'documents/page.html'}})
    q.ask(BASE, '-l', meta={'tag': {'s': 'T'}})
    q.ask(BASE, '-l', meta={'tag': {'i': '7'}})
    q.ask(BASE, '-l', meta={'tag': {'b': 'h:' + b'a/b'.hex()}})
    q.ask(BASE, '-l', meta={'oink': {'s': 'O'}, 'format': {'s': 'F'}})
    q.ask(BASE, 'p', meta={'tag': {'s': 'p'}})

    q.variants(
        PAGE, '', '-l', '-o', '-a', '-o -a', '-a -l', 'script', 'style', '-o script', '-a script', 'title', 'li',
        'ul/*', 'html/body/*', 'body/*', 'tr/*', '*.td', 'input', '-a input', '-a meta', '-o img', '-a -l a',
        '-r t[dh]$', '-l -r script|style', 'html/head', '-o html', '-o html/html',
    )
    q.damaged(PAGE, '-l')
    q.damaged(BASE)
    q.damaged(BASE, '-o', '-a')

    for case in EDGE_CASES:
        q.variants(case, '', '-l', '-o', '-a -l')
    for case in ATTRIBUTE_CASES:
        q.variants(case, '-a', '-a -l', '-a -o', '-a -d', '-l')

    for name, document in {**generated_documents(), **installed_documents()}.items():
        if len(document) > LIMIT:
            print(F'skipping {name}: {len(document)} bytes')
            continue
        q.variants(document, '-l', '-a -l', 'script')
        if len(document) <= SMALL:
            q.variants(document, '', '-o -a', '-o -a a', '-o style', 'title', 'head/*', '-l *.p')
        else:
            q.ask(document[:SMALL // 2])
            q.ask(document[len(document) // 2:][:SMALL // 2], '-o', '-a')

    # every prefix of documents that have a little of everything
    for document in [
        b'x<!DOCTYPE html>\n<a b="c" d=\'e\' f=g h>&amp;&#65;&#x41;t&a b<br/><!-- c -->\n  <script>1</script></a><?p?>',
        b'<macro=x>y<b></macro><![CDATA[z]]><func=exec q="1">w</func></html>&lt',
        b'<p class = "a b"\n id=x>T&eacute;xt</p >\n\t<style>p{}</style><![if IE]><hr / ></ b>',
    ]:
        for cut in range(len(document) + 1):
            q.ask(document[:cut])
        for cut in range(0, len(document) + 1, 3):
            q.ask(document[:cut], '-o', '-l')

    for document in random_documents(700, 0x48544D4C):
        q.ask(document)
    for document in random_documents(150, 0x4F55544552):
        q.ask(document, '-o', '-a')

    # the reference implementation fails when the elements are nested too deeply
    q.ask(b'<a>' * 400 + b'x', '-l')
    q.ask(b'<a>' * 400 + b'x' + b'</a>' * 400, 'a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a')
    q.ask(b'<a>' * 600 + b'x', '-l')
    q.ask(b'<a>' * 600 + b'x' + b'</a>' * 600)
    q.ask(b'<p>x' * 2000, '-l')
    q.ask(b'<ul>' + b'<li>item' * 500 + b'</ul>', '-l')
    q.ask(b'<ul>' + b'<li>item' * 300 + b'</ul>', '-l', '-r', '.*(/li){299}')
    q.ask(b'<br>' * 2000 + b'<p>x</p>', 'p')
    q.ask(b'<b>x</b>' * 3000, '-l', '-r', '.*/2\\d\\d\\d\\.b')


def main():
    folder = Path(sys.argv[1])
    folder.mkdir(parents=True, exist_ok=True)
    q = Questions('xthtml')
    xthtml(q)
    q.save(folder)
    if '--ask' in sys.argv[2:]:
        answer(q)


def answer(q: Questions):
    """
    Asks the reference implementation all questions and writes the vectors of the unit anew.
    """
    sys.path.insert(0, str(Path(__file__).parent))
    import ask
    known = set()
    errors = 0
    with open(ask.ROOT / F'{q.unit}.jsonl', 'w', encoding='utf8', newline='\n') as out:
        for row in q.rows:
            record = ask.ask(row)
            if record['id'] in known:
                continue
            known.add(record['id'])
            errors += 'error' in record
            out.write(json.dumps(record, sort_keys=True))
            out.write('\n')
    print(F'{len(known)} vectors written, {errors} of them with an error')


if __name__ == '__main__':
    main()
