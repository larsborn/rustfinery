"""
Dumps what the Python libraries behind xtmail compute for the corpus of the office_mail area into
conformance/core/office_mail.jsonl:

- kind "eml": the message tree of `email.parser.BytesParser` with the policy of xtmail (headers,
  content types, file names, decoded payloads, preamble and epilogue of every part);
- kind "msg": the properties of `refinery.lib.outlook.MsgFile`, attachments and embedded
  messages included.

usage: oracle/.venv/Scripts/python.exe -I conformance/tools/office_vectors_mail.py
"""
from __future__ import annotations

import json
import sys

from email.parser import BytesParser
from pathlib import Path

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT.parent / 'temp' / 'office' / 'rtf' / 'scripts'))

from mailcorpus import eml_corpus, msg_corpus  # noqa: E402

from refinery.lib.outlook import MsgFile  # noqa: E402
from refinery.units.formats.email import DecodedHeaders, RawHeaders  # noqa: E402


def err(E):
    return F'{type(E).__name__}: {E}'


def h(b):
    return None if b is None else bytes(b).hex()


def eml_record(data: bytes):
    rec = {}
    try:
        data.decode('utf8')
    except UnicodeDecodeError:
        rec['skip'] = 'not UTF-8: chardet'
        return rec
    text = data.decode('utf8')
    if text.startswith('﻿'):
        data = text[1:].encode('utf8')
    try:
        msg = BytesParser(policy=RawHeaders()).parsebytes(data)
    except Exception as E:
        rec['error'] = err(E)
        return rec
    policy = DecodedHeaders('utf8')
    parts = []
    for part in msg.walk():
        part.policy = policy
    for part in msg.walk():
        p = {
            'headers': [[k, v] for k, v in part.items()],
            'content_type': part.get_content_type(),
            'default_type': part.get_default_type(),
            'multipart': part.is_multipart(),
            'preamble': part.preamble,
            'epilogue': part.epilogue,
        }
        try:
            p['filename'] = part.get_filename()
        except Exception as E:
            p['filename_error'] = err(E)
        try:
            p['boundary'] = part.get_boundary()
        except Exception as E:
            p['boundary_error'] = err(E)
        payload = part.get_payload(decode=True)
        p['payload'] = h(payload)
        parts.append(p)
    rec['parts'] = parts
    return rec


def dt(x):
    return None if x is None else x.isoformat(' ')


def msg_record(msg: MsgFile, depth=0):
    rec = {}

    def get(name, conv=lambda x: x):
        try:
            rec[name] = conv(getattr(msg, name))
        except Exception as E:
            rec[name + '_error'] = err(E)

    rec['ansi_codec'] = msg._ansi_codec
    rec['props'] = [[k, dt(v) if not isinstance(v, int) else v] for k, v in msg._props.items()]
    for name in ('subject', 'message_class', 'sender', 'to', 'cc', 'bcc', 'message_id', 'body', 'display_name',
                 'company', 'job_title', 'business_phone', 'home_phone', 'mobile_phone', 'location'):
        get(name)
    for name in ('date', 'start_time', 'end_time'):
        get(name, dt)
    get('html_body', h)
    get('rtf_body', h)
    get('header', lambda d: [[k, v] for k, v in d.items()])
    atts = []
    for a in msg.attachments:
        ar = {'method': a.attach_method}
        for name in ('long_filename', 'short_filename', 'mime_type', 'content_id'):
            try:
                ar[name] = getattr(a, name)
            except Exception as E:
                ar[name + '_error'] = err(E)
        try:
            d = a.data
            if isinstance(d, MsgFile):
                ar['message'] = msg_record(d, depth + 1)
            else:
                ar['data'] = h(d)
        except Exception as E:
            ar['data_error'] = err(E)
        atts.append(ar)
    rec['attachments'] = atts
    return rec


def main():
    records = []
    for name, data in eml_corpus():
        rec = {'kind': 'eml', 'name': name, 'input': data.hex()}
        rec.update(eml_record(data))
        records.append(rec)
    for name, data in msg_corpus():
        rec = {'kind': 'msg', 'name': name, 'input': data.hex()}
        try:
            rec['msg'] = msg_record(MsgFile(data))
        except Exception as E:
            rec['error'] = err(E)
        records.append(rec)
    out = ROOT / 'core' / 'office_mail.jsonl'
    with open(out, 'w', encoding='utf8', newline='\n') as f:
        for r in records:
            f.write(json.dumps(r, sort_keys=True) + '\n')
    print(F'{len(records)} records written to {out}')


if __name__ == '__main__':
    main()
