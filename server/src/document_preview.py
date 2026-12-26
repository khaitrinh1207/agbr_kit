# Copyright 2026 Khai Trinh
# SPDX-License-Identifier: Apache-2.0

"""Read one bounded document window from the inherited, session-checked descriptor."""
import io
import json
import re
import resource
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile

resource.setrlimit(resource.RLIMIT_AS, (192 << 20, 192 << 20))
resource.setrlimit(resource.RLIMIT_CPU, (4, 4))
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
kind, raw = sys.argv[1:]
opts = json.loads(raw)


def check(ok):
    if not ok:
        raise ValueError("Invalid document or window")


def number(key, default, limit):
    n = opts.get(key, default)
    check(type(n) is int and 1 <= n <= limit)
    return n


def pdf():
    page = str(number("page", 1, 100000))
    check(type(opts.get("table", False)) is bool)
    cmd = ["/usr/bin/pdftotext", "-layout", "-f", page, "-l", page, "-", "-"]
    with subprocess.Popen(cmd, stdout=subprocess.PIPE) as proc:
        data = proc.stdout.read(65537)
        if len(data) > 65536:
            proc.kill()
            check(False)
        check(proc.wait() == 0)
    text = data.decode("utf-8").strip()
    out = {"page": int(page), "text": text[:4096], "truncated": len(text) > 4096}
    if opts.get("table"):
        rows = [re.split(r"\s{2,}", line.strip()) for line in out["text"].splitlines()]
        rows = [row for row in rows if len(row) > 1]
        out.update(rows=rows[:32], truncated=out["truncated"] or len(rows) > 32)
        del out["text"]
    return out


def tag(node):
    return node.tag.rsplit("}", 1)[-1]


def elements(archive, name, target):
    # Never extract archive paths or follow relationships to external resources.
    info = archive.getinfo(name)
    check(info.file_size <= 24 << 20 and info.compress_type in (0, 8))
    data = archive.read(info)
    check(b"\x00" not in data and b"<!" not in data)
    stream = io.StringIO(data.decode("utf-8-sig"))
    del data
    for _, node in ET.iterparse(stream):
        if tag(node) == target:
            yield node
            node.clear()


def text_of(node):
    return "".join(child.text or "" for child in node.iter() if tag(child) == "t")


def word(archive):
    start, count = number("paragraph", 1, 1000000), number("count", 5, 32)
    paragraphs = []
    remaining = 4096
    more = False
    for i, node in enumerate(elements(archive, "word/document.xml", "p"), 1):
        if i < start:
            continue
        if len(paragraphs) == count or not remaining:
            more = True
            break
        text = text_of(node)
        paragraphs.append(text[:remaining])
        if len(text) > remaining:
            more = True
            break
        remaining -= len(text)
    check(paragraphs)
    return {"paragraph": start, "paragraphs": paragraphs, "truncated": more}


def cell(address):
    m = re.fullmatch(r"([A-Z]{1,3})([1-9][0-9]{0,6})", address)
    check(m)
    col = 0
    for c in m[1]:
        col = col * 26 + ord(c) - 64
    row = int(m[2])
    check(col <= 16384 and row <= 1048576)
    return row, col


def excel(archive):
    area = opts.get("range", "A1:H10").upper()
    ends = area.split(":")
    check(len(ends) <= 2)
    top, left = cell(ends[0])
    bottom, right = cell(ends[-1])
    check(0 <= bottom - top < 50 and 0 <= right - left < 16)
    sheet = next(s for s in elements(archive, "xl/workbook.xml", "sheet")
                 if opts.get("sheet", s.get("name")) == s.get("name"))
    rid = next(v for k, v in sheet.attrib.items() if k.endswith("}id"))
    rel = next(r for r in elements(archive, "xl/_rels/workbook.xml.rels", "Relationship")
               if r.get("Id") == rid)
    target = rel.get("Target")
    check(rel.get("TargetMode", "Internal") == "Internal")
    name = target[1:] if target.startswith("/") else "xl/" + target
    check(re.fullmatch(r"xl/worksheets/[\w.-]+\.xml", name))
    rows = [[None] * (right - left + 1) for _ in range(bottom - top + 1)]
    pending = {}
    for row in elements(archive, name, "row"):
        if int(row.get("r", 0)) < top:
            continue
        if int(row.get("r", 0)) > bottom:
            break
        for c in row:
            if tag(c) != "c":
                continue
            y, x = cell(c.get("r"))
            if not (top <= y <= bottom and left <= x <= right):
                continue
            value = next((v.text for v in c if tag(v) == "v"), None)
            if c.get("t") == "s":
                pending.setdefault(int(value), []).append((y-top, x-left))
            else:
                rows[y-top][x-left] = text_of(c) if c.get("t") == "inlineStr" else value
    if pending:
        for i, item in enumerate(elements(archive, "xl/sharedStrings.xml", "si")):
            for y, x in pending.pop(i, []):
                rows[y][x] = text_of(item)
            if not pending:
                break
        check(not pending)
    return {"sheet": sheet.get("name"), "range": area, "rows": rows}


if kind == "pdf":
    result = pdf()
else:
    with zipfile.ZipFile(sys.stdin.buffer) as archive:
        entries = archive.infolist()
        check(len(entries) <= 4096 and len(set(archive.namelist())) == len(entries))
        result = word(archive) if kind == "docx" else excel(archive)
payload = json.dumps(result, ensure_ascii=False)
check(len(payload.encode()) <= 16384)
print(payload)
