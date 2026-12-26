// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { FileStagingStore } from "../src/files.mjs";

test("session document windows, archive limits and invalid input", async t => {
  const baseDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-docs-"));
  t.after(() => fs.rmSync(baseDir, { recursive: true, force: true }));
  const store = new FileStagingStore({ baseDir, readFreeMiB: () => 4096 });
  const zip = (name, parts) => store.commitDownload("docs", name, file => {
    execFileSync("python3", ["-c", `
import sys,json,zipfile
with zipfile.ZipFile(sys.argv[1],"w",zipfile.ZIP_DEFLATED) as z:
    for k,v in json.load(sys.stdin).items(): z.writestr(k,v)
`, file], { input: JSON.stringify(parts) });
  });
  const read = (name, opts) => store.readPreview("docs", name, opts);
  await zip("a.docx", { "word/document.xml": "<d><p><t>first</t></p><p><t>Đà</t><t> Nẵng</t></p></d>" });
  assert.deepEqual((await read("a.docx", { paragraph: 2, count: 1 })).paragraphs, ["Đà Nẵng"]);
  await assert.rejects(read("a.docx", { paragraph: 0 }));
  await assert.rejects(read("a.docx", { offset: 4 }));
  await zip("bad.docx", { "word/document.xml": '<!DOCTYPE x [<!ENTITY a "oops">]><p><t>&a;</t></p>' });
  await assert.rejects(read("bad.docx"));
  await zip("b.xlsx", {
    "xl/workbook.xml": '<book xmlns:r="urn:r"><sheet name="Stock" r:id="r2"/></book>',
    "xl/_rels/workbook.xml.rels": '<Relationships><Relationship Id="r2" Target="worksheets/sheet3.xml"/></Relationships>',
    "xl/sharedStrings.xml": "<sst><si><t>Item</t></si></sst>",
    "xl/worksheets/sheet3.xml": '<sheet><row r="2"><c r="B2" t="s"><v>0</v></c><c r="D2"><f>2+3</f><v>5</v></c></row></sheet>',
  });
  assert.deepEqual((await read("b.xlsx", { sheet: "Stock", range: "B2:D2" })).rows, [["Item", null, "5"]]);
  for (const range of ["D2:A1", "A1:XFD9999", "A0:B2"]) await assert.rejects(read("b.xlsx", { range }));
  await assert.rejects(read("b.xlsx", { sheet: "missing" }));
  await store.commitDownload("docs", "bad.pdf", file => fs.writeFileSync(file, "%PDF-corrupt"));
  await assert.rejects(read("bad.pdf", { page: 1 }));
});
