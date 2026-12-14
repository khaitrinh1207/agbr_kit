// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import {
  diffElementStates,
  elementStateMap,
  findElements,
  flattenAriaTree,
  formatElements,
  rankCandidates,
} from "../src/codemode/snapshot-tools.mjs";

// Shape captured from playwright-core 1.66.0 locator.ariaSnapshotJSON({ mode: "ai", boxes: true }).
function box(y, h = 20) {
  return { x: 8, y, width: 100, height: h };
}
function accountTree({ checked = true, alert = "Saved" } = {}) {
  return [
    {
      role: "generic",
      active: true,
      ref: "e1",
      box: box(8, 700),
      children: [
        { role: "heading", name: "Account", level: 2, ref: "e2", box: box(8) },
        { role: "generic", ref: "e3", box: box(58), children: ["Email", { role: "textbox", name: "Email", ref: "e4", box: box(57), text: "secret@example.com" }] },
        { role: "generic", ref: "e5", box: box(58), children: ["Pass", { role: "textbox", name: "Pass", ref: "e6", box: box(57), text: "hunter2" }] },
        { role: "button", name: "Locked", disabled: true, ref: "e7", box: box(57) },
        { role: "button", name: "Menu", expanded: true, ref: "e8", box: box(57) },
        {
          role: "combobox",
          name: "Status",
          ref: "e9",
          box: box(58),
          children: [
            { role: "option", name: "Open", box: { x: 0, y: 0, width: 0, height: 0 } },
            { role: "option", name: "Paid", selected: true, box: { x: 0, y: 0, width: 0, height: 0 } },
          ],
        },
        { role: "checkbox", name: "Agree", ...(checked ? { checked: true } : {}), ref: "e10", box: box(59) },
        { role: "generic", ref: "e11", box: box(78), text: "Hello world" },
        ...(alert ? [{ role: "alert", ref: "e12", box: box(98), text: alert }] : []),
        { role: "generic", ref: "e13", cursor: "pointer", box: box(118), text: "Clickable card" },
        { role: "iframe", ref: "e14", baseURI: "about:blank", box: box(140), children: [{ role: "button", name: "Inner", ref: "f1e2" }] },
      ],
    },
  ];
}

function tableTree(rows) {
  const children = [];
  for (let i = 0; i < rows; i++) {
    children.push({ role: "button", name: `View ${i}`, ref: `e${100 + i}`, box: box(200 + i * 30) });
  }
  return [{ role: "main", ref: "e1", box: box(0, 30 * rows), children: [{ role: "link", name: "Home", ref: "e2", box: box(5) }, ...children] }];
}

const VIEWPORT = { width: 1280, height: 800 };

test("formatElements lists interactive elements with states and never prints input values", () => {
  const out = formatElements(flattenAriaTree(accountTree()));
  assert.match(out, /^e4 textbox "Email"$/m);
  assert.match(out, /^e7 button "Locked" \[disabled\]$/m);
  assert.match(out, /^e8 button "Menu" \[expanded\]$/m);
  assert.match(out, /^e10 checkbox "Agree" \[checked\]$/m);
  assert.match(out, /^e13 generic: Clickable card$/m);
  assert.match(out, /^f1e2 button "Inner"$/m);
  assert.match(out, /^e2 heading "Account" \[level=2\]$/m);
  assert.doesNotMatch(out, /hunter2|secret@example\.com/);
  assert.doesNotMatch(out, /Hello world/, "plain text blocks are not interactive");
});

test("formatElements collapses repeated siblings and reports elements outside the viewport", () => {
  const entries = flattenAriaTree(tableTree(400));
  const collapsed = formatElements(entries);
  assert.match(collapsed, /^e100 button "View 0"$/m);
  assert.match(collapsed, /^e102 button "View 2"$/m);
  assert.doesNotMatch(collapsed, /"View 3"/);
  assert.match(collapsed, /\+397 more button "View \{n\}"/);

  const full = formatElements(entries, { collapse: false, maxItems: 5000 });
  assert.match(full, /^e499 button "View 399"$/m);

  const inView = formatElements(entries, { viewport: VIEWPORT, collapse: false, maxItems: 5000 });
  assert.match(inView, /^e119 button "View 19"$/m, "y=770 is still inside an 800px viewport");
  assert.doesNotMatch(inView, /"View 20"/);
  assert.match(inView, /380 more outside the viewport/);
});

test("formatElements enforces maxItems with a hint", () => {
  const out = formatElements(flattenAriaTree(tableTree(50)), { collapse: false, maxItems: 10 });
  assert.equal(out.split("\n").filter((l) => /^e\d+ /.test(l)).length, 10);
  assert.match(out, /\+41 more/);
});

test("findElements matches names and visible text, filters by role, and hides input values", () => {
  const entries = flattenAriaTree(accountTree());
  const byText = findElements(entries, "clickable");
  assert.equal(byText.total, 1);
  assert.equal(byText.matches[0].ref, "e13");

  const byRegExp = findElements(entries, /^(Menu|Inner)$/);
  assert.deepEqual(
    byRegExp.matches.map((m) => m.ref),
    ["e8", "f1e2"]
  );
  assert.equal(byRegExp.matches[1].path, "iframe");

  assert.deepEqual(findElements(entries, "e", { role: "checkbox" }).matches.map((m) => m.ref), ["e10"]);
  assert.equal(findElements(entries, "hunter2").total, 0, "password values must not be searchable");
  assert.equal(findElements(entries, "secret@").total, 0);

  const capped = findElements(flattenAriaTree(tableTree(40)), "View", { maxResults: 3 });
  assert.equal(capped.total, 40);
  assert.equal(capped.matches.length, 3);
});

test("diffElementStates reports only real changes and ignores focus noise", () => {
  const before = elementStateMap(flattenAriaTree(accountTree({ checked: false, alert: null })));
  const afterTree = accountTree({ checked: true, alert: "Saved 1 item" });
  afterTree[0].active = false;
  afterTree[0].children[3].active = true;
  const after = elementStateMap(flattenAriaTree(afterTree));

  const diff = diffElementStates(before, after);
  assert.deepEqual(diff.lines, ['+ e12 alert: Saved 1 item', '~ e10 checkbox "Agree" [checked]']);
  assert.deepEqual(
    { added: diff.added, removed: diff.removed, changed: diff.changed },
    { added: 1, removed: 0, changed: 1 }
  );

  const removed = diffElementStates(after, before);
  assert.ok(removed.lines.includes("- e12 alert: Saved 1 item"));
  assert.doesNotMatch(diffElementStates(before, after).lines.join("\n"), /hunter2/);
});

test("diffElementStates caps the number of lines", () => {
  const diff = diffElementStates(new Map(), elementStateMap(flattenAriaTree(tableTree(100))), { maxLines: 5 });
  assert.equal(diff.added, 101);
  assert.equal(diff.lines.length, 6);
  assert.match(diff.lines[5], /\+96 more changes/);
});

test("rankCandidates puts the closest interactive elements first", () => {
  const entries = flattenAriaTree(accountTree());
  const byRoleName = rankCandidates(entries, { role: "button", name: "Menus" });
  assert.equal(byRoleName[0].ref, "e8");

  const bySelector = rankCandidates(entries, "text=Agree to terms");
  assert.equal(bySelector[0].ref, "e10");

  const byRegExp = rankCandidates(entries, { label: { __bbType: "RegExp", source: "e-?mail", flags: "i" } });
  assert.equal(byRegExp[0].ref, "e4");

  const nothing = rankCandidates(entries, { testId: "zzz-unknown" }, { limit: 3 });
  assert.equal(nothing.length, 3, "falls back to the first interactive elements");
  assert.ok(rankCandidates(entries, { role: "button" }, { limit: 8 }).length <= 8);
});

test("text typed into a rich-text textbox never leaks through descendants", () => {
  const editorTree = (typed) => [
    {
      role: "textbox",
      name: "Message",
      ref: "e2",
      children: [{ role: "paragraph", ref: "e3", text: typed }, { role: "generic", ref: "e4", children: [typed] }],
    },
  ];
  const before = flattenAriaTree(editorTree("draft"));
  const after = flattenAriaTree(editorTree("SECRET-OTP"));
  assert.equal(findElements(after, "SECRET").total, 0);
  assert.doesNotMatch(formatElements(after), /SECRET/);
  assert.doesNotMatch(diffElementStates(elementStateMap(before), elementStateMap(after)).lines.join("\n"), /SECRET|draft/);
});

test("unnamed controls keep their refs instead of collapsing", () => {
  const otp = [{ role: "group", ref: "e1", children: Array.from({ length: 6 }, (_, i) => ({ role: "textbox", ref: `e${10 + i}` })) }];
  const out = formatElements(flattenAriaTree(otp));
  assert.match(out, /^e15 textbox$/m);
  assert.doesNotMatch(out, /more textbox/);
});

test("long names are shortened everywhere they are printed", () => {
  const long = "A".repeat(20_000);
  const tree = [{ role: "region", name: long, ref: "e1", children: [{ role: "button", name: long, ref: "e2" }] }];
  const entries = flattenAriaTree(tree);
  assert.ok(JSON.stringify(findElements(entries, "AAA")).length < 1_000);
  assert.ok(formatElements(entries).length < 300);
});

test("flattenAriaTree tolerates empty and malformed input", () => {
  assert.deepEqual(flattenAriaTree([]), []);
  assert.deepEqual(flattenAriaTree(null), []);
  assert.deepEqual(flattenAriaTree(["text only", 42, null]), []);
  assert.equal(formatElements([]), "");
  assert.deepEqual(findElements([], "x"), { total: 0, matches: [] });
  assert.deepEqual(diffElementStates(new Map(), new Map()).lines, []);
});
