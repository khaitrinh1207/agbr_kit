// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { chromium } from "playwright-core";
import { LiveJournalStore, beginSdkAction, safeJournalUrl } from "../src/live-journal.mjs";

const ID_A = { tabId: "t-aaaaaaaaaaaaaaaa", contextGeneration: 1 };
const ID_B = { tabId: "t-bbbbbbbbbbbbbbbb", contextGeneration: 1 };
const MARK = "MARKERvalue123";
const chromiumTest = { skip: process.env.AGBR_RUN_CHROMIUM_TESTS !== "1" && "requires the Chromium integration image" };

function field(extra = {}) {
  return {
    action: "fill",
    label: "List name",
    field: { key: "d1|f1|e1", formKey: "d1|f1", formName: "Watchlist" },
    value: MARK,
    ...extra,
  };
}

test("events_are_ordered_and_outcome_is_honest", () => {
  const journal = new LiveJournalStore().create();
  const first = journal.beginAction(ID_A, { action: "click", label: "Save" });
  const second = journal.beginAction(ID_B, { action: "click", label: "Next" });
  assert.ok(first > 0 && second > first);
  journal.finishAction(second, "done");
  journal.finishAction(first, "unknown");
  // A late or repeated result never rewrites a settled entry or adds a row.
  journal.finishAction(first, "done");
  journal.finishAction(999, "done");
  const { entries } = journal.readPage(null, "owner");
  assert.deepEqual(entries.map((e) => [e.seq, e.label, e.state, e.tabId]), [
    [first, "Save", "unknown", ID_A.tabId],
    [second, "Next", "done", ID_B.tabId],
  ]);
});

test("redact_before_buffer: viewer pages never carry values, previous values or labels that repeat them", () => {
  const journal = new LiveJournalStore().create();
  journal.finishAction(journal.beginAction(ID_A, field({ value: "OLDmarker" })), "done");
  journal.finishAction(journal.beginAction(ID_A, field()), "done", { verified: true });
  journal.finishAction(journal.beginAction(ID_A, { action: "click", label: `Search for ${MARK}` }), "done");
  journal.finishAction(journal.beginAction(ID_A, {
    action: "goto", url: `https://example.com/s/${encodeURIComponent("OLDmarker")}`,
  }), "done");

  const owner = journal.readPage(null, "owner").entries;
  assert.equal(owner[1].value, MARK);
  assert.equal(owner[1].previousValue, "OLDmarker");
  assert.equal(owner[1].verified, true);

  const viewer = journal.readPage(null, "viewer").entries;
  const raw = JSON.stringify(viewer);
  assert.ok(!raw.includes(MARK), raw);
  assert.ok(!raw.toLowerCase().includes("oldmarker"), raw);
  assert.equal(viewer[1].masked, true);
  assert.equal(viewer[1].label, "List name");
  assert.ok(!("value" in viewer[1]) && !("previousValue" in viewer[1]));
});

// A settled fill of `value` plus one later entry that shows page text to viewers.
function echoed(value, target) {
  const journal = new LiveJournalStore().create();
  journal.finishAction(journal.beginAction(ID_A, field({ value })), "done");
  journal.finishAction(journal.beginAction(ID_A, { action: "click", ...target }), "done");
  return journal.readPage(null, "viewer").entries[1];
}

test("one and two character values echoed in labels, URLs or menus are hidden from viewers", () => {
  assert.ok(!/\bqz\b/i.test(echoed("qz", { label: "Choose QZ" }).label));
  assert.ok(!echoed("42", { url: "https://example.com/item/42" }).url.includes("42"));
  assert.ok(!echoed("7", { label: "Row (7)" }).label.includes("7"));
  assert.ok(!echoed("é", { label: "Grade é" }).label.includes("é"));
  assert.ok(!echoed("#", { label: "Tag # here" }).label.includes("#"));
  assert.deepEqual(echoed("vi", { menuPath: ["Language", "vi"], label: "Save" }).menuPath[1].includes("vi"), false);
  // Only a whole token is an echo: the same letters inside a word stay readable.
  assert.equal(echoed("ab", { label: "Tables" }).label, "Tables");
  assert.equal(echoed("4", { url: "https://example.com/item/42" }).url, "https://example.com/item/42");
});

test("long, truncated, multi-line and special-character values are not repeated to viewers", () => {
  const long = `Quarterly forecast for the northern region ${"and more detail ".repeat(400)}`;
  for (const label of [
    `Search for ${long}`.slice(0, 200), // clipped by the journal's own label limit
    `${"x".repeat(185)} ${long}`.slice(0, 200), // only a short head survives the clip
    "Open “Quarterly forecast for the…”",
    "Open Quarterly fore...",
  ]) {
    assert.ok(!echoed(long, { label }).label.includes("Quarterly"), label);
  }
  const url = `https://example.com/s/${encodeURIComponent(long)}`;
  assert.ok(!echoed(long, { url }).url.includes("Quarterly"));

  const special = "a+b (c)*[d]? $1\\n ^|{2}";
  assert.ok(!echoed(special, { label: `Find ${special} now` }).label.includes("(c)*"));
  assert.ok(!echoed("first line\n  second line", { label: "Note: first line second line" }).label.includes("second"));
  assert.ok(!echoed("İstanbul 2030", { label: "Go to İSTANBUL 2030" }).label.includes("2030"));

  // A typed URL must not hide every other address on the same site.
  const other = "https://example.com/packages";
  assert.equal(echoed("https://example.com/very/long/path/typed", { url: other }).url, other);
});

test("viewer pages stay fast and do not throw with many 64 KiB values", () => {
  const journal = new LiveJournalStore({ perSessionBytes: 8 * 1024 * 1024 }).create();
  for (let i = 0; i < 30; i += 1) {
    const value = `${i} (a+b)* [c] `.repeat(4_500).slice(0, 60_000);
    journal.finishAction(journal.beginAction(ID_A, field({ value, field: { key: `k${i}`, formKey: "f" } })), "done");
  }
  for (let i = 0; i < 50; i += 1) {
    journal.finishAction(journal.beginAction(ID_A, { action: "click", label: `row ${i} ${"word ".repeat(30)}` }), "done");
  }
  const started = performance.now();
  const page = journal.readPage(null, "viewer");
  const elapsed = performance.now() - started;
  assert.equal(page.entries.length, 50);
  assert.ok(elapsed < 1_000, `viewer page took ${Math.round(elapsed)} ms`);
});

test("a value that left the buffer is still not repeated to viewers", () => {
  const journal = new LiveJournalStore({ perSessionBytes: 4096 }).create();
  journal.finishAction(journal.beginAction(ID_A, field({ value: "EVICTEDmarker" })), "done");
  for (let i = 0; i < 40; i += 1) journal.finishAction(journal.beginAction(ID_A, { action: "click", label: `row ${i}` }), "done");
  assert.ok(!JSON.stringify(journal.readPage(null, "owner")).includes("EVICTEDmarker"), "the value was evicted");
  journal.finishAction(journal.beginAction(ID_A, { action: "click", label: "Open EVICTEDmarker" }), "done");
  assert.ok(!journal.readPage(null, "viewer").entries.at(-1).label.includes("EVICTEDmarker"));
});

test("previous value comes only from the agent's earlier successful entry of the same field", () => {
  const journal = new LiveJournalStore().create();
  journal.finishAction(journal.beginAction(ID_A, field({ value: "one" })), "done");
  journal.finishAction(journal.beginAction(ID_A, field({ value: "lost" })), "error");
  // Same labels in another document and another form must not be merged.
  journal.finishAction(journal.beginAction(ID_A, field({ value: "doc2", field: { key: "d2|f1|e1", formKey: "d2|f1" } })), "done");
  journal.finishAction(journal.beginAction(ID_B, field({ value: "tab2" })), "done");
  journal.finishAction(journal.beginAction(ID_A, field({ value: "two" })), "done");
  const entries = journal.readPage(null, "owner").entries;
  assert.equal(entries[2].previousValue, undefined);
  assert.equal(entries[3].previousValue, undefined);
  assert.equal(entries[4].previousValue, "one");
});

test("withheld and script entries carry no value for anyone", () => {
  const journal = new LiveJournalStore().create();
  journal.finishAction(journal.beginAction(ID_A, field({ label: "Password", value: "hunter2x", withheld: "sensitive" })), "done");
  const owner = journal.readPage(null, "owner").entries[0];
  assert.equal(owner.withheld, "sensitive");
  assert.ok(!JSON.stringify(owner).includes("hunter2x"));
});

test("pages of 50 walk 201+ entries without gaps or duplicates", () => {
  const journal = new LiveJournalStore().create();
  for (let i = 1; i <= 205; i += 1) {
    journal.finishAction(journal.beginAction(ID_A, { action: "click", label: `row ${i}` }), "done");
  }
  const seen = [];
  let cursor = null;
  for (let guard = 0; guard < 10; guard += 1) {
    const page = journal.readPage(cursor, "viewer");
    assert.ok(page.entries.length <= 50);
    seen.unshift(...page.entries.map((e) => e.label));
    cursor = page.nextCursor;
    if (cursor === null) break;
  }
  assert.equal(seen.length, 205);
  assert.equal(seen[0], "row 1");
  assert.equal(seen.at(-1), "row 205");
  assert.equal(new Set(seen).size, 205);
});

test("byte limits drop whole oldest entries, report the lost range and never cut a value", () => {
  const store = new LiveJournalStore({ perSessionBytes: 4096, globalBytes: 6000 });
  const journal = store.create();
  const value = "é".repeat(300); // 600 UTF-8 bytes
  for (let i = 0; i < 20; i += 1) journal.finishAction(journal.beginAction(ID_A, field({ value })), "done");
  let page = journal.readPage(null, "owner");
  assert.ok(page.lost.count > 0);
  assert.equal(page.lost.throughSeq, page.entries[0].seq - 1);
  for (const entry of page.entries) assert.equal(entry.value, value);
  assert.ok(store.totalBytes <= 4096);

  const huge = journal.beginAction(ID_A, field({ value: "x".repeat(10_000) }));
  journal.finishAction(huge, "done");
  const big = journal.readPage(null, "owner").entries.find((e) => e.seq === huge);
  assert.equal(big.valueOmitted, "too_large");
  assert.ok(!("value" in big));

  const other = store.create();
  for (let i = 0; i < 20; i += 1) other.finishAction(other.beginAction(ID_B, field({ value })), "done");
  assert.ok(store.totalBytes <= 6000, String(store.totalBytes));

  journal.dispose();
  other.dispose();
  assert.equal(store.totalBytes, 0);
  assert.equal(journal.beginAction(ID_A, field()), 0);
  assert.deepEqual(journal.readPage(null, "owner").entries, []);
});

test("journal URLs drop userinfo, query, fragment and risky path segments", () => {
  assert.equal(
    safeJournalUrl("https://user:pw@example.com/docs/page?q=secret#frag"),
    "https://example.com/docs/page",
  );
  for (const risky of [
    "https://example.com/reset/aaaa",
    "https://example.com/u/0123456789abcdef0123456789abcdef01",
    "https://example.com/x/ghp_abcdefghijklmnopqrstuvwxyz",
  ]) {
    assert.match(safeJournalUrl(risky), /\[redacted\]/i, risky);
  }
  assert.equal(safeJournalUrl("javascript:alert(1)"), "");
  assert.equal(safeJournalUrl("data:text/html,MARKER"), "");
  assert.equal(safeJournalUrl("not a url"), "");
});

const SHIFTING = `<!doctype html><form aria-label="Profile">
<label for="turns">Nickname</label><input id="turns" oninput="this.type='password'">
<label for="swap">Alias</label><input id="swap">
<label for="gone">Motto</label><input id="gone" oninput="this.remove()">
<label for="plan">Plan</label><select id="plan"><option value="a">Basic</option><option value="b">SWAPPEDoption</option></select>
<label for="keep">City</label><input id="keep">
</form>
<script>
document.getElementById("swap").addEventListener("input", (event) => {
  const next = document.createElement("input");
  next.id = "swap"; next.type = "password";
  event.target.replaceWith(next);
});
document.getElementById("plan").addEventListener("change", (event) => {
  const next = event.target.cloneNode(true);
  next.value = "b";
  next.setAttribute("data-sensitive", "");
  event.target.replaceWith(next);
});
</script>`;

test("a value is never readable while running, nor after its field turned sensitive or was replaced", chromiumTest, async () => {
  const browser = await chromium.launch({ headless: true });
  try {
    const page = await browser.newPage();
    await page.setContent(SHIFTING);
    const journal = new LiveJournalStore().create();
    const locate = (target) => page.locator(target);
    const running = [];
    async function act(method, args, run) {
      const finish = await beginSdkAction({ journal, identity: ID_A, method, args, page, locate });
      await run();
      running.push(journal.readPage(null, "owner").entries.at(-1));
      await finish("done");
      return journal.readPage(null, "owner").entries.at(-1);
    }
    for (const selector of ["#turns", "#swap", "#gone"]) {
      const entry = await act("fill", [selector, "SHIFTmarker"], () => page.fill(selector, "SHIFTmarker"));
      assert.ok(!("value" in entry), `${selector}: ${JSON.stringify(entry)}`);
      assert.ok(entry.withheld, selector);
    }
    const plan = await act("select", ["#plan", "a"], () => page.selectOption("#plan", "a"));
    assert.ok(!JSON.stringify(plan).includes("SWAPPEDoption"), JSON.stringify(plan));
    const keep = await act("fill", ["#keep", "Hanoi"], () => page.fill("#keep", "Hanoi"));
    assert.equal(keep.value, "Hanoi", "an unchanged field keeps its value once settled");
    for (const entry of running) {
      assert.equal(entry.state, "running");
      assert.ok(!("value" in entry) && !("previousValue" in entry), JSON.stringify(entry));
    }
  } finally {
    await browser.close();
  }
});

const PROBES = `<!doctype html><form aria-label="Cost">
<label for="one">Owner</label><input id="one">
<input class="twin" aria-label="Twin"><input class="twin" aria-label="Twin">
<div role="option">Row A <input id="nested" type="password" aria-label="Row A"></div>
<div role="option">Row B <input id="wrapped" type="password"></div>
</form>
<div id="host"></div>
<iframe srcdoc="<label for='in'>Inner field</label><input id='in'>"></iframe>
<script>
document.getElementById("host").attachShadow({mode:"open"}).innerHTML = "<label for='sh'>Shadow field</label><input id='sh'>";
</script>`;

test("a field costs one page call before the action and one after it", chromiumTest, async () => {
  const browser = await chromium.launch({ headless: true });
  try {
    const page = await browser.newPage();
    await page.setContent(PROBES);
    await page.frameLocator("iframe").locator("#in").waitFor();
    const journal = new LiveJournalStore().create();
    const calls = [];
    const spy = (locator) => new Proxy(locator, {
      get(object, key) {
        const member = Reflect.get(object, key);
        if (typeof member !== "function") return member;
        return (...args) => {
          if (key === "evaluateAll" || key === "elementHandles") calls.push(key);
          return member.apply(object, args);
        };
      },
    });
    async function fill(locator, value) {
      calls.length = 0;
      const finish = await beginSdkAction({
        journal, identity: ID_A, method: "fill", args: ["target", value], page, locate: () => spy(locator),
      });
      await locator.first().fill(value);
      await finish("done");
      return { entry: journal.readPage(null, "owner").entries.at(-1), calls: [...calls] };
    }

    for (const [locator, label] of [
      [page.locator("#one"), "Owner"],
      [page.locator("#sh"), "Shadow field"],
      [page.frameLocator("iframe").locator("#in"), "Inner field"],
      [page.getByLabel("Owner"), "Owner"],
    ]) {
      const { entry, calls: made } = await fill(locator, "Ada");
      assert.deepEqual([entry.label, entry.value, entry.verified], [label, "Ada", true]);
      assert.deepEqual(made, ["evaluateAll", "evaluateAll"], label);
    }

    // aria-ref targets only resolve through element handles.
    const snapshot = await page.locator("body").ariaSnapshot({ mode: "ai" });
    const ref = /textbox "Owner"[^\n]*\[ref=(e\d+)\]/.exec(snapshot)?.[1];
    assert.ok(ref, snapshot);
    const byRef = await fill(page.locator(`aria-ref=${ref}`), "Grace");
    assert.deepEqual([byRef.entry.label, byRef.entry.value, byRef.entry.verified], ["Owner", "Grace", true]);
    assert.deepEqual(byRef.calls, ["elementHandles", "elementHandles"]);

    // Two matches: neither is described, although the action itself went to the first one.
    const ambiguous = (await fill(page.locator(".twin"), "AMBIGUOUS")).entry;
    assert.ok(!("value" in ambiguous) && !ambiguous.label, JSON.stringify(ambiguous));

    // The field itself is judged, not the clickable row around it.
    for (const id of ["#nested", "#wrapped"]) {
      const { entry } = await fill(page.locator(id), "PWmarker");
      assert.ok(entry.withheld && !("value" in entry), `${id}: ${JSON.stringify(entry)}`);
    }
  } finally {
    await browser.close();
  }
});

const FIXTURE = `<!doctype html>
<form id="watch" aria-label="Watchlist">
  <label for="pkg">Package</label><input id="pkg" value="prefilled-page-text">
  <label>Notes <textarea id="notes"></textarea></label>
  <label for="freq">Frequency</label><select id="freq"><option value="d">Daily</option><option value="w">Weekly</option></select>
  <label for="pw">Password</label><input id="pw" type="password">
  <label for="otp">Verification code</label><input id="otp" inputmode="numeric" maxlength="6">
  <label for="card">Card number</label><input id="card">
  <input id="mystery">
  <label for="hid">Name</label><input id="hid" style="display:none">
  <label for="free">Comment</label><input id="free">
</form>
<form id="other" aria-label="Billing"><label for="pkg2">Package</label><input id="pkg2"></form>
<div role="menu" aria-label="Tools"><button role="menuitem">Export</button></div>
<div id="host"></div>
<iframe srcdoc="<label for='in'>Inner field</label><input id='in'>"></iframe>
<script>
document.getElementById("host").attachShadow({mode:"open"}).innerHTML = "<label for='sh'>Shadow field</label><input id='sh'>";
</script>`;

test("DOM evidence: labels, forms, sensitive fields, verification and menu paths in real Chromium", chromiumTest, async () => {
  const browser = await chromium.launch({ headless: true });
  try {
    const page = await browser.newPage();
    await page.setContent(FIXTURE);
    const journal = new LiveJournalStore().create();
    const locate = (target) =>
      target?.frame ? page.frameLocator(target.frame).locator(target.target) : page.locator(target);

    async function act(method, args, run) {
      const finish = await beginSdkAction({ journal, identity: ID_A, method, args, page, locate });
      try {
        await run();
      } catch (err) {
        await finish("error");
        throw err;
      }
      await finish("done");
      return journal.readPage(null, "owner").entries.at(-1);
    }
    const fill = (selector, value) => act("fill", [selector, value], () => page.fill(selector, value));

    const pkg = await fill("#pkg", "nodejs");
    assert.equal(pkg.label, "Package");
    assert.equal(pkg.field.formName, "Watchlist");
    assert.equal(pkg.value, "nodejs");
    assert.equal(pkg.verified, true);
    assert.equal(pkg.previousValue, undefined, "page content is not agent history");

    const again = await fill("#pkg", "deno");
    assert.equal(again.previousValue, "nodejs");

    const billing = await fill("#pkg2", "bun");
    assert.equal(billing.label, "Package");
    assert.notEqual(billing.field.formKey, pkg.field.formKey);
    assert.equal(billing.previousValue, undefined);

    const notes = await fill("#notes", "Dòng một\nDòng hai");
    assert.equal(notes.label, "Notes");
    assert.equal(notes.value, "Dòng một\nDòng hai");

    const freq = await act("select", ["#freq", "w"], () => page.selectOption("#freq", "w"));
    assert.equal(freq.value, "Weekly");

    const sensitive = [
      ["#pw", "PWMARKER9"],
      ["#otp", "482913"],
      ["#card", "4111 1111 1111 1111"],
      ["#mystery", "MYSTERYMARKER"],
    ];
    for (const [selector, value] of sensitive) {
      const entry = await fill(selector, value);
      assert.ok(entry.withheld, `${selector} must be withheld`);
      assert.ok(!JSON.stringify(entry).includes(value), selector);
    }
    const token = await fill("#free", "ghp_abcdefghijklmnopqrstuvwxyz0123");
    assert.equal(token.withheld, "sensitive");

    const hidden = await act("fill", ["#hid", "HIDDENMARKER"], async () => {});
    assert.ok(hidden.withheld);
    assert.ok(!JSON.stringify(journal.readPage(null, "owner")).includes("HIDDENMARKER"));

    // type() appends at an unknown caret position: the typed text is not presented as the final value.
    await page.fill("#free", "seed ");
    const typed = await act("type", ["#free", "more"], () => page.locator("#free").pressSequentially("more"));
    assert.equal(typed.value, "more");
    assert.equal(typed.verified, false);

    const menu = await act("click", ["[role=menuitem]"], () => page.click("[role=menuitem]"));
    assert.equal(menu.label, "Export");
    assert.deepEqual(menu.menuPath, ["Tools"]);

    const shadow = await fill("#sh", "inside-shadow");
    assert.equal(shadow.label, "Shadow field");
    assert.equal(shadow.value, "inside-shadow");

    const framed = await act("fill", [{ frame: "iframe", target: "#in" }, "inside-frame"], () =>
      page.frameLocator("iframe").locator("#in").fill("inside-frame"));
    assert.equal(framed.label, "Inner field");

    const script = await act("eval", ["() => 'SCRIPTMARKER'"], async () => {});
    assert.equal(script.action, "script");
    assert.ok(!JSON.stringify(script).includes("SCRIPTMARKER"));

    const key = await act("press", ["a"], async () => {});
    assert.equal(key.key, undefined);
    const enter = await act("press", ["Enter", "#pkg"], () => page.press("#pkg", "Enter"));
    assert.equal(enter.key, "Enter");

    // Reads are technical detail, not journal actions.
    const before = journal.readPage(null, "owner").version;
    await act("value", ["#pkg"], async () => {});
    assert.equal(journal.readPage(null, "owner").version, before);
  } finally {
    await browser.close();
  }
});
