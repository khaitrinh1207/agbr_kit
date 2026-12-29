// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import test from "node:test";
import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { CodeModeSession, SDK_METHODS } from "../src/codemode/sdk.mjs";
import { CodeModeExecutor } from "../src/codemode/executor.mjs";
import { acquireExecuteLease, executeLeaseHeld, waitForExecuteLeaseIdle, captureHumanWrite } from "../src/codemode/writer-lease.mjs";
import { beginTabModel, declaredModelId, tabIdentity, tabModel } from "../src/session-tabs.mjs";

test("declared_model_follows_actual_tab: stable tab identity, late finishes and closed tabs", async () => {
  const { context, session, all } = fixture(["a", "b"]);
  const [a, b] = all;
  const ida = tabIdentity(session, context, a);
  const idb = tabIdentity(session, context, b);
  assert.deepEqual(tabModel(session, ida), { modelId: null, running: 0, state: "none" });

  const firstA = beginTabModel(session, ida, "model-one");
  const onB = beginTabModel(session, idb, "model-two");
  assert.deepEqual(tabModel(session, ida), { modelId: "model-one", running: 1, state: "running" });
  onB();
  const secondA = beginTabModel(session, ida, "model-three");
  assert.deepEqual(tabModel(session, ida), { modelId: "model-three", running: 2, state: "running" });
  secondA();
  firstA(); // A late finish of the older action must not overwrite the newer one.
  firstA();
  assert.deepEqual(tabModel(session, ida), { modelId: "model-three", running: 0, state: "last" });
  assert.deepEqual(tabModel(session, idb), { modelId: "model-two", running: 0, state: "last" });

  // Reordering and closing B keeps A's identity; a popup never inherits a model.
  await b.close();
  assert.equal(tabModel(session, tabIdentity(session, context, a)).modelId, "model-three");
  const popup = beginTabModel(session, ida, null);
  popup();
  assert.deepEqual(tabModel(session, ida), { modelId: null, running: 0, state: "last" });
});

test("declared model IDs are optional, strictly shaped and never conflicting", () => {
  const meta = id => ({ _meta: { "agbr-kit/model-id": id } });
  assert.equal(declaredModelId({ arguments: { code: "x" } }), null);
  assert.equal(declaredModelId({ arguments: { model_id: "" } }), null);
  assert.equal(declaredModelId({ arguments: { model_id: "vendor/model-1.5:latest@v2+x" } }), "vendor/model-1.5:latest@v2+x");
  assert.equal(declaredModelId({ arguments: {}, ...meta("m-1") }), "m-1");
  assert.equal(declaredModelId({ arguments: { model_id: "m-1" }, ...meta("m-1") }), "m-1");
  for (const params of [
    { arguments: { model_id: "m-1" }, ...meta("m-2") },
    { arguments: { model_id: "x".repeat(129) } },
    { arguments: { model_id: "two words" } },
    { arguments: { model_id: "<img>" } },
    { arguments: { model_id: 5 } },
    meta({}),
  ]) {
    assert.throws(() => declaredModelId(params), error => error.code === "tool_execution_failed", JSON.stringify(params));
  }
  assert.equal(declaredModelId({ arguments: { model_id: "x".repeat(128) } }).length, 128);
});

const gone = error => error.code === "tab_gone";
const busy = error => error.code === "session_busy";
function fixture(names = ["a", "b", "c"]) {
  const context = new EventEmitter();
  const all = [];
  const add = (name) => {
    const page = new EventEmitter();
    let closed = false;
    Object.assign(page, {
      url: () => "https://example.test/" + name, title: async () => name,
      isClosed: () => closed, viewportSize: () => ({ width: 1280, height: 800 }),
      setViewportSize: async () => {}, bringToFront: async () => {},
      close: async () => { closed = true; page.emit("close"); },
    });
    all.push(page);
    context.emit("page", page);
    return page;
  };
  names.forEach(add);
  context.pages = () => all.filter(p => !p.isClosed());
  context.newPage = async () => add("new");
  const session = { id: "fixture", context, activePageIndex: 0, takeover: { active: false } };
  const cm = new CodeModeSession({ session, ensureContext: async () => context });
  return { context, session, cm, all, add };
}

test("cancelled first page never switches Live View", { timeout: 3000 }, async () => {
  const { context, session, cm, add } = fixture([]);
  const controller = new AbortController();
  const followed = [];
  session.activeStream = { followPage: index => followed.push(index) };
  context.newPage = async () => {
    controller.abort();
    return add("first");
  };
  await assert.rejects(cm.dispatch("newTab", [], { signal: controller.signal }), /Operation aborted/);
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(followed, []);
});

for (const stage of ["newPage", "viewport", "goto"]) {
  test(`newTab stops after cancellation during ${stage}`, { timeout: 3000 }, async () => {
    const { context, session, cm, add } = fixture(["original"]);
    const controller = new AbortController();
    const entered = Promise.withResolvers();
    const pending = Promise.withResolvers();
    const waitAt = async step => {
      if (step === stage) {
        entered.resolve();
        await pending.promise;
      }
    };
    const calls = [];
    context.newPage = async () => {
      await waitAt("newPage");
      const page = add("new");
      page.setViewportSize = () => { calls.push("viewport"); return waitAt("viewport"); };
      page.goto = () => { calls.push("goto"); return waitAt("goto"); };
      return page;
    };
    const result = cm.dispatch("newTab", ["https://example.test/next"], { signal: controller.signal });
    await entered.promise;
    const started = [...calls];
    controller.abort();
    pending.resolve();
    await assert.rejects(result, /Operation aborted/);
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(calls, started);
    assert.equal(session.activePageIndex, 0);
  });
}

test("stable tab handle survives sibling close, external active close fails instead of retargeting", async () => {
  const { cm, all } = fixture();
  const tabs = await cm.dispatch("tabs", [], {});
  const [a, b, c] = tabs;
  assert.equal(new Set(tabs.map(t => t.tabId)).size, 3);
  await cm.dispatch("switchTab", [b], {});
  await all[0].close();
  assert.equal(await cm.dispatch("url", [], {}), b.url);
  assert.equal((await cm.currentPageSummary()).tabId, b.tabId);
  const sameB = await cm.dispatch("switchTab", [b], {});
  assert.equal(sameB.index, 0);
  assert.equal(sameB.tabId, b.tabId);
  await assert.rejects(cm.dispatch("switchTab", [a], {}), gone);
  await all[1].close();
  await assert.rejects(cm.dispatch("url", [], {}), gone);
  assert.equal((await cm.currentPageSummary()).index, -1);
  assert.equal((await cm.dispatch("tabs", [], {}))[0].active, false);
  await cm.dispatch("switchTab", [c.tabId], {});
  assert.equal(await cm.dispatch("url", [], {}), c.url);
  const foreign = (await fixture().cm.dispatch("tabs", [], {}))[0];
  await assert.rejects(cm.dispatch("closeTab", [foreign], {}), gone);
  await assert.rejects(cm.dispatch("switchTab", [{ ...c, contextGeneration: 2000 }], {}), gone);
});

test("legacy switchTab zero bootstraps exactly one page; stable stale handles do not", async () => {
  for (const arg of [0, "0", { index: 0 }]) {
    const { cm, context } = fixture([]);
    const out = await cm.dispatch("switchTab", [arg], {});
    assert.equal(out.index, 0);
    assert.equal(context.pages().length, 1);
  }
  const { cm, context } = fixture([]);
  const missing = { tabId: "t-invalid", contextGeneration: 1 };
  await assert.rejects(cm.dispatch("switchTab", [missing], {}), gone);
  assert.equal(context.pages().length, 0);
});

test("popup and explicit active close use page identity, not shifted position", async () => {
  const { cm, all, add } = fixture();
  const p = add("popup");
  all[0].waitForEvent = async () => p;
  const popup = await cm.dispatch("waitForPopup", [], {});
  await cm.dispatch("closeTab", [0], {});
  assert.equal(await cm.dispatch("url", [], {}), popup.url);
  assert.equal((await cm.dispatch("switchTab", [popup], {})).tabId, popup.tabId);
  await cm.dispatch("closeTab", [], {});
  assert.equal(await cm.dispatch("url", [], {}), all[2].url());
});

test("single writer prevents delayed QuickJS call from targeting contender tab (three trials)", async () => {
  const executor = new CodeModeExecutor({ maxWorkers: 2, warmWorkers: 1 });
  try {
    for (let run = 0; run < 3; run++) {
      const { cm, session } = fixture();
      let entered, releasePause;
      const reached = new Promise(r => { entered = r; });
      const pause = new Promise(r => { releasePause = r; });
      const perform = async (code, hold) => {
        const release = hold ? acquireExecuteLease(session) : () => {};
        try {
          return await executor.execute({ code, methods: SDK_METHODS,
            dispatchRpc: async (method, args) => {
              if (method === "sleep") { entered(); await pause; return null; }
              return cm.dispatch(method, args, {});
            },
          });
        } finally { release(); }
      };
      // First show the original unsafe behavior by performing without the wrapper's lease.
      const first = perform("await browser.switchTab(1); await browser.sleep(5); return browser.url();", false);
      await reached;
      assert.equal((await perform("await browser.switchTab(2); return browser.url();", false)).result, "https://example.test/c");
      releasePause();
      assert.equal((await first).result, "https://example.test/c");
      // Then show the same interleaving with the whole-batch lease.
      let atGate, finish;
      const advanced = new Promise(r => { atGate = r; });
      const gate = new Promise(r => { finish = r; });
      const oldRelease = acquireExecuteLease(session);
      const held = executor.execute({
        code: "await browser.switchTab(1); await browser.sleep(5); return browser.url();", methods: SDK_METHODS,
        dispatchRpc: async (method,args) => {
          if (method === "sleep") { atGate(); await gate; return null; }
          return cm.dispatch(method,args,{});
        },
      });
      await advanced;
      await assert.rejects(perform("await browser.switchTab(2); return browser.url();", true), busy);
      finish();
      assert.equal((await held).result, "https://example.test/b");
      oldRelease();
      const nextRelease = acquireExecuteLease(session);
      oldRelease();
      assert.equal(executeLeaseHeld(session), true, "old token must not release new owner");
      nextRelease();
    }
  } finally { await executor.close(); }
});

test("human mutation fence survives release until raw action settles; stale capture cannot start", async () => {
  const { session, all } = fixture();
  Object.assign(session.takeover, { active: true, ready: true, seq: 1, viewerId: "human" });
  const cap = captureHumanWrite(session, "human", all[0], () => all[0]);
  let settle;
  const waiting = cap.run(() => new Promise(r => { settle = r; }));
  session.takeover.active = session.takeover.ready = false;
  assert.throws(() => acquireExecuteLease(session), busy);
  assert.equal(executeLeaseHeld(session), true);
  settle();
  await waiting;
  assert.equal(await waitForExecuteLeaseIdle(session, 50), true);
  Object.assign(session.takeover, { active: true, ready: true, seq: 2, viewerId: "human" });
  await assert.rejects(cap.run(() => assert.fail("stale capture ran")), e => e.code === "human_takeover_active");
});
