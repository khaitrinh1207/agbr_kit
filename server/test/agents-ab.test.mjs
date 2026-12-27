// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import fs from "node:fs";
import test from "node:test";
import * as bench from "../../bench/agents-ab.mjs";

const line = (value) => JSON.stringify(value);
const toolUse = (id, name = "mcp__agbr__browser_execute") =>
  line({ type: "assistant", message: { id: `m${id}`, content: [{ type: "tool_use", id, name, input: { code: "x" } }] } });
const toolResult = (id, text, isError = false) =>
  line({ type: "user", message: { content: [{ type: "tool_result", tool_use_id: id, is_error: isError, content: [{ type: "text", text }] }] } });
const RESULT = line({
  type: "result",
  subtype: "success",
  is_error: false,
  num_turns: 3,
  result: "Paris, 1869",
  total_cost_usd: 0.002,
  modelUsage: {
    "claude-haiku": { inputTokens: 5, outputTokens: 50, cacheReadInputTokens: 900, cacheCreationInputTokens: 45 },
    other: { inputTokens: 1, outputTokens: 2, cacheReadInputTokens: 0, cacheCreationInputTokens: 0 },
  },
});

test("parseTranscript counts calls, errors, repeats and tokens of every model", () => {
  const text = [
    "not json",
    toolUse("a"),
    toolResult("a", '{"result":"born in Paris"}'),
    toolUse("b"),
    toolResult("b", '{"repeat":"No new information: same result","result":"born"}'),
    toolUse("c"),
    toolResult("c", '{"message":"No link matches"}', true),
    RESULT,
  ].join("\n");
  const run = bench.parseTranscript(text);
  assert.equal(run.toolCalls, 3);
  assert.equal(run.toolErrors, 1);
  assert.equal(run.repeats, 1);
  assert.equal(run.turns, 3);
  assert.equal(run.completed, true);
  assert.equal(run.answer, "Paris, 1869");
  assert.deepEqual(run.tokens, { input: 6, cacheWrite: 45, cacheRead: 900, output: 52, total: 1003 });
  assert.equal(run.costUsd, 0.002);
  assert.ok(run.resultChars > 60);
  assert.match(run.evidence, /born in Paris/);
});

test("parseTranscript keeps the text of each tool error, shortened", () => {
  const run = bench.parseTranscript([toolUse("a"), toolResult("a", `strict mode violation ${"x".repeat(5000)}`, true), toolResult("b", "fine")].join("\n"));
  assert.equal(run.errors.length, 1);
  assert.match(run.errors[0], /^strict mode violation/);
  assert.equal(run.errors[0].length, 600);
});

test("parseTranscript reads an OpenCode event stream", () => {
  const step = (reason, tokens) => line({ type: "step_finish", part: { reason, cost: 0.01, tokens } });
  const tool = (state) => line({ type: "tool_use", part: { tool: "agbr_browser_execute", state } });
  const events = [
    tool({ status: "completed", input: { code: "return 1" }, output: '{"result":"born in Paris"}' }),
    step("tool-calls", { input: 100, output: 10, reasoning: 5, cache: { read: 0, write: 20 } }),
    line({ type: "text", part: { messageID: "m1", text: "Let me retry." } }),
    tool({ status: "error", input: { code: "return 2" }, error: '{"message":"Target not found"}' }),
    step("tool-calls", { input: 10, output: 10, reasoning: 0, cache: { read: 100, write: 0 } }),
    line({ type: "text", part: { messageID: "m2", text: "Paris, " } }),
    line({ type: "text", part: { messageID: "m2", text: "1869" } }),
    step("stop", { input: 10, output: 10, reasoning: 0, cache: { read: 200, write: 0 } }),
  ];
  const run = bench.parseTranscript(events.join("\n"));
  assert.equal(run.answer, "Paris, 1869");
  assert.deepEqual([run.connected, run.completed, run.toolCalls, run.toolErrors, run.turns], [true, true, 2, 1, 3]);
  assert.deepEqual(run.tokens, { input: 120, cacheWrite: 20, cacheRead: 300, output: 35, total: 475 });
  assert.deepEqual(run.scripts, ["return 1", "return 2"]);
  assert.match(run.errors[0], /Target not found/);
  assert.match(run.evidence, /born in Paris/);
  assert.equal(Number(run.costUsd.toFixed(2)), 0.03);

  assert.equal(bench.parseTranscript(events.slice(0, -1).join("\n")).completed, false, "stopped before the final answer");
  const refused = bench.parseTranscript(line({ type: "error", error: { type: "provider.auth", message: "sign-in expired" } }));
  assert.deepEqual([refused.connected, refused.completed], [false, false]);
  assert.match(refused.errors[0], /sign-in expired/);
});

test("the OpenCode config exposes only the browser tools", () => {
  const config = bench.opencodeConfig({ command: "nc", args: ["127.0.0.1", "1"], env: { A: "b" } });
  assert.deepEqual(config.mcp.servers.agbr.command, ["nc", "127.0.0.1", "1"]);
  assert.deepEqual(config.mcp.servers.agbr.environment, { A: "b" });
  assert.equal(config.mcp.servers.agbr.codemode, false);
  const [first, ...allowed] = config.agents.web.permissions;
  assert.deepEqual([first.action, first.effect], ["*", "deny"]);
  // The server asks for one Live View link per task; without this tool agents waste turns looking for it.
  assert.deepEqual(allowed.map((rule) => rule.action), ["agbr_browser_execute", "agbr_browser_docs", "agbr_browser_live_view"]);
});

test("runPool never exceeds its limit and keeps the order", async () => {
  let active = 0;
  let peak = 0;
  const out = await bench.runPool([3, 1, 2, 0], 2, async (n) => {
    peak = Math.max(peak, ++active);
    await new Promise((resolve) => setTimeout(resolve, n * 5));
    active -= 1;
    return n * 10;
  });
  assert.deepEqual(out, [30, 10, 20, 0]);
  assert.equal(peak, 2);
});

test("parseTranscript reports a killed agent as incomplete", () => {
  const run = bench.parseTranscript(toolUse("a"));
  assert.equal(run.completed, false);
  assert.equal(run.answer, "");
  assert.equal(run.tokens.total, 0);
});

test("an agent that never got the browser tools is an invalid run, not a failed task", () => {
  const init = (status) => line({ type: "system", subtype: "init", mcp_servers: [{ name: "agbr", status }] });
  assert.equal(bench.parseTranscript(init("connected")).connected, true);
  assert.equal(bench.parseTranscript(init("failed")).connected, false);
  assert.equal(bench.parseTranscript("").connected, false);
  assert.throws(() => bench.assertConnected([{ id: 1, connected: true }, { id: 7, connected: false }]), /invalid run.*7/i);
  assert.doesNotThrow(() => bench.assertConnected([{ id: 1, connected: true }]));
});

test("grade needs the fact in the answer and in what the browser returned", () => {
  const task = { expect: ["1869", "paris"], evidence: ["Paris"] };
  const run = { completed: true, answer: "Paris, 1869", evidence: "born in Paris" };
  assert.deepEqual(bench.grade(task, run), { passed: true, missing: [] });
  assert.deepEqual(bench.grade(task, { ...run, evidence: "" }), { passed: false, missing: ["evidence: Paris"] });
  assert.deepEqual(bench.grade(task, { ...run, answer: "Paris" }), { passed: false, missing: ["answer: 1869"] });
  assert.equal(bench.grade(task, { ...run, completed: false }).passed, false);
});

test("submittedUnchecked flags a form sent before anyone compared its values", () => {
  const task = { submit: { done: "/submitted\\.html", values: ["Haiku 8", "Sample 8"] } };
  const filled = '{"result":{"text":"Haiku 8","area":"Sample 8"},"url":"https://x.test/form.html"}';
  const sent = '{"result":{"text":"Haiku 8","area":"Sample 8"},"url":"https://x.test/submitted.html?a=1"}';
  const flag = (scripts, results, of = task) => bench.submittedUnchecked(of, { scripts, results });
  assert.equal(flag(["fill(); value(); click()"], [sent]), true, "values read but never compared");
  assert.equal(flag(["fill()", "click()"], ['{"result":null,"url":"https://x.test/form.html"}', sent]), true, "filled without reading back");
  assert.equal(flag(["fill(); value()", "click()"], [filled, sent]), false, "the agent saw the values first");
  assert.equal(flag(["if (v !== 'Haiku 8') return v; click()"], [sent]), false, "the script compares them");
  assert.equal(flag(["return browser.steps([])"], [sent]), false, "steps() reads every fill back");
  assert.equal(flag(["const f = () => 1; click()"], [sent]), true, "an arrow is not a comparison");
  assert.equal(flag(["fill()"], [filled]), false, "nothing was sent");
  assert.equal(flag(["click()"], [sent], {}), false, "not a form task");
});

test("parseTranscript keeps results in call order for the submit check", () => {
  const run = bench.parseTranscript([toolUse("a"), toolResult("a", "first"), toolUse("b"), toolResult("b", "second", true)].join("\n"));
  assert.deepEqual(run.results, ["first", "second"]);
});

test("summarize totals one arm and compare reports the change", () => {
  const run = (seconds, total, passed) => ({
    seconds, passed, toolCalls: 4, toolErrors: 0, repeats: 0, resultChars: 100, turns: 5, costUsd: 0.01,
    tokens: { input: 0, cacheWrite: 0, cacheRead: 0, output: 0, total },
  });
  const before = bench.summarize([run(10, 1000, true), run(20, 1000, false)]);
  assert.deepEqual([before.agents, before.passed, before.p50Seconds, before.p95Seconds, before.tokens.total], [2, 1, 10, 20, 2000]);
  const after = bench.summarize([run(5, 500, true), run(5, 500, true)]);
  assert.equal(bench.changePct(before.tokens.total, after.tokens.total), -50);
  assert.equal(bench.changePct(0, 10), null);
  assert.equal(bench.summarize([{ ...run(1, 1, true), unchecked: true }, run(1, 1, true)]).unchecked, 1);
});

test("the bundled tasks are gradable", () => {
  const tasks = JSON.parse(fs.readFileSync(new URL("../../bench/agents-ab.tasks.json", import.meta.url), "utf8"));
  assert.equal(tasks.length, 19);
  for (const task of tasks) {
    assert.match(task.start, /^https:\/\//);
    assert.ok(task.goal && task.expect.length && task.evidence.length, task.start);
    for (const source of [...task.expect, ...task.evidence, task.submit?.done ?? ""]) new RegExp(source, "is");
  }
});

test("the bundled tasks accept every answer their goal allows", () => {
  const tasks = JSON.parse(fs.readFileSync(new URL("../../bench/agents-ab.tasks.json", import.meta.url), "utf8"));
  const passes = (id, answer, evidence) => bench.grade(tasks[id - 1], { completed: true, answer, evidence }).passed;
  const lessons = 'href <table class="x">';
  assert.equal(passes(14, "Links: `<a>` with href. Tables: `<tr>` defines a row.", lessons), true);
  assert.equal(passes(14, "Links: `<a>` with href. Tables: `<table>`.", lessons), true);
  assert.equal(passes(14, "Links: `<a>` with href.", lessons), false);
  const json = "Serialize obj to a JSON formatted str. s (a str, bytes or bytearray instance)";
  assert.equal(passes(11, "json.dumps returns str; loads accepts str, bytes or bytearray", json), true);
  assert.equal(passes(11, "json.dumps returns str; loads accepts str, bytes or bytearray", "bytearray"), false);
  // Table text arrives JSON-escaped, so a cell follows a literal "\t".
  const row = JSON.stringify("Boston Bruins\t1990\t44\t24\t");
  assert.equal(passes(19, "Boston Bruins, 1990: 44 wins, 24 losses", row), true);
  assert.equal(passes(19, "Boston Bruins, 1990: 44 wins, 24 losses", row.replace("44", "144")), false);
});
