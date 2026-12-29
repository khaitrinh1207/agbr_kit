// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import module from "node:module";
import { parentPort } from "node:worker_threads";
import { newQuickJSWASMModuleFromVariant } from "quickjs-emscripten-core";
import variant from "@jitl/quickjs-ng-wasmfile-release-sync";
import { GUEST_URL_SOURCE, guestUrlRequest } from "./guest-url.mjs";

const DEFAULT_CPU_BUDGET_MS = 2_000;
const DEFAULT_MEMORY_LIMIT_BYTES = 32 * 1024 * 1024;
const DEFAULT_MAX_OPS = 200;
const MAX_INTERRUPT_TICKS = 500_000;
const MAX_RPC_ARGS_BYTES = 1024 * 1024;
const MAX_RESULT_JSON_BYTES = 4 * 1024 * 1024;
const MAX_CONSOLE_ENTRIES = 100;
const MAX_CONSOLE_BYTES = 16 * 1024;

let quickJsModulePromise = null;
function loadQuickJsModule() {
  if (!quickJsModulePromise) {
    quickJsModulePromise = newQuickJSWASMModuleFromVariant(variant);
  }
  return quickJsModulePromise;
}

const MAX_REGEXP_SOURCE_LEN = 512;
const MAX_ARG_DEPTH = 32;

// Serialized into QuickJS. Each operation uses the regular guest RPC bridge, including cancellation and per-call limits.
// INVARIANT: waitText is closed over, never set on browser or globalThis, so guest code cannot call it.
async function steps(waitText, plan, { diff = false } = {}) {
  if (!Array.isArray(plan) || !plan.length || plan.length > 32) throw Error("Expected 1 to 32 steps");
  const target = t => typeof t === "string" ? Boolean(t.trim()) : t && typeof t === "object" && !Array.isArray(t);
  for (let i = 0; i < plan.length; i++) {
    const row = plan[i];
    const [op, to, arg, expected] = Array.isArray(row) ? row : [];
    const valid = target(to) && (
      (op === "fill" && row.length === 3 && typeof arg === "string") ||
      ((op === "select" || op === "expect") && row.length === 3 && typeof arg === "string" && arg.trim()) ||
      (op === "check" && row.length === 3 && typeof arg === "boolean") ||
      (op === "click" && row.length === 4 && target(arg) && typeof expected === "string" && expected.trim()) ||
      (op === "inspect" && row.length === 2 && i === plan.length - 1)
    );
    if (!valid) throw Error("Invalid step " + (i + 1));
  }
  const result = { verified: 0 };
  if (diff) result.changes = [];
  for (const [op, to, arg, rawExpected] of plan) {
    const n = result.verified + 1;
    if (op === "inspect") {
      const text = (await browser.text(to, { maxChars: 500 })).trim();
      if (text) result.text = text;
      else result.image = (await browser.screenshot({ target: to, attach: true })).index;
      return result;
    }
    if (op === "click" || op === "expect") {
      const click = op === "click";
      const status = click ? arg : to;
      const expected = (click ? rawExpected : arg).trim();
      let before;
      if (click) {
        before = (await browser.text(status)).trim();
        if (before === expected) throw Error("Step " + n + " already satisfied; click withheld");
        await browser.click(to);
      }
      const after = await waitText(status, expected, click);
      if (!after.matched) throw Error("Step " + n + " unverified; inspect before retrying");
      if (click && diff) result.changes.push([n, before.slice(0, 120), after.text]);
    } else if (op === "select") {
      await browser.select(to, arg);
      if (await browser.value(to) !== arg) throw Error("Step " + n + " unverified");
    } else if (op === "check") {
      await browser.check(to, arg);
      if (await browser.isChecked(to) !== arg) throw Error("Step " + n + " unverified");
    } else {
      await browser.fill(to, arg);
      if (await browser.value(to) !== arg.replace(/\r\n?/g, "\n")) throw Error("Step " + n + " unverified");
    }
    result.verified++;
  }
  return result;
}

const INSTALL_STEPS_SOURCE = "(function (waitText) { const run = " + steps.toString() +
  "; browser.steps = (plan, opts) => run(waitText, plan, opts); })";
const STEPS_WAIT_METHOD = "stepsWaitText";

const GUEST_ARG_SERIALIZER_SOURCE = `((hrefOf) => {
  const jsonStringify = JSON.stringify;
  const fnToString = Function.prototype.toString;
  const regExpProto = RegExp.prototype;
  const regExpSourceGet = Object.getOwnPropertyDescriptor(regExpProto, "source").get;
  const regExpFlagsGet = Object.getOwnPropertyDescriptor(regExpProto, "flags").get;
  const regExpTest = regExpProto.test;
  const isArray = Array.isArray;
  const objectKeys = Object.keys;
  const objectCreate = Object.create;
  const IntrinsicSet = Set;
  const setHas = IntrinsicSet.prototype.has;
  const setAdd = IntrinsicSet.prototype.add;
  const setDelete = IntrinsicSet.prototype.delete;
  const IntrinsicTypeError = TypeError;
  const strTrim = String.prototype.trim;
  const strReplace = String.prototype.replace;
  const strSlice = String.prototype.slice;
  const strCharCodeAt = String.prototype.charCodeAt;
  const dateToISOString = Date.prototype.toISOString;
  const isFiniteNum = Number.isFinite;
  const IntrinsicString = String;

  function encodeCleanJson(val) {
    if (val === null || val === undefined) return "null";
    const t = typeof val;
    if (t === "string") return jsonStringify(val);
    if (t === "number") return isFiniteNum(val) ? IntrinsicString(val) : "null";
    if (t === "boolean") return val ? "true" : "false";
    if (isArray(val)) {
      let s = "[";
      for (let i = 0; i < val.length; i += 1) {
        if (i > 0) s += ",";
        s += encodeCleanJson(val[i]);
      }
      return s + "]";
    }
    const keys = objectKeys(val);
    let s = "{";
    let first = true;
    for (let i = 0; i < keys.length; i += 1) {
      const k = keys[i];
      const v = val[k];
      if (v === undefined) continue;
      if (!first) s += ",";
      first = false;
      s += jsonStringify(k) + ":" + encodeCleanJson(v);
    }
    return s + "}";
  }

  const VALID_FLAGS_RE = /^[gimsuvy]*$/;
  const NATIVE_FN_RE = /\\{\\s*\\[native code\\]\\s*\\}\\s*$/;
  const LEADING_COMMENTS_RE = /^(?:\\s|\\/\\*[\\s\\S]*?\\*\\/|\\/\\/[^\\n]*(?:\\n|$))+/;
  const ASYNC_PREFIX_RE = /^async(?:\\s|\\/\\*[\\s\\S]*?\\*\\/|\\/\\/[^\\n]*(?:\\n|$))*/;
  const VALID_FN_DECL_RE = /^(?:async(?:\\s|\\/\\*[\\s\\S]*?\\*\\/)+)?function(?:\\s|\\/\\*[\\s\\S]*?\\*\\/)*(?:\\*|\\(|[A-Za-z_$][\\w$]*)/;
  const VALID_ARROW_SINGLE_RE = /^(?:async(?:\\s|\\/\\*[\\s\\S]*?\\*\\/)+)?[A-Za-z_$][\\w$]*(?:\\s|\\/\\*[\\s\\S]*?\\*\\/)*=>/;

  function isParenthesizedArrow(head) {
    let s = head;
    if (regExpTest.call(ASYNC_PREFIX_RE, s)) {
      const rest = strReplace.call(s, ASYNC_PREFIX_RE, "");
      if (strCharCodeAt.call(rest, 0) === 40) {
        s = rest;
      }
    }
    if (strCharCodeAt.call(s, 0) !== 40) return false; // '('
    let depth = 0;
    let i = 0;
    const len = s.length;
    while (i < len) {
      const c = strCharCodeAt.call(s, i);
      // Skip single/double/template string literals inside default param initializers.
      if (c === 39 || c === 34 || c === 96) {
        const quote = c;
        i += 1;
        while (i < len) {
          const ch = strCharCodeAt.call(s, i);
          if (ch === 92) { i += 2; continue; }
          if (ch === quote) { i += 1; break; }
          i += 1;
        }
        continue;
      }
      // Skip // line comments and /* block comments */.
      if (c === 47 && i + 1 < len) {
        const next = strCharCodeAt.call(s, i + 1);
        if (next === 47) {
          i += 2;
          while (i < len && strCharCodeAt.call(s, i) !== 10) i += 1;
          continue;
        }
        if (next === 42) {
          i += 2;
          while (i + 1 < len && !(strCharCodeAt.call(s, i) === 42 && strCharCodeAt.call(s, i + 1) === 47)) i += 1;
          i += 2;
          continue;
        }
      }
      if (c === 40) {
        depth += 1;
      } else if (c === 41) {
        depth -= 1;
        if (depth === 0) {
          const after = strReplace.call(strSlice.call(s, i + 1), LEADING_COMMENTS_RE, "");
          return strCharCodeAt.call(after, 0) === 61 && strCharCodeAt.call(after, 1) === 62; // '=>'
        }
      }
      i += 1;
    }
    return false;
  }

  // Maps pattern/target-accepting SDK methods to the argument indices that accept RegExp values.
  const PATTERN_ARG_INDICES = objectCreate(null);
  const patternArg0 = [
    "snapshot", "find", "read", "text", "html", "value", "attr", "count", "isVisible",
    "allTexts", "allAttrs", "boundingBox", "isChecked", "isDisabled", "isEditable",
    "screenshot", "click", "dblclick", "fill", "type", "clear", "focus",
    "select", "check", "hover", "scroll", "setInputFiles", "waitFor",
    "waitForURL", "waitForResponse", "waitForText", "saveResponseBody",
    "clearCookies", "mockRoute", "abortRoute", "modifyRoute", "unroute", "network", "stepsWaitText"
  ];
  for (let i = 0; i < patternArg0.length; i += 1) {
    PATTERN_ARG_INDICES[patternArg0[i]] = [0];
  }
  PATTERN_ARG_INDICES.press = PATTERN_ARG_INDICES.links = PATTERN_ARG_INDICES.openLink = [1];
  PATTERN_ARG_INDICES.dragAndDrop = [0, 1];

  function functionArgError(methodName) {
    const event = methodName === "waitForPopup" ? "popup" : methodName === "waitForDownload" ? "download" : "";
    return new IntrinsicTypeError("browser." + methodName + "() " + (event
      ? "takes no callback. Start it before the action and await it after: const " + event + " = browser." + methodName + "(); await browser.click(target); await " + event + ";" +
        (event === "popup" ? " The new tab is then active: call browser.text(), browser.title() and other browser methods on it." : "")
      : "does not accept function arguments (only browser.eval(fn, arg?) accepts a function as arg 0)"));
  }

  function serializeEvalFunction(fn) {
    const raw = strTrim.call(fnToString.call(fn));
    if (regExpTest.call(NATIVE_FN_RE, raw)) {
      throw new IntrinsicTypeError("browser.eval() cannot serialize native or bound functions; pass a plain function or arrow expression");
    }
    const head = strReplace.call(raw, LEADING_COMMENTS_RE, "");
    const valid =
      regExpTest.call(VALID_FN_DECL_RE, head) ||
      isParenthesizedArrow(head) ||
      regExpTest.call(VALID_ARROW_SINGLE_RE, head);
    if (!valid) {
      throw new IntrinsicTypeError("browser.eval() does not support shorthand methods or classes; pass a regular function or arrow expression");
    }
    return raw;
  }

  function tryExtractRegExp(val) {
    if (val === regExpProto) return null;
    let source;
    try {
      source = regExpSourceGet.call(val);
    } catch {
      return null;
    }
    const flags = regExpFlagsGet.call(val);
    return { source, flags };
  }

  function cloneValue(val, depth, methodName, allowRegExp, seen) {
    if (depth > ${MAX_ARG_DEPTH}) {
      throw new IntrinsicTypeError("browser." + methodName + "() argument exceeds maximum nesting depth (${MAX_ARG_DEPTH})");
    }
    if (val === null || val === undefined) return val;
    const t = typeof val;
    if (t === "string" || t === "number" || t === "boolean") return val;
    if (t === "function") throw functionArgError(methodName);
    if (t === "bigint") {
      throw new IntrinsicTypeError("browser." + methodName + "() cannot serialize BigInt arguments");
    }
    if (t !== "object") return undefined;
    const href = hrefOf(val);
    if (href !== undefined) return href;

    const re = tryExtractRegExp(val);
    if (re !== null) {
      if (!allowRegExp) {
        throw new IntrinsicTypeError("browser." + methodName + "() does not accept RegExp in this argument position");
      }
      if (typeof re.source !== "string" || re.source.length > ${MAX_REGEXP_SOURCE_LEN}) {
        throw new IntrinsicTypeError("RegExp pattern exceeds ${MAX_REGEXP_SOURCE_LEN} characters");
      }
      if (typeof re.flags !== "string" || !regExpTest.call(VALID_FLAGS_RE, re.flags)) {
        throw new IntrinsicTypeError("Unsupported RegExp flags: " + IntrinsicString(re.flags));
      }
      const box = objectCreate(null);
      box.__bbType = "RegExp";
      box.source = re.source;
      box.flags = re.flags;
      return box;
    }

    try {
      return dateToISOString.call(val);
    } catch {
      /* not a Date */
    }

    if (setHas.call(seen, val)) {
      throw new IntrinsicTypeError("browser." + methodName + "() argument contains a circular reference");
    }
    setAdd.call(seen, val);
    try {
      if (isArray(val)) {
        const outArr = [];
        for (let i = 0; i < val.length; i += 1) {
          const cloned = cloneValue(val[i], depth + 1, methodName, allowRegExp, seen);
          outArr[i] = cloned === undefined ? null : cloned;
        }
        return outArr;
      }
      const outObj = objectCreate(null);
      const keys = objectKeys(val);
      for (let i = 0; i < keys.length; i += 1) {
        const k = keys[i];
        const v = val[k];
        if (v === undefined) continue;
        const cloned = cloneValue(v, depth + 1, methodName, allowRegExp, seen);
        if (cloned !== undefined) {
          outObj[k] = cloned;
        }
      }
      return outObj;
    } finally {
      setDelete.call(seen, val);
    }
  }

  return function serializeRpcArgs(methodName, args) {
    const patternPositions = PATTERN_ARG_INDICES[methodName];
    const seen = new IntrinsicSet();
    const out = [];
    for (let i = 0; i < args.length; i += 1) {
      const arg = args[i];
      if (typeof arg === "function") {
        if (methodName === "eval" && i === 0) {
          out[i] = serializeEvalFunction(arg);
          continue;
        }
        throw functionArgError(methodName);
      }
      let allowRegExp = false;
      if (patternPositions) {
        for (let p = 0; p < patternPositions.length; p += 1) {
          if (patternPositions[p] === i) {
            allowRegExp = true;
            break;
          }
        }
      }
      const cloned = cloneValue(arg, 0, methodName, allowRegExp, seen);
      out[i] = cloned === undefined ? null : cloned;
    }
    return encodeCleanJson(out);
  };
})`;

function tryStripTypeScript(src) {
  if (typeof module.stripTypeScriptTypes !== "function") {
    try {
      // Parse-only fallback (never executed) for Node 22.0-22.5 without stripTypeScriptTypes.
      new Function("browser", src);
      return { ok: true, code: src };
    } catch {
      return { ok: false, code: src };
    }
  }
  try {
    return { ok: true, code: module.stripTypeScriptTypes(src, { mode: "strip" }) };
  } catch {
    return { ok: false, code: src };
  }
}

export function wrapUserCode(rawCode) {
  const raw = String(rawCode || "").trim();
  const bodyWrapped = `(async (browser) => {\n${raw}\n})(browser)`;
  if (!raw) {
    return bodyWrapped;
  }

  // Strip trailing semicolon even before multiple trailing // or /* ... */ comments.
  const body = raw.replace(/;(\s*(?:\/\/[^\n]*\s*|\/\*[\s\S]*?\*\/\s*)*)$/, "$1");
  const fnExprWrapped = `(async (browser) => {\n  const __fn = (\n${body}\n  );\n  return typeof __fn === "function" ? await __fn(browser) : await __fn;\n})(browser)`;

  const exprRes = tryStripTypeScript(fnExprWrapped);
  if (exprRes.ok) {
    return exprRes.code;
  }
  const bodyRes = tryStripTypeScript(bodyWrapped);
  return bodyRes.ok ? bodyRes.code : bodyWrapped;
}

let activeExecution = null;

async function runExecution(msg) {
  const {
    execId,
    code,
    methods = [],
    cpuBudgetMs = DEFAULT_CPU_BUDGET_MS,
    memoryLimitBytes = DEFAULT_MEMORY_LIMIT_BYTES,
    maxOps = DEFAULT_MAX_OPS,
  } = msg;

  const qjs = await loadQuickJsModule();
  const runtime = qjs.newRuntime({ memoryLimitBytes });
  runtime.setMemoryLimit(memoryLimitBytes);
  runtime.setMaxStackSize(512 * 1024);

  let accumulatedCpuMs = 0;
  let sliceStartMs = 0;
  let inGuestSlice = false;
  let interruptTicks = 0;
  let cpuLimitHit = false;
  let finished = false;
  let pendingFinish = null;
  let rpcCount = 0;
  let nextCallId = 1;

  const logs = [];
  let logBytes = 0;
  const pendingDeferreds = new Map();
  const ownedHandles = [];

  const trackHandle = (h) => {
    ownedHandles.push(h);
    return h;
  };

  // Track ONLY synchronous guest JS execution slices so long Playwright awaits do not trigger CPU interrupts.
  runtime.setInterruptHandler(() => {
    interruptTicks += 1;
    if (interruptTicks > MAX_INTERRUPT_TICKS) {
      cpuLimitHit = true;
      return true;
    }
    if (inGuestSlice && accumulatedCpuMs + (performance.now() - sliceStartMs) > cpuBudgetMs) {
      cpuLimitHit = true;
      return true;
    }
    return false;
  });

  function beginSlice() {
    sliceStartMs = performance.now();
    inGuestSlice = true;
  }

  function endSlice() {
    if (inGuestSlice) {
      accumulatedCpuMs += performance.now() - sliceStartMs;
      inGuestSlice = false;
    }
  }

  const vm = runtime.newContext();
  // Capture intrinsic JSON methods and compile private RPC arg serializer before guest code runs.
  const intrinsicJsonObj = trackHandle(vm.getProp(vm.global, "JSON"));
  const intrinsicJsonParse = trackHandle(vm.getProp(intrinsicJsonObj, "parse"));
  const intrinsicJsonStringify = trackHandle(vm.getProp(intrinsicJsonObj, "stringify"));
  // Evaluates a trusted factory source and calls it with host-provided handles; null when either step fails.
  const evalFactory = (source, file, arg) => {
    const factory = vm.evalCode(source, file);
    if (factory.error) {
      factory.error.dispose();
      return null;
    }
    const out = vm.callFunction(factory.value, vm.undefined, arg);
    factory.value.dispose();
    if (out.error) {
      out.error.dispose();
      return null;
    }
    return trackHandle(out.value);
  };
  const urlRequestFn = trackHandle(vm.newFunction("urlRequest", (h) => vm.newString(guestUrlRequest(vm.getString(h)))));
  const hrefOf = evalFactory(GUEST_URL_SOURCE, "agbr-url.js", urlRequestFn);
  const intrinsicSerializeArgs = hrefOf && evalFactory(GUEST_ARG_SERIALIZER_SOURCE, "agbr-arg-serializer.js", hrefOf);
  if (!intrinsicSerializeArgs) {
    const errMsg = "Failed initializing sandbox arg serializer";
    disposeAll(true);
    parentPort.postMessage({ type: "done", execId, ok: false, error: errMsg, errorCode: "tool_execution_failed", logs: [], dirty: true });
    return;
  }

  function disposeAll(skipRuntimeFree = false) {
    if (activeExecution && activeExecution.execId === execId) {
      activeExecution = null;
    }
    try {
      runtime.setInterruptHandler(() => false);
    } catch {
      /* ignore */
    }
    for (const entry of pendingDeferreds.values()) {
      try {
        entry.deferred.dispose();
      } catch {
        /* ignore */
      }
    }
    pendingDeferreds.clear();
    for (let i = ownedHandles.length - 1; i >= 0; i -= 1) {
      try {
        ownedHandles[i].dispose();
      } catch {
        /* ignore */
      }
    }
    ownedHandles.length = 0;
    if (skipRuntimeFree) {
      return;
    }
    try {
      vm.dispose();
    } catch {
      /* ignore */
    }
    try {
      runtime.dispose();
    } catch {
      /* ignore */
    }
  }

  function finishSuccess(result) {
    if (finished) return;
    finished = true;
    disposeAll(false);
    parentPort.postMessage({ type: "done", execId, ok: true, result, logs, dirty: false });
  }

  function finishError(message, errorCode = "tool_execution_failed", forceRecycle = false, errorMeta = null) {
    if (finished) return;
    finished = true;
    const msgText = String(message);
    const dirty = forceRecycle || cpuLimitHit || /out of memory/i.test(msgText);
    // Recycle worker thread after interrupt/OOM/abort instead of risking JS_FreeRuntime abort().
    disposeAll(dirty);
    parentPort.postMessage({
      type: "done",
      execId,
      ok: false,
      error: msgText,
      errorCode,
      ...(errorMeta ? { errorMeta } : {}),
      logs,
      dirty,
    });
  }

  function formatVmError(errHandle) {
    try {
      const nameH = vm.getProp(errHandle, "name");
      const msgH = vm.getProp(errHandle, "message");
      const nameStr = vm.typeof(nameH) === "string" ? vm.getString(nameH) : "";
      const msgStr = vm.typeof(msgH) === "string" ? vm.getString(msgH) : "";
      nameH.dispose();
      msgH.dispose();
      if (msgStr) {
        return nameStr ? `${nameStr}: ${msgStr}` : msgStr;
      }
      if (vm.typeof(errHandle) === "string") {
        return vm.getString(errHandle);
      }
      const fallback = stringifyGuestValue(errHandle, 2048);
      return fallback !== undefined ? fallback : "Guest script execution error";
    } catch {
      return "Guest script execution error";
    }
  }

  // Serialize inside QuickJS WASM (bounded by guest 32 MiB heap & CPU interrupt) instead of vm.dump() in V8.
  function stringifyGuestValue(valHandle, maxBytes) {
    const res = vm.callFunction(intrinsicJsonStringify, intrinsicJsonObj, valHandle);
    if (res.error) {
      const errMsg = formatVmError(res.error);
      res.error.dispose();
      throw new Error(`Value is not JSON-serializable: ${errMsg}`);
    }
    try {
      if (vm.typeof(res.value) === "undefined") {
        return undefined;
      }
      const text = vm.getString(res.value);
      if (maxBytes > 0 && Buffer.byteLength(text, "utf8") > maxBytes) {
        throw new Error(`Serialized value exceeds ${maxBytes} byte limit`);
      }
      return text;
    } finally {
      res.value.dispose();
    }
  }

  function toGuestHandleFromJson(jsonText) {
    if (jsonText === undefined || jsonText === "undefined") return vm.undefined;
    if (jsonText === "null") return vm.null;
    if (Buffer.byteLength(jsonText, "utf8") > MAX_RESULT_JSON_BYTES) {
      throw new Error("RPC return value exceeds 4 MiB guest materialization limit");
    }
    const strHandle = vm.newString(jsonText);
    try {
      const parseRes = vm.callFunction(intrinsicJsonParse, intrinsicJsonObj, strHandle);
      if (parseRes.error) {
        const msg = formatVmError(parseRes.error);
        parseRes.error.dispose();
        throw new Error(`Failed materializing RPC value in guest heap: ${msg}`);
      }
      return parseRes.value;
    } finally {
      strHandle.dispose();
    }
  }

  function extractErrorMeta(errHandle) {
    try {
      const metaHandle = vm.getProp(errHandle, "__agbrMeta");
      try {
        if (vm.typeof(metaHandle) !== "string") return null;
        const parsed = JSON.parse(vm.getString(metaHandle));
        return parsed && typeof parsed === "object" ? parsed : null;
      } finally {
        metaHandle.dispose();
      }
    } catch {
      return null;
    }
  }

  function flushPendingFinish() {
    if (!pendingFinish || finished) return false;
    const pf = pendingFinish;
    pendingFinish = null;
    if (pf.ok) {
      finishSuccess(pf.result);
    } else {
      finishError(pf.error, pf.errorCode, false, pf.errorMeta || null);
    }
    return true;
  }

  function pumpPendingJobs() {
    if (finished) return;
    if (flushPendingFinish()) return;
    beginSlice();
    let jobError = null;
    try {
      while (!finished && !pendingFinish && runtime.hasPendingJob()) {
        const res = runtime.executePendingJobs(16);
        if (res.error) {
          jobError = formatVmError(res.error);
          res.error.dispose();
          break;
        }
      }
    } finally {
      endSlice();
    }
    if (flushPendingFinish()) return;
    if (jobError !== null) {
      finishError(
        cpuLimitHit ? `Guest script exceeded CPU budget (${cpuBudgetMs}ms)` : jobError,
        cpuLimitHit ? "run_code_timeout" : "tool_execution_failed"
      );
      return;
    }
    if (!finished && cpuLimitHit) {
      finishError(`Guest script exceeded CPU budget (${cpuBudgetMs}ms)`, "run_code_timeout");
      return;
    }
    if (!finished && !pendingFinish && pendingDeferreds.size === 0 && !runtime.hasPendingJob()) {
      finishError(
        "Guest script returned a Promise that never settled (no pending browser operations)",
        "tool_execution_failed"
      );
    }
  }

  // Install bounded console object inside guest realm.
  const consoleObj = trackHandle(vm.newObject());
  for (const level of ["log", "info", "warn", "error", "debug"]) {
    const fn = trackHandle(
      vm.newFunction(level, (...argHandles) => {
        if (logs.length >= MAX_CONSOLE_ENTRIES || logBytes >= MAX_CONSOLE_BYTES) return;
        const parts = argHandles.map((h) => {
          try {
            if (vm.typeof(h) === "string") return vm.getString(h).slice(0, 1024);
            const serialized = stringifyGuestValue(h, 4096);
            return serialized === undefined ? "undefined" : serialized;
          } catch {
            return "[unserializable]";
          }
        });
        const text = parts.join(" ").slice(0, 1024);
        logBytes += Buffer.byteLength(text, "utf8");
        logs.push({ level, text });
      })
    );
    vm.setProp(consoleObj, level, fn);
  }
  vm.setProp(vm.global, "console", consoleObj);

  // Install JSON + eval(fn)/RegExp async RPC bindings on global `browser`.
  const browserObj = trackHandle(vm.newObject());
  const newRpcFunction = (methodName) => {
    const methodNameHandle = trackHandle(vm.newString(methodName));
    return trackHandle(
      vm.newFunction(methodName, (...argHandles) => {
        if (finished) {
          throw new Error("Execution already terminated");
        }
        rpcCount += 1;
        if (rpcCount > maxOps) {
          throw new Error(`Exceeded maximum browser operations per call (${maxOps})`);
        }
        // Trim trailing explicit undefined args so destructuring defaults on host work cleanly.
        let end = argHandles.length;
        while (end > 0 && vm.typeof(argHandles[end - 1]) === "undefined") {
          end -= 1;
        }
        const argsArr = vm.newArray();
        let argsJson;
        try {
          for (let i = 0; i < end; i += 1) {
            vm.setProp(argsArr, i, argHandles[i]);
          }
          const serRes = vm.callFunction(intrinsicSerializeArgs, vm.undefined, methodNameHandle, argsArr);
          if (serRes.error) {
            return { error: serRes.error };
          }
          try {
            argsJson = vm.typeof(serRes.value) === "string" ? vm.getString(serRes.value) : "[]";
          } finally {
            serRes.value.dispose();
          }
          if (Buffer.byteLength(argsJson, "utf8") > MAX_RPC_ARGS_BYTES) {
            throw new Error(`Serialized value exceeds ${MAX_RPC_ARGS_BYTES} byte limit`);
          }
        } finally {
          argsArr.dispose();
        }
        const callId = nextCallId++;
        const deferred = vm.newPromise();
        pendingDeferreds.set(callId, { deferred });
        parentPort.postMessage({ type: "rpc", execId, callId, method: methodName, argsJson });
        return deferred.handle;
      })
    );
  };
  for (const methodName of methods) {
    vm.setProp(browserObj, methodName, newRpcFunction(methodName));
  }
  vm.setProp(vm.global, "browser", browserObj);
  if (!evalFactory(INSTALL_STEPS_SOURCE, "agbr-steps.js", newRpcFunction(STEPS_WAIT_METHOD))) {
    finishError("Failed initializing browser.steps", "tool_execution_failed", true);
    return;
  }

  // Completion callbacks passed as private closure args (never exposed on vm.global).
  const onResolveFn = trackHandle(
    vm.newFunction("__bbResolve", (valHandle) => {
      if (finished || pendingFinish) return;
      try {
        const serialized = stringifyGuestValue(valHandle, MAX_RESULT_JSON_BYTES);
        const parsed = serialized === undefined ? null : JSON.parse(serialized);
        pendingFinish = { ok: true, result: parsed };
      } catch (err) {
        pendingFinish = {
          ok: false,
          error: cpuLimitHit
            ? `Guest script exceeded CPU budget (${cpuBudgetMs}ms)`
            : err instanceof Error
            ? err.message
            : String(err),
          errorCode: cpuLimitHit ? "run_code_timeout" : "tool_execution_failed",
        };
      }
    })
  );
  const onRejectFn = trackHandle(
    vm.newFunction("__bbReject", (errHandle) => {
      if (finished || pendingFinish) return;
      pendingFinish = {
        ok: false,
        error: cpuLimitHit ? `Guest script exceeded CPU budget (${cpuBudgetMs}ms)` : formatVmError(errHandle),
        errorCode: cpuLimitHit ? "run_code_timeout" : "tool_execution_failed",
        errorMeta: cpuLimitHit ? null : extractErrorMeta(errHandle),
      };
    })
  );

  activeExecution = {
    execId,
    handleRpcResult({ callId, ok, valueJson, errorMessage, errorMeta }) {
      if (finished) return;
      const entry = pendingDeferreds.get(callId);
      if (!entry) return;
      pendingDeferreds.delete(callId);

      beginSlice();
      try {
        if (ok) {
          const valHandle = toGuestHandleFromJson(valueJson);
          entry.deferred.resolve(valHandle);
          if (valHandle !== vm.undefined && valHandle !== vm.null) valHandle.dispose();
        } else {
          const errHandle = vm.newError(String(errorMessage || "Browser operation failed"));
          if (errorMeta && typeof errorMeta === "object") {
            const metaStr = vm.newString(JSON.stringify(errorMeta));
            vm.setProp(errHandle, "__agbrMeta", metaStr);
            metaStr.dispose();
          }
          entry.deferred.reject(errHandle);
          errHandle.dispose();
        }
      } catch (err) {
        try {
          const errHandle = vm.newError(err instanceof Error ? err.message : String(err));
          entry.deferred.reject(errHandle);
          errHandle.dispose();
        } catch {
          /* ignore */
        }
      } finally {
        try {
          entry.deferred.dispose();
        } catch {
          /* ignore */
        }
        endSlice();
      }
      pumpPendingJobs();
    },
    abort(reason, code) {
      finishError(reason || "Execution aborted", code || "tool_execution_failed", true);
    },
  };

  const runnerSource = `(function(__res, __rej) { Promise.resolve().then(() => ${wrapUserCode(code)}).then(__res, __rej); })`;
  beginSlice();
  let evalRes;
  let invokeErr = null;
  try {
    evalRes = vm.evalCode(runnerSource, "browser-execute.js");
    if (!evalRes.error) {
      const callRes = vm.callFunction(evalRes.value, vm.undefined, onResolveFn, onRejectFn);
      evalRes.value.dispose();
      if (callRes.error) {
        invokeErr = formatVmError(callRes.error);
        callRes.error.dispose();
      } else {
        callRes.value.dispose();
      }
    }
  } finally {
    endSlice();
  }

  if (evalRes.error) {
    const errMsg = formatVmError(evalRes.error);
    evalRes.error.dispose();
    finishError(
      cpuLimitHit ? `Guest script exceeded CPU budget (${cpuBudgetMs}ms)` : errMsg,
      cpuLimitHit ? "run_code_timeout" : "tool_execution_failed"
    );
    return;
  }
  if (invokeErr !== null) {
    finishError(
      cpuLimitHit ? `Guest script exceeded CPU budget (${cpuBudgetMs}ms)` : invokeErr,
      cpuLimitHit ? "run_code_timeout" : "tool_execution_failed"
    );
    return;
  }
  pumpPendingJobs();
}

if (parentPort) {
  parentPort.on("message", (msg) => {
    if (!msg || typeof msg !== "object") return;
    if (msg.type === "exec") {
      void runExecution(msg).catch((err) => {
        parentPort.postMessage({
          type: "done",
          execId: msg.execId,
          ok: false,
          error: err instanceof Error ? err.message : String(err),
          errorCode: "tool_execution_failed",
          logs: [],
          dirty: true,
        });
      });
      return;
    }
    if (msg.type === "rpcResult" && activeExecution && activeExecution.execId === msg.execId) {
      activeExecution.handleRpcResult(msg);
      return;
    }
    if (msg.type === "abort" && activeExecution && activeExecution.execId === msg.execId) {
      activeExecution.abort(msg.reason, msg.errorCode);
    }
  });
}
