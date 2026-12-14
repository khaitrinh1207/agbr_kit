// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { CodeModeSession, SDK_METHODS } from "../src/codemode/sdk.mjs";
import { FileStagingStore } from "../src/files.mjs";

function createFakeSession(pageOverrides = {}) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agbr-cm-nav-"));
  const files = new FileStagingStore({ baseDir: tmpDir, readFreeMiB: () => 4096 });
  files.initSessionDir("s-nav");
  let currentUrl = "about:blank";
  const page = Object.assign(new EventEmitter(), {
    url: () => currentUrl,
    title: async () => "",
    isClosed: () => false,
    setViewportSize: async () => {},
    evaluate: async () => null,
    frames: () => [],
    goto: async (url) => {
      currentUrl = url;
      return { status: () => 200 };
    },
    reload: async () => ({ status: () => 200 }),
    ...pageOverrides,
  });
  const context = Object.assign(new EventEmitter(), { pages: () => [page] });
  const session = {
    id: "s-nav",
    closed: false,
    takeover: { active: false },
    lastAction: null,
    activeStream: null,
    timezoneId: "",
    locale: "",
    context,
    abortController: new AbortController(),
    takeoverAbort: new AbortController(),
  };
  const cm = new CodeModeSession({ session, ensureContext: async () => context, files });
  return {
    cm,
    page,
    setUrl: (u) => {
      currentUrl = u;
    },
    cleanup: () => fs.rmSync(tmpDir, { recursive: true, force: true }),
  };
}

async function settleWithin(promise, ms) {
  let timer = null;
  const deadline = new Promise((resolve) => {
    timer = setTimeout(() => resolve({ timedOut: true }), ms);
  });
  try {
    return await Promise.race([
      promise.then(
        (value) => ({ timedOut: false, value }),
        (error) => ({ timedOut: false, error })
      ),
      deadline,
    ]);
  } finally {
    clearTimeout(timer);
  }
}

const neverSettles = () => new Promise(() => {});

test(
  "goto settles within its own timeout when page.title() hangs on a busy main thread (#9)",
  { todo: "Wave 1: bound page.title() after navigation (sdk.mjs goto/reload)" },
  async () => {
    const { cm, cleanup } = createFakeSession({ title: neverSettles });
    try {
      const out = await settleWithin(
        cm.dispatch("goto", ["https://busy.example/", { timeout: 1000 }], { signal: new AbortController().signal }),
        3000
      );
      assert.equal(out.timedOut, false, "goto must not hang past its own timeout when title() never settles");
      assert.equal(out.value?.url, "https://busy.example/");
    } finally {
      cleanup();
    }
  }
);

test(
  "reload settles within its own timeout when page.title() hangs on a busy main thread (#9)",
  { todo: "Wave 1: bound page.title() after navigation (sdk.mjs goto/reload)" },
  async () => {
    const { cm, cleanup } = createFakeSession({ title: neverSettles });
    try {
      const out = await settleWithin(
        cm.dispatch("reload", [{ timeout: 1000 }], { signal: new AbortController().signal }),
        3000
      );
      assert.equal(out.timedOut, false, "reload must not hang past its own timeout when title() never settles");
    } finally {
      cleanup();
    }
  }
);

const CF_FRAME = "https://challenges.cloudflare.com/cdn-cgi/challenge-platform/h/b/turnstile/if/ov2/av0/rcv/abc";

test("goto attaches a blocking challenge descriptor when it lands on a Cloudflare interstitial", async () => {
  const { cm, cleanup } = createFakeSession({
    title: async () => "Just a moment...",
    frames: () => [{ url: () => CF_FRAME }],
  });
  try {
    const out = await cm.dispatch("goto", ["https://stackoverflow.com/"], { signal: new AbortController().signal });
    assert.equal(out.challenge?.kind, "cloudflare");
    assert.equal(out.challenge?.blocking, true);
  } finally {
    cleanup();
  }
});

test("goto omits the challenge field on an ordinary page", async () => {
  const { cm, cleanup } = createFakeSession({ title: async () => "Example Domain" });
  try {
    const out = await cm.dispatch("goto", ["https://example.com/"], { signal: new AbortController().signal });
    assert.equal(out.title, "Example Domain");
    assert.equal(Object.prototype.hasOwnProperty.call(out, "challenge"), false);
  } finally {
    cleanup();
  }
});

test("reload attaches the challenge descriptor too", async () => {
  const { cm, setUrl, cleanup } = createFakeSession({ title: async () => "Just a moment..." });
  try {
    setUrl("https://www.npmjs.com/package/x");
    const out = await cm.dispatch("reload", [{}], { signal: new AbortController().signal });
    assert.equal(out.challenge?.kind, "cloudflare");
  } finally {
    cleanup();
  }
});

test("browser.detectChallenge is exposed and classifies widgets from frame URLs", async () => {
  assert.ok(SDK_METHODS.includes("detectChallenge"), "detectChallenge must be callable from guest scripts");
  const { cm, setUrl, cleanup } = createFakeSession({
    title: async () => "Sign in",
    frames: () => [{ url: () => "https://www.google.com/recaptcha/api2/anchor?k=site&size=normal" }],
  });
  try {
    setUrl("https://shop.example/login");
    const out = await cm.dispatch("detectChallenge", [], { signal: new AbortController().signal });
    assert.equal(out?.kind, "recaptcha");
    assert.equal(out?.blocking, false);
  } finally {
    cleanup();
  }
});

test("browser.detectChallenge returns null on an ordinary page", async () => {
  const { cm, setUrl, cleanup } = createFakeSession({ title: async () => "Example Domain" });
  try {
    setUrl("https://example.com/");
    const out = await cm.dispatch("detectChallenge", [], { signal: new AbortController().signal });
    assert.equal(out, null);
  } finally {
    cleanup();
  }
});

test("detectChallenge reads the page's Cloudflare marker so a localized interstitial is still a handoff", async () => {
  const { cm, setUrl, cleanup } = createFakeSession({
    title: async () => "Chờ một chút...",
    frames: () => [{ url: () => CF_FRAME }],
    evaluate: async () => ({ cloudflareChallenge: true, duckduckgoAnomaly: false }),
  });
  try {
    setUrl("https://nowsecure.example/");
    const out = await cm.dispatch("detectChallenge", [], { signal: new AbortController().signal });
    assert.equal(out?.kind, "cloudflare");
    assert.equal(out?.handoff, true);
  } finally {
    cleanup();
  }
});

function timeoutError(message) {
  const err = new Error(message);
  err.name = "TimeoutError";
  return err;
}

test("goto that times out on a challenge page returns the challenge instead of a bare timeout", async () => {
  const { cm, setUrl, cleanup } = createFakeSession({
    title: async () => "Chờ một chút...",
    evaluate: async () => ({ cloudflareChallenge: true, duckduckgoAnomaly: false }),
    goto: async (url) => {
      setUrl(url);
      throw timeoutError("page.goto: Timeout 1000ms exceeded.");
    },
  });
  try {
    const out = await cm.dispatch("goto", ["https://nowsecure.example/", { timeout: 1000 }], { signal: new AbortController().signal });
    assert.equal(out.timedOut, true);
    assert.equal(out.status, null);
    assert.equal(out.challenge?.kind, "cloudflare");
    assert.equal(out.url, "https://nowsecure.example/");
  } finally {
    cleanup();
  }
});

test("goto that times out before leaving a challenge page throws instead of reporting the old page", async () => {
  const { cm, setUrl, cleanup } = createFakeSession({
    title: async () => "DuckDuckGo",
    evaluate: async () => ({ cloudflareChallenge: false, duckduckgoAnomaly: true }),
    goto: async () => {
      throw timeoutError("page.goto: Timeout 1000ms exceeded.");
    },
  });
  try {
    setUrl("https://html.duckduckgo.com/html/?q=x");
    await assert.rejects(
      cm.dispatch("goto", ["https://other.example/", { timeout: 1000 }], { signal: new AbortController().signal }),
      /Timeout 1000ms exceeded/
    );
  } finally {
    cleanup();
  }
});

test("goto that times out on a page with only a non-blocking widget still throws", async () => {
  const { cm, setUrl, cleanup } = createFakeSession({
    title: async () => "Sign in",
    frames: () => [{ url: () => "https://www.google.com/recaptcha/api2/anchor?k=site&size=normal" }],
    goto: async (url) => {
      setUrl(url);
      throw timeoutError("page.goto: Timeout 1000ms exceeded.");
    },
  });
  try {
    await assert.rejects(
      cm.dispatch("goto", ["https://shop.example/login", { waitUntil: "networkidle", timeout: 1000 }], {
        signal: new AbortController().signal,
      }),
      /Timeout 1000ms exceeded/
    );
  } finally {
    cleanup();
  }
});

test("goto that times out on an ordinary page still throws the timeout", async () => {
  const { cm, setUrl, cleanup } = createFakeSession({
    title: async () => "Loading",
    goto: async (url) => {
      setUrl(url);
      throw timeoutError("page.goto: Timeout 1000ms exceeded.");
    },
  });
  try {
    await assert.rejects(
      cm.dispatch("goto", ["https://slow.example/", { timeout: 1000 }], { signal: new AbortController().signal }),
      /Timeout 1000ms exceeded/
    );
  } finally {
    cleanup();
  }
});

test("goto reads Cloudflare's cf-mitigated header so a localized interstitial is still a handoff", async () => {
  const { cm, cleanup } = createFakeSession({
    title: async () => "Một chút thôi...",
    frames: () => [{ url: () => CF_FRAME }],
    goto: async () => ({ status: () => 403, headers: () => ({ "cf-mitigated": "challenge" }) }),
  });
  try {
    const out = await cm.dispatch("goto", ["https://shop.example/"], { signal: new AbortController().signal });
    assert.equal(out.challenge?.kind, "cloudflare");
    assert.equal(out.challenge?.handoff, true);
  } finally {
    cleanup();
  }
});

const BFRAME = "https://www.google.com/recaptcha/api2/bframe?hl=en&v=1&k=site";
const popupFrame = (isVisible) => ({ url: () => BFRAME, frameElement: async () => ({ isVisible }) });

test("browser.detectChallenge escalates a visible reCAPTCHA image challenge to a handoff", async () => {
  const { cm, setUrl, cleanup } = createFakeSession({
    title: async () => "Sign in",
    frames: () => [popupFrame(async () => true)],
  });
  try {
    setUrl("https://shop.example/login");
    const out = await cm.dispatch("detectChallenge", [], { signal: new AbortController().signal });
    assert.equal(out?.kind, "recaptcha");
    assert.equal(out?.handoff, true);
  } finally {
    cleanup();
  }
});

test("browser.detectChallenge ignores a hidden image-challenge frame and stays bounded if visibility never answers", async () => {
  const hidden = createFakeSession({ title: async () => "Sign in", frames: () => [popupFrame(async () => false)] });
  const stuck = createFakeSession({ title: async () => "Sign in", frames: () => [popupFrame(neverSettles)] });
  try {
    hidden.setUrl("https://shop.example/login");
    assert.equal(await hidden.cm.dispatch("detectChallenge", [], { signal: new AbortController().signal }), null);
    stuck.setUrl("https://shop.example/login");
    const out = await settleWithin(stuck.cm.dispatch("detectChallenge", [], { signal: new AbortController().signal }), 2000);
    assert.equal(out.timedOut, false, "visibility probe must be time-bounded");
    assert.equal(out.value, null);
  } finally {
    hidden.cleanup();
    stuck.cleanup();
  }
});

test("browser.fingerprint is exposed and returns page facts with configuration notes", async () => {
  assert.ok(SDK_METHODS.includes("fingerprint"), "fingerprint must be callable from guest scripts");
  const facts = {
    userAgent: "Mozilla/5.0 HeadlessChrome/159.0.0.0",
    webdriver: true,
    language: "en-US",
    languages: ["en-US"],
    timezone: "Asia/Saigon",
    locale: "en-US",
    webglRenderer: "SwiftShader",
    screen: { width: 1280, height: 800 },
    hardwareConcurrency: 4,
    deviceMemory: 8,
  };
  const { cm, cleanup } = createFakeSession({ evaluate: async () => facts });
  try {
    const out = await cm.dispatch("fingerprint", [], { signal: new AbortController().signal });
    assert.deepEqual(out.facts, facts);
    assert.ok(out.notes.some((n) => n.id === "timezone_vs_egress"));
  } finally {
    cleanup();
  }
});

test("browser.fingerprint fails fast with a clear error when the page never answers", async () => {
  const { cm, cleanup } = createFakeSession({ evaluate: neverSettles });
  try {
    const out = await settleWithin(cm.dispatch("fingerprint", [], { signal: new AbortController().signal }), 5000);
    assert.equal(out.timedOut, false, "fingerprint must not hang on a busy page");
    assert.match(String(out.error?.message), /fingerprint.*did not respond/i);
  } finally {
    cleanup();
  }
});

test("browser.detectChallenge stays bounded when page.title() hangs and still reads URL signals", async () => {
  const { cm, setUrl, cleanup } = createFakeSession({ title: neverSettles });
  try {
    setUrl("https://www.google.com/sorry/index?continue=x");
    const out = await settleWithin(
      cm.dispatch("detectChallenge", [], { signal: new AbortController().signal }),
      2000
    );
    assert.equal(out.timedOut, false, "detectChallenge must not hang on a busy main thread");
    assert.equal(out.value?.kind, "google_sorry");
  } finally {
    cleanup();
  }
});
