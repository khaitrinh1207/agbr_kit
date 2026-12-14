// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { classifyChallenge } from "../src/codemode/challenge.mjs";

const CF_FRAME = "https://challenges.cloudflare.com/cdn-cgi/challenge-platform/h/b/turnstile/if/ov2/av0/rcv/abc";
const RECAPTCHA_BFRAME = "https://www.recaptcha.net/recaptcha/enterprise/bframe?hl=en&v=1&k=site";
const HCAPTCHA_CHALLENGE = "https://newassets.hcaptcha.com/captcha/v1/abc/static/hcaptcha.html#frame=challenge&id=0&host=x";

test("classifyChallenge flags a Cloudflare interstitial as blocking and passable by a person", () => {
  const out = classifyChallenge({ url: "https://stackoverflow.com/questions", title: "Just a moment...", frameUrls: [CF_FRAME] });
  assert.equal(out?.kind, "cloudflare");
  assert.equal(out?.blocking, true);
  assert.equal(out?.handoff, true);
  assert.match(out?.hint, /detectChallenge/);
  assert.match(out?.hint, /browser_wait_for_release/);
});

test("classifyChallenge trusts Cloudflare's cf-mitigated: challenge header even when the title is localized or unreadable", () => {
  const out = classifyChallenge({ url: "https://shop.example/", title: "", frameUrls: [CF_FRAME], cfMitigated: "challenge" });
  assert.equal(out?.kind, "cloudflare");
  assert.equal(out?.handoff, true);
});

test("classifyChallenge flags a localized Cloudflare interstitial from its page marker, not the Turnstile frame", () => {
  const out = classifyChallenge({
    url: "https://shop.example/",
    title: "Chờ một chút...",
    frameUrls: [CF_FRAME],
    pageMarkers: { cloudflareChallenge: true },
  });
  assert.equal(out?.kind, "cloudflare");
  assert.equal(out?.blocking, true);
  assert.equal(out?.handoff, true);
});

test("classifyChallenge flags the DuckDuckGo bot check as a blocking handoff", () => {
  const out = classifyChallenge({
    url: "https://html.duckduckgo.com/html/?q=playwright",
    title: "DuckDuckGo",
    frameUrls: [],
    pageMarkers: { duckduckgoAnomaly: true },
  });
  assert.equal(out?.kind, "duckduckgo");
  assert.equal(out?.blocking, true);
  assert.equal(out?.handoff, true);
  assert.match(out?.hint, /browser_wait_for_release/);
});

test("classifyChallenge ignores malformed page markers", () => {
  assert.equal(classifyChallenge({ url: "https://example.com/", title: "Example", pageMarkers: "yes" }), null);
  assert.equal(classifyChallenge({ url: "https://example.com/", title: "Example", pageMarkers: { cloudflareChallenge: "true" } }), null);
});

test("classifyChallenge flags a Cloudflare challenge query token as blocking even before the title renders", () => {
  const out = classifyChallenge({ url: "https://www.npmjs.com/package/x?__cf_chl_rt_tk=abc", title: "", frameUrls: [] });
  assert.equal(out?.kind, "cloudflare");
  assert.equal(out?.blocking, true);
});

test("classifyChallenge separates a Cloudflare firewall block (no person can pass it) from a challenge", () => {
  const out = classifyChallenge({ url: "https://accounts.hcaptcha.com/demo", title: "Attention Required! | Cloudflare", frameUrls: [] });
  assert.equal(out?.kind, "cloudflare_blocked");
  assert.equal(out?.blocking, true);
  assert.equal(out?.handoff, false);
  assert.doesNotMatch(out?.hint, /browser_wait_for_release/);
  assert.match(out?.hint, /takeover will not help/i);
});

test("classifyChallenge recognizes the Cloudflare 1020 access-denied page as a firewall block", () => {
  const out = classifyChallenge({
    url: "https://shop.example/",
    title: "Access denied | shop.example used Cloudflare to restrict access",
    frameUrls: [],
  });
  assert.equal(out?.kind, "cloudflare_blocked");
  assert.equal(out?.handoff, false);
});

test("classifyChallenge prefers a live challenge signal over the block title", () => {
  const out = classifyChallenge({
    url: "https://shop.example/?__cf_chl_rt_tk=abc",
    title: "Attention Required! | Cloudflare",
    frameUrls: [],
  });
  assert.equal(out?.kind, "cloudflare");
  assert.equal(out?.handoff, true);
});

test("classifyChallenge flags the Google unusual-traffic page, including ipv4/ipv6 hosts", () => {
  for (const host of ["www.google.com", "ipv4.google.com", "ipv6.google.com", "www.google.co.uk"]) {
    const out = classifyChallenge({ url: `https://${host}/sorry/index?continue=x`, title: "", frameUrls: [] });
    assert.equal(out?.kind, "google_sorry", host);
    assert.equal(out?.blocking, true, host);
    assert.equal(out?.handoff, true, host);
  }
});

test("classifyChallenge reports visible reCAPTCHA, hCaptcha and Turnstile widgets as non-blocking with no handoff", () => {
  const cases = [
    ["recaptcha", "https://www.google.com/recaptcha/api2/anchor?ar=1&k=site&co=x&size=normal"],
    ["hcaptcha", "https://newassets.hcaptcha.com/captcha/v1/abc/static/hcaptcha.html#frame=checkbox&id=0&host=x&sitekey=y"],
    ["turnstile", CF_FRAME],
  ];
  for (const [kind, frameUrl] of cases) {
    const out = classifyChallenge({ url: "https://shop.example/login", title: "Sign in", frameUrls: [frameUrl] });
    assert.equal(out?.kind, kind);
    assert.equal(out?.blocking, false, kind);
    assert.equal(out?.handoff, false, kind);
  }
});

test("classifyChallenge escalates a visible reCAPTCHA or hCaptcha image challenge (after submit) to a handoff", () => {
  const re = classifyChallenge({ url: "https://shop.example/login", title: "Sign in", frameUrls: [RECAPTCHA_BFRAME], visibleChallengeFrameUrls: [RECAPTCHA_BFRAME] });
  assert.equal(re?.kind, "recaptcha");
  assert.equal(re?.blocking, true);
  assert.equal(re?.handoff, true);
  const hc = classifyChallenge({ url: "https://shop.example/login", title: "Sign in", frameUrls: [HCAPTCHA_CHALLENGE], visibleChallengeFrameUrls: [HCAPTCHA_CHALLENGE] });
  assert.equal(hc?.kind, "hcaptcha");
  assert.equal(hc?.handoff, true);
});

test("classifyChallenge ignores invisible badges and hidden challenge frames on ordinary pages", () => {
  const out = classifyChallenge({
    url: "https://shop.example/login",
    title: "Sign in",
    frameUrls: [
      "https://www.google.com/recaptcha/api2/anchor?ar=1&k=site&co=x&size=invisible",
      RECAPTCHA_BFRAME,
      "https://newassets.hcaptcha.com/captcha/v1/abc/static/hcaptcha.html#frame=checkbox&size=invisible",
      HCAPTCHA_CHALLENGE,
    ],
    visibleChallengeFrameUrls: [],
  });
  assert.equal(out, null);
});

test("classifyChallenge returns null for a normal page and tolerates missing or malformed input", () => {
  assert.equal(classifyChallenge({ url: "https://example.com/", title: "Example Domain", frameUrls: [] }), null);
  assert.equal(classifyChallenge({}), null);
  assert.equal(classifyChallenge(null), null);
  assert.equal(
    classifyChallenge({ url: "not a url", title: 42, frameUrls: [null, 7, "::bad"], cfMitigated: 1, visibleChallengeFrameUrls: "x" }),
    null
  );
});

test("classifyChallenge does not treat a non-Google /sorry/ path as the Google block page", () => {
  assert.equal(classifyChallenge({ url: "https://blog.example/sorry/index", title: "Sorry", frameUrls: [] }), null);
  assert.equal(classifyChallenge({ url: "https://google.com.evil.example/sorry/index", title: "", frameUrls: [] }), null);
});
