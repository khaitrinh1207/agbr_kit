// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

// CONTRACT: detection only; nothing here interacts with or solves a challenge. Result { kind, blocking, handoff, hint }:
//   blocking — the page content is replaced or covered; the agent cannot continue as is.
//   handoff  — a person taking control in Live View can get past it.

const CLOUDFLARE_INTERSTITIAL_TITLE_RE = /^\s*(just a moment|checking your browser)/i;
const CLOUDFLARE_CHALLENGE_QUERY_RE = /[?&]__cf_chl_[a-z_]*=/i;
// Firewall rules, not challenges: "Attention Required! | Cloudflare" ("you have been blocked") and 1020 "Access denied".
const CLOUDFLARE_BLOCKED_TITLE_RE = /^\s*attention required!? \| cloudflare|used cloudflare to restrict access/i;
const GOOGLE_HOST_RE = /^(www\.|ipv4\.|ipv6\.)?google\.[a-z]{2,3}(\.[a-z]{2})?$/i;
const RECAPTCHA_FRAME_RE = /^https:\/\/(www\.)?(google\.com|recaptcha\.net)\/recaptcha\/(api2|enterprise)\/(anchor|bframe)/i;
const RECAPTCHA_ANCHOR_RE = /\/recaptcha\/(api2|enterprise)\/anchor/i;
const INVISIBLE_RE = /[?&#]size=invisible\b/i;

const HANDOFF_HINT =
  "Human verification page. Managed checks often clear by themselves: wait a few seconds and call browser.detectChallenge() again. If it is still there, call browser_live_view({ open: true }) then browser_wait_for_release({ waitForAcquire: true }) so a person can complete it in Live View. Never retry in a loop.";
const FIREWALL_BLOCK_HINT =
  "The site's firewall blocked this request (Cloudflare block page). A takeover will not help: stop and report it to the user; only the egress IP, the request, or the site owner can change this.";
const WIDGET_HINT =
  "Page contains a verification widget. Continue; if a submit stalls, call browser.detectChallenge() again and hand off when it reports handoff: true.";

function parseUrl(raw) {
  if (typeof raw !== "string" || raw === "") return null;
  try {
    return new URL(raw);
  } catch {
    return null;
  }
}

function hostOf(raw) {
  return parseUrl(raw)?.hostname.toLowerCase() || "";
}

function isHcaptchaHost(host) {
  return host === "hcaptcha.com" || host.endsWith(".hcaptcha.com");
}

function strings(value) {
  return Array.isArray(value) ? value.filter((u) => typeof u === "string") : [];
}

const result = (kind, blocking, handoff, hint) => ({ kind, blocking, handoff, hint });

// Language-independent page markers read from the main frame (see PAGE_MARKER_SCRIPT in sdk.mjs).
function markerSet(value) {
  if (!value || typeof value !== "object") return { cloudflareChallenge: false, duckduckgoAnomaly: false };
  return { cloudflareChallenge: value.cloudflareChallenge === true, duckduckgoAnomaly: value.duckduckgoAnomaly === true };
}

/**
 * @param {{ url?: string, title?: string, frameUrls?: unknown[], visibleChallengeFrameUrls?: unknown[], cfMitigated?: string, pageMarkers?: { cloudflareChallenge?: boolean, duckduckgoAnomaly?: boolean } }} input
 *   visibleChallengeFrameUrls — reCAPTCHA bframe / hCaptcha frame=challenge URLs whose iframe is currently visible.
 *   cfMitigated — value of Cloudflare's `cf-mitigated` response header on the main document, if any.
 *   pageMarkers — main-frame markers: Cloudflare's interstitial `window._cf_chl_opt` (present whatever the page
 *   language) and DuckDuckGo's bot-check form posting to `/anomaly.js`.
 * @returns {{ kind: "cloudflare" | "cloudflare_blocked" | "duckduckgo" | "google_sorry" | "hcaptcha" | "recaptcha" | "turnstile", blocking: boolean, handoff: boolean, hint: string } | null}
 */
export function classifyChallenge(input) {
  const url = typeof input?.url === "string" ? input.url : "";
  const title = typeof input?.title === "string" ? input.title : "";
  const cfMitigated = typeof input?.cfMitigated === "string" ? input.cfMitigated.trim().toLowerCase() : "";
  const frameUrls = strings(input?.frameUrls);
  const visibleChallengeFrames = new Set(strings(input?.visibleChallengeFrameUrls));
  const page = parseUrl(url);
  const markers = markerSet(input?.pageMarkers);

  if (
    markers.cloudflareChallenge ||
    cfMitigated === "challenge" ||
    CLOUDFLARE_CHALLENGE_QUERY_RE.test(url) ||
    CLOUDFLARE_INTERSTITIAL_TITLE_RE.test(title)
  ) {
    return result("cloudflare", true, true, HANDOFF_HINT);
  }
  if (markers.duckduckgoAnomaly) {
    return result("duckduckgo", true, true, HANDOFF_HINT);
  }
  if (CLOUDFLARE_BLOCKED_TITLE_RE.test(title)) {
    return result("cloudflare_blocked", true, false, FIREWALL_BLOCK_HINT);
  }
  if (page && GOOGLE_HOST_RE.test(page.hostname) && page.pathname.startsWith("/sorry/")) {
    return result("google_sorry", true, true, HANDOFF_HINT);
  }

  // An image challenge that is showing right now (typically right after a submit) outranks any widget.
  for (const frameUrl of visibleChallengeFrames) {
    if (RECAPTCHA_FRAME_RE.test(frameUrl) && !RECAPTCHA_ANCHOR_RE.test(frameUrl)) {
      return result("recaptcha", true, true, HANDOFF_HINT);
    }
    if (isHcaptchaHost(hostOf(frameUrl)) && /[#&]frame=challenge\b/i.test(frameUrl)) {
      return result("hcaptcha", true, true, HANDOFF_HINT);
    }
  }

  for (const frameUrl of frameUrls) {
    if (INVISIBLE_RE.test(frameUrl)) continue;
    const host = hostOf(frameUrl);
    if (RECAPTCHA_FRAME_RE.test(frameUrl) && RECAPTCHA_ANCHOR_RE.test(frameUrl)) {
      return result("recaptcha", false, false, WIDGET_HINT);
    }
    if (isHcaptchaHost(host) && /[#&]frame=checkbox\b/i.test(frameUrl)) {
      return result("hcaptcha", false, false, WIDGET_HINT);
    }
    if (host === "challenges.cloudflare.com") {
      return result("turnstile", false, false, WIDGET_HINT);
    }
  }
  return null;
}

/** True for frame URLs that only matter when their iframe is visible (image-challenge popups). */
export function isChallengePopupFrame(frameUrl) {
  if (typeof frameUrl !== "string") return false;
  if (RECAPTCHA_FRAME_RE.test(frameUrl) && !RECAPTCHA_ANCHOR_RE.test(frameUrl)) return true;
  return isHcaptchaHost(hostOf(frameUrl)) && /[#&]frame=challenge\b/i.test(frameUrl);
}
