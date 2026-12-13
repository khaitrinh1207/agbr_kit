// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

// Reports what the remote browser reveals about itself and where its own configuration is
// inconsistent. It never masks or spoofs anything: notes point at configuration to fix, not signals to hide.

const SOFTWARE_GL_RE = /swiftshader|llvmpipe|softpipe|software rasterizer/i;

// Runs inside the page via page.evaluate: must stay self-contained (no closures over module scope).
export function collectFingerprintFacts() {
  let webglRenderer = "";
  let gl = null;
  try {
    gl = document.createElement("canvas").getContext("webgl");
    const ext = gl && gl.getExtension("WEBGL_debug_renderer_info");
    webglRenderer = ext ? String(gl.getParameter(ext.UNMASKED_RENDERER_WEBGL)) : gl ? String(gl.getParameter(gl.RENDERER)) : "";
  } catch {
    webglRenderer = "";
  } finally {
    // WHY: Chromium caps live WebGL contexts per page; leaking one per call evicts the page's own context.
    gl?.getExtension("WEBGL_lose_context")?.loseContext();
  }
  const intl = Intl.DateTimeFormat().resolvedOptions();
  return {
    userAgent: navigator.userAgent,
    webdriver: navigator.webdriver === true,
    language: navigator.language,
    languages: Array.from(navigator.languages || []),
    timezone: intl.timeZone || "",
    locale: intl.locale || "",
    webglRenderer,
    screen: { width: screen.width, height: screen.height },
    hardwareConcurrency: navigator.hardwareConcurrency || 0,
    deviceMemory: navigator.deviceMemory || 0,
  };
}

function str(value) {
  return typeof value === "string" ? value : "";
}

// Values come from the page, so they are capped and stripped of control characters before being quoted.
function quote(value) {
  return str(value).replace(/[\u0000-\u001f\u007f]/g, "").slice(0, 64);
}

function baseLang(tag) {
  return str(tag).split("-")[0].toLowerCase();
}

/**
 * @param {Record<string, unknown> | null | undefined} facts
 * @returns {{ facts: Record<string, unknown>, notes: { id: string, severity: "info" | "warn", message: string, remediation?: string }[] }}
 */
export function analyzeFingerprint(facts) {
  const f = facts && typeof facts === "object" ? facts : {};
  const notes = [];
  const userAgent = str(f.userAgent);
  const language = str(f.language);
  const locale = str(f.locale);
  const timezone = str(f.timezone);
  const languages = Array.isArray(f.languages) ? f.languages.filter((l) => typeof l === "string") : [];

  if (userAgent.includes("HeadlessChrome")) {
    notes.push({
      id: "headless_user_agent",
      severity: "info",
      message: "User-Agent says HeadlessChrome. This is honest and expected in headless mode; strict sites may challenge it.",
      remediation: "When a site challenges, hand off to a person via browser_live_view and browser_wait_for_release({ waitForAcquire: true }).",
    });
  }
  if (f.webdriver === true) {
    notes.push({
      id: "webdriver_flag",
      severity: "info",
      message: "navigator.webdriver is true. agbr-kit keeps the automation flag visible by design.",
    });
  }
  if (SOFTWARE_GL_RE.test(str(f.webglRenderer))) {
    notes.push({
      id: "software_webgl",
      severity: "info",
      message: `WebGL renders in software (${quote(f.webglRenderer)}). Servers without a GPU report this.`,
    });
  }
  if (timezone && timezone !== "UTC" && timezone !== "Etc/UTC") {
    notes.push({
      id: "timezone_vs_egress",
      severity: "info",
      message: `Browser timezone is ${quote(timezone)}; the egress IP location was not checked. Fingerprint checkers flag a timezone that differs from where traffic exits (the server or egress proxy IP).`,
      remediation:
        "If the egress IP is elsewhere, set DEFAULT_TIMEZONE on the server or resetContext({ timezoneId }) per session to match it; check profile and .agbr.json timezone settings.",
    });
  }
  if (language && locale && baseLang(language) !== baseLang(locale)) {
    notes.push({
      id: "language_locale_mismatch",
      severity: "warn",
      message: `navigator.language (${quote(language)}) and the Intl locale (${quote(locale)}) disagree.`,
      remediation: "Set one locale for both via resetContext({ locale }) or DEFAULT_LOCALE.",
    });
  }
  if (language && languages.length > 0 && languages[0] !== language) {
    notes.push({
      id: "languages_order",
      severity: "warn",
      message: `navigator.languages starts with ${quote(languages[0])} but navigator.language is ${quote(language)}.`,
      remediation: "Avoid overriding Accept-Language separately from the locale; set the locale via resetContext({ locale }).",
    });
  }
  return { facts: f, notes };
}
