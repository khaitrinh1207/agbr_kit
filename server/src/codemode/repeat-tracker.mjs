// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import { createHash } from "node:crypto";

// Short values are status checks ("Loading", { ok: true }) that scripts poll on purpose.
const MIN_TRACKED_CHARS = 200;
const MAX_TRACKED_RESULTS = 64;

export const REPEAT_NOTICE =
  "No new information: this page already returned the same result. " +
  "Try browser.links(goal), browser.openLink(goal) or browser.read({ query }) with other words, or finish.";

/** Remembers which results the agent already received from which URL. Keeps digests, never page text. */
export class RepeatTracker {
  #digests = new Set();

  seen(url, text) {
    if (text.length < MIN_TRACKED_CHARS) return false;
    const digest = createHash("sha256").update(url).update("\0").update(text).digest("base64");
    if (this.#digests.has(digest)) return true;
    this.#digests.add(digest);
    if (this.#digests.size > MAX_TRACKED_RESULTS) this.#digests.delete(this.#digests.values().next().value);
    return false;
  }
}
