// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import { ERROR_CODES, LAYERS, StructuredError } from "../errors.mjs";

const writers = new WeakMap();
export function acquireExecuteLease(session) {
  if (writers.has(session)) throw new StructuredError({
    layer: LAYERS.PLAYWRIGHT_MCP, code: ERROR_CODES.SESSION_BUSY, httpStatus: 409,
    message: "A browser writer is active in this session; this call did not start.",
    remediation: "Wait for that execution to finish, or use a separate session for independent work.",
  });
  const owner = { waiters: new Set() };
  writers.set(session, owner);
  return () => {
    if (writers.get(session) !== owner) return;
    writers.delete(session);
    for (const wake of owner.waiters) wake(true);
    owner.waiters.clear();
  };
}
export const executeLeaseHeld = session => writers.has(session);
export function waitForExecuteLeaseIdle(session, timeoutMs) {
  const owner = writers.get(session);
  if (!owner) return Promise.resolve(true);
  return new Promise(resolve => {
    const done = idle => {
      owner.waiters.delete(done);
      clearTimeout(timer);
      resolve(idle);
    };
    const timer = setTimeout(done, Math.max(1, timeoutMs), false);
    timer.unref?.();
    owner.waiters.add(done);
  });
}

const humanWriters = new WeakMap();
function takeoverStale() {
  return new StructuredError({
    layer: LAYERS.PLAYWRIGHT_MCP, code: ERROR_CODES.HUMAN_TAKEOVER_ACTIVE, httpStatus: 409,
    message: "Takeover or page changed; this action did not start.",
    remediation: "Confirm the current Takeover and tab before trying again.",
  });
}

// Capture at request arrival, not when a queued asynchronous operation eventually starts.
export function captureHumanWrite(session, viewerId, page = undefined, currentPage = null) {
  const seq = session.takeover?.seq;
  const context = session.context;
  const assertCurrent = () => {
    if (session.closed || !session.takeover?.active || !session.takeover?.ready ||
        session.takeover.seq !== seq || session.takeover.viewerId !== viewerId ||
        context !== session.context ||
        (page !== undefined && (page?.isClosed?.() || currentPage?.() !== page ||
          (page && !context?.pages?.().includes(page))))) throw takeoverStale();
  };
  assertCurrent();
  return {
    assertCurrent,
    async run(operation) {
      assertCurrent();
      let owner = humanWriters.get(session);
      if (owner && owner.seq !== seq) throw takeoverStale();
      if (!owner) {
        owner = { seq, count: 0, release: acquireExecuteLease(session) };
        humanWriters.set(session, owner);
      }
      owner.count += 1;
      try {
        assertCurrent();
        return await operation(assertCurrent);
      } finally {
        if (--owner.count === 0 && humanWriters.get(session) === owner) {
          humanWriters.delete(session);
          owner.release();
        }
      }
    },
  };
}
