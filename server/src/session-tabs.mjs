// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import { randomBytes } from "node:crypto";
import { ERROR_CODES, LAYERS, StructuredError } from "./errors.mjs";

const states = new WeakMap();

export function openSessionPages(context) {
  return context?.pages?.().filter(p => !p.isClosed?.()) || [];
}
function stateFor(session, context) {
  let registry = states.get(session);
  if (!registry) {
    registry = { generation: 0, contexts: new WeakMap() };
    states.set(session, registry);
  }
  let state = registry.contexts.get(context);
  if (!state) {
    const generation = ++registry.generation;
    state = { generation, ids: new WeakMap(), selection: undefined,
      initialIndex: generation === 1 ? (session.activePageIndex ?? 0) : 0 };
    registry.contexts.set(context, state);
  }
  return state;
}
export function tabIdentity(session, context, page) {
  const state = stateFor(session, context);
  if (!page) return { tabId: null, contextGeneration: state.generation };
  let tabId = state.ids.get(page);
  if (!tabId) {
    tabId = "t-" + randomBytes(12).toString("base64url");
    state.ids.set(page, tabId);
  }
  return { tabId, contextGeneration: state.generation };
}
export function setActiveTab(session, context, page, pages = openSessionPages(context)) {
  const state = stateFor(session, context);
  state.selection = page || undefined;
  const index = pages.indexOf(page);
  session.activePageIndex = index;
  return { page: index >= 0 ? page : null, index, ...tabIdentity(session, context, page) };
}

// A selected Page's identity is retained even when externally closed. Index is a
// presentation attribute, never a fallback after a previously selected page disappears.
export function resolveActiveTab(session, context = session.context, { human = false, pages = openSessionPages(context), frozenPage = undefined } = {}) {
  if (!context) return { page: null, index: -1, tabId: null, contextGeneration: states.get(session)?.generation || 0, stale: false };
  const state = stateFor(session, context);
  if (state.selection === undefined && pages.length > 0) {
    state.selection = pages[Math.max(0, Math.min(state.initialIndex, pages.length - 1))];
  }
  let selected = state.selection;
  if (frozenPage !== undefined) selected = frozenPage;
  else if (human && session.activeStream) {
    selected = typeof session.activeStream.getActivePage === "function"
      ? session.activeStream.getActivePage()
      : pages[session.activeStream.activePageIndex];
  }
  const index = pages.indexOf(selected);
  if (!human && frozenPage === undefined) session.activePageIndex = index;
  return { page: index >= 0 ? selected : null, index,
    ...tabIdentity(session, context, selected), stale: Boolean(selected && index < 0) };
}
export function tabGone() {
  return new StructuredError({
    layer: LAYERS.BROWSER, code: ERROR_CODES.TAB_GONE, httpStatus: 409,
    message: "The selected tab no longer exists or belongs to another context.",
    remediation: "Call browser.tabs() and explicitly switch to a current tab, or open a new one.",
  });
}
export function stableTabTarget(session, context, pages, raw) {
  const tabId = raw && typeof raw === "object" && !Array.isArray(raw)
    ? raw.tabId : typeof raw === "string" && raw.startsWith("t-") ? raw : undefined;
  if (tabId === undefined) return undefined;
  const state = stateFor(session, context);
  if (typeof tabId !== "string" || !tabId ||
      (raw?.contextGeneration !== undefined && raw.contextGeneration !== state.generation)) throw tabGone();
  const page = pages.find(p => state.ids.get(p) === tabId);
  if (!page) throw tabGone();
  return page;
}
