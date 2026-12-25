// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

// Request-local, bounded by executor maxOps. Never record arguments, results,
// raw exceptions, URLs or page data. A completed RPC is not a website commit.
export function trackActionReceipt(dispatch, allowedMethods, signal) {
  let ordinal = 0, completedOps = 0;
  const uncertain = new Map();
  return {
    async dispatch(method, args) {
      const id = ++ordinal;
      uncertain.set(id, allowedMethods.includes(method) ? method : "unknown");
      const out = await dispatch(method, args);
      if (!signal?.aborted) { uncertain.delete(id); completedOps++; }
      return out;
    },
    snapshot() {
      const entries = [];
      for (const [ordinal, method] of uncertain) {
        entries.push({ordinal, method, state:"unknown"});
        if(entries.length===4)break;
      }
      return {completedOps,unknownOps:uncertain.size,uncertain:entries,next:"inspect-before-retry"};
    },
  };
}
