// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

// URL and URLSearchParams for guest scripts. QuickJS has neither, so the parsing runs in Node's own implementation.

const MAX_REQUEST_CHARS = 64 * 1024;
const SETTABLE = ["href", "protocol", "username", "password", "host", "hostname", "port", "pathname", "search", "hash"];

function parseUrl(input, base, key, value) {
  const url = new URL(input, base ?? undefined);
  if (SETTABLE.includes(key)) url[key] = value;
  return { origin: url.origin, ...Object.fromEntries(SETTABLE.map((name) => [name, url[name]])) };
}

export function guestUrlRequest(requestJson) {
  if (requestJson.length > MAX_REQUEST_CHARS) throw new TypeError("URL is too long");
  const [op, ...args] = JSON.parse(requestJson);
  if (op === "url") return JSON.stringify(parseUrl(...args));
  if (op === "pairs") return JSON.stringify([...new URLSearchParams(args[0])]);
  return JSON.stringify(new URLSearchParams(args[0]).toString());
}

// Evaluated once per execution, before guest code. Returns hrefOf(value): the href of a guest URL, else undefined.
export const GUEST_URL_SOURCE = `((request) => {
  const { parse, stringify } = JSON;
  const run = (...args) => parse(request(stringify(args)));
  const urls = new WeakMap();
  const views = new WeakMap();
  const queries = new WeakMap();
  const matches = ([k, v], name, value) => k === String(name) && (value === undefined || v === String(value));

  class URLSearchParams {
    constructor(init = "") {
      const pairs = init !== null && typeof init === "object"
        ? Array.from(typeof init[Symbol.iterator] === "function" ? init : Object.entries(init), ([k, v]) => [String(k), String(v)])
        : run("pairs", String(init));
      queries.set(this, { pairs, url: null });
    }
    get size() { return queries.get(this).pairs.length; }
    get(name) { return queries.get(this).pairs.find(([k]) => k === String(name))?.[1] ?? null; }
    getAll(name) { return queries.get(this).pairs.filter(([k]) => k === String(name)).map(([, v]) => v); }
    has(name, value) { return queries.get(this).pairs.some((pair) => matches(pair, name, value)); }
    append(name, value) { update(this, (pairs) => [...pairs, [String(name), String(value)]]); }
    delete(name, value) { update(this, (pairs) => pairs.filter((pair) => !matches(pair, name, value))); }
    set(name, value) {
      update(this, (pairs) => {
        const at = pairs.findIndex(([k]) => k === String(name));
        if (at < 0) return [...pairs, [String(name), String(value)]];
        return pairs.flatMap((pair, i) => (i === at ? [[pair[0], String(value)]] : pair[0] === String(name) ? [] : [pair]));
      });
    }
    sort() { update(this, (pairs) => [...pairs].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))); }
    forEach(fn, self) { for (const [k, v] of this) fn.call(self, v, k, this); }
    *entries() { for (const [k, v] of queries.get(this).pairs) yield [k, v]; }
    *keys() { for (const [k] of queries.get(this).pairs) yield k; }
    *values() { for (const [, v] of queries.get(this).pairs) yield v; }
    [Symbol.iterator]() { return this.entries(); }
    toString() { return run("text", queries.get(this).pairs); }
    toJSON() { return this.toString(); }
  }

  function update(params, change) {
    const state = queries.get(params);
    state.pairs = change(state.pairs);
    if (state.url) urls.set(state.url, run("url", urls.get(state.url).href, null, "search", params.toString()));
  }

  class URL {
    constructor(input, base) { urls.set(this, run("url", String(input), base === undefined ? null : String(base))); }
    static canParse(input, base) {
      try { new URL(input, base); return true; } catch { return false; }
    }
    get origin() { return urls.get(this).origin; }
    get searchParams() {
      if (!views.has(this)) {
        const params = new URLSearchParams(urls.get(this).search);
        queries.get(params).url = this;
        views.set(this, params);
      }
      return views.get(this);
    }
    toString() { return urls.get(this).href; }
    toJSON() { return urls.get(this).href; }
  }
  for (const key of ${JSON.stringify(SETTABLE)}) {
    Object.defineProperty(URL.prototype, key, {
      configurable: true,
      enumerable: true,
      get() { return urls.get(this)[key]; },
      set(value) {
        urls.set(this, run("url", urls.get(this).href, null, key, String(value)));
        if (views.has(this)) queries.get(views.get(this)).pairs = run("pairs", urls.get(this).search);
      },
    });
  }

  globalThis.URL = URL;
  globalThis.URLSearchParams = URLSearchParams;
  return (value) => urls.get(value)?.href;
})`;
