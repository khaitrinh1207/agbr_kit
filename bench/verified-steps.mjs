// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

// Timings include navigation. Only wallMs includes the independent readback.
// node bench/verified-steps.mjs <binary> <profiles> <port> baseline|steps [rounds]
import http from "node:http";
import { spawnMCPClient } from "../e2e/mcp-client.mjs";

const [, , binPath, profilesFile, gateway, mode, rounds = "5"] = process.argv;
if (!["baseline", "steps"].includes(mode)) throw Error("Expected baseline or steps");
const hits = new Map();
const cards = Array.from({ length: 300 }, (_, i) => '<article>Card ' + i + '</article>').join("");
const server = http.createServer((req, res) => {
  const id = req.url.slice(1);
  if (req.method === "POST" && hits.has(id)) {
    hits.set(id, hits.get(id) + 1);
    return res.end(String(hits.get(id)));
  }
  if (!hits.has(id)) return res.writeHead(404).end();
  res.setHeader("Content-Type", "text/html");
  res.end(`<!doctype html><title>Form ${id}</title><label>Item<input id="item"></label>
    <main><button>Add</button></main><output id="qty">0</output>
    <aside role="dialog" aria-modal="true" style="position:fixed;left:100%;top:0">Cart</aside>
    <button onclick="document.querySelector('output').textContent='wrong'">Add</button>${cards}
    <script>document.querySelector('main button').onclick=async()=>{
      if(document.querySelector('#item').value==='${id}')
        document.querySelector('#qty').textContent=await (await fetch(location.pathname,{method:'POST'})).text()
    }</script>`);
});
await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
const port = server.address().port;
const clients = Array.from({ length: 8 }, (_, i) => spawnMCPClient({
  binPath, profilesFile, profile: "local", port: Number(gateway), localPorts: String(port),
  mode: "code", clientName: "verified-" + i,
}));

async function task(client, i, round) {
  const id = round + "-" + i;
  hits.set(id, 0);
  const name = "Form " + i;
  const messages = [];
  const run = async code => {
    const args = { session_name: name, code, timeoutMs: 20000 };
    const reply = await client.callTool("browser_execute", args);
    if (reply.error || reply.result?.isError) throw Error("Execution failed");
    const content = reply.result.content[0].text;
    messages.push(JSON.stringify(args), content);
    return JSON.parse(content).result;
  };
  const start = performance.now();
  try {
    const setup = 'await browser.goto("http://127.0.0.1:' + port + '/' + id + '");';
    const code = mode === "steps"
      ? 'return browser.steps([["fill","#item","' + id + '"],["click","main button","#qty","1"]])'
      : 'await browser.fill("#item","' + id + '");if(await browser.text("#qty")!=="0")throw Error("before");await browser.click("main button");for(let i=0;i<6;i++){if(await browser.text("#qty")==="1")return {verified:2};await browser.sleep(60)}throw Error("after")';
    const result = await run(setup + code);
    const ms = performance.now() - start;
    const proof = await run('return browser.eval(()=>[document.querySelectorAll("article").length,document.querySelector("#qty").textContent,document.querySelector("#item").value])');
    return { i, ms, ok: result.verified === 2 && hits.get(id) === 1 &&
      proof[0] === 300 && proof[1] === "1" && proof[2] === id, messages: messages.slice(0, 2) };
  } catch { return { i, ms: performance.now() - start, ok: false }; }
}
try {
  await Promise.all(clients.map(c => c.init()));
  for (let round = 0; round <= Number(rounds); round++) {
    const start = performance.now();
    const rows = await Promise.all(clients.map((c, i) => task(c, i, round)));
    console.log(JSON.stringify({ mode, round, warmup: round === 0, wallMs: performance.now() - start, rows }));
    if (rows.some(row => !row.ok)) process.exitCode = 1;
  }
} finally {
  await Promise.allSettled(clients.map(c => c.closeGraceful(2000)));
  server.close();
}
