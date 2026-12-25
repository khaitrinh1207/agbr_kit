// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0
import { randomUUID } from "node:crypto";
// Fixture-only nonces, no production page logging or periodic requests.
export function createFixtureOracle(html,{hold=false}={}){
  const cases=new Map(),documents=new Map();
  const make=()=>{
    const token=randomUUID();let wake;const ready=new Promise(r=>wake=r);
    const c={token,doc:null,reports:0,seen:false,invalid:false,live:false,lost:false,ready,wake};cases.set(token,c);return c;
  };
  const good=c=>c.seen&&c.reports===1&&!c.invalid&&c.doc;
  async function verified(c,ms=4000){
    let timer;
    try{const ok=await Promise.race([c.ready,new Promise(r=>timer=setTimeout(()=>r(false),ms))]);
      if(!ok||!good(c)||(hold&&!c.live))throw Error("fixture server did not verify a unique document, one click and 300 cards");
    }finally{clearTimeout(timer);}
  }
  const live=()=>[...cases.values()].every(c=>good(c)&&c.live&&!c.lost)&&new Set([...cases.values()].map(c=>c.doc)).size===cases.size;
  function handle(req,res){
    let u;try{u=new URL(req.url,"http://fixture.invalid")}catch{res.writeHead(400);res.end();return;}
    const [kind,token,doc]=u.pathname.split("/").slice(1),c=cases.get(token);
    if(!c){res.writeHead(404);res.end();return;}
    if(kind==="case"&&req.method==="GET"&&!doc){
      if(c.doc)c.invalid=true;
      const nonce=randomUUID();c.doc=nonce;documents.set(nonce,c);
      const script=`<script>document.getElementById("action-btn").addEventListener("click",()=>{
        const u="/proof/${token}/${nonce}?count="+encodeURIComponent(document.getElementById("click-count").textContent.trim())+"&cards="+document.querySelectorAll(".card").length;
        fetch(u,{method:"POST",cache:"no-store"}).then(r=>{if(r.ok && ${hold}){const s=new EventSource("/hold/${token}/${nonce}");s.onerror=()=>s.close();window.__benchHold=s;}});});</script>`;
      res.writeHead(200,{"Content-Type":"text/html; charset=utf-8","Cache-Control":"no-store"});
      res.end(html.replace("</body>",script+"</body>"));return;
    }
    if(!doc||documents.get(doc)!==c||c.doc!==doc){res.writeHead(404);res.end();return;}
    if(kind==="proof"&&req.method==="POST"){
      c.reports++;c.seen=true;
      if(c.reports!==1||u.searchParams.get("count")!=="1"||u.searchParams.get("cards")!=="300")c.invalid=true;
      res.writeHead(good(c)?204:409);res.end();if(!hold||c.invalid)c.wake(Boolean(good(c)));return;
    }
    if(kind==="hold"&&hold&&req.method==="GET"&&good(c)&&!c.lost&&!c.live){
      c.live=true;res.writeHead(200,{"Content-Type":"text/event-stream","Cache-Control":"no-store"});res.write(": connected\n\n");
      res.once("close",()=>{c.live=false;c.lost=true;});c.wake(true);return;
    }
    res.writeHead(404);res.end();
  }
  return {make,handle,verified,live,allVerified:()=>[...cases.values()].every(c=>Boolean(good(c))),size:()=>cases.size};
}
