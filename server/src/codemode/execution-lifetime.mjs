// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

// Already dispatched Playwright calls cannot generally be revoked.
// A caller can stop waiting, but the next writer cannot begin until raw
// promises have settled. No payloads are retained here.
const fences = new WeakMap();
export function openWriterFence(signal, release) {
  const state = { pending:0,closed:false,release };
  fences.set(signal,state);
  return ()=>{
    state.closed=true;
    if(!state.pending){fences.delete(signal);release();}
  };
}
export function observeRawOperation(promise, signal) {
  const state=signal&&fences.get(signal);
  if(state){
    state.pending++;
    const done=()=>{if(--state.pending===0&&state.closed){fences.delete(signal);state.release();}};
    Promise.resolve(promise).then(done,done);
  }
  return promise;
}
export function untilAbort(promise,signal) {
  if(signal.aborted){Promise.resolve(promise).catch(()=>{});return Promise.reject(signal.reason);}
  return new Promise((resolve,reject)=>{
    const abort=()=>{signal.removeEventListener("abort",abort);reject(signal.reason);};
    signal.addEventListener("abort",abort,{once:true});
    Promise.resolve(promise).then(value=>{signal.removeEventListener("abort",abort);resolve(value);},
      err=>{signal.removeEventListener("abort",abort);reject(err);});
  });
}
export function toolBudget(requested,max) {
  const n=Number(requested);
  return Number.isFinite(n)&&n>0?Math.min(Math.max(1000,Math.round(n)),max):max;
}
