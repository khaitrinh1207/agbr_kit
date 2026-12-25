// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0
const finite=n=>Number.isFinite(n)&&n>=0;
const integer=n=>Number.isSafeInteger(n)&&n>=0;
const required=["admissionWait","admissionWaitFailed","contextAcquire","contextAcquireFailed","contextRelease","contextReleaseFailed",
  "executorWait","executorWaitFailed","executorRun","executorRunFailed","executorCleanup","executorCleanupFailed"];
export function runTimingDelta(before,after,jobs,mode="code"){
  if(!integer(jobs)||jobs<1||!before?.diagnosticEpoch||before.diagnosticEpoch!==after?.diagnosticEpoch)return null;
  const a=before.timings,b=after.timings,delta={};if(!a||!b)return null;
  const valid=m=>m&&integer(m.count)&&finite(m.sumMs)&&finite(m.maxMs)&&m.sumMs>=m.maxMs&&m.sumMs<=m.maxMs*m.count+1e-7*Math.max(1,m.sumMs)&&
    Array.isArray(m.bucketUpperMs)&&m.bucketUpperMs.length>0&&m.bucketUpperMs.every((n,i,x)=>finite(n)&&(!i||n>x[i-1]))&&
    Array.isArray(m.bucketCounts)&&m.bucketCounts.length===m.bucketUpperMs.length+1&&m.bucketCounts.every(integer)&&
    m.bucketCounts.reduce((x,y)=>x+y,0)===m.count&&(m.count!==0||(m.sumMs===0&&m.maxMs===0));
  for(const k of required){
    const x=a[k],y=b[k];
    if(!valid(x)||!valid(y)||x.bucketUpperMs.length!==y.bucketUpperMs.length||!x.bucketUpperMs.every((v,i)=>v===y.bucketUpperMs[i])||
      x.count>y.count||x.sumMs>y.sumMs||x.maxMs>y.maxMs)return null;
    const counts=y.bucketCounts.map((n,i)=>n-x.bucketCounts[i]);
    if(!counts.every(integer)||(x.count===y.count&&x.sumMs!==y.sumMs))return null;
    delta[k]={count:y.count-x.count,sumMs:y.sumMs-x.sumMs,bucketUpperMs:[...y.bucketUpperMs],bucketCounts:counts};
    if(k.endsWith("Failed")&&delta[k].count!==0)return null;
  }
  const expected=["admissionWait","contextAcquire","contextRelease",...(mode==="code"?["executorWait","executorRun","executorCleanup"]:[])];
  if(!expected.every(k=>delta[k].count===jobs))return null;
  if(mode!=="code"&&["executorWait","executorRun","executorCleanup"].some(k=>delta[k].count!==0))return null;
  return delta; // cumulative max is deliberately omitted.
}
export function verifyHold({start,end,holdMs,count,samples,continuity}){
  if(![start,end,holdMs,count].every(finite)||!integer(count)||count<1||holdMs<1||end-start<holdMs||!continuity||!Array.isArray(samples))return false;
  const window=samples.filter(s=>s.begin>=start&&s.at<=end);
  if(window.length<3)return false;
  let prev=start;
  for(const s of window){
    if(!s.valid||!integer(s.ready)||s.ready!==count||!finite(s.begin)||!finite(s.at)||s.begin>s.at||s.at<=prev||s.at-s.begin>350||s.at-prev>350)return false;
    prev=s.at;
  }
  return end-prev<=350;
}
export function latencyStats(values){
  const x=values.filter(finite).sort((a,b)=>a-b),p=q=>x.length?Number(x[Math.ceil(q*x.length)-1].toFixed(2)):null;
  return {count:x.length,p50:p(.5),p95:p(.95),p99:p(.99)};
}
export function sampleComplete(h){
  const coherent=(pct,used,total)=>finite(pct)&&finite(used)&&Number.isFinite(total)&&total>0&&
    pct+.1>=100*Math.max(0,used-.5)/(total+.5)&&pct-.1<=100*(used+.5)/Math.max(.5,total-.5);
  return h?.ok===true&&h.browserReadiness?.state==="ready"&&[h.sessions?.active,h.sessions?.queued].every(integer)&&
    coherent(h.memoryWorkingSetPct,h.memoryUsedMiB,h.memoryLimitMiB)&&coherent(h.shmPct,h.shmUsedMiB,h.shmTotalMiB);
}
