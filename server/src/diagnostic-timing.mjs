// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0
const bounds=Object.freeze([0.1,0.25,0.5,1,2,5,10,25,50,100,250,500,1000,2000,5000,10000,60000]);
export class DiagnosticTiming {
  constructor(names){this.metrics=Object.fromEntries(names.map(name=>[name,{count:0,sumMs:0,maxMs:0,bucketCounts:new Array(bounds.length+1).fill(0)}]));}
  record(name,start,end){const ms=Math.max(0,end-start),m=this.metrics[name];m.count++;m.sumMs+=ms;m.maxMs=Math.max(m.maxMs,ms);
    let i=0;while(i<bounds.length&&ms>bounds[i])i++;m.bucketCounts[i]++;}
  snapshot(){return Object.fromEntries(Object.entries(this.metrics).map(([name,m])=>[name,{...m,bucketUpperMs:[...bounds],bucketCounts:[...m.bucketCounts]}]));}
}
