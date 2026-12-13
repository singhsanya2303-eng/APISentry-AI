import test from "node:test";
import assert from "node:assert/strict";
import { plan } from "../src/services/review.js";

test("the seven calls agree on the exact cutoff sent to the gateway",async()=>{
 globalThis.window={};
 globalThis.document={documentElement:{dataset:{hosted:"yes"}}};
 const seen=[];
 globalThis.fetch=async(url,opts)=>{
  seen.push([url,JSON.parse(opts.body)]);
  return {ok:true,json:async()=>({})};
 };
 const {reviewRequest}=await import("../src/client.js");
 const end=Date.parse("2026-01-15T12:00:00.427Z");
 for (const job of plan(60,{},end).filter(x=>!x.optional)){
  await reviewRequest(false)(job.path,{...job.options,signal:new AbortController().signal});
 }
 assert.equal(seen.length,7);
 for(const [url,body] of seen){
  assert.match(url,/^\/review\//);
  assert.deepEqual(body,{minutes:60,end});
 }
});
