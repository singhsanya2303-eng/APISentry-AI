import test from "node:test";
import assert from "node:assert/strict";
import {dailyCsv, explain} from "../src/services/brief.js";

test("daily CSV projects only safe aggregates and marks offline examples",()=>{
  const text = dailyCsv([{day:"2026-12-19",peak:0,scans:8,signals:"=bad",subject:"private"},
    {day:"=formula", high:1}],true,true);
  assert.equal(text.split("\r\n").length,3);
  assert.match(text,/simulation,offline,2026-12-19,8,0,/);
  assert.doesNotMatch(text,/private|=|bad/);
  assert.equal(text.split("\r\n")[1].split(",").length,11);
});
test("guidance distinguishes missing policy from a denied response",()=>{
  assert.match(explain("Object access")[0],/without recorded/);
  assert.match(explain("Policy mismatch")[0],/denial/);
  assert.match(explain("__proto__")[0],/no local/);
});
