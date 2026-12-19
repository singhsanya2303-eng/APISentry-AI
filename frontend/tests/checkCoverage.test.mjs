import test from "node:test";
import assert from "node:assert/strict";
import { checks } from "../src/services/review.js";
import { checkCoverage, exportChecks } from "../src/services/checkCoverage.js";

const rows = checks.map((c) => ({label:c.label,phase:c.optional?"skipped":"done"}));
test("seven compatible results still disclose three missing inputs",()=>{
  const c=checkCoverage(rows);
  assert.equal(c.succeeded,7);
  assert.equal(c.skipped,3);
  assert.deepEqual(c.missingInputs.map(x=>x.split(" ")[0]),["feature_vectors","features","payloads"]);
});
test("every outcome counted once including partial findings",()=>{
  const mixed=rows.map((r,i)=>({...r,phase:["review","review","limited","failed","empty","queued","running","stopped","done","skipped"][i],limited:i===0}));
  assert.deepEqual(checkCoverage(mixed),{total:10,succeeded:2,limited:2,failed:1,empty:1,pending:2,stopped:1,skipped:1,unknown:0,missingInputs:["payloads (sample strings)"]});
});
test("duplicate results and absent checks never inflate coverage",()=>{
  assert.equal(checkCoverage([...rows,rows[0]]).succeeded,6);
  assert.equal(checkCoverage([]).unknown,10);
});
test("exports redact notes, unexpected labels and raw reason text",()=>{
  const out=exportChecks([{...rows[0],phase:"failed",note:"sensitive",reasons:["sensitive"]},{label:"sensitive",phase:"sensitive"}]);
  assert.ok(!JSON.stringify(out).includes("sensitive"));
  assert.match(out[0].nextStep,/again/);
});
