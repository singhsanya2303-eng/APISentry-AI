import {test} from "node:test";
import assert from "node:assert/strict";
import {coverage,reviewWindow} from "../src/services/window.js";
import {report} from "../src/services/report.js";
const end=Math.floor(Date.now()/1000);
const data={mode:"Capture",current:{count:1,end},history:[],incidents:[]};
for(const [state,change] of Object.entries({
  Waiting:{current:null}, Simulation:{mode:"Simulation"}, Live:{},
  Empty:{current:{end,count:0}}, Stale:{current:{end:end-160,count:3}},
  Offline:{problem:"private-example"}, Failed:{problem:"private-example"}
})){
  test(state+" on dashboard and in download",()=>{
    const d={...data,...change};
    const payload=report(d,null,state==="Offline");
    assert.equal(payload.scanWindow.status,state);
    assert.deepEqual(payload.scanWindow,coverage(d,state==="Offline",(d.current?.end ?? end)+payload.scanWindow.ageSeconds));
    assert.ok(!JSON.stringify(payload).includes("private-example"));
  });
}
test("separate review window and partial scan",()=>{
  const scan=coverage({...data,capture:{pending:2}});
  assert.equal(scan.partial,true);
  assert.equal(Date.parse(scan.endUTC)-Date.parse(scan.startUTC),900000);
  const review=reviewWindow({minutes:60,end:end*1000});
  assert.equal(Date.parse(review.endUTC)-Date.parse(review.startUTC),3600000);
  assert.equal(reviewWindow({minutes:12,end}),null);
  assert.equal(coverage(data,false,end+150).status,"Live");
  assert.equal(coverage(data,false,end-61).status,"Stale");
});
