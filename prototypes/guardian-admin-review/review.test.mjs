// SPDX-License-Identifier: MIT
import { test } from "node:test";
import assert from "node:assert/strict";
import { guardianReview, MAX_REVIEW_AGE_MS } from "./review.mjs";
const now=1700000000000;
const actor={synthetic:true,id:"guardian-demo-a",role:"guardian-admin",tenant:"demo-tenant",assignments:[{child:"demo-child-a",device:"demo-device-a"}]};
const record={synthetic:true,tenant:"demo-tenant",child:"demo-child-a",device:"demo-device-a",subjectKind:"child",authority:"independently-reviewed",reviewedGuardian:actor.id,reviewedAt:now-1000,reviewUntil:now+1000,reviewerRole:"independent-safeguarding-reviewer",reviewerId:"demo-independent",notice:"accessible-delivered",visibleStatus:true,assent:"affirmative",secondaryReview:"resolved",hold:false,disputed:false,withdrawn:false};
const evaluate=(changes={},actorChanges={},action="review-enrollment")=>guardianReview({actor:{...actor,...actorChanges},record:{...record,...changes},now,action});
test("review permits only synthetic preparation or status",()=>{
  assert.deepEqual(evaluate(),{allowed:true,effect:"prepare-review-only"});
  assert.deepEqual(evaluate({},{},"read-status"),{allowed:true,effect:"synthetic-review-status"});
});
test("forbidden actions deny even verified admin",()=>{
 for(const action of ["remote-start","read-location","create-child","enroll-all","gps","grant-permission",""])assert.equal(evaluate({},{},action).allowed,false);
});
test("separate adult, other tenant, other child/device, unverified actor",()=>{
 for(const changes of [{subjectKind:"adult"},{tenant:"other"},{child:"other"},{device:"other"},{synthetic:false}])assert.equal(evaluate(changes).allowed,false);
 for(const changes of [{role:"viewer"},{synthetic:false},{assignments:[]},{id:"other"}])assert.equal(evaluate({},changes).allowed,false);
});
test("review authority is independently verified and time bound",()=>{
 for(const changes of [{authority:"self-attested"},{reviewerId:actor.id},{reviewerId:""},{reviewedAt:now+1},{reviewUntil:now},{reviewUntil:now+MAX_REVIEW_AGE_MS},{reviewUntil:undefined}])assert.equal(evaluate(changes).allowed,false);
});
test("notice, assent, visibility and secondary review required",()=>{
 for(const changes of [{notice:"pending"},{visibleStatus:false},{assent:"declined"},{assent:"individual-safeguarding-review"},{secondaryReview:"pending"}])assert.equal(evaluate(changes).allowed,false);
 assert.equal(evaluate({assent:"individual-safeguarding-review",supportReview:true}).allowed,true);
});
test("dispute, withdrawal and hold default closed; hold remains possible",()=>{
 for(const changes of [{disputed:true},{withdrawn:true},{hold:true},{disputed:undefined}]) {
 assert.equal(evaluate(changes).allowed,false);
 assert.deepEqual(evaluate(changes,{},"hold"),{allowed:true,effect:"review-hold-only"});
 }
 assert.equal(evaluate({device:"other"},{},"hold").allowed,false);
});
test("multi-child admin is scoped per child and device; renewal requires re-review",()=>{
 const second={...record,child:"demo-child-b",device:"demo-device-b"};
 const both=[...actor.assignments,{child:second.child,device:second.device}];
 assert.equal(evaluate(second,{assignments:both},"review-renewal").allowed,true);
 assert.equal(evaluate({...second,device:"third"},{assignments:both},"review-renewal").allowed,false);
 assert.equal(evaluate({...second,reviewUntil:now},{assignments:both},"review-renewal").allowed,false);
});
