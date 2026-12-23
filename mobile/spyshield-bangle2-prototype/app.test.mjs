// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {runInNewContext} from "node:vm";
import {test} from "node:test";
const source=readFileSync(new URL("./app.js",import.meta.url),"utf8");

function fixture(){
 let time=1000, locked=false, lcd=true, ui, text=[], timerId=0, exited=false;
 const timers=new Map(), events=new Map();
 const g={reset(){text=[];return this;},clear(){return this;},setFont(){return this;},setFontAlign(){return this;},drawString(s){text.push(s);return this;},drawRect(){return this;}};
 const Bangle={setUI(u){ui=u;},on(e,f){events.set(e,f);},removeListener(e,f){if(events.get(e)===f)events.delete(e);},isLocked(){return locked;},isLCDOn(){return lcd;},showLauncher(){exited=true;ui.remove();}};
 runInNewContext(source,{Bangle,g,Date:{now:()=>time},setTimeout(f,delay){const id=++timerId;timers.set(id,{f,at:time+delay});return id;},clearTimeout(id){timers.delete(id);}});
 return {tap(x=80,y=138){ui.touch(0,{x,y});}, advance(ms){time+=ms;for(const [id,t] of [...timers])if(t.at<=time){timers.delete(id);t.f();}}, lock(v){locked=v;events.get("lock")?.(v);}, display(v){lcd=v;events.get("lcdPower")?.(v);}, exit(){ui.btn();}, remove(){ui.remove();}, has(t){return text.includes(t);}, count(){return timers.size;}, events(){return events.size;}, exited(){return exited;}};
}
test("boots off and requires button touch",()=>{const f=fixture();assert(f.has("Sharing is OFF"));f.tap(5,10);assert.equal(f.count(),0);f.tap();assert(f.has("REHEARSAL ON"));assert.equal(f.count(),1);});
test("stop clears timer and shows stopped",()=>{const f=fixture();f.tap();f.tap();assert(f.has("Stopped"));assert.equal(f.count(),0);});
test("expires after two minutes even following a delayed callback",()=>{const f=fixture();f.tap();f.advance(119999);assert(f.has("REHEARSAL ON"));f.advance(1);assert(f.has("Rehearsal expired"));assert.equal(f.count(),0);});
test("lock stops; unlock does not restart",()=>{const f=fixture();f.tap();f.lock(true);assert.equal(f.count(),0);f.tap();assert.equal(f.count(),0);f.lock(false);assert(f.has("Stopped on lock"));});
test("display off stops; display on does not restart",()=>{const f=fixture();f.tap();f.display(false);assert.equal(f.count(),0);f.tap();assert.equal(f.count(),0);f.display(true);assert(f.has("Stopped on screen off"));});
test("side button exits and removal cleans up timer and listeners",()=>{const f=fixture();f.tap();f.exit();assert(f.exited());assert.equal(f.count(),0);assert.equal(f.events(),0);f.tap();assert.equal(f.count(),0);});
test("external app switch cleans up foreground state",()=>{const f=fixture();f.tap();f.remove();assert.equal(f.count(),0);assert.equal(f.events(),0);});
