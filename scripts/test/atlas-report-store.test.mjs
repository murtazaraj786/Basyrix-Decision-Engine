import {test} from 'node:test';
import assert from 'node:assert/strict';
import {putReport} from '../../soc-response-atlas/site/client/report-store.ts';

function database(t){
 const original=Object.getOwnPropertyDescriptor(globalThis,'indexedDB');
 const state={closed:0,transaction:null,request:null};
 Object.defineProperty(globalThis,'indexedDB',{configurable:true,value:{
  open(){
   const opening={};
   queueMicrotask(()=>{
    opening.result={
     transaction(){
      const tx={error:null,objectStore:()=>({put:()=>{const request={result:'report-id'};state.request=request;return request;}})};
      state.transaction=tx;return tx;
     },
     close(){state.closed++;}
    };
    opening.onsuccess();
   });
   return opening;
  }
 }});
 t.after(()=>{if(original)Object.defineProperty(globalThis,'indexedDB',original);else delete globalThis.indexedDB;});
 return state;
}
test('a successful IndexedDB request does not announce a save before transaction commit',async t=>{
 const db=database(t);let settled=false;
 const promise=putReport({id:'report-id',savedAt:'2026-11-16T00:00:00Z',report:{}}).then(value=>{settled=true;return value;});
 await new Promise(resolve=>setImmediate(resolve));
 db.request.onsuccess?.();
 await new Promise(resolve=>setImmediate(resolve));
 assert.equal(settled,false);
 db.transaction.oncomplete();
 assert.equal(await promise,'report-id');
 assert.equal(db.closed,1);
});
test('a write that succeeds then aborts is reported as a failed save',async t=>{
 const db=database(t);
 const promise=putReport({id:'report-id',savedAt:'2026-11-16T00:00:00Z',report:{}});
 const rejected=assert.rejects(promise,/aborted/);
 await new Promise(resolve=>setImmediate(resolve));
 db.request.onsuccess?.();
 db.transaction.onabort();
 await rejected;
 assert.equal(db.closed,1);
});
