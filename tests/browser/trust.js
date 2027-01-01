// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
const Q=globalThis.QD;
async function fixture(options){
 const api=await createSession(options),peer=await Q.generate();
 const {key,expires}=JSON.parse(api.invitation);
 const proof=await Q.seal(peer,await Q.publicKeys(key),api.id,{kind:'proof',method:api.method,ready:'QD_READY_1',expires});
 return {api,send:(extra={})=>api.pair('proof',JSON.stringify({format:'qd2',key:peer.key,proof,...extra})),
  finish:()=>api.pair('fingerprint',peer.fp)};
}
const ok=()=>({verified:true,expires:Math.floor(Date.now()/1000)+60});
test('No provider by default, peer cannot turn one on',async()=>{
 const {api,send,finish}=await fixture();
 assert.equal(api.requiresPin,false);
 await send({external:'ignored'});
 assert.ok((await finish()).paired);
 api.dispose();
});
test('An extra provider cannot supersede the desktop pin',async()=>{
 let calls=0;
 const {send,api}=await fixture({identityFor:()=>[null,'required'],trustProvider:{verify(){calls++;return ok()}}});
 await assert.rejects(send(),/attestation/);
 assert.equal(calls,0);
 api.dispose();
});
test('Fail closed on service outage, ambiguous decision, bad expiry and delayed second file',async t=>{
 const real=Date.now;let now=real();Date.now=()=>now;t.after(()=>Date.now=real);
 let decision;
 const {api,send,finish}=await fixture({trustProvider:{verify(c){
  assert.ok(Object.isFrozen(c));
  assert.deepEqual(Object.keys(c).sort(),['attestation','external','id','method','receiver','sender']);
  return decision();
 }}});
 for(decision of [()=>{throw Error('offline')},()=>true,()=>null,()=>({...ok(),verified:'true'}),
  ()=>({...ok(),verified:false}),()=>({...ok(),expires:0}),()=>({...ok(),expires:ok().expires+901})]){
  await assert.rejects(send());
  assert.equal(api.status().phase,'pairing');
 }
 decision=ok;
 await send();
 now+=61000;
 await assert.rejects(finish(),/expired/);
 assert.ok((await send()).paired);
 api.dispose();
});
test('Disposal while trust check pending cannot reopen session',async()=>{
 const gate=Promise.withResolvers(),started=Promise.withResolvers();
 class Deferred extends TrustProvider {verify(){started.resolve();return gate.promise}}
 const {api,send}=await fixture({trustProvider:new Deferred()});
 const task=send(); await started.promise;api.dispose();gate.resolve(ok());
 await task;assert.equal(api.status().phase,'closed');
});
