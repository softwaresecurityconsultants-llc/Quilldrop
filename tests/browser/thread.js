// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
const id=crypto.randomUUID(),origin='a'.repeat(32)+'--3000--preview.chatgpt.site';
const r=await receiver(id,origin),other=await receiver(id,origin);
const run=async(pin,signer=r)=>{const c=challenge(id,origin,pin);return c.check(await signer.answer(c.nonce))};
test('matched key lacks platform evidence',async()=>assert.equal((await run(r.fingerprint)).platformAttested,false));
test('different self-presented key claims identical thread and origin',async()=>assert.equal((await run(undefined,other)).key,'self-presented'));
test('independent pin rejects second signer',()=>assert.rejects(run(r.fingerprint,other),/pin/));
test('replacing the supplied pin does not enable pairing',async()=>assert.equal((await run(other.fingerprint,other)).pairing,'QD_BLOCKED'));
test('no thread available',()=>assert.throws(()=>thread(undefined)));
test('invalid pin',()=>assert.throws(()=>challenge(id,origin,'')));
for(const bad of [origin+'.invalid',origin+'@localhost',origin.replace('3000','80'),'http://'+origin])test('unexpected audience '+bad,()=>assert.throws(()=>endpoint(bad)));
for(const [label,s] of [['thread',await receiver(crypto.randomUUID(),origin)],['origin',await receiver(id,origin.replace(/^a/,'b'))]])test('wrong '+label,async()=>{const c=challenge(id,origin);await assert.rejects(c.check(await s.answer(c.nonce)),/binding/)});
test('replayed response',async()=>{const c=challenge(id,origin),p=await r.answer(c.nonce);await c.check(p);await assert.rejects(c.check(p),/consumed/)});
test('other nonce',async()=>{const c=challenge(id,origin);await assert.rejects(c.check(await r.answer('0'.repeat(64))),/binding/)});
for(const [label,delta] of [['expired',-65000],['future',10000]])test(label,async()=>{const t=Date.now(),c=challenge(id,origin,undefined,t);await assert.rejects(c.check(await r.answer(c.nonce,t+delta),t),/time/)});
for(const field of ['body','signature','key'])test('modified '+field,async()=>{const c=challenge(id,origin),a=await r.answer(c.nonce);a[field]=(await other.answer(c.nonce))[field];await assert.rejects(c.check(a))});
test('eight roots only',async()=>assert.equal(await host('roots'),8));
test('local TLS control, rejection and redirect refusal',async()=>{
 const c=challenge(id,origin,r.fingerprint);
 assert.equal((await c.check(await host('https',await r.answer(c.nonce)))).key,'matched supplied pin')
});
for(const mode of ['valid','wrong pin','symlink','oversize','partial only','malformed']){
 test('download '+mode,async()=>{
  const c=challenge(id,origin,mode==='wrong pin'?'0'.repeat(64):r.fingerprint);
  const data=JSON.stringify(await r.answer(c.nonce));
  const found=await host('collect',{mode,data,nonce:c.nonce});
  if(['valid','wrong pin'].includes(mode)){
   assert.equal(data,found.data);const result=c.check(JSON.parse(found.data));
   if(mode==='valid')assert.equal((await result).platformAttested,false);
   else await assert.rejects(result,/pin/)
  }else assert.equal(found,mode==='partial only'?'timeout':'file')
 })
}
test('receipt matches acknowledgment and records verified bytes',async()=>{
 const c=challenge(id,origin,r.fingerprint),sig='b'.repeat(86);
 const data=JSON.stringify(await r.answer(c.nonce,Date.now(),{kind:'listener-closing',ack:await hash(sig)}));
 const found=await host('collect',{mode:'shutdown',nonce:c.nonce,data});
 const check=s=>shutdownReceipt(id,origin,r.fingerprint,c.nonce,s).check(JSON.parse(found.data));
 assert.equal(await check(sig),true);assert.equal(found.digest,await hash(data));assert.ok(found.inode&&found.modified);
 await assert.rejects(check('c'.repeat(86)),/binding/)
})
