// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
const Q=globalThis.QD;
const base64=bytes64;
test('Fixed JOSE headers, nonexportable secrets and independent OpenSSL and Rust primitives',async()=>{
 const sender=await Q.generate();
 assert.equal(sender.sign.extractable,false);
 assert.equal(sender.unwrap.extractable,false);
 const spki=await host('rsa');
 const receiver=await Q.publicKeys(sender.key.split('.')[0]+'.'+Q.b64(un64(spki)));
 const raw=await Q.seal(sender,receiver,'session',{kind:'fixture',body:'sample'});
 const [h,k,i,b,t]=raw.split('.');
 assert.deepEqual(JSON.parse(Q.text(Q.un(h))),{alg:'RSA-OAEP-256',enc:'A256GCM',cty:'JWS'});
 const jws=await host('jws',{raw,public:sender.key.split('.')[0]});
 const [header,payload,sig]=jws.split('.');
 assert.equal(Q.text(Q.un(header)),'{"alg":"ES256"}');
 assert.equal(JSON.parse(Q.text(Q.un(payload))).body,'sample');
});
for(const method of ['01-java21']){
 test(method+' · receiver pin, keyword, wrong session, replay, receipt challenge and key release',async()=>{
  const anchor=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign','verify']);
  const pin=base64(await crypto.subtle.exportKey('raw',anchor.publicKey));
  const api=await createSession({method,receiverPin:pin});
  const peer=await Q.generate(),invite=JSON.parse(api.invitation);
  const client=await Q.publicKeys(invite.key);
  const payload=await Q.verify(client,invite.signature);
  assert.equal(payload.id,api.id);
  assert.equal(payload.method,method);
  assert.equal(client.fp,api.fingerprint);
  const seal=(data,id=api.id)=>Q.seal(peer,client,id,data);
  const expires=Math.floor(Date.now()/1000)+600;
  const statement=['Quilldrop receiver v1',api.id,client.fp,peer.fp,expires].join('\n');
  const signature=base64(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},anchor.privateKey,Q.utf(statement)));
  const proof=async ready=>({format:'qd2',key:peer.key,proof:await seal({kind:'proof',method,ready,expires:payload.expires})});
  const accept=x=>api.pair('proof',JSON.stringify(x));
  const correct=await proof('QD_READY_'+Number(method.slice(0,2)));
  await assert.rejects(accept(correct));
  await assert.rejects(accept({...correct,attestation:{expires:expires-1,signature}}));
  await assert.rejects(accept({...await proof('QD_READY_9'),attestation:{expires,signature}}));
  assert.equal((await accept({...correct,attestation:{expires,signature}})).paired,false);
  assert.equal((await api.pair('fingerprint','F'.repeat(64))).paired,false);
  assert.equal((await api.pair('fingerprint',peer.fp)).paired,true);
  await assert.rejects(api.prepare('bad',[new File(['x'],'../bad')]));
  await assert.rejects(api.prepare('bad',Array(21).fill(new File(['x'],'one.txt'))));
  const a=api.commit(await api.prepare('test'));
  const {n,uid}=await Q.open(peer,client,api.id,await a.parts[0].blob.text(),'request');
  const d={kind:'reply',n,uid,body:'yes',files:[]};
  await assert.rejects(api.openReply(await seal(d,'different')));
  await assert.rejects(api.openReply(await seal({...d,uid:'wrong'})));
  await assert.rejects(api.openReply(await seal({...d,files:[{name:'../escape',data:''}]})));
  const r=await seal(d);
  assert.equal((await api.openReply(r)).body,'yes');
  assert.equal(await api.openReply(await seal(d)),undefined);
  const end=api.beginEnd(await api.prepareEnd('end'));
  const {nonce}=await Q.open(peer,client,api.id,await end.parts[0].blob.text(),'end');
  await assert.rejects(api.acceptReceipt(await seal({kind:'cleanup',nonce:'bad',removed:true})));
  assert.ok(await api.acceptReceipt(await seal({kind:'cleanup',nonce,removed:true})));
  assert.equal(api.status().hasKey,false);
 });
}
