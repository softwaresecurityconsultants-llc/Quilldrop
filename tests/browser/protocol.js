// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
const valid=x=>typeof x==='string' && /^[0-9a-f]{64}$/.test(x)
function thread(id){
 if(typeof id!=='string'||!/^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/.test(id))throw Error('thread unavailable')
 return hash('quilldrop-thread-v2/'+id)
}
function endpoint(host){
 if(typeof host!=='string'||!(/^[a-f0-9]{32}--3000--preview[.]chatgpt[.]site$/).test(host))throw Error('unexpected host')
 return host
}
const purpose='Quilldrop thread lab v2'
async function receiver(id,host){
 const binding=await thread(id),audience=endpoint(host)
 const keys=await signer(),der=un64(keys.spki)
 const fingerprint=await hash(der)
 return {fingerprint,async answer(nonce,issued=Date.now(),pairing){
  if(!valid(nonce))throw Error('nonce')
  const body=JSON.stringify({purpose,audience,binding,nonce,fingerprint,issued,expires:issued+60000,pairing})
  return {body,key:keys.spki,signature:await keys.sign(body,true)}
 }}
}
function challenge(id,host,pin,now=Date.now()){
 return verifier(id,host,pin,now,crypto.getRandomValues(new Uint8Array(32)).toHex())
}
function shutdownReceipt(id,host,pin,nonce,signature){
 if(!valid(pin)||!valid(nonce)||!/^[A-Za-z0-9_-]{86}$/.test(signature))throw Error('binding')
 const proof=verifier(id,host,pin,Date.now(),nonce)
 return {nonce,async check(data){
  const claim=(await proof.check(data)).payload
  if(claim?.kind!=='listener-closing'||claim.ack!==await hash(signature))throw Error('binding')
  return true
 }}
}
function verifier(id,host,pin,now,nonce){
 const expected=thread(id),audience=endpoint(host)
 if(pin!==undefined&&!valid(pin))throw Error('invalid pin')
 let used=false
 return {nonce,async check(proof,time=Date.now(),verify=hostSignature){
  if(used)throw Error('already consumed')
  used=true
  const {body,key,signature}=proof
  const fp=await hash(un64(key))
  if(!await verify(proof))throw Error('signature')
  const p=JSON.parse(body)
  if(p.purpose!==purpose||p.nonce!==nonce||p.binding!==await expected||p.audience!==audience||p.fingerprint!==fp)throw Error('binding')
  if(!Number.isSafeInteger(p.issued)||p.expires!==p.issued+60000||time<now||time-now>=60000||p.issued<now-5000||p.issued>time+5000||time>=p.expires)throw Error('time')
  if(pin!==undefined&&pin!==fp)throw Error('pin')
  return {payload:p.pairing,fingerprint:fp,key:pin===undefined?'self-presented':'matched supplied pin',platformAttested:false,pairing:'QD_BLOCKED'}
 }}
}

const hostSignature=data=>host('signature',data);
