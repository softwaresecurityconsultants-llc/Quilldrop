// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// Called only after QD2 possession and invitation checks. No UI or transport.
globalThis.QuilldropTrust=(()=>{
 const check=(ok,msg)=>{if(!ok)throw Error(msg)};
 const now=()=>Date.now()/1000;
 const bytes=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
 class TrustProvider {
  async verify(context){throw Error('TrustProvider.verify is required')}
 }
 class PinnedKeyProvider extends TrustProvider {
  #pin;
  constructor(pin){super();this.#pin=pin}
  async verify({id,sender,receiver,attestation}){
   const {signature,expires}=attestation||{};
   check(valid(expires),'Missing or invalid receiver attestation');
   const key=await crypto.subtle.importKey('raw',bytes(this.#pin),{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
   const stmt=['Quilldrop receiver v1',id,sender,receiver,expires].join('\n');
   const ok=await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,bytes(signature),new TextEncoder().encode(stmt));
   check(ok,'Untrusted receiver');
   return {verified:true,expires};
  }
 }
 function valid(t){return Number.isSafeInteger(t)&&t>now()&&t<=now()+900}
 function policy(pin,extra){
  const providers=[];
  if(pin)providers.push(new PinnedKeyProvider(pin));
  if(extra!==null)providers.push(extra);
  const checks=providers.map(p=>{
   check(typeof p?.verify==='function','Invalid trust provider');
   return p.verify.bind(p);
  });
  return async context=>{
   let expires=Infinity;
   for(const verify of checks){
    const {verified,expires:until}=await verify(Object.freeze(context))||{};
    check(verified===true&&valid(until),'Receiver trust check failed');
    expires=Math.min(expires,until);
   }
   return expires;
  };
 }
 return Object.freeze({TrustProvider,PinnedKeyProvider,policy});
})();
