// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// Optional browser-only provider for the isolated Actions lab.
const issuer='https://token.actions.githubusercontent.com';
const jwks=issuer+'/.well-known/jwks';
const requireOk=ok=>{if(!ok)throw Error('GitHub workload evidence rejected')};
async function audience({id,method,sender,receiver}){
 const data=JSON.stringify(['Quilldrop Actions v1',id,method,sender,receiver]);
 return 'urn:quilldrop:pair:'+await hash(data);
}
const get=(url,init)=>fetch(url,{...init,redirect:'error',credentials:'omit'});
class GitHubActionsProvider extends TrustProvider {
 #repo; #workflow; #sha; #keys;
 constructor({repositoryId,workflowRef,commit},load=get){
  super();
  requireOk(typeof repositoryId==='string'&&/^[1-9][0-9]*$/.test(repositoryId));
  requireOk(typeof workflowRef==='string'&&/^[\w.-]+\/[\w.-]+\/\.github\/workflows\/[\w.-]+\.ya?ml@refs\/heads\/main$/.test(workflowRef));
  requireOk(typeof commit==='string'&&/^[a-f0-9]{40}$/.test(commit));
  this.#repo=repositoryId;this.#workflow=workflowRef;this.#sha=commit;
  this.#keys=load;
 }
 async verify(context){
  try{
   const token=context.external;
   requireOk(typeof token==='string'&&token.length<=16384);
   const aud=await audience(context);
   const parts=token.split('.');
   requireOk(parts.length===3&&parts.every(x=>/^[A-Za-z0-9_-]+$/.test(x)));
   const [head,body,sig]=parts;
   const h=JSON.parse(text(un64(head)));
   requireOk(h.alg==='RS256'&&typeof h.kid==='string'&&h.kid&&!('crit' in h)&&!('b64' in h));
   const response=await this.#keys(jwks,{redirect:'error',credentials:'omit',signal:AbortSignal.timeout(5000)});
   requireOk(response.ok);
   const keys=(await response.json()).keys.filter(k=>k.kid===h.kid&&k.kty==='RSA'&&k.alg==='RS256'&&k.use==='sig');
   requireOk(keys.length===1);
   const key=await crypto.subtle.importKey('jwk',keys[0],{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['verify']);
   requireOk(key.algorithm.modulusLength>=2048&&await crypto.subtle.verify('RSASSA-PKCS1-v1_5',key,un64(sig),utf(head+'.'+body)));
   const p=JSON.parse(text(un64(body))),now=Math.floor(Date.now()/1000);
   requireOk(p.iss===issuer&&typeof p.sub==='string'&&p.sub&&typeof p.jti==='string'&&p.jti);
   requireOk([p.exp,p.iat,p.nbf].every(Number.isSafeInteger)&&p.exp>now&&p.nbf<=now&&p.iat<=now&&now-p.iat<=600);
   requireOk(p.aud===aud&&p.repository_id===this.#repo&&p.workflow_ref===this.#workflow&&
    p.sha===this.#sha&&p.workflow_sha===this.#sha&&p.ref==='refs/heads/main'&&
    p.runner_environment==='github-hosted'&&p.event_name==='workflow_dispatch'&&
    (!p.job_workflow_ref||p.job_workflow_ref===this.#workflow)&&
    (!p.job_workflow_sha||p.job_workflow_sha===this.#sha));
   return {verified:true,expires:Math.min(p.exp,p.iat+600)};
  }catch{throw Error('GitHub workload evidence rejected')}
 }
}
