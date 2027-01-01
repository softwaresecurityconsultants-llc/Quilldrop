// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
async function harness(offline=false){
 const config={repositoryId:'123',workflowRef:'demo/app/.github/workflows/check.yml@refs/heads/main',commit:'b'.repeat(40)};
 const {publicKey,privateKey}=await crypto.subtle.generateKey({name:'RSASSA-PKCS1-v1_5',modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},false,['sign','verify']);
 const jwk={...await crypto.subtle.exportKey('jwk',publicKey),kid:'sample',alg:'RS256',use:'sig'};
 const trustProvider=new GitHubActionsProvider(config,async (url,init)=>{
  if(offline)throw Error('offline');
  assert.equal(String(url),issuer+'/.well-known/jwks');
  assert.equal(init.redirect,'error');
  return Response.json({keys:[jwk]});
 });

 return {trustProvider,async issue(context,override={}){
  const now=Math.floor(Date.now()/1000);
  const encode=obj=>utf(JSON.stringify(obj)).toBase64({alphabet:'base64url',omitPadding:true});
  const message=encode({kid:'sample',alg:'RS256'})+'.'+encode({iss:issuer,aud:await audience(context),iat:now,nbf:now-5,exp:now+300,sub:'demo',jti:crypto.randomUUID(),
   repository_id:config.repositoryId,workflow_ref:config.workflowRef,workflow_sha:config.commit,sha:config.commit,
   ref:'refs/heads/main',runner_environment:'github-hosted',event_name:'workflow_dispatch',...override})
  return message+'.'+new Uint8Array(await crypto.subtle.sign('RSASSA-PKCS1-v1_5',privateKey,utf(message))).toBase64({alphabet:'base64url',omitPadding:true})
 }};
}



async function attestation(mode){
 if(!mode)return {};
 if(mode==='fixture')return harness();
 assert.equal(mode,'live');
 const trustProvider=new GitHubActionsProvider(await host('actions','policy'),async()=>Response.json(await host('actions','keys')));
 return {trustProvider,issue:async c=>host('actions',await audience(c))}
}
