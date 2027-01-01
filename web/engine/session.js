// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// One protocol implementation shared by the desktop, browser and headless adapters.
// Secrets, routing identifiers and verification state never enter the view model.
globalThis.createQuilldrop = function createQuilldrop(registry) {
 const L=globalThis.QD;
 const encode=text=>new TextEncoder().encode(text);
 const check=(ok,msg)=>{if(!ok)throw Error(msg)};
 const validRoot=root=>typeof root==='string' && root.length<=240 &&
  /^(\/[A-Za-z0-9_.-]+)+$/.test(root) && !root.split('/').some(v=>v==='.'||v==='..');
 const {partSize=32000000,maxFiles=20}=registry.limits||{};
 check(Number.isInteger(partSize)&&partSize>=1000000&&partSize<=32000000&&Number.isInteger(maxFiles)&&maxFiles>=1&&maxFiles<=20,'Invalid file limits');
 const limits=Object.freeze({maxBytes:partSize*20-400000,partSize,maxFiles,maxText:262144});

 async function createSession({browserRequired=false,method=registry.defaultMethod,storageRoot='/dev/shm',identityFor,receiverPin=null,trustProvider=null}={}) {
  check(registry.methods.includes(method),'Unknown method');
  check(validRoot(storageRoot),'Invalid temporary storage root');
  const id=crypto.randomUUID();
  let me=await L.generate();
  const fingerprint=me.fp,tag='Quilldrop-'+fingerprint.slice(0,16).toLowerCase();
  const chatLabel=('QD-'+fingerprint.slice(0,4)+'-'+fingerprint.slice(4,8)).toUpperCase();
  const [identity,pin]=identityFor?await identityFor({id,fingerprint}):[null,null];
  check(!pin||!receiverPin||pin===receiverPin,'Conflicting receiver pins');
  receiverPin=receiverPin||pin;
  const verifyTrust=globalThis.QuilldropTrust.policy(receiverPin,trustProvider);
  const expires=Math.floor(Date.now()/1000)+604800;
  const fields={format:'qd2',method,id,key:me.key,expires,identity:identity??null};
  const invitation=JSON.stringify({...fields,signature:await L.sign(me,fields)});
  function live(){check(Date.now()/1000<expires,'Session expired')}
  let phase='pairing',peer=null,peerFingerprint=null,proof,expiry,nonce;
  const fingerprints=new Map(),requests=new Map(),seen=new Set(),drafts=new WeakMap(),ends=new WeakMap();
  const requirePhase=(...valid)=>check(valid.includes(phase),'Invalid session state');
  const pending=()=>[...requests.values()].some(r=>!r.answered);
  function release(){
   me=peer=proof=nonce=null;
   fingerprints.clear();requests.clear();seen.clear();
   phase='closed';
  }
  function status(){
   return {phase,peerFingerprint,hasKey:!!me,fingerprintCount:fingerprints.size,
    pending:[...requests].filter(([,r])=>!r.answered).map(([n])=>n)};
  }
  // Correlation tokens let a file provider retire only the exact matched inputs.
  async function pair(kind,raw,options){
   check(!browserRequired,'Browser challenge required');
   return pairFile(kind,raw,options);
  }
  async function pairBrowser(data,{current=()=>true}={}){
   requirePhase('pairing');
   check(browserRequired&&data.id===id&&data.method===method&&data.ready==='QD_READY_'+Number(method.slice(0,2)),'Wrong challenge');
   fingerprints.clear();peer=peerFingerprint=proof=null;
   await pairFile('proof',data.proof,{current});
   if(current())return pairFile('fingerprint',data.fingerprint,{current});
  }
  async function pairFile(kind,raw,{token,current=()=>true}={}){
   requirePhase('pairing');
   check(typeof raw==='string'&&raw.length<=65536,'Invalid pairing file');
   if(!current())return;
   if(kind==='fingerprint'){
    const fp=raw.trim().toUpperCase();
    check(/^(?:[A-F0-9]{40}|[A-F0-9]{64})$/.test(fp),'Invalid fingerprint');
    fingerprints.set(fp,token);
   } else {
    check(kind==='proof','Unknown pairing input');
    live();
    const response=JSON.parse(raw);
    check(response.format==='qd2','Wrong version');
    const candidate=await L.publicKeys(response.key);
    const verified=await L.open(me,candidate,id,response.proof,'proof');
    check(verified.expires===expires&&verified.method===method&&verified.ready==='QD_READY_'+Number(method.slice(0,2)),'Wrong invitation');
    if(!current()||phase!=='pairing')return;
    const until=await verifyTrust({id,method,sender:fingerprint,receiver:candidate.fp,
     attestation:response.attestation,external:response.external});
    if(!current()||phase!=='pairing')return;
    expiry=until;
    peer=candidate;peerFingerprint=peer.fp;proof=token;
   }
   if(!peer||!fingerprints.has(peerFingerprint))return {paired:false};
   live();
   if(expiry<=Date.now()/1000){
    peer=peerFingerprint=proof=null;
    throw Error('Receiver proof expired');
   }
   const matched=[proof,fingerprints.get(peerFingerprint)];
   fingerprints.clear();proof=null;phase='active';
   return {paired:true,matched};
  }
  // Preparing a draft consumes no sequence number. Only commit registers its UID.
  async function prepare(body,files=[]){
   requirePhase('active');
   check(typeof body==='string'&&!/-----BEGIN [^\n]*PRIVATE KEY/.test(body)&&
    encode(body).length<=limits.maxText,'Invalid message');
   const n=requests.size+1,number=String(n).padStart(4,'0'),uid=crypto.randomUUID();
   live();const prefix=tag+'-request-'+number;
   check(files.length<=limits.maxFiles&&files.reduce((n,f)=>n+f.size,0)<=limits.maxBytes,'Attachment limit exceeded');
   const parts=await L.prepare(me,peer,id,body,files,n,uid,prefix,partSize);
   requirePhase('active');
   const draft=Object.freeze({n,number,parts});
   drafts.set(draft,uid);
   return draft;
  }
  function commit(draft){
   requirePhase('active');live();
   check(drafts.has(draft)&&draft.n===requests.size+1,'Stale or foreign draft');
   requests.set(draft.n,{uid:drafts.get(draft),answered:false});
   drafts.delete(draft);
   return draft;
  }
  async function openReply(raw,{current=()=>true,expected}={}){
   requirePhase('active','ending','draining');
   const d=await L.open(me,peer,id,raw,'reply');
   check(Number.isSafeInteger(d.n)&&typeof d.uid==='string'&&typeof d.body==='string'&&encode(d.body).length<=262144&&Array.isArray(d.files)&&d.files.length<=8,'Invalid reply');
   const route={kind:'reply',refs:[{n:d.n,uid:d.uid}]};
   let total=0;
   const packet={route,body:d.body,files:d.files.map(f=>{
    L.validName(f.name);const bytes=L.un(f.data);total+=bytes.length;
    check(total<=5242880,'Oversize reply');return {name:f.name,bytes};
   })};
   if(!current())return;
   check(route?.kind==='reply'&&route.refs.every(r=>requests.get(r.n)?.uid===r.uid),'Unexpected reply');
   if(expected!==undefined)check(route.refs.length===1&&route.refs[0].n===expected,'Wrong request');
   const hash=d.uid;
   if(!current()||phase==='closed'||seen.has(hash))return;
   seen.add(hash);
   for(const ref of route.refs)requests.get(ref.n).answered=true;
   if(phase==='draining'&&!pending())release();
   return packet;
  }
  // A canceled native drag must not end the conversation.
  async function prepareEnd(instructions){
   requirePhase('active');
   const challenge=crypto.randomUUID();
   const signed=await L.seal(me,peer,id,{kind:'end',nonce:challenge,instructions});
   requirePhase('active');
   const result=Object.freeze({parts:[{name:tag+'-end.asc',blob:new Blob([signed],{type:'text/plain'})}]});
   ends.set(result,challenge);
   return result;
  }
  function beginEnd(end){
   requirePhase('active');
   check(ends.has(end),'Unknown end request');
   nonce=ends.get(end);phase='ending';
   return end;
  }
  async function acceptReceipt(raw,{current=()=>true}={}){
   requirePhase('ending');
   check(typeof raw==='string'&&raw.length<=65536,'Invalid receipt');
   const d=await L.open(me,peer,id,raw,'cleanup');
   check(d.nonce===nonce&&d.removed===true,'Wrong receipt');
   if(!current()||phase!=='ending')return false;
   if(pending())phase='draining';
   else release();
   return true;
  }
  async function acknowledge(nonce){
   requirePhase('active');
   check(/^[a-f0-9]{64}$/.test(nonce),'Invalid challenge');
   return (await L.sign(me,{purpose:'Quilldrop preview accepted v1',id,nonce,receiver:peer.fp})).split('.')[2];
  }
  return Object.freeze({acknowledge,id,method,storageRoot,fingerprint,tag,chatLabel,invitation,mac:identity?.public,
   requiresPin:!!receiverPin,status,pair,pairBrowser,prepare,commit,openReply,prepareEnd,beginEnd,acceptReceipt,dispose:release});
 }
 return Object.freeze({createSession,limits,validRoot,validName:L.validName,defaultMethod:registry.defaultMethod});
};
