// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// SSC diagnostics v1. The customer build contains only an RSA public modulus.
const SSCReport=(()=>{
 const utf=s=>new TextEncoder().encode(s);
 const limit=4*1024*1024;
 async function recipient(config){
  if(!config||Object.keys(config).sort().join()!=='kid,n'||typeof config.n!=='string'||config.n.length!==512)throw Error('recipient');
  const n=QD.un(config.n);
  if(n.length!==384||n[0]<128||!(n[383]&1)||await QD.sha(n)!==config.kid)throw Error('recipient');
  const key=await crypto.subtle.importKey('jwk',{kty:'RSA',n:config.n,e:'AQAB'},
   {name:'RSA-OAEP',hash:'SHA-256'},false,['wrapKey']);
  return {key,kid:config.kid};
 }
 async function encrypt({key,kid},preview){
  const body=utf(preview);
  if(!body.length||body.length>limit)throw Error('size');
  const header=QD.b64(utf(JSON.stringify({alg:'RSA-OAEP-256',enc:'A256GCM',typ:'qd-diagnostics-v1',kid})));
  const cek=await crypto.subtle.generateKey({name:'AES-GCM',length:256},true,['encrypt']);
  const iv=crypto.getRandomValues(new Uint8Array(12));
  const wrapped=await crypto.subtle.wrapKey('raw',cek,key,{name:'RSA-OAEP'});
  const sealed=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:utf(header)},cek,body));
  return [header,QD.b64(wrapped),QD.b64(iv),QD.b64(sealed.subarray(0,-16)),QD.b64(sealed.subarray(-16))].join('.');
 }
 function install({events,presenter,context}){
  const modal=$('sscDialog'),save=$('sscSave'),consent=$('sscConsent'),include=$('sscMessages'),notes=$('sscNotes'),preview=$('sscPreview'),status=$('sscStatus');
  let snapshot,owner,target,busy=false,epoch=0;
  function refresh(){
   consent.checked=false;save.disabled=true;
   const report={...snapshot,description:notes.value};
   if(include.checked){
    report.conversation=(owner.transcript||[]).map(({time,label,text})=>({time,label,text}));
    report.browserMessages=events.flatMap(e=>e.reply?[{at:e.at,received:e.reply}]:e.sent?[{at:e.at,submitted:e.sent}]:[]);
   }
   const raw=JSON.stringify(report,null,2);
   const large=utf(raw).length>limit;
   preview.value=large?'Report exceeds 4 MiB. Exclude messages to reduce its size.':raw;
   consent.disabled=large||!target;
  }
  function clear(){
   epoch++;snapshot=owner=target=null;notes.value=preview.value=status.textContent='';
   consent.checked=include.checked=false;save.disabled=consent.disabled=true;
  }
  $('sscOpen').onclick=async()=>{
   if(busy||modal.open||!session)return;
   clear();const token=epoch;owner=session;
   const now=new Date().toISOString();
   snapshot={schema:'qd-diagnostics-v1',created:now,app:'com.softwaresecurityconsultants.quilldrop',
    version:'{{VERSION}}',...context(),language:navigator.language,viewport:[innerWidth,innerHeight,devicePixelRatio],
    reportedVersions:owner.reportedVersions,inbox:owner.inbox?.health,phase:owner.state,receiver:owner.method,watching:!!owner.inbox?.active,degraded:!!owner.degraded,
    checks:presenter.model().rows.map(({id,status})=>({id,status})),
    timeline:events.map(({area,ms,at,step,code,result,repeats,dom,parts,bytes,elapsed})=>
     ({at,area,step,code,result,repeats,elapsedMs:elapsed,totalMs:Math.round(ms),parts,bytes,dom}))};
   notes.disabled=include.disabled=false;
   status.textContent='Checking the SSC public key…';
   modal.showModal();refresh();
   const [metadata,verified]=await Promise.all([invoke('diagnostic_platform').catch(()=>null),recipient(/*sscRecipient*/null).catch(()=>null)]);
   if(epoch!==token||!modal.open)return;
   target=verified;
   if(metadata&&typeof metadata.os==='string')snapshot.platform={os:metadata.os,version:metadata.version,architecture:metadata.architecture};
   status.textContent=target?'SSC public key · '+target.kid:'This build has no verified SSC public key. Encrypted download is unavailable.';
   refresh();
  };
  notes.oninput=include.onchange=refresh;
  consent.onchange=()=>{save.disabled=busy||consent.disabled||!consent.checked||!target};
  modal.oncancel=e=>{if(busy)e.preventDefault()};
  $('sscClose').onclick=()=>{if(!busy)modal.close()};
  modal.onclose=clear;
  save.onclick=async()=>{
   if(!modal.open||save.disabled||busy||!target||!consent.checked||owner!==session)return;
   busy=true;save.disabled=consent.disabled=include.disabled=notes.disabled=true;
   const token=epoch,raw=preview.value;
   try{
    const encrypted=await encrypt(target,raw);
    if(token!==epoch||!modal.open||owner!==session)return;
    const name='Quilldrop-Diagnostics-'+crypto.randomUUID()+'.jwe';
    const [saved]=await invoke('save',{name,data:base64(utf(encrypted))});
    if(token===epoch){
     preview.value=notes.value='';consent.checked=include.checked=false;
     status.textContent='Saved '+saved+' in Downloads. Nothing was sent. Share only the encrypted file with SSC.';
    }
   }catch{
    if(token===epoch){
     status.textContent='Could not create the encrypted report. Check Downloads access and try again.';
     consent.checked=false;consent.disabled=include.disabled=notes.disabled=false;
    }
   }finally{busy=false}
  };
  return ()=>{if(modal.open){clear();modal.close()}};
 }
 return {install,recipient,encrypt};
})();
if(typeof module!=='undefined')module.exports=SSCReport;
