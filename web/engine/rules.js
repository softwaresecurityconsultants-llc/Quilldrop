// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// Transfer limits and selector rules cannot supply scripts, URLs or trust settings.
globalThis.QDRules=(()=>{
 const valid=x=>{if(!x)throw Error('Invalid compatibility data')};
 const exact=(x,keys)=>valid(x&&Object.keys(x).sort().join(',')===keys);
 function settings(x){
  exact(x,'maxFiles,partSize,paths');
  valid(Number.isInteger(x.maxFiles)&&x.maxFiles>=1&&x.maxFiles<=20);
  valid(Number.isInteger(x.partSize)&&x.partSize>=1000000&&x.partSize<=32000000);
  valid(Array.isArray(x.paths)&&x.paths.length>0&&x.paths.length<=8);
  valid(x.paths.every(p=>typeof p==='string'&&/^[a-z0-9_-]{1,32}(\/[a-z0-9_-]{1,32}){0,2}$/.test(p)));
  return Object.freeze({...x,paths:Object.freeze([...x.paths])});
 }
 function pattern(x){
  return new RegExp('^https://chatgpt[.]com/(?:'+settings(x).paths.join('|')+')/([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$');
 }
 const decode=s=>Uint8Array.from(atob(s),x=>x.charCodeAt(0));
 async function authenticate(raw,key,purpose,limit=8192){
  valid(typeof raw==='string'&&new TextEncoder().encode(raw).length<=limit);
  const envelope=JSON.parse(raw);
  exact(envelope,'payload,signature');
  valid(typeof envelope.payload==='string'&&typeof envelope.signature==='string');
  const pub=await crypto.subtle.importKey('spki',decode(key),{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
  valid(await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},pub,decode(envelope.signature),
   new TextEncoder().encode(purpose+'\n'+envelope.payload)));
  return JSON.parse(envelope.payload);
 }
 function browserSettings(x){
  exact(x,'loginLabels,'+(Object.hasOwn(x,'moreLabels')?'moreLabels,':'')+'openLabels,receiptLabels,replyLabels,revision,saveLabels,schema,selectors,sendLabels');
  valid(x.schema==='v1'&&Number.isSafeInteger(x.revision)&&x.revision>0);
  exact(x.selectors,'account,assistant,attachment,attention,busy,codex,composer,editor,error,file,fileLink,fileMenu,fileTitle,history,link,login,loginControls,saveItem,send,upload,user');
  for(const v of Object.values(x.selectors)){
   valid(typeof v==='string'&&v.length<=400&&v.trim()&&!/[{};:\\<>`]/.test(v));
   if(typeof document!=='undefined')document.createDocumentFragment().querySelector(v);
  }
  for(const a of [...(Object.hasOwn(x,'moreLabels')?[x.moreLabels]:[]),x.loginLabels,x.sendLabels,x.receiptLabels,x.replyLabels,x.openLabels,x.saveLabels])valid(Array.isArray(a)&&a.length&&a.length<=20&&a.every(v=>typeof v==='string'&&/^[a-z0-9 -]{1,60}$/.test(v)));
  // Rules may describe file controls, never substitute an approval action.
  for(const a of [...(Object.hasOwn(x,'moreLabels')?[x.moreLabels]:[]),x.receiptLabels,x.replyLabels,x.openLabels,x.saveLabels,x.sendLabels])
   valid(a.every(v=>!/(^| )(approve|allow|accept|confirm|authorize|login|sign in|delete|run|execute)( |$)/.test(v)));
  return x;
 }
 async function verify(raw,key,now,browser=false){
  const r=await authenticate(raw,key,'Quilldrop rules v1');
  exact(r,'expires,issued,revision,settings');
  valid(Number.isSafeInteger(r.revision)&&r.revision>0&&Number.isSafeInteger(r.issued)&&Number.isSafeInteger(r.expires));
  valid(r.issued<=now&&now<r.expires&&r.expires>r.issued&&r.expires-r.issued<=90*86400);
  if(browser)valid(r.settings.revision===r.revision);
  return {...r,settings:browser?browserSettings(r.settings):settings(r.settings)};
 }
 // Publisher-controlled text only. Validate against this build's sections,
 // template variables and localization keys before allowing any replacement.
 function contentSettings(x,base,parse){
  exact(x,'automatic,locales,prompts,schema');
  valid(x.schema==='v1');
  const text=(v,max)=>valid(typeof v==='string'&&v.trim()&&v.length<=max&&!/[\u0000-\u0008\u000b-\u001f\u007f\u202a-\u202e\u2066-\u2069]/.test(v));
  function matching(value,model){
   if(typeof model==='string'){
    text(value,600);valid(!/[<>\n]/.test(value));return;
   }
   valid(value&&typeof value==='object'&&!Array.isArray(value));
   exact(value,Object.keys(model).sort().join(','));
   for(const k of Object.keys(model))matching(value[k],model[k]);
  }
  matching(x.locales,base.locales);
  for(const l of Object.values(x.locales))valid(l.schema==='v1');
  text(x.automatic,2000);text(x.prompts,65536);
  const expected=parse(base.prompts),sections=parse(x.prompts);
  exact(sections,Object.keys(expected).sort().join(','));
  const markers=v=>[...new Set(v.match(/\{[a-zA-Z0-9_]+\}|QD_[A-Z0-9_]+/g)||[])].sort().join(',');
  for(const k of Object.keys(expected))valid(sections[k].trim()&&markers(sections[k])===markers(expected[k]));
  valid(markers(x.automatic)===markers(base.automatic)&&x.automatic.includes('3000'));
  valid(sections.setup.includes('java -jar Receiver.jar bridge')&&sections.intro.includes('{verification}'));
  return x;
 }
 async function verifyContent(raw,key,now,base,parse){
  const r=await authenticate(raw,key,'Quilldrop content v1',131072);
  exact(r,'expires,issued,revision,settings');
  valid(Number.isSafeInteger(r.revision)&&r.revision>0&&Number.isSafeInteger(r.issued)&&Number.isSafeInteger(r.expires));
  valid(r.issued<=now&&now<r.expires&&r.expires>r.issued&&r.expires-r.issued<=90*86400);
  contentSettings(r.settings,base,parse);
  return r;
 }
 return {verifyContent,contentSettings,verify,browserSettings,settings,pattern};
})();
