// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// Public receiver packaging and templates. Host services are injected by the adapter.
globalThis.createQuilldropPackages=function({assets,signSetup,readPrompts}){
const first=globalThis.QuilldropCodex.first;
const encode=t=>new TextEncoder().encode(t);
const decode=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
// RFC 1924 alphabet for the optional Base85 paste.
function ascii85(bytes){
 const alphabet='0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~';
 let out='';
 for(let pos=0;pos<bytes.length;pos+=4){
  let n=0,block='';
  for(let i=0;i<4;i++)n=n*256+(bytes[pos+i]??0);
  for(let i=0;i<5;i++){block=alphabet[n%85]+block;n=Math.floor(n/85)}
  out+=block.slice(0,Math.min(5,bytes.length-pos+1));
 }
 return out;
}
async function zip(files){
 const chunks=[],index=[];
 let offset=0;
 const little=(n,len=4)=>Array.from({length:len},(_,i)=>(n>>>(8*i))&255);
 const table=Array.from({length:256},(_,c)=>{
   for(let i=0;i<8;i++)c=(c>>>1)^((c&1)?0xedb88320:0);
   return c;
 });
 for(const [name,bytes] of Object.entries(files)){
   const key=encode(name);
   let crc=-1;
   for(const b of bytes)crc=(crc>>>8)^table[(crc^b)&255];
   let stored=bytes,method=0;
   if(typeof CompressionStream==='function'){
    const stream=new Blob([bytes]).stream().pipeThrough(new CompressionStream('deflate'));
    // ZIP needs raw DEFLATE without the zlib header and checksum.
    const compressed=new Uint8Array(await new Response(stream).arrayBuffer()).subarray(2,-4);
    if(compressed.length<bytes.length){stored=compressed;method=8}
   }
   const meta=[20,0,0,0,method,0,0,0,33,0,...little(~crc),...little(stored.length),...little(bytes.length),...little(key.length,2),0,0];
   const head=Uint8Array.of(80,75,3,4,...meta,...key);
   chunks.push(head,stored);
   index.push(Uint8Array.of(80,75,1,2,20,0,...meta,...new Array(10).fill(0),...little(offset),...key));
   offset+=head.length+stored.length;
 }
 const count=little(index.length,2);
 return new Blob([...chunks,...index,Uint8Array.of(80,75,5,6,0,0,0,0,...count,...count,
    ...little(index.reduce((n,b)=>n+b.length,0)),...little(offset),0,0)],{type:'application/zip'});
}
async function templatesFor(s){
 const defaults=assets[s.method].defaults;
 const sections=parsePrompts(readPrompts?await readPrompts(s.method):defaults);
 return sections;
}
function parsePrompts(text){
 const sections=Object.create(null);
 let key;
 for(const line of text.replace(/^\uFEFF/,'').split(/\r?\n/)){
  const heading=/^\[([a-z]+)\]\s*$/.exec(line);
  if(heading){
   key=heading[1];
   if(key in sections)throw Error('Duplicate section');
   sections[key]='';
  }else if(key)sections[key]+=line+'\n';
  else if(line.trim())throw Error('Expected section');
 }
 const allowed=new Set(['id','tag','fingerprint','number','count','batch','reason','storageRoot','verification','packageName']);
 for(const value of Object.values(sections)){
  for(const [,marker] of value.matchAll(/\{([a-zA-Z0-9_]+)\}/g)){
   if(!allowed.has(marker))throw Error('Unknown placeholder');
  }
 }
 const required={setup:['id','tag','fingerprint'],request:['id','tag','number','batch'],end:['id','tag'],single:[],multiple:['count']};
 for(const [name,fields] of Object.entries(required)){
  if(!sections[name]?.trim())throw Error('Missing section');
  sections[name]=sections[name].trim();
  if(fields.some(field=>!sections[name].includes('{'+field+'}')))throw Error('Missing placeholder');
 }
 if(sections.intro!==undefined){
  sections.intro=sections.intro.trim();
  if(!sections.intro.includes('{fingerprint}'))throw Error('Missing introduction fingerprint');
 }
 return sections;
}
async function promptFor(s,kind,{number,reason,count=1}={}){
 // This public preflight never expands invitation fields or local overrides.
 if(kind==='compatibility')return first+parsePrompts(assets[s.method].defaults).compatibility.trim().replaceAll('{storageRoot}',s.storageRoot);
 const prompts=await templatesFor(s);
 const values={id:s.id,tag:s.tag,reason,fingerprint:s.fingerprint,storageRoot:s.storageRoot,number,count};
 const expand=text=>text.replaceAll('/dev/shm','{storageRoot}').replace(/\{([a-zA-Z]+)\}/g,(_,key)=>{
  if(!Object.hasOwn(values,key)||values[key]===undefined)throw Error('Unknown placeholder');
  return String(values[key]);
 });
 values.batch=expand(count>1?prompts.multiple:prompts.single);
 if(kind==='retry'){
  const template=(prompts.retry??parsePrompts(assets[s.method].defaults).retry).trim();
  if(!template.includes('{fingerprint}')||!template.includes('{reason}'))throw Error('Check retry template');
  return expand(template);
 }
 if(kind==='setup'){
  const defaults=parsePrompts(assets[s.method].defaults);
  if(!prompts.setup.includes("java Receiver.java bridge")||!prompts.intro?.includes("Session fingerprint"))Object.assign(prompts,defaults);
  const intro=prompts.intro?.includes('{verification}')&&prompts.intro.includes('{packageName}')?prompts.intro:defaults.intro;
  return {
  intro:(verification,packageName)=>{values.packageName=packageName;values.verification=verification;return expand(intro)},
  instructions:first+expand(prompts.setup),
  welcome:expand((prompts.welcome??parsePrompts(assets[s.method].defaults).welcome).trim())
 };
 }
 return expand(prompts[kind]??parsePrompts(assets[s.method].defaults)[kind]);
}
// This exact Java 11 fragment is compiled by tests/setup-verifier.sh.
const sec1Example=`static PublicKey decode(byte[] b) throws GeneralSecurityException {
 if(b.length!=65 || b[0]!=4) throw new InvalidKeyException();
 var params=AlgorithmParameters.getInstance("EC");
 params.init(new ECGenParameterSpec("secp256r1"));
 var spec=params.getParameterSpec(ECParameterSpec.class);
 var x=new BigInteger(1,b,1,32);
 var y=new BigInteger(1,b,33,32);
 var c=spec.getCurve();
 var p=((ECFieldFp)c.getField()).getP();
 if(x.compareTo(p)>=0 || y.compareTo(p)>=0 ||
    !y.pow(2).subtract(x.pow(3).add(c.getA().multiply(x)).add(c.getB())).mod(p).equals(BigInteger.ZERO))
  throw new InvalidKeyException();
 return KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(new ECPoint(x,y),spec));
}`;
async function signedIntro(s,file,digest){
 if(!s.mac)return '';
 if(file.proof?.digest!==digest){
  const proof=await signSetup(digest);
  if(proof.public!==s.mac||!/^[A-Za-z0-9+/]{87}=$/.test(proof.public)||
     !/^[A-Za-z0-9+/]{90,98}={0,2}$/.test(proof.signature))throw Error('Signing failed');
  file.proof={digest,signature:proof.signature};
 }
 return [
  'ZIP SHA-256 '+digest,
  'Mac signing P-256 key (Base64 SEC1) '+s.mac,
  'Signature (Base64 DER) '+file.proof.signature,
  'Use '+'Java 11+ source launcher'+' before opening the ZIP. Match SHA-256, then verify ECDSA-SHA256 over UTF-8 "Quilldrop setup ZIP v1" + LF + lowercase hex digest (no final LF). Enforce QUILLDROP_MAC_PUBLIC if set, otherwise identity is unconfirmed. Before extraction, check invitation.json identity.public against the key and verify the session fingerprint from the same bytes. Extract only unique safe files (64 max, 2 MiB total) into a fresh folder.',
  'Stop on any failed check, invalid input or uncertain cause. Only before extraction, automatically correct proven local verifier implementation or compiler errors, or retry a transient tool failure (once). At most two retries total. Restart all checks with identical inputs. Never retry a failed signature or change verification rules.',
  'Use this decoder on Base64-decoded uncompressed SEC1 bytes (no X.509 wrapper). Import java.security.*, java.security.spec.* and java.math.BigInteger.',
  sec1Example
 ].join('\n')+'\n';
}
const cache=new WeakMap();
async function setup(s,template){
 if(s.status().phase!=='pairing')throw Error('Session already paired or closed');
 template=template??await promptFor(s,'setup');
 const file={proof:cache.get(s)};
 const files=Object.fromEntries(Object.entries(assets[s.method].files).map(([k,v])=>[k,typeof v==='string'?decode(v):v]));
 if(!files['Receiver.java']?.length||Object.keys(files).some(name=>/\.(jar|class)$/i.test(name)))
  throw Error('Setup requires Receiver.java source only');
 files['profile.json']=encode(JSON.stringify({storageRoot:s.storageRoot}));
 files['invitation.json']=encode(s.invitation);
 const blob=await zip({...files,'README.txt':encode(template.instructions+'\n')});
 const bytes=new Uint8Array(await blob.arrayBuffer());
 const hash=new Uint8Array(await crypto.subtle.digest('SHA-256',bytes));
 const digest=Array.from(hash,b=>b.toString(16).padStart(2,'0')).join('');
 const guard=await signedIntro(s,file,digest);
 if(file.proof)cache.set(s,file.proof);
 file.parts=[{name:s.tag+'-Setup-'+digest.slice(0,16)+'.zip',blob}];
 let verification='Check the ZIP hash.';
 let checksum='ZIP SHA-256 '+digest;
 if(guard){
  verification='Verify the ZIP hash and signature.';
  checksum=guard;
 }
 verification+=' Wait for verification to succeed before extracting into a fresh folder or running Receiver.java.';
 verification+=' On ZIP hash or signature mismatch, stop without extracting and reply exactly QD_BLOCKED_1 VERIFY';
 verification+='\nIf the verified ZIP will not open or extract, stop and reply exactly QD_BLOCKED_1 FILES';
 const introduction=first+s.chatLabel+' · '+template.intro(verification,file.parts[0].name)+'\n'+checksum;
 // Large verified runtimes use the existing ZIP workflow instead of an oversized paste.
 let welcome=introduction.replace(/·/g,'|'),inlineSetup=false;
 if(bytes.length<15000){
  const payload=ascii85(bytes);
  const candidate=first+s.chatLabel+' | '+file.parts[0].name+'\n'+template.welcome+'\nZIP bytes: '+bytes.length+'\nSHA-256: '+digest+'\n'+guard+'-----BEGIN QUILLDROP ZIP-----\n'+payload+'\n-----END QUILLDROP ZIP-----\n';
  if(candidate.length<=20000){welcome=candidate;inlineSetup=true;}
 }
 return {introduction,parts:file.parts,welcome,inlineSetup};
}
return Object.freeze({promptFor,parsePrompts,setup});
};
