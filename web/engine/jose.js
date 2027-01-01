// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// Fixed JOSE profile shared by Web Crypto clients and Node. No algorithm negotiation.
globalThis.QD=(()=>{
 const c=crypto.subtle, utf=s=>new TextEncoder().encode(s),text=b=>new TextDecoder('utf8',{fatal:true}).decode(b);
 const check=x=>{if(!x)throw Error('Invalid Quilldrop input')};
 function b64(bytes){
  if(typeof Buffer!=='undefined')return Buffer.from(bytes).toString('base64url');
  let r='';bytes=new Uint8Array(bytes);
  for(let i=0;i<bytes.length;i+=16383)r+=btoa(String.fromCharCode(...bytes.subarray(i,i+16383)));
  return r.replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
 }
 function un(s){
  check(typeof s==='string'&&/^[a-zA-Z0-9_-]*$/.test(s));
  const b=typeof Buffer!=='undefined'?new Uint8Array(Buffer.from(s,'base64url')):Uint8Array.from(atob(s.replaceAll('-','+').replaceAll('_','/')),x=>x.charCodeAt(0));
  check(b64(b)===s);return b;
 }
 const sha=async b=>Array.from(new Uint8Array(await c.digest('SHA-256',b)),x=>x.toString(16).padStart(2,'0')).join('').toUpperCase();
 const ec={name:'ECDSA',namedCurve:'P-256'},sig={name:'ECDSA',hash:'SHA-256'},rsa={name:'RSA-OAEP',hash:'SHA-256'};
 const signed=b64(utf('{"alg":"ES256"}')), encrypted=b64(utf('{"alg":"RSA-OAEP-256","enc":"A256GCM","cty":"JWS"}'));
 async function publicKeys(key){
  const [a,b,...other]=key.split('.');
  check(!other.length&&key.length<1024);
  const verify=await c.importKey('spki',un(a),ec,false,['verify']);
  const wrap=await c.importKey('spki',un(b),rsa,false,['encrypt']);
  check(wrap.algorithm.modulusLength===3072&&b64(wrap.algorithm.publicExponent)==='AQAB');
  return {key,verify,wrap,fp:await sha(utf('Quilldrop keys v2\n'+key))};
 }
 async function generate(){
  const a=await c.generateKey(ec,false,['sign','verify']);
  const b=await c.generateKey({...rsa,modulusLength:3072,publicExponent:Uint8Array.of(1,0,1)},false,['encrypt','decrypt']);
  const key=b64(await c.exportKey('spki',a.publicKey))+'.'+b64(await c.exportKey('spki',b.publicKey));
  return {...await publicKeys(key),sign:a.privateKey,unwrap:b.privateKey};
 }
 async function sign(me,data){
  const input=signed+'.'+b64(utf(JSON.stringify(data)));
  return input+'.'+b64(await c.sign(sig,me.sign,utf(input)));
 }
 async function verify(peer,raw){
  const [h,p,s,...rest]=raw.split('.');
  check(!rest.length&&h===signed&&un(s).length===64&&await c.verify(sig,peer.verify,un(s),utf(h+'.'+p)));
  return JSON.parse(text(un(p)));
 }
 const random=n=>crypto.getRandomValues(new Uint8Array(n));
 const aes=(k,usage)=>c.importKey('raw',k,'AES-GCM',false,[usage]);
 async function seal(me,peer,id,data){
  const input=await sign(me,{...data,id,sender:me.fp,recipient:peer.fp});
  const k=random(32),iv=random(12);
  const wrap=await c.encrypt(rsa,peer.wrap,k);
  const bytes=new Uint8Array(await c.encrypt({name:'AES-GCM',iv,additionalData:utf(encrypted)},await aes(k,'encrypt'),utf(input)));
  return [encrypted,b64(wrap),b64(iv),b64(bytes.subarray(0,-16)),b64(bytes.subarray(-16))].join('.');
 }
 async function open(me,peer,id,raw,kind){
  check(typeof raw==='string'&&raw.length<=15728640);
  const [h,w,i,p,t,...rest]=raw.trim().split('.');
  check(!rest.length&&h===encrypted&&un(w).length===384&&un(i).length===12&&un(t).length===16);
  const k=await c.decrypt(rsa,me.unwrap,un(w));check(k.byteLength===32);
  const bytes=un(p),input=new Uint8Array(bytes.length+16);input.set(bytes);input.set(un(t),bytes.length);
  const clear=await c.decrypt({name:'AES-GCM',iv:un(i),additionalData:utf(h)},await aes(k,'decrypt'),input);
  const d=await verify(peer,text(clear));
  check(d.id===id&&d.sender===peer.fp&&d.recipient===me.fp&&d.kind===kind);
  return d;
 }
 function validName(n){
  check(typeof n==='string'&&n.length&&n.length<=160&&n===n.trim()&&!n.startsWith('.')&&!n.endsWith('.')&&!/\.key$/i.test(n)&&!/[\x00-\x1f\x7f\\/:*?"<>|\u202a-\u202e\u2066-\u2069]/u.test(n));
  return true;
 }
 const chunkSize=31995000;
 function chunkParams(i){
  const iv=new Uint8Array(12);new DataView(iv.buffer).setUint32(8,i);
  return {name:'AES-GCM',iv};
 }
 async function prepare(me,peer,id,body,files,n,uid,prefix,partSize=32000000){
  const data={kind:'request',n,uid};
  if(!files.length)return [{name:prefix+'.asc',blob:new Blob([await seal(me,peer,id,{...data,body})])}];
  check(files.length<=20);
  const meta=files.map(({name,size})=>{validName(name);check(Number.isSafeInteger(size)&&size>=0);return {name,size}});
  check(meta.reduce((a,b)=>a+b.size,0)<=639600000);
  const bytes=new Blob([utf(body),...files]),key=random(32),cipher=await aes(key,'encrypt');
  const parts=[],digests=[];
  for(let i=0;i<Math.max(bytes.size,1);i+=chunkSize){
   const block=await bytes.slice(i,i+chunkSize).arrayBuffer();
   const out=await c.encrypt(chunkParams(parts.length),cipher,block);
   digests.push(await sha(out));parts.push(new Blob([out]));
  }
  const manifest= utf(await seal(me,peer,id,{...data,bodySize:utf(body).length,files:meta,key:b64(key),digests}));
  check(manifest.length<=65536&&parts.length<=20);
  const hdr=new Uint8Array(4);new DataView(hdr.buffer).setUint32(0,manifest.length);
  const pad=x=>String(x).padStart(2,'0');
  const all=new Blob([hdr,manifest,...parts]);
  check(all.size<=640000000);
  check(Number.isInteger(partSize)&&partSize>=1000000&&partSize<=32000000);
  const count=Math.ceil(all.size/partSize);check(count<=20);
  return Array.from({length:count},(_,i)=>({name:prefix+'-p'+pad(i+1)+'-of-'+pad(count)+'.qdb',blob:all.slice(i*partSize,(i+1)*partSize)}));
 }
 return {generate,publicKeys,sign,verify,seal,open,validName,prepare,un,b64,utf,text,sha,check,aes,chunkParams,chunkSize};
})();
