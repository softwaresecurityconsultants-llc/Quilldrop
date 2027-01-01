// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// Transport contract. start(options) -> label or null, list(kind) -> Item[],
// read(item) -> UTF-8 envelope, publish({session,batch,parts}) -> void, stop() -> void.
// Item = {name, stamp (milliseconds), size, optional provider-specific fields}.
// Publishing hands off a public or encrypted file, never implies delivery.
// No private key, clear message, clipboard text or UI state crosses this boundary.
class FileSystemProvider {
 constructor(native=window.__TAURI__?.core.invoke){this.native=native;this.dir=null}
 restore(previous){this.dir=previous?.dir||null}
 async start({pick=false,resume}={}){
  if(resume)return resume;
  if(this.native)return this.native('watch',{pick});
  if(pick)this.dir=await window.showDirectoryPicker({startIn:'downloads'});
  return this.dir?.name||null;
 }
 stop(){/* Polling is driven by the caller. No background handles to close. */}
 accepts(name,kind){
  if(!["pair","closing","cleanup","reply"].includes(kind)||typeof name!=="string"||name.length>255||!/^Quilldrop-[0-9a-f]{16}$/.test(this.tag)||!name.startsWith(this.tag+'-'))return false;
  const suffix=name.slice(this.tag.length+1);
  if(/^status( \(\d+\))?\.txt$/i.test(suffix))return true;
  if(kind==='closing')return this.accepts(name,'cleanup')||this.accepts(name,'reply');
  if(kind==='cleanup')return /^cleanup( \(\d+\))?\.asc$/i.test(suffix);
  return (kind==='pair'?/^(pairing-reply( \(\d+\))?\.json|fingerprint( \(\d+\))?\.txt)$/i:/^reply-\d+(?:\.\d+)*(?:\+\d+(?:\.\d+)*)*( \(\d+\))?\.asc$/i).test(suffix);
 }
 async list(kind){
  const pair=kind==='pair';
  if(this.native)return (await this.native('list',{pair,tag:this.tag})).filter(item=>this.accepts(item.name,kind));
  const entries=[];
  for await(const item of this.dir.values()){
   if(item.kind!=='file'||!this.accepts(item.name,kind))continue;
   try{
    const f=await item.getFile();
    if(f.size&&f.size<=(pair?65536:15728640))entries.push({name:f.name,stamp:f.lastModified,size:f.size,file:f});
   }catch(e){if(e.name!=='NotFoundError')throw e}
  }
  return entries;
 }
 async read(item){
  if(!this.accepts(item.name,item.kind))throw Error();
  return item.file?item.file.text():this.native('read_reply',{name:item.name,tag:this.tag,pair:item.kind==='pair',stamp:item.stamp,size:item.size});
 }
 async presented(item,raw){
  if(this.native&&this.accepts(item.name,item.kind)){
   await this.native('presented',{name:item.name,tag:this.tag,stamp:item.stamp,raw});
  }
 }
 async disconnect(session){return this.native?this.native("disconnect_outbox",{session}):true}
 async publish({session,parts,batch,reveal=false,progress}){
  const selection=parts.map(p=>p.name);
  let done=0;
  if(this.native)progress?.(done,parts.length);
  for(const {name,blob} of parts){
   if(this.native){
    await this.native('reveal',{name,session,batch,selection:reveal&&name===selection.at(-1)?selection:[],data:base64(new Uint8Array(await blob.arrayBuffer()))});
    progress?.(++done,parts.length);
   }else if(parts.length===1){
    const a=document.createElement('a');
    a.href=URL.createObjectURL(blob);a.download=name;a.click();
    setTimeout(()=>URL.revokeObjectURL(a.href),30000);
   }
  }
 }
}
// Desktop transport v1. Browser controls are an optional capability of the
// same inbox/outbox provider. Only pass transfer metadata to step().
class CdpProvider extends FileSystemProvider {
 step(action){return this.native('browser_step',{action})}
 collect(config,automatic=true){return this.native('browser_challenge',{config,automatic})}
}
function desktopTransport(native,Provider=CdpProvider){
 const transport=new Provider(native);
 for(const method of ['step','collect','start','stop','list','read','publish','accepts','disconnect','presented','restore']){
  if(typeof transport[method]!=='function')throw TypeError('Missing provider method '+method);
 }
 return transport;
}
// Single-flight loop. Only folder operations back off globally. One corrupt
// file cannot block later files. Changed bytes get a new attempt on metadata change.
class InboxLoop {
 constructor(provider,{kind,receive,status,now=Date.now}){
  Object.assign(this,{provider,kind,receive,status,now});
  this.generation=0;this.active=false;this.running=false;this.pending=false;
  this.records=new Map();this.turn=0;this.health={code:"starting"};this.started=now()-60000;
 }
 stop(){
  this.active=false;this.generation++;clearTimeout(this.timer);
  this.provider.stop();this.update("paused","Paused · Drop files here");
 }
 async start(options={}){
  const previous=this.label;
  this.stop();
  const token=this.generation;
  try{
   const label=await this.provider.start(options);
   if(token!==this.generation)return;
   this.label=label||(options.pick?previous:null);
  }catch(e){
   if(token!==this.generation)return;
   this.label=previous;
   if(!previous){this.update("access","Inbox unavailable · Check access");if(this.provider.native&&!options.pick)this.timer=setTimeout(()=>this.start(),5000);return}
  }
  if(!this.label){this.status('Drop files here · Ctrl/⌘ O to open');return}
  if(this.label!==previous)this.records.clear();else for(const r of this.records.values())if(r.issue&&r.issue!=="retained"){r.next=0;r.count=0}
  this.failures=0;this.active=true;this.tick();
 }
 update(code,text,info={}){
  this.health={code,at:this.now(),...info};
  this.status(text,this.health);
 }
 async tick(){
  if(!this.active)return;
  if(this.running){this.pending=true;return}
  this.running=true;clearTimeout(this.timer);
  const token=this.generation,kind=this.kind(),start=this.now();
  const current=()=>token===this.generation&&kind===this.kind();
  let delay=1500;
  try{
   const items=await this.provider.list(kind);
   if(!current())return;
   this.failures=0;
   // Keep only live candidates. Older waiting work takes priority over new bursts.
   const live=new Map(),due=[];
   for(const item of items){
    if(!item.size||item.size>(kind==='pair'?65536:15728640))continue;
    if(item.stamp&&item.stamp<this.started)continue;
    const key=JSON.stringify([item.name,item.stamp,item.size]);
    if(live.has(key))continue;
    const record=this.records.get(key)||{count:0,next:0,turn:this.turn};
    live.set(key,record);
    if(record.next>start||item.stamp>start-600&&item.stamp<=start)continue;
    due.push({item,record});
   }
   this.records=live;
   due.sort((a,b)=>a.record.turn-b.record.turn||b.item.stamp-a.item.stamp);
   this.turn++;
   let processed=0;
   for(const {item,record} of due.slice(0,12)){
    if(!current())return;
    processed++;record.turn=this.turn;
    let reading=true;
    try{
     const raw=await this.provider.read({...item,kind});
     if(!current())return;
     reading=false;
     const displayed=await this.receive(raw,current,item.name,{...item,kind});
     record.issue=null;record.next=Infinity;
     if(displayed&&current()&&this.provider.presented){
      try{await this.provider.presented({...item,kind},raw)}
      catch{record.issue='retained'}
     }
    }catch(e){
     if(!current())return;
     const denied=reading&&(e==='denied'||e?.name==='NotAllowedError'||e?.name==='NotReadableError');
     const gone=reading&&(e==='gone'||e?.name==='NotFoundError');
     record.count++;
     record.issue=denied?'unreadable':gone?'vanished':record.count>=4?'unverified':'retrying';
     record.next=!denied&&!gone&&record.count>=4?Infinity:this.now()+Math.min(30000,1000*2**Math.min(5,record.count-1));
    }
   }
   if(!current())return;
   const issues=new Set();
   for(const r of live.values())if(r.issue)issues.add(r.issue);
   const labels={unreadable:'File access denied · Retrying',vanished:'File disappeared · Waiting',unverified:'Unverified file skipped',retained:'Displayed · Could not move file to Trash',retrying:'Reading file · Retrying'};
   const pending=Math.max(0,due.length-processed);
   const code=Object.keys(labels).find(k=>issues.has(k))||(pending?'busy':'healthy');
   this.update(code,labels[code]||(pending?'Checking inbox · '+pending+' queued':'Watching · '+this.label),
    {matched:live.size,processed,pending,elapsed:this.now()-start});
   if(pending)delay=250;
  }catch{
   if(current()){
    delay=Math.min(30000,1500*2**Math.min(5,this.failures++));
    this.update('access','Inbox unavailable · Retrying in '+Math.ceil(delay/1000)+'s',{failures:this.failures});
   }
  }finally{
   this.running=false;
   if(this.active)this.timer=setTimeout(()=>this.tick(),this.pending||!current()?0:delay);
   this.pending=false;
  }
 }
}
// The selected strategy owns the setup contract, provider and pairing policy.
// Desktop manual handoff still requires the native browser challenge.
class CodexProtocol {
 constructor(native,packages){
  this.native=native;
  this.packages=packages;
  this.id='codex-cloud';
 }
 connect(){
  const provider=this.native?desktopTransport(this.native):new FileSystemProvider();
  return Object.freeze({provider,packages:this.packages,protocol:this.id,browserRequired:!!this.native});
 }
}
class ChromeProtocol extends CodexProtocol {
 connect(){
  if(!this.native)throw Error('Chrome requires the desktop browser manager');
  return super.connect();
 }
}
class ResponsesProtocol {
 constructor(native){
  this.native=native;
  this.id='responses';
  this.blocked='API pairing is unavailable until the remote receiver can be verified.';
 }
 checkCertificate(){return this.native('openai_tls')}
 control(action,options={}){return this.native('openai_control',{...options,action})}
 async testPairing(model,cents){
  const method='01-java21';
  const api=await createQuilldrop({methods:[method]}).createSession({method});
  try{
   const result=await this.control('pair',{model,cents,invitation:api.invitation,fingerprint:api.fingerprint});
   if(!/^[A-F0-9]{64}$/.test(result.fingerprint.trim())||
      (await api.pair('proof',result.proof)).paired||
      !(await api.pair('fingerprint',result.fingerprint.trim())).paired)throw Error('pair');
  }finally{api.dispose()}
 }
 connect(){throw Error(this.blocked)}
}
function protocolRegistry(native,packages,chatLab=null){
 const modes=new Map([
  ['manual',Object.freeze(new CodexProtocol(native,packages))],
  ['cdp',Object.freeze(new ChromeProtocol(native,packages))],
  ['api',Object.freeze(chatLab||new ResponsesProtocol(native))]
 ]);
 return Object.freeze({
  select(mode){
   if(!modes.has(mode))throw Error('Unsupported session mode');
   return modes.get(mode);
  }
 });
}
if(typeof module!=='undefined')module.exports={InboxLoop,FileSystemProvider,CdpProvider,desktopTransport,protocolRegistry};
