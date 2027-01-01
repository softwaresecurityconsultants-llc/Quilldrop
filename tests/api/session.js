// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// Run with Node 22+. Local by default. Only --live creates a billable container.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {execFileSync} = require('node:child_process');
const {randomBytes} = require('node:crypto');
require('../../web/engine/jose.js');
require('../../web/engine/trust.js');
require('../../web/engine/session.js');
const root = path.resolve(__dirname,'../..');
const safeEnv = {PATH:process.env.PATH};
const method = '01-java21';
const run = (exe,args,cwd) => execFileSync(exe,args,{cwd,env:safeEnv,timeout:55000});

function request(route,data,method=data?'POST':'GET',mime='application/json',raw=false) {
  const input = Buffer.isBuffer(data)?data:JSON.stringify(data);
  const bytes = execFileSync(path.join(root,'dist/qd-test'),['api-http',method,route,mime],
    {input,timeout:130000,maxBuffer:3100000,stdio:['pipe','pipe','inherit']});
  return raw?bytes:JSON.parse(bytes);
}
function fileID(container,listing,name) {
  assert.equal(listing.has_more,false,'Incomplete file listing');
  const matches = listing.data.filter(f=>f.path==='/mnt/data/'+name);
  assert.equal(matches.length,1,'Missing or duplicate artifact');
  const file = matches[0];
  if(file.container_id!==container) throw Error('Container mismatch');
  assert.match(file.id,/^cfile_[a-zA-Z0-9_-]+$/);
  return file.id;
}
function readyListing(list,n){
  assert.equal(list.has_more,false,'Incomplete listing');
  const paths=list.data.map(file=>file.path);
  const suffixes=[[],['-pairing-reply.json','-fingerprint.txt'],['-reply-0001.1.asc'],['-reply-0002.1.asc'],['-cleanup.asc']][n];
  return paths.includes('/mnt/data/ready'+n+'.json')&&suffixes.every(s=>paths.some(p=>p.endsWith(s)));
}
class LocalReceiver {
  constructor(dir) { this.dir=dir; }
  open() {}
  step(n,name) {
    if(n===1) run('unzip',['-q',name],this.dir);
    run(process.execPath,['receiver.js',String(n),name],this.dir);
  }
  read(name) { return fs.readFileSync(path.join(this.dir,name),'utf8'); }
  close() {}
}
// A shell exit alone is not evidence that the launcher reached its final step.
// The marker only gates artifact lookup. The signed files still have to verify.
function checkStage(r,cmd,n){
  const calls=r.output.filter(i=>i.type==='shell_call');
  const results=r.output.filter(i=>i.type==='shell_call_output');
  const [call]=calls,[result]=results;
  if(r.status!=='completed'||calls.length!==1||call.status!=='completed'||
     call.action?.commands?.length!==1||call.action.commands[0]!==cmd||
     typeof call.call_id!=='string'||!call.call_id||results.length!==1||
     result.call_id!==call.call_id||result.output?.length!==1) throw Error('Unexpected shell execution');
  const [item]=result.output;
  if(item.outcome?.type!=='exit'||item.outcome.exit_code!==0)throw Error('Receiver failed');
  if(item.stdout?.trim()!=='QD_STEP_'+n)throw Error('Missing stage confirmation');
}
class HostedReceiver {
  #id;
  #listing;
  constructor(dir,model) { this.dir=dir; this.model=model; }
  get route() { return 'containers/'+this.#id; }
  open() {
    assert.ok(process.env.OPENAI_API_KEY,'Missing API key');
    const container=request('containers',{name:'qd-session',memory_limit:'1g',
      expires_after:{anchor:'last_active_at',minutes:20}});
    assert.match(container.id,/^cntr_[a-zA-Z0-9_-]+$/);
    this.#id=container.id;
  }
  upload(name) {
    const boundary=randomBytes(20).toString('hex');
    const body=Buffer.concat([
      Buffer.from('--'+boundary+'\r\nContent-Disposition: form-data; name="file"; filename="'+name+'"\r\nContent-Type: application/octet-stream\r\n\r\n'),
      fs.readFileSync(path.join(this.dir,name)),Buffer.from('\r\n--'+boundary+'--\r\n')]);
    const file=request(this.route+'/files',body,'POST','multipart/form-data; boundary='+boundary);
    if(file.container_id!==this.#id) throw Error('Upload container mismatch');
    assert.match(file.path,/^\/mnt\/data\/[a-zA-Z0-9_.-]+$/);
    return file.path;
  }
  step(n,name) {
    const src=this.upload(name);
    // Keep the model's setup instruction short. The sender supplies the fixed extraction logic.
    let cmd;
    if(n===1){
      const script=['#!/bin/bash','set -eu','cd /mnt/data',
        'if command -v unzip >/dev/null; then unzip -q '+src+'; else jar xf '+src+'; fi',
        'node receiver.js 1','test -s ready1.json','echo QD_STEP_1',''].join('\n');
      fs.writeFileSync(path.join(this.dir,'setup.sh'),script,{flag:'wx',mode:0o600});
      cmd='bash '+this.upload('setup.sh');
    }else{
      cmd='cd /mnt/data && node receiver.js '+n+' '+src+' && test -s ready'+n+'.json && echo QD_STEP_'+n;
    }
    const r=request('responses',{model:this.model,tool_choice:'required',max_output_tokens:1024,max_tool_calls:1,store:false,
      tools:[{type:'shell',environment:{type:'container_reference',container_id:this.#id}}],
      input:'Run exactly this single command once with the shell tool, setting timeout_ms to 90000 and max_output_length to 2000. Wait for completion. Do not read any other files or run other commands. Reply only done or failed. '+cmd});
    console.log('Turn',n,r.status,'tokens',r.usage.input_tokens,r.usage.output_tokens);
    checkStage(r,cmd,n);
    // Only metadata reads may repeat. Never resend a paid turn.
    for(const delay of [0,1000,2000,4000,8000]){
      if(delay) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,delay);
      this.#listing=request(this.route+'/files?limit=100');
      if(readyListing(this.#listing,n)) break;
      console.log('Waiting for stage',n,'listing count',this.#listing.data.length);
    }
    if(!readyListing(this.#listing,n)) throw Error('Artifacts not ready');
    console.log("Listing",this.#listing.data.length,"more",this.#listing.has_more,"ready",this.#listing.data.some(f=>f.path==="/mnt/data/ready"+n+".json"));
    if(n===1) {
      assert.throws(()=>fileID('cntr_wrong',this.#listing,'ready1.json'),/Container mismatch/);
      console.log('Wrong container ID rejected locally');
    }
  }
  get container(){return this.#id}
  refresh(){this.#listing=request(this.route+'/files?limit=100');return this.#listing}
  read(name) {
    const id=fileID(this.#id,this.#listing,name);
    const bytes=request(this.route+'/files/'+id+'/content',undefined,'GET','application/json',true);
    assert.ok(bytes.length>0 && bytes.length<=(name.includes('-reply-')?3000000:65536));
    return new TextDecoder('utf-8',{fatal:true}).decode(bytes);
  }
  close() {
    if(!this.#id) return;
    const result=request(this.route,undefined,'DELETE');
    if(!result.deleted||result.id!==this.#id) throw Error('Container deletion unconfirmed');
    console.log('Container deletion acknowledged');
  }
}

function setup(dir,api,interactive=false) {
  fs.copyFileSync(path.join(root,'protocol/receivers',method,'Receiver.jar'),path.join(dir,'Receiver.jar'));
  fs.copyFileSync(path.join(__dirname,'receiver.js'),path.join(dir,'receiver.js'));
  const files={'public.json':JSON.stringify({tag:api.tag,fp:api.fingerprint,interactive}),
    'invitation.json':api.invitation,'profile.json':JSON.stringify({storageRoot:'/dev/shm'})};
  if(interactive)files['interactive.js']=fs.readFileSync(path.join(__dirname,'interactive.js'));
  for(const [name,value] of Object.entries(files)) fs.writeFileSync(path.join(dir,name),value);
  run('zip',['-q','receiver.zip','Receiver.jar','receiver.js',...Object.keys(files)],dir);
  for(const name of ['receiver.js','Receiver.jar',...Object.keys(files)]) fs.unlinkSync(path.join(dir,name));
}
async function verifyPair(api,receiver) {
  const proof=receiver.read(api.tag+'-pairing-reply.json');
  const fp=receiver.read(api.tag+'-fingerprint.txt').trim();
  assert.match(fp,/^[0-9A-F]{64}$/);
  const other=await createQuilldrop({methods:[method]}).createSession({method});
  try { await assert.rejects(other.pair('proof',proof)); }
  finally { other.dispose(); }
  assert.equal((await api.pair('proof',proof)).paired,false);
  const wrong=(fp[0]==='A'?'B':'A')+fp.slice(1);
  assert.equal((await api.pair('fingerprint',wrong)).paired,false);
  assert.equal(api.status().phase,'pairing');
  assert.ok((await api.pair('fingerprint',fp)).paired);
  console.log('Direct proof and fingerprint verified locally. Wrong session and fingerprint rejected.');
}
async function session(receiver,dir) {
  const api=await createQuilldrop({methods:[method],limits:{partSize:1000000}}).createSession({method});
  try {
    setup(dir,api);
    receiver.open();
    receiver.step(1,'receiver.zip');
    const {pid,info}=JSON.parse(receiver.read('ready1.json'));
    assert.ok(Number.isSafeInteger(pid)&&pid>0&&info.tmpfs&&info.writable);
    assert.match(info.java,/^[0-9.]+$/);
    assert.ok(['valid','invalid','absent'].includes(info.thread));
    console.log('Java',info.java,'writable tmpfs, thread',info.thread,'preview candidate',info.preview===true,'loopback',info.loopback===true);
    await verifyPair(api,receiver);
    async function send(n,draft,markers=[]) {
      const name='input'+n+'.json',parts=[];
      for(const part of draft.parts){
        const bytes=Buffer.from(await part.blob.arrayBuffer());
        for(const text of markers) assert.ok(!bytes.includes(text),'Plaintext in encrypted part');
        parts.push({name:part.name,data:bytes.toString('base64')});
      }
      const wire=JSON.stringify(parts);
      assert.ok(Buffer.byteLength(wire)<1900000);
      for(const text of markers) assert.ok(!wire.includes(text),'Plaintext in upload');
      fs.writeFileSync(path.join(dir,name),wire,{flag:'wx',mode:0o600});
      receiver.step(n,name);
      const ready=JSON.parse(receiver.read('ready'+n+'.json'));
      assert.equal(ready.pid,pid);
      return ready;
    }
    async function roundTrip(sequence,text,files){
      const draft=api.commit(await api.prepare(text,files));
      assert.equal(draft.parts.length,files.length?2:1);
      const markers=[text,...files.map(f=>f.name)];
      const ready=await send(sequence+1,draft,markers);
      assert.equal(ready.erased,true);
      const raw=receiver.read(api.tag+'-reply-'+String(sequence).padStart(4,'0')+'.1.asc');
      for(const value of markers) assert.ok(!raw.includes(value),'Plaintext in reply');
      await assert.rejects(api.openReply(raw,{expected:sequence+1}));
      const reply=await api.openReply(raw,{expected:sequence});
      assert.equal(reply.body,'echo '+text);
      assert.equal(reply.files.length,files.length);
      for(const [i,file] of files.entries()){
        assert.equal(reply.files[i].name,(i+1)+'-'+file.name);
        assert.ok(Buffer.from(reply.files[i].bytes).equals(Buffer.from(await file.arrayBuffer())),'Attachment mismatch');
      }
      assert.equal(await api.openReply(raw,{expected:sequence}),undefined);
      console.log('Verified encrypted message',sequence,'attachments',files.length,'bytes',files.reduce((n,f)=>n+f.size,0),'parts',draft.parts.length);
    }
    await roundTrip(1,crypto.randomUUID(),[]);
    const files=[
      new File(['Synthetic note ✓ '+crypto.randomUUID()],'sample note.txt'),
      new File([randomBytes(1010000)],'opaque.bin'),
      new File([],'empty.txt')
    ];
    await roundTrip(2,'Return these samples '+crypto.randomUUID(),files);
    const final=await send(4,api.beginEnd(await api.prepareEnd('End this synthetic session.')));
    assert.equal(final.removed,true);
    assert.ok(await api.acceptReceipt(receiver.read(api.tag+'-cleanup.asc')));
    assert.equal(api.status().phase,'closed');
    assert.equal(api.status().hasKey,false);
    console.log('Signed cleanup, storage removal and key release passed');
  } finally { api.dispose(); receiver.close(); }
}
async function main(args) {
  if(args.length && (args.length!==2||args[0]!=='--live'||!['gpt-5.4','gpt-5.4-mini'].includes(args[1]))) throw Error('Usage: node tests/api/session.js [--live MODEL]');
  const dir=fs.mkdtempSync(path.join(require('node:os').tmpdir(),'qd-api-'));
  try {
    const receiver=args.length?new HostedReceiver(dir,args[1]):new LocalReceiver(dir);
    await session(receiver,dir);
  } finally { fs.rmSync(dir,{recursive:true,force:true}); }
}
if(require.main===module) main(process.argv.slice(2)).catch(e=>{
  console.error(e.name, ['Missing stage confirmation','Receiver failed','Artifacts not ready','Unexpected shell execution'].includes(e.message)?e.message:'', e.stack.split('\n').find(s=>s.includes('session.js:'))?.trim());
  process.exitCode=1;
});
module.exports={HostedReceiver,LocalReceiver,request,setup,verifyPair,fileID,readyListing,checkStage};
