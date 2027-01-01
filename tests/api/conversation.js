// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
'use strict';
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const {HostedReceiver,LocalReceiver,request,setup}=require('./session');
const {validate}=require('./interactive');
const protocol=fs.readFileSync(path.join(__dirname,'../../protocol/api/Protocol.txt'),'utf8');
function verifyCommands(r,open,answer,n,end){
  const calls=r.output.filter(x=>x.type==='shell_call'),results=r.output.filter(x=>x.type==='shell_call_output');
  if(r.status!=='completed'||calls.length!==(end?1:2)||results.length!==calls.length)throw Error('Incomplete shell exchange');
  const ids=new Set();
  for(const [i,c] of calls.entries()){
    const result=results[i],cmd=c.action?.commands?.[0],o=result.output?.[0];
    if(!c.call_id||ids.has(c.call_id)||c.status!=='completed'||c.call_id!==result.call_id||c.action?.commands?.length!==1||
       result.output?.length!==1||o?.outcome?.type!=='exit'||o.outcome.exit_code!==0||o.stderr)throw Error('Invalid tool result');
    ids.add(c.call_id);
    if(i===0&&cmd.trim()!==open)throw Error('Wrong opening command');
    if(i===1){
      const head=answer+" <<'QD'\n";
      if(!cmd.startsWith(head)||!cmd.trimEnd().endsWith('\nQD')||cmd.slice(head.length).trimEnd().split('\n').slice(0,-1).some(x=>x==='QD'))throw Error('Wrong reply command');
    }
    if(i===0&&!end&&typeof JSON.parse(o.stdout).message!=='string')throw Error('Missing opened message');
    if((i||end)&&o.stdout.trim()!==(end?'QD_CLOSED':'QD_SENT_'+n))throw Error('Missing confirmation');
  }
}
class Conversation {
  constructor(model){
    if(model&&!['gpt-5.4','gpt-5.4-mini'].includes(model))throw Error('Unsupported model');
    this.model=model;this.n=0;
    this.dir=fs.mkdtempSync(path.join(require('node:os').tmpdir(),'qd-conversation-'));
    this.peer=model?new HostedReceiver(this.dir,model):new LocalReceiver(this.dir);
  }
  pair({tag,fingerprint,invitation}){
    assert.ok(!this.tag&&!this.closed);assert.match(fingerprint,/^[0-9A-F]{64}$/);
    assert.equal(tag,'Quilldrop-'+fingerprint.slice(0,16).toLowerCase());
    assert.ok(typeof invitation==='string'&&invitation.length<16000);
    this.tag=tag;setup(this.dir,{tag,fingerprint,invitation},true);
    const p=this.peer;p.open();p.step(1,'receiver.zip');
    const {pid,info}=JSON.parse(p.read('ready1.json'));
    assert.ok(info.tmpfs&&info.writable&&Number.isSafeInteger(pid)&&pid>0);
    this.pid=pid;
    return {proof:p.read(tag+'-pairing-reply.json'),fingerprint:p.read(tag+'-fingerprint.txt').trim()};
  }
  transfer({parts,end}){
    assert.ok(this.pid&&!this.closed&&!this.failed&&typeof end==='boolean');
    this.failed=true;
    const n=++this.n,p=this.peer;
    assert.ok(n<=6||end);validate(this.tag,n,parts,end);
    const wire=JSON.stringify(parts),src='payload'+n+'.json';
    assert.ok(Buffer.byteLength(wire)<1900000);
    fs.writeFileSync(path.join(this.dir,src),wire,{flag:'wx',mode:0o600});
    const op=end?'finish':'open',tag=this.tag;
    const name=tag+(end?'-cleanup.asc':'-reply-'+String(n).padStart(4,'0')+'.1.asc');
    const ready=end?'finished.json':'sent'+n+'.json';
    if(this.model){
      const launcher='step'+n+'.sh';
      fs.writeFileSync(path.join(this.dir,launcher),['#!/bin/bash','set -eu','exec node /mnt/data/receiver.js '+op+' '+n+' '+p.upload(src),''].join('\n'),{flag:'wx',mode:0o600});
      const open='bash '+p.upload(launcher);
      const answer='node /mnt/data/receiver.js answer '+n;
      const input=end?'Run exactly this single command once with the shell tool. Wait for completion. Do not read any other files or run other commands. Reply only done or failed. '+open:protocol.replace('{{OPEN}}',open).replace('{{REPLY}}',answer);
      const r=request('responses',{model:this.model,store:false,max_output_tokens:1536,max_tool_calls:end?1:2,
        tool_choice:'required',tools:[{type:'shell',environment:{type:'container_reference',container_id:p.container}}],input});
      console.log('Turn',n+1,r.status,'tokens',r.usage.input_tokens,r.usage.output_tokens);
      console.log("Diagnostics",r.output.map(c=>[c.type,c.action?.commands?.[0]?.trim()===open,c.action?.commands?.[0]?.length,c.output?.[0]?.outcome?.exit_code,c.output?.[0]?.stdout?.length,c.output?.[0]?.stderr?.length].join("/")).join(" "));
      verifyCommands(r,open,answer,n,end);
      for(const ms of [0,1000,2000,4000,8000]){
        if(ms)Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,ms);
        const list=p.refresh();if([ready,name].every(f=>list.data.some(row=>row.path==='/mnt/data/'+f)))break;
      }
    }else{
      const run=(args,input)=>require('node:child_process').execFileSync(process.execPath,['receiver.js',...args],{input,cwd:this.dir,timeout:65000,env:{PATH:process.env.PATH},encoding:'utf8'});
      const raw=run([op,String(n),src]);
      if(!end)run(['answer',String(n)],'Local echo: '+JSON.parse(raw).message);
    }
    const status=JSON.parse(p.read(ready));
    assert.equal(status.pid,this.pid);assert.equal(end?status.removed:status.erased,true);
    const raw=p.read(name);this.failed=false;
    if(end)this.close();
    return {name,raw};
  }
  close(){
    if(this.closed)return;
    this.closed=true;
    try{this.peer.close()}finally{fs.rmSync(this.dir,{recursive:true,force:true})}
  }
}
module.exports={Conversation,verifyCommands};
