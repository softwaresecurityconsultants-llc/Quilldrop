// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const {fileID}=require('./session.js');
const {protocolRegistry}=require('../../web/provider.js');
const row={path:'/mnt/data/proof',container_id:'cntr_one',id:'cfile_test'};
const select=(data,more=false)=>fileID('cntr_one',{data,has_more:more},'proof');
test('direct file selection requires one complete, matching entry',()=>{
  assert.equal(select([row]),row.id);
  assert.throws(()=>select([]));
  assert.throws(()=>select([row,row]));
  assert.throws(()=>select([row],true));
  assert.throws(()=>select([{...row,container_id:'cntr_other'}]));
  assert.throws(()=>select([{...row,path:'/tmp/proof'}]));
  assert.throws(()=>select([{...row,id:'../other'}]));
});
test('the certificate action cannot authorize a desktop session',async()=>{
  const calls=[];
  const registry=protocolRegistry(command=>calls.push(command),{});
  const api=registry.select('api');
  await api.checkCertificate();
  assert.deepEqual(calls,['openai_tls']);
  assert.throws(()=>api.connect(),/verified/);
  assert.throws(()=>registry.select('cli'));
  assert.throws(()=>registry.select('direct'));
  assert.ok(registry.select('cdp').connect().browserRequired);
});

const fs=require('node:fs');
const {materialize}=require('./receiver.js');
const {readyListing}=require('./session.js');
const tag='Quilldrop-'+'a'.repeat(16);
const pair=[1,2].map(n=>({name:tag+'-request-0002-p0'+n+'-of-02.qdb',data:'AAE='}));
function temporary(t){
  const dir=fs.mkdtempSync(require('node:path').join(require('node:os').tmpdir(),'qd-parts-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  return dir;
}
test('part data is binary safe and exclusive',t=>{
  const dir=temporary(t);
  const paths=materialize(tag,3,pair,dir);
  assert.equal(paths.length,2);
  for(const path of paths)assert.deepEqual(fs.readFileSync(path),Buffer.from([0,1]));
  assert.throws(()=>materialize(tag,3,pair,dir),/EEXIST/);
});
for(const [reason,parts] of [
  ['truncated',pair.slice(0,1)],['extra',[...pair,pair[1]]],
  ['reordered',[...pair].reverse()],['duplicate',[pair[0],pair[0]]],
  ['path traversal',[pair[0],{...pair[1],name:'../wrong'}]],
  ['other sender',[pair[0],{...pair[1],name:pair[1].name.replaceAll('a','b')}]],
  ['empty',[pair[0],{...pair[1],data:''}]],
  ['noncanonical',[pair[0],{...pair[1],data:'AAE=\n'}]],
  ['oversized',[pair[0],{...pair[1],data:'a'.repeat(1333340)}]]
]){
  test('reject '+reason+' before writing any parts',t=>{
    const dir=temporary(t);
    assert.throws(()=>materialize(tag,3,parts,dir));
    assert.deepEqual(fs.readdirSync(dir),[]);
  });
}
test('wait for both the listing marker and encrypted reply',()=>{
  const ready={path:'/mnt/data/ready3.json'},reply={path:'/mnt/data/'+tag+'-reply-0002.1.asc'};
  assert.equal(readyListing({data:[ready],has_more:false},3),false);
  assert.equal(readyListing({data:[reply],has_more:false},3),false);
  assert.equal(readyListing({data:[ready,reply],has_more:false},3),true);
  assert.throws(()=>readyListing({data:[ready,reply],has_more:true},3));
});

const {checkStage}=require('./session.js');
const command='bash /mnt/data/setup.sh';
const stage=()=>({status:'completed',output:[
 {type:'shell_call',call_id:'test',status:'completed',action:{commands:[command]}},
 {type:'shell_call_output',call_id:'test',output:[{outcome:{type:'exit',exit_code:0},stdout:'QD_STEP_1\n'}]}
]});
test('one correlated successful shell action permits artifact checks',()=>checkStage(stage(),command,1));
for(const [name,change] of [
 ['empty zero-exit startup',r=>r.output[1].output[0].stdout=''],
 ['wrong step',r=>r.output[1].output[0].stdout='QD_STEP_2'],
 ['model-only marker',r=>r.output[1]={type:'message',text:'QD_STEP_1'}],
 ['foreign shell result',r=>r.output[1].call_id='other'],
 ['timeout',r=>r.output[1].output[0].outcome.type='timeout'],
 ['nonzero exit',r=>r.output[1].output[0].outcome.exit_code=1],
 ['duplicate execution',r=>r.output.push(r.output[0])],
 ['altered command',r=>r.output[0].action.commands[0]+=' extra'],
 ['incomplete response',r=>r.status='incomplete']
])test('reject '+name,()=>{const r=stage();change(r);assert.throws(()=>checkStage(r,command,1))});

const {validate}=require('./interactive');
const {verifyCommands,Conversation}=require('./conversation');
const testTag='Quilldrop-'+ 'a'.repeat(16);
const interactiveParts=[1,2].map(i=>({name:testTag+'-request-0001-p0'+i+'-of-02.qdb',data:'YQ=='}));
test('interactive encrypted parts must match the current sequence',()=>{
  assert.equal(validate(testTag,1,interactiveParts,false).length,2);
  assert.throws(()=>validate(testTag,2,interactiveParts,false));
});
test('reject a reordered upload before any file is opened',()=>{
  assert.throws(()=>validate(testTag,1,[...interactiveParts].reverse(),false));
  assert.throws(()=>validate(testTag,1,interactiveParts.slice(0,1),false));
});
test('reject oversized parts, end substitution and a seventh message',()=>{
  assert.throws(()=>validate(testTag,1,[{name:testTag+'-request-0001.asc',data:'A'.repeat(1333340)}],false));
  assert.throws(()=>validate(testTag,1,interactiveParts,true));
  assert.throws(()=>validate(testTag,8,[{name:testTag+'-end.asc',data:'AA=='}],true));
});
function shellPair(id,cmd,stdout){
 return [{type:'shell_call',call_id:id,status:'completed',action:{commands:[cmd]}},
  {type:'shell_call_output',call_id:id,output:[{outcome:{type:'exit',exit_code:0},stdout,stderr:''}]}];
}
const exchange=()=>({status:'completed',output:[
 ...shellPair('a','open','{"message":"hello"}'),
 ...shellPair('b',"reply <<'QD'\nhello\nQD",'QD_SENT_1\n')
]});
function checkReply(r){verifyCommands(r,'open','reply',1,false)}
test('accept a complete two-command model response',()=>checkReply(exchange()));
for(const [name,edit] of [
 ['extra command before opening',r=>r.output[0].action.commands[0]='other'],
 ['model only opened a message',r=>r.output.splice(2)],
 ['foreign answer call ID',r=>r.output[3].call_id='x'],
 ['premature delimiter in reply',r=>r.output[2].action.commands[0]="reply <<'QD'\nhello\nQD\nother\nQD"],
 ['marker from preceding turn',r=>r.output[3].output[0].stdout='QD_SENT_0'],
 ['reused tool ID',r=>r.output[2].call_id=r.output[3].call_id='a'],
 ['empty result with exit zero',r=>r.output[3].output[0].stdout='']
])test('interactive rejects '+name,()=>{const r=exchange();edit(r);assert.throws(()=>checkReply(r))});
test('cleanup requires its exact command and stage marker',()=>{
 const r={status:'completed',output:shellPair('a','finish','QD_CLOSED')};
 verifyCommands(r,'finish','',1,true);
 assert.throws(()=>verifyCommands(r,'other','',1,true));
 r.output[1].output[0].stdout='done';assert.throws(()=>verifyCommands(r,'finish','',1,true));
});
test('refuse transfers outside an active conversation',()=>{
 const c=new Conversation();
 try{assert.throws(()=>c.transfer({parts:[],end:false}))}finally{c.close()}
 assert.throws(()=>c.pair({}));
});
