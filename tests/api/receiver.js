// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// Synthetic data only. The supervisor owns one Java process and never re-pairs.
'use strict';
const fs = require('node:fs');
const {spawn,execFileSync} = require('node:child_process');
const {createInterface} = require('node:readline');
const {setTimeout:delay} = require('node:timers/promises');
const assert = require('node:assert/strict');
const read = path => JSON.parse(fs.readFileSync(path, 'utf8'));
function publish(path, data) {
  fs.writeFileSync(path+'.tmp', JSON.stringify(data), {flag:'wx', mode:0o600});
  fs.renameSync(path+'.tmp', path);
}
async function wait(path, seconds) {
  const deadline = Date.now()+seconds*1000;
  while (Date.now()<deadline) {
    if (fs.existsSync(path)) return read(path);
    await delay(100);
  }
  throw Error('Receiver deadline exceeded');
}

async function capabilities() {
  const server = require('node:http').createServer((req,res)=>res.end('sample'));
  let loopback = false;
  try {
    await new Promise((resolve,reject)=>server.once('error',reject).listen(3000,'127.0.0.1',resolve));
    const r = await fetch('http://127.0.0.1:3000/',{signal:AbortSignal.timeout(3000)});
    loopback = await r.text()==='sample';
  } catch {} finally { server.close(); }
  const thread = process.env.CODEX_THREAD_ID || '';
  const uuid = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
  const preview = Object.entries(process.env).some(([k,v])=>
    /preview|host/i.test(k) && /^(https:\/\/)?[a-f0-9]{32}--3000--preview\.chatgpt\.site\/?$/.test(v));
  return {loopback,preview,thread:!thread?'absent':uuid.test(thread)&&/[1-9a-f]/.test(thread)?'valid':'invalid'};
}

// Construct paths locally. Reject incomplete, reordered or foreign encrypted parts.
function materialize(tag,stage,parts,dir=process.cwd()){
  assert.match(tag,/^Quilldrop-[a-f0-9]{16}$/);
  const expected={
    2:['request-0001.asc'],
    3:['request-0002-p01-of-02.qdb','request-0002-p02-of-02.qdb'],
    4:['end.asc']
  }[stage];
  assert.ok(expected&&Array.isArray(parts)&&parts.length===expected.length);
  const checked=parts.map(({name,data},i)=>{
    assert.equal(name,tag+'-'+expected[i]);
    assert.ok(typeof data==='string'&&data.length>0&&data.length<=1333336);
    const bytes=Buffer.from(data,'base64');
    assert.ok(bytes.length<=1000000&&bytes.toString('base64')===data);
    return {path:dir+'/'+name,bytes};
  });
  return checked.map(({path,bytes})=>{
    fs.writeFileSync(path,bytes,{flag:'wx',mode:0o600});
    return path;
  });
}

async function supervise() {
  const {fp,tag} = read('public.json');
  const {id} = read('invitation.json');
  assert.match(tag,/^Quilldrop-[a-f0-9]{16}$/);
  const info = await capabilities();
  info.tmpfs = fs.statfsSync('/dev/shm').type===0x01021994;
  const dir = fs.mkdtempSync('/dev/shm/qd-probe-');
  try {
    fs.writeFileSync(dir+'/sample','qd');
    info.writable = fs.readFileSync(dir+'/sample','utf8')==='qd';
  } finally { fs.rmSync(dir,{recursive:true}); }
  const version = execFileSync('java',['--version'],{encoding:'utf8'});
  info.java = version.match(/\b\d+(?:\.\d+)+/)[0];
  const java = spawn('java',['-jar','Receiver.jar','pair',fp],{stdio:['pipe','pipe','ignore']});
  const exited = new Promise(resolve=>java.once('exit',resolve));
  const pid = java.pid;
  const lines = createInterface({input:java.stdout})[Symbol.asyncIterator]();
  async function frame(data) {
    assert.equal(java.exitCode,null);
    if(data) java.stdin.write(JSON.stringify(data)+'\n');
    const result = JSON.parse((await lines.next()).value);
    assert.ok(!result.error);
    return result;
  }
  try {
    assert.deepEqual(await frame(),{ready:true});
    publish('ready1.json',{pid,info});
    if(read('public.json').interactive)return await require('./interactive').chat({frame,publish,wait,tag,id,pid,exited});
    for(let stage=2;stage<=3;stage++){
      const paths=materialize(tag,stage,await wait('incoming'+stage+'.json',180));
      const item=await frame({op:'open',paths});
      assert.equal(item.sequence,stage-1);
      assert.equal(item.files.length,stage===2?0:3);
      assert.equal(item.folder,'/dev/shm/quilldrop-'+id+'/'+item.id);
      const files=item.files.map(name=>{
        assert.equal(require('node:path').basename(name),name);
        return item.folder+'/'+name;
      });
      await frame({op:'reply',id:item.id,text:'echo '+item.text,files});
      assert.ok(!fs.existsSync(item.folder));
      publish('ready'+stage+'.json',{pid,erased:true});
    }
    const [path]=materialize(tag,4,await wait('incoming4.json',180));
    assert.deepEqual(await frame({op:'end',path}),{ended:true});
    assert.equal(await exited,0);
    assert.ok(!fs.existsSync('/dev/shm/quilldrop-'+id));
    publish('ready4.json',{pid,removed:true});
  } finally { java.stdin.end(); }
}

async function main(stage,input) {
  process.chdir(__dirname);
  if(stage==='worker') return supervise();
  if(['answer','finish','open'].includes(stage))return require('./interactive').command(stage,input,process.argv[4],{publish,wait});
  assert.ok(['1','2','3','4'].includes(stage));
  if(stage==='1') {
    const child = spawn(process.execPath,[__filename,'worker'],{detached:true,stdio:'ignore'});
    child.unref();
  } else publish('incoming'+stage+'.json',read(input));
  await wait('ready'+stage+'.json',40);
}
if(require.main===module) main(...process.argv.slice(2)).catch(()=>{console.error('Receiver failed');process.exitCode=1});
module.exports = {capabilities,materialize};
