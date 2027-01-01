// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// Runs inside the test container. Plaintext is visible to hosted tools and the model.
'use strict';
const fs=require('node:fs'),assert=require('node:assert/strict'),path=require('node:path');
function validate(tag,n,parts,end){
  assert.match(tag,/^Quilldrop-[0-9a-f]{16}$/);
  assert.ok(Number.isSafeInteger(n)&&n>=1&&n<=7);
  assert.ok(Array.isArray(parts)&&parts.length>=1&&parts.length<=2);
  const prefix=tag+'-request-'+String(n).padStart(4,'0');
  const text=parts.length===1&&parts[0].name===prefix+'.asc';
  if(end)assert.equal(parts.length,1);
  return parts.map(({name,data},i)=>{
    const suffix='-p0'+(i+1)+'-of-0'+parts.length+'.qdb';
    assert.equal(name,end?tag+'-end.asc':prefix+(text?'.asc':suffix));
    assert.ok(typeof data==='string'&&data.length>0&&data.length<=1333336);
    const bytes=Buffer.from(data,'base64');
    assert.ok(bytes.length<=1000000&&bytes.toString('base64')===data);
    return {name,bytes};
  });
}
async function chat({frame,publish,wait,tag,id,pid,exited}){
  const history=[],root='/dev/shm/quilldrop-'+id;
  for(let n=1;n<=7;n++){
    const {parts,end}=await wait('turn'+n+'.json',600);
    assert.ok(end===true||end===false&&n<=6);
    const paths=validate(tag,n,parts,end).map(({name,bytes})=>{
      fs.writeFileSync(name,bytes,{flag:'wx',mode:0o600});
      return path.resolve(name);
    });
    if(end){
      assert.deepEqual(await frame({op:'end',path:paths[0]}),{ended:true});
      assert.equal(await exited,0);
      assert.ok(!fs.existsSync(root));
      publish('finished.json',{pid,removed:true});return;
    }
    const item=await frame({op:'open',paths});
    assert.equal(item.sequence,n);assert.equal(item.folder,root+'/'+item.id);
    const files=item.files.map(name=>{
      assert.equal(path.basename(name),name);return item.folder+'/'+name;
    });
    const previews=files.map(f=>{
      const bytes=fs.readFileSync(f);
      return {name:path.basename(f),bytes:bytes.length,preview:/\.(txt|csv|md|json)$/i.test(f)?bytes.subarray(0,1200).toString('utf8'):null,truncated:bytes.length>1200};
    });
    const message=item.text;
    publish('/dev/shm/'+tag+'-open'+n,{history:history.slice(-2),message,attachments:previews});
    const answer=await wait('/dev/shm/'+tag+'-answer'+n,120);
    fs.unlinkSync('/dev/shm/'+tag+'-answer'+n);
    assert.ok(typeof answer==='string'&&answer.trim()&&answer.length<=4096);
    history.push({message,answer});
    await frame({op:'reply',id:item.id,text:answer,files});
    assert.ok(!fs.existsSync(item.folder));
    publish('sent'+n+'.json',{pid,erased:true});
  }
}
async function command(op,n,input,{publish,wait}){
  assert.match(n,/^[1-7]$/);
  const {tag}=JSON.parse(fs.readFileSync('public.json'));
  assert.match(tag,/^Quilldrop-[0-9a-f]{16}$/);
  if(op==='answer'){
    publish('/dev/shm/'+tag+'-answer'+n,fs.readFileSync(0,'utf8').trim());
    await wait('sent'+n+'.json',60);console.log('QD_SENT_'+n);return;
  }
  const end=op==='finish';assert.ok(end||op==='open');
  publish('turn'+n+'.json',{parts:JSON.parse(fs.readFileSync(input)),end});
  if(end){await wait('finished.json',60);console.log('QD_CLOSED');return}
  const file='/dev/shm/'+tag+'-open'+n;
  console.log(JSON.stringify(await wait(file,60)));fs.unlinkSync(file);
}
module.exports={chat,command,validate};
