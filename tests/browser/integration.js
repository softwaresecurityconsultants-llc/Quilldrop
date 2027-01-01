// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
for(const method of ['01-java21']){
 test(method+' transfer to real receiver',async t=>{
  const config=await rpc('init'),storageRoot=config.storage,cwd=work+'/setup',bridge=true;
  const mark=t.diagnostic;
  const anchor=await signer(),point=anchor.raw;
  const identityFor=async({id,fingerprint})=>[await anchor.signed('Quilldrop Mac invitation v1\n'+id+'\n'+fingerprint),null];
  const signSetup=digest=>anchor.signed('Quilldrop setup ZIP v1\n'+digest);
  const create=config.QD_PART_SIZE?globalThis.createQuilldrop({methods:[method],limits:{partSize:Number(config.QD_PART_SIZE)}}).createSession:createSession;
  const {trustProvider,issue}=await attestation(config.QD_ACTIONS_TEST);
  const api=await create({browserRequired:true,method,storageRoot,identityFor,trustProvider});
  t.after(()=>api.dispose());
  const layout=config.QD_MOCK,thread=crypto.randomUUID(),origin='a'.repeat(32)+'--3000--preview.chatgpt.site'
  let uploads=0,downloads=0;
  const send=layout?await transport(layout,t,origin):null;
  const localJar=config.QD_LOCAL_JAR==='1';
  assert.ok(!localJar||!layout);
  const kit=await loadPackage(api,{signSetup,localJar});
  const save=async({name,blob})=>{
   await writeFile(join(work,name),new Uint8Array(await blob.arrayBuffer()),{flag:'wx'});
   if(send&&!name.endsWith('.zip')&&!name.endsWith('.qdb')){await send({op:'upload',paths:[join(work,name)]});uploads++}
   return join(work,name);
  };
  async function transfer(draft){
   const paths=await Promise.all(draft.parts.map(save))
   if(send&&paths[0].endsWith('.qdb')){
    await send({op:'upload',paths})
    uploads+=paths.length
   }
   return paths
  }
  const received=new Map()
  const read=async suffix=>{
   const path=join(bridge&&suffix.endsWith('.asc')?join(work,api.tag+'-files'):cwd,api.tag+'-'+suffix)
   if(!send||!suffix.endsWith('.asc'))return readFile(path,'utf8')
   if(!received.has(path)){received.set(path,await send({op:'download',path}));downloads++}
   const bytes=await readFile(received.get(path),'utf8')
   assert.equal(bytes,await readFile(path,'utf8'))
   return bytes
  }
  const setup=await kit.setup();
  const archive=await save(setup.parts[0]);
  if(send){await send({op:'setup',tag:api.tag,uuid:thread,path:archive,prompt:setup.introduction});uploads++}
  const field=k=>setup.introduction.split(k)[1].split('\n')[0];
  const proof={path:archive,digest:field('ZIP SHA-256 '),key:field('P-256 key (Base64 SEC1) '),
   sig:field('Signature (Base64 DER) '),pin:point,fp:api.fingerprint};
  assert.equal(await rpc('extract',{...proof,fp:'0'.repeat(64)}),false);
  assert.equal(await rpc('extract',proof),proof.digest);
  mark(localJar?'Verified local comparison JAR':'Verified original Receiver.java byte for byte');
  assert.equal(api.status().phase,'pairing');
  await rpc('launch',{fp:api.fingerprint,origin,id:thread,key:point});
  mark('Receiver prerequisite and blocked startup checks passed');
  const fetch=async url=>{
   const r=await rpc('get',{url});
   if(!r)throw Object.assign(Error('refused'),{cause:{code:'ECONNREFUSED'}});
   return {...r,headers:{get:()=>r.headers},json:()=>JSON.parse(r.body),arrayBuffer:()=>utf(r.body)}
  };
  assert.deepEqual(await frame(),{ready:true});
  async function preview(response,nonce,kind,signature){
   const name='Quilldrop-'+nonce+'-'+kind+'.json'
   assert.ok(response.headers.get('content-disposition').includes(name))
   if(!send&&!config.QD_NATIVE_VERIFIER)return response.json()
   const path=join(work,name)
   await writeFile(path,new Uint8Array(await response.arrayBuffer()),{flag:'wx'})
   const local=send?await send({op:'preview',path}):path
   if(config.QD_NATIVE_VERIFIER)await rpc('native',{path:local,args:[origin,serverPin,thread,nonce,...(signature?[signature]:[])]})
   downloads++
   return JSON.parse(await readFile(local,'utf8'))
  }
  let acceptedNonce,serverPin
  let bridgeResult
  if(bridge){
   const line=await rpc('line')
   const [command,domain,pin]=(send?await send({op:'line',line}):line).split(' ')
   assert.equal(command,'QD_CONNECT');assert.equal(domain,origin)
   serverPin=pin
   const c=challenge(thread,origin,pin)
   const url='http://127.0.0.1:3000/download/'
   assert.equal((await fetch(url+'bad')).status,404)
   const r=await fetch(url+c.nonce)
   assert.equal(r.status,200)
   assert.ok(r.headers.get('content-disposition').includes(c.nonce))
   const blob=await r.json()
   await assert.rejects(()=>c.check({...blob,body:'{}'}))
   const next=challenge(thread,origin,pin)
   assert.ok(next.nonce!==c.nonce)
   acceptedNonce=next.nonce
   bridgeResult=(await next.check(await preview(await fetch(url+next.nonce),next.nonce,'proof'))).payload
   assert.equal(bridgeResult.id,api.id);assert.equal(bridgeResult.method,method)
   assert.equal(bridgeResult.proof,await read('pairing-reply.json'))
   assert.equal(bridgeResult.fingerprint,(await read('fingerprint.txt')).trim())
  }
   await assert.rejects(api.pair('proof',bridgeResult.proof))
   await assert.rejects(api.pairBrowser({...bridgeResult,ready:'wrong'}))
   await assert.rejects(api.pairBrowser({...bridgeResult,id:'wrong'}))
   // The invitation lifetime is independent of the short proof download window.
   const clock=Date.now
   try{
    Date.now=()=>JSON.parse(api.invitation).expires*1000
    await assert.rejects(api.pairBrowser(bridgeResult),/Session expired/)
    assert.equal(api.status().phase,'pairing')
   }finally{Date.now=clock}
   if(issue){
    await assert.rejects(api.pairBrowser(bridgeResult));
    const proof=JSON.parse(bridgeResult.proof);
    proof.external=await issue({receiver:bridgeResult.fingerprint.trim().toUpperCase(),method,id:api.id,sender:api.fingerprint});
    bridgeResult.proof=JSON.stringify(proof)
   }
   assert.ok((await api.pairBrowser(bridgeResult)).paired)
   const ack='http://127.0.0.1:3000/accept/'+acceptedNonce+'/'
   assert.equal((await fetch(ack+'a'.repeat(86))).status,404)
   const sig=await api.acknowledge(acceptedNonce)
   const ok=await fetch(ack+sig)
   assert.equal(ok.status,200)
   assert.ok(ok.headers.get('content-disposition').includes(acceptedNonce+'-shutdown.json'))
   const receipt=await preview(ok,acceptedNonce,'shutdown',sig)
   const check=s=>shutdownReceipt(thread,origin,serverPin,acceptedNonce,s)
   await assert.rejects(()=>check('a'.repeat(86)).check(receipt))
   const signed=check(sig)
   assert.equal(await signed.check(receipt),true)
   await assert.rejects(()=>signed.check(receipt))
   await assert.rejects(fetch(ack+sig))
  assert.equal(api.status().phase,'active');
  assert.equal(api.status().hasKey,true);
  assert.ok(await rpc('active'));
  mark('Preview shutdown verified separately from active messaging');
  const attachmentToken='Quilldrop-'+crypto.randomUUID();
  const request=api.commit(await api.prepare('Sample',[new File([attachmentToken],'demo.txt')]));
  let original=await transfer(request);
  if(send)original=await send({op:'capture',paths:original});
  const raw=await readFile(original[0],'utf8');
  assert.ok(!raw.includes(attachmentToken));
  const corrupt=raw.split('.');
  corrupt[3]=(corrupt[3][0]==='B'?'C':'B')+corrupt[3].slice(1);
  await writeFile(join(work,'bad.asc'),corrupt.join('.'));
  assert.ok((await frame({op:'open',paths:[join(work,'bad.asc')]})).error);
  const opened=await frame({op:'open',paths:original});
  assert.equal(opened.text,'Sample');
  assert.equal(opened.sequence,request.n);
  assert.equal(opened.files.length,1);
  const file=join(opened.folder,opened.files[0]);
  const recovered=await readFile(file,'utf8');
  assert.equal(recovered,attachmentToken);
  const result=await frame({op:'reply',id:opened.id,text:recovered,files:[file]});
  assert.ok(result.report);
  const replyName='reply-'+request.number+'.1.asc';
  const firstCipher=await read(replyName);
  const reply=await api.openReply(firstCipher,{expected:request.n});
  assert.equal(reply.body,attachmentToken);
  assert.equal(new TextDecoder().decode(reply.files[0].bytes),attachmentToken);
  mark('Random attachment challenge matched after '+(send?'Chrome upload, ':'')+'Java decryption and verified reply');
  await assert.rejects(readFile(file),{code:'ENOENT'});
  // A finished request must return only its report, without reopening the attachment.
  assert.deepEqual(await frame({op:'open',paths:original}),result);
  assert.equal(await read(replyName),firstCipher);
  await assert.rejects(readFile(file),{code:'ENOENT'});
  assert.equal(await api.openReply(firstCipher),undefined);
  mark('Identical request returned the existing report and unchanged reply');
  // Several prepared messages can be delivered in reverse order.
  const questions=['What is 8 + 6?', 'Name the sample project.', 'Unicode ✓ 雪'];
  const answers=['14','Blue Lantern','✓ 雪'];
  const batch=[];
  for(const question of questions)batch.push(api.commit(await api.prepare(question)));
  for(const draft of batch.reverse()){
   const paths=await transfer(draft);
   const current=await frame({op:'open',paths});
   assert.equal(current.text,questions[draft.n-2]);
   assert.equal((await frame({op:'open',paths})).id,current.id);
   assert.ok((await frame({op:'reply',id:current.id,text:answers[draft.n-2]})).report);
   assert.ok((await frame({op:'open',paths})).report);
   const cipher=await read('reply-'+draft.number+'.1.asc');
   assert.equal((await api.openReply(cipher,{expected:draft.n})).body,answers[draft.n-2]);
   assert.equal(await api.openReply(cipher),undefined);
  }
  // Exercise both the upload count boundary and the smaller return limit.
  const originals=Array.from({length:20},(_,i)=>new File(['test '+i],i+'.txt'));
  const multi=api.commit(await api.prepare('20 files',originals));
  const batchPaths=await transfer(multi);
  const bad=await readFile(batchPaths[0]);
  bad[bad.length-1]^=1;
  await writeFile(join(work,'altered.qdb'),bad);
  assert.ok((await frame({op:'open',paths:[join(work,'altered.qdb')]})).error);
  const many=await frame({op:'open',paths:batchPaths});
  assert.equal(many.files.length,20);
  const paths=many.files.map(name=>join(many.folder,name));
  assert.ok((await frame({op:'reply',id:many.id,text:'too many',files:paths.slice(0,9)})).error);
  assert.ok((await frame({op:'reply',id:many.id,text:'eight',files:paths.slice(0,8)})).report);
  const response=await api.openReply(await read('reply-'+multi.number+'.1.asc'));
  assert.equal(response.files.length,8);
  assert.ok((await frame({op:'end',path:request.parts[0].name})).error);
  if(config.QD_STRESS_BYTES){
   const size=Number(config.QD_STRESS_BYTES);
   assert.ok(Number.isSafeInteger(size)&&size>=32000001&&size<=639600000);
   const bytes=new Uint8Array(size).fill(37);
   bytes[0]=91; bytes[32000000]=26; bytes[size-1]=83;
   const big=api.commit(await api.prepare('large',[new File([bytes],'large.bin')]));
   const pieces=await transfer(big);
   if(config.QD_PART_SIZE)assert.ok(big.parts.every(p=>p.blob.size<=Number(config.QD_PART_SIZE)));
   assert.ok(pieces.length>=2&&pieces.length<=20);
   assert.ok((await frame({op:'open',paths:pieces.slice(1)})).error);
   const openedBig=await frame({op:'open',paths:pieces.reverse()});
   assert.equal(openedBig.sequence,big.n);
   const largeFile=join(openedBig.folder,openedBig.files[0]);
   assert.equal(await readFile(largeFile,'hash'),await hash(bytes));
   assert.ok((await frame({op:'reply',id:openedBig.id,text:'oversized',files:[largeFile]})).error);
   assert.ok((await frame({op:'reply',id:openedBig.id,text:'size verified'})).report);
   assert.equal((await api.openReply(await read('reply-'+big.number+'.1.asc'))).body,'size verified');
   await assert.rejects(readFile(largeFile),{code:'ENOENT'});
   t.diagnostic(size+' bytes recovered from '+pieces.length+' parts');
  }
  assert.deepEqual(api.status().pending,[]);
  const late=api.commit(await api.prepare('staging cleanup',[new File(['temporary'],'staged.txt')]));
  const pending=await frame({op:'open',paths:await transfer(late)});
  const staged=join(pending.folder,pending.files[0]);
  assert.equal(await readFile(staged,'utf8'),'temporary');
  await frame({op:'reply',id:pending.id,text:'delayed'});
  const lateRaw=await read('reply-'+late.number+'.1.asc');
  const abandon=api.commit(await api.prepare('pending',[new File(['erase me'],'pending.txt')]));
  const leftover=await frame({op:'open',paths:await transfer(abandon)});
  const leftoverPath=join(leftover.folder,leftover.files[0]);
  assert.equal(await readFile(leftoverPath,'utf8'),'erase me');
  const drain=config.QD_DRAIN_ALL==='1';
  let finalRaw;
  if(drain){
   await frame({op:'reply',id:leftover.id,text:'last'});
   finalRaw=await read('reply-'+abandon.number+'.1.asc');
  }
  const end=api.beginEnd(await api.prepareEnd(await kit.prompt('end')));
  assert.equal(api.status().phase,'ending');
  await assert.rejects(api.prepare('must not send'));
  assert.equal(api.status().hasKey,true);
  mark('End started');
  const extras=bridge&&config.QD_KEEP_TEST==='1'
  if(extras){
   await writeFile(join(cwd,'personal.txt'),'keep')
   await writeFile(join(cwd,'README.txt'),'edited')
   await rpc('replace',{path:archive})
  }
  if(bridge){
   assert.ok((await frame({op:'end',path:original[0]})).error)
   assert.ok((await readdir(cwd)).includes(localJar?'Receiver.jar':'Receiver.java'))
  }
  assert.deepEqual(await frame({op:'end',path:await save(end.parts[0])}),{ended:true});
  await rpc('exit');
  assert.deepEqual(await readdir(storageRoot),[]);
  if(bridge)await assert.rejects(fetch('http://127.0.0.1:3000/download/'+acceptedNonce,{signal:AbortSignal.timeout(3000)}),e=>e.cause?.code==='ECONNREFUSED');
  mark('Receiver exited and storage cleared');
  if(bridge){
   if(extras){
    assert.equal(await readFile(join(cwd,'personal.txt'),'utf8'),'keep')
    assert.equal(await readFile(join(cwd,'README.txt'),'utf8'),'edited')
    assert.equal(await rpc('link',{path:join(cwd,'Protocol.txt')}),archive)
    assert.deepEqual((await readdir(cwd)).sort(),['Protocol.txt','README.txt','personal.txt'])
   }else await assert.rejects(readdir(cwd),{code:'ENOENT'})
   assert.equal(await read('reply-'+late.number+'.1.asc'),lateRaw)
   assert.ok((await readFile(archive)).length)
  }
  const cleanup=await read('cleanup.asc');
  await assert.rejects(api.acceptReceipt(cleanup.slice(0,Math.floor(cleanup.length/2))));
  assert.equal(api.status().phase,'ending');
  assert.equal(api.status().hasKey,true);
  assert.ok(await api.acceptReceipt(cleanup));
  mark('Truncated cleanup receipt rejected and genuine receipt accepted');
  assert.equal(api.status().phase,'draining');
  await assert.rejects(readFile(leftoverPath),{code:'ENOENT'});
  assert.equal((await api.openReply(lateRaw)).body,'delayed');
  assert.equal(api.status().hasKey,true,'a pending reply still requires the local key');
  if(drain){
   assert.equal((await api.openReply(finalRaw)).body,'last');
   assert.equal(api.status().phase,'closed');
   assert.equal(api.status().hasKey,false);
   mark('All replies verified and session key released');
  }
  api.dispose();
  assert.deepEqual(api.status().pending,[]);
  await assert.rejects(api.prepare('closed'));
  await assert.rejects(api.openReply(lateRaw));
  if(!drain)mark('Closed with pending reply abandoned');
  assert.equal(api.status().phase,'closed');
  assert.equal(api.status().hasKey,false);
 });
}
