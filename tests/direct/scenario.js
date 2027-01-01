// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// The only native boundary is the test fixture. No test commands enter desktop assets.
test('Direct · real desktop page, Java, verified messages and cleanup',async t=>{
 const {storage}=await rpc('init');
 const p=await desktop(880,780);
 t.after(()=>p.close());
 const direct=async(op,data={})=>{
  const result=await host('direct',{op,...data});
  if(result.error)throw Error(result.error);
  return result
 };
 const d=work+'/setup';
 const read=name=>readFile(d+'/'+name,'utf8');
 await p.evaluate(async root=>{
  window.directOutbox={};
  document.querySelector('#storageRoot').value=root;
  await start(true,true);
  window.directProof=new Promise(resolve=>window.releaseProof=resolve);
 },storage);
 const {id,tag:prefix,fp,mac}=await p.evaluate(()=>({id:session.id,tag:session.tag,fp:session.fingerprint,mac:session.mac}));
 const channel=await direct('start',{run:id});
 const step=async(text,hold=0)=>{
  await host('log',text);
  await p.evaluate(([name,text])=>{
   let label=document.querySelector('#testBanner');
   if(!label){
    label=document.createElement('div');label.id='testBanner';
    label.style.cssText='background:#ffca45;color:#302004;padding:7px 12px;border-radius:9px;font:600 13px/1.4 sans-serif';
    document.querySelector('main').prepend(label);
    document.title='Quilldrop · Direct test'
   }
   label.textContent='TEST BUILD   /   '+name+'     ·     '+text
  },[channel.backend,text]);
  if(channel.headed)await p.send('Page.bringToFront');
  if(channel.capture){
   await pause(200);
   const {data}=await p.send('Page.captureScreenshot',{format:'png'});
   await direct('capture',{data});
  }
  if(channel.headed||channel.capture)await pause(hold||1800)
 };
 await step('Starting a fresh conversation');
 if(!await p.isVisible('#autoLaunch'))await p.click('#autoMode');
 await p.click('#autoLaunch');await p.click('#autoNext');await p.click('#autoStart');
 async function sent(n){
  await p.waitForFunction(n=>calls.filter(a=>a.kind==='send').length>=n,n,{timeout:30000});
  return p.evaluate(n=>{
   const action=calls.filter(a=>a.kind==='send')[n-1];
   return {action,parts:action.names.map(name=>directOutbox[name])}
  },n)
 }
 const setup=await sent(2);
 assert.equal(setup.parts.length,2);
 const zip=setup.parts[0],verify=new TextDecoder().decode(un64(setup.parts[1]));
 const digest=await hash(un64(zip));
 assert.ok(verify.includes('ZIP SHA-256 '+digest));
 assert.ok(setup.action.prompt.includes(await hash(verify)));
 const sig=verify.match(/Signature \(Base64 DER\) (\S+)/)[1];
 assert.ok(await host('verify',{raw:zip,digest,public:mac,sig,pin:mac}));
 const archive=work+'/setup.zip';
 await writeFile(archive,un64(zip));
 assert.equal(await rpc('extract',{path:archive,digest,key:mac,sig,pin:mac,fp}),digest);
 await step('Signed setup verified · Starting Java');
 const handshakeStart=performance.now();
 await rpc('launch',{id,fp,key:mac});
 assert.deepEqual(await frame(),{ready:true});
 const proof=await read(prefix+'-pairing-reply.json'),fingerprint=(await read(prefix+'-fingerprint.txt')).trim();
 await p.evaluate(({proof,fingerprint})=>releaseProof({file:{},proof,method:session.method,id:session.id,ready:'QD_READY_1',nonce:'d'.repeat(64),fingerprint}),{proof,fingerprint});
 await p.waitForSelector('#review[open]');
 await step('Handshake milliseconds: '+Math.round(performance.now()-handshakeStart));
 await step('Receiver proof checked · Simulated preview',2300);
 await p.click('#proceed');await p.waitForFunction(()=>autoUI.connected());await p.click('#autoFinish');
 const token='Q'+crypto.randomUUID().slice(0,7).toUpperCase();
 const save=async({action,parts})=>Promise.all(parts.map(async(part,i)=>{
  const path=join(work,action.names[i]);await writeFile(path,un64(part),{flag:'wx'});return path
 }));
 const sends=()=>p.evaluate(()=>calls.filter(a=>a.kind==='send').length);
 for(let n=1;n<=2;n++){
  const request=n===1?'Read code.txt and return its eight characters exactly. Remember the code.':'Return the previous code in lowercase from memory.';
  await step('Turn '+n+' · Preparing an encrypted request');
  if(n===1)await p.evaluate(token=>stageFiles([new File([token],'code.txt')]),token);
  await p.fill('#body',request);await p.press('#body','Enter');
  const outgoing=await sent(n+2);
  const a=outgoing.action;
  assert.ok(!JSON.stringify(a).includes(request));
  const paths=await save(outgoing);
  const clear=await frame({op:'open',paths});
  assert.equal(clear.text,request);assert.equal(clear.sequence,n);
  assert.equal((await frame({op:'open',paths})).id,clear.id);
  const file=n===1?join(clear.folder,clear.files[0]):null;
  const attachment=file?await readFile(file,'utf8'):null;
  if(file)assert.equal(attachment,token);
  await step('Turn '+n+' · Waiting for '+channel.backend);
  const answer=await direct('send',{id:a.requestId,request:clear.text,attachment});
  const expected=n===1?token:token.toLowerCase();
  assert.equal(answer.id,a.requestId);
  assert.equal(answer.answer,expected);
  const result=await frame({op:'reply',id:clear.id,text:answer.answer,files:file?[file]:[]});
  assert.ok(result.report);
  if(file)await assert.rejects(readFile(file),{code:'ENOENT'});
  const name=prefix+'-reply-000'+n+'.1.asc',raw=await read(name);
  // Exercise the shipped isolated-world parser with the agent's prose and real file name.
  await reset();
  await page.evaluate(prompt=>{editor.innerText=prompt;document.querySelector('#send').click();
   document.addEventListener('click',e=>{if(e.target.closest('a'))e.preventDefault()},true)},a.prompt);
  const parse=async text=>{
   await page.evaluate(([text,name])=>lab.reply(text,[{name,href:'/backend-api/files/direct'}]),[text,name]);
   return run('collect',{tag:prefix,requestId:a.requestId,setup:a.names[0],diagnostics:true})
  };
  const variant=n===1?'QD-00000000000000000000\nOld reply':a.requestId+'\nShould I continue？';
  const pauseEvent=await parse(variant);
  assert.equal(pauseEvent.state,'attention');
  await p.evaluate(event=>window.directEvent=event,pauseEvent);
  await p.waitForSelector('#autoResume');
  await step(n===1?'Simulated stale reply · Check the reference':'Simulated question · Resume without resending');
  assert.equal(await sends(),n+2);
  // The desktop must authorize collection for the existing request first.
  await p.evaluate(()=>{window.directEvent=null;window.beforeResume=calls.length});
  await burst(p,'autoResume');
  await p.waitForFunction(id=>calls.slice(beforeResume).some(x=>x.kind==='collect'&&x.resume&&x.requestId===id),a.requestId);
  const note=answer.note;
  let event=await parse(answer.id+'\n'+note);
  await host('log','Turn '+n+' · '+event.state+' · '+note);
  if(event.state==='attention'){
   await step('Agent asked a question · Recheck the same file');
   event=await run('collect',{tag:prefix,requestId:a.requestId,setup:a.names[0],resume:true,diagnostics:true})
  }
  assert.equal(event.state,'download');assert.equal(event.name,name);
  await p.evaluate(event=>window.directEvent=event,event);
  await p.waitForFunction(name=>session.awaitingFile===name,name);
  await p.evaluate(()=>window.directEvent=null);
  await p.evaluate(async([raw,name])=>{await receive(session,raw,undefined,name);await receive(session,raw,undefined,name)},[raw,name]);
  assert.equal(await sends(),n+2);
  assert.equal(await p.evaluate(()=>document.querySelectorAll('#messages .bubble:not(.mine)').length),n);
  assert.ok((await p.innerText('#messages')).includes(expected));
  assert.deepEqual(await p.evaluate(()=>session.engine.status().pending),[]);
  if(file){
   await p.click('#messages a.attachment');
   await p.waitForFunction(()=>window.savedReports?.length===1);
   assert.equal(await p.evaluate(()=>atob(savedReports[0].data)),token)
  }
  await step('Turn '+n+' · Verified reply and duplicate suppression',2200)
 }
 await p.click('#end');await p.click('#requestCleanup');
 const end=await sent(5);const [path]=await save(end);
 await p.waitForFunction(()=>!session.busy);
 assert.deepEqual(await frame({op:'end',path}),{ended:true});
 await rpc('exit');assert.deepEqual(await readdir(storage),[]);
 const name=prefix+'-cleanup.asc',raw=await read(name);
 await p.evaluate(async([raw,name])=>{await receive(session,raw,undefined,name)},[raw,name]);
 assert.ok(await p.evaluate(()=>session.confirmed&&!session.engine.status().hasKey&&session.engine.status().phase==='closed'));
 assert.equal(await sends(),5);
 assert.equal(await p.evaluate(()=>new Set(calls.filter(a=>a.kind==='send').map(a=>a.requestId)).size),5);
 await p.waitForFunction(()=>document.querySelector("#autoStatus").textContent.includes("Signed receipt verified"),null,{timeout:10000});
 await step('Passed · Signed cleanup verified and session key released',5500);
 await direct('close')
});
