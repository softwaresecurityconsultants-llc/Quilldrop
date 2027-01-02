// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
test('Manual Java transfer, drop, localized timestamps, receipt and health checks',async t=>{
 const {storage,drag}=await rpc('init'),d=work+'/setup',p=await browser.newPage(drag?{}:{viewport:{width:660,height:800}});
 t.after(()=>p.close());
 const ev=s=>p.evaluate(s),wait=s=>p.waitForFunction(s,undefined,{timeout:90000}),click=q=>p.click(q),inner=q=>p.innerText(q);
 const {equal:eq,ok,deepEqual:deep}=assert;
 await p.send('Emulation.setLocaleOverride',{locale:'de-DE'});
 await p.send('Emulation.setTimezoneOverride',{timezoneId:'Europe/Berlin'});
 await p.addInitScript("Object.defineProperty(navigator,'clipboard',{value:{writeText:async t=>window.copied=t}});Object.defineProperty(navigator,'language',{value:'de-DE'});Object.defineProperty(navigator,'languages',{value:['de-DE']})");
 const url='http://127.0.0.1:18765/';
 await host('route',{url,demo:true});await p.goto(url);
 await p.waitForSelector('#copyCheck');await wait('!session.busy');
 eq(await p.count('#method'),0);eq(await ev('session.method'),'01-java21');
 ok(await p.isHidden('#copyIntro')&&await p.isHidden('#filebar'));
 const first=await p.textContent('#mine');
 await click('#noticesLink');ok((await inner('#notices')).includes('Tauri'));
 await click('#notices summary');
 ok((await inner('#quilldropTerms')).includes('Copyright (c) 2026 Software Security Consultants, LLC.'));
 ok((await inner('#quilldropTerms')).includes('Permission is hereby granted'));
 await p.keyboard.press('Escape');ok(await p.isVisible('#compatibility summary'));await click('#copyCheck');
 await wait("copied.includes('Java 11+')");
 const copied=await ev('copied');ok(copied.startsWith('Quilldrop works in Codex Cloud only.')&&!copied.includes(first)&&copied.includes('QD_READY_1'));
 ok(await ev("session.engine.status().phase==='pairing' && session.fingerprint===document.querySelector('#mine').textContent"));
 await ev("prerequisite(session,'QD_BLOCKED_2 RUNTIME')");ok(await ev("session.state==='waiting'"));
 const reply=text=>p.evaluate(text=>{
  const data=new DataTransfer();data.setData('text/plain',text);
  document.dispatchEvent(new ClipboardEvent('paste',{clipboardData:data,bubbles:true,cancelable:true}));
 },text);
 const invite=await ev('session.id');
 ok((await inner('#compatibility')).includes('Wait for QD_READY_1'));
 await reply('QD_BLOCKED_1 FILES');ok((await inner('#checkResult')).includes('supports ZIP uploads'));
 await reply('QD_BLOCKED_1 43567');ok((await inner('#checkResult')).includes('Unrecognized reply'));
 eq(await ev('session.id'),invite);
 await reply('QD_BLOCKED_1 RUNTIME');
 ok((await inner('#checkResult')).includes('Cloud workspace needs Java 11+'));
 ok((await inner('#checkResult')).includes('Copy test question'));
 ok(await p.isHidden('#copyIntro')&&await p.isVisible('#copyCheck'));
 await click('#copyCheck');await reply('QD_READY_1');
 ok((await inner('#checkResult')).includes('Copy introduction'));
 eq(await ev('session.id'),invite);eq(await p.textContent('#mine'),first);
 ok(await ev("session.engine.status().phase==='pairing'"));
 await click('#copyIntro');
 ok(!await ev("document.querySelector('#compatibility').open"));
 await ev("prerequisite(session,'QD_BLOCKED_1 SHELL')");eq(await inner('#headline'),'Pairing failed');ok((await inner('#status')).includes('shell'));
 await ev("prerequisite(session,'QD_READY_1')");ok(await ev("session.state==='waiting'&&session.engine.status().phase==='pairing'"));
 ok(await p.isVisible('#copyIntro')&&await p.isEnabled('#copyIntro'));
 if(!await ev("document.querySelector('#advanced').open"))await click('#advanced summary');
 if(await ev("document.querySelector('#compatibility').open"))await click('#compatibility summary');
 async function root(value){await p.fill('#storageRoot',value);await ev("document.querySelector('#storageRoot').blur()")}
 await root('../bad');eq(await p.textContent('#mine'),first);ok((await inner('#note')).includes('absolute'));
 await root(storage);await wait("!session.busy && session.storageRoot===document.querySelector('#storageRoot').value");
 ok(await p.isHidden('#copyIntro')&&await p.isHidden('#filebar'));
 await reply('QD_READY_1');ok(await p.isHidden('#copyIntro'));
 await click('#copyCheck');await reply('QD_READY_1');await click('#copyIntro');
 ok((await ev('copied')).includes('Method 1'));
 await click('#advanced summary');await click('#advanced summary');await wait("session.method==='01-java21'&&!session.busy");
 eq(await inner('#copyIntro'),'✓ Introduction copied');
 const fp=await p.textContent('#mine'),intro=await ev('copied');ok(fp!==first&&intro.includes(fp)&&intro.includes('Method 1')&&intro.includes('README.txt')&&intro.length<1050);
 const archive=await download(()=>click('#filebar a'));
 eq(archive.name,await inner('#filebar a'));ok(intro.includes(archive.name));
 ok(intro.includes(await rpc('extract',{path:archive.path})));
 const read=name=>readFile(d+'/'+name,'utf8'),guide=await read('README.txt');
 ok(guide.includes(storage)&&guide.includes('Receiver.java bridge HOST '+fp));
 eq(JSON.parse(await read('profile.json')).storageRoot,storage);
 ok(!(await readdir(d)).includes('session.mjs'));
 const tag='Quilldrop-'+fp.slice(0,16).toLowerCase()+'-',file=name=>d+'/'+tag+name;
 await rpc('launch',{fp});deep(await frame(),{ready:true});
 await p.files('#incoming',['fingerprint.txt','pairing-reply.json'].map(file));
 await p.waitForSelector('#composer');await click('#tests summary');
 ok(await p.isHidden('#postCleanup')&&await p.isHidden('#recall'));
 const body=()=>p.inputValue('#body'),fill=v=>p.fill('#body',v),enter=()=>p.press('#body','Enter');
 await click('#roundtrip');ok((await body()).includes('Blue Lantern'));await fill('');await click('#tests summary');
 await click('#loadTest');ok((await body()).includes(storage));ok(await p.isHidden('#loadTest'));
 await fill('');await enter();eq(await p.count('.bubble.mine'),0);
 await fill('Line one');await p.press('#body','Shift+Enter');eq(await body(),'Line one\n');
 for(const key of ['repeat','isComposing'])await p.evaluate(k=>document.querySelector('#body').dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',[k]:true,bubbles:true})),key);
 eq(await p.count('.bubble.mine'),0);
 const drop=n=>p.evaluate(n=>{
  const dt=new DataTransfer();
  for(let i=0;i<n;i++)dt.items.add(new File(['blue'],'sample'+i+'.txt'));
  for(const type of ['dragover','drop'])document.querySelector('#composer').dispatchEvent(new DragEvent(type,{dataTransfer:dt,bubbles:true,cancelable:true}))
 },n);
 await drop(21);eq(await p.count('#staged .chip'),0);await drop(2);eq(await p.count('#staged .chip'),2);
 eq(await p.count('#composer.dragover'),0);await click('#staged .chip');await click('#staged .chip');ok(await ev('session.draft.length===0'));
 await fill('Sample');let result;
 if(drag){
  await p.box('#composer');await p.send('Page.bringToFront');
  const [x,y]=await p.evaluate(()=>{
   window.dragEvidence=0;
   for(const event of ['dragenter','dragover','drop','dragleave','blur'])window.addEventListener(event,e=>{if(event==='drop'||Array.from(e.dataTransfer?.types||[]).includes('Files'))dragEvidence++},true);
   const area=document.querySelector('#thread').getBoundingClientRect();
   return [Math.round(screenX+area.x+area.width/2),Math.round(screenY+outerHeight-innerHeight+area.y+Math.min(area.height/2,140))]
  });
  let next={x,y};
  for(const action of ['x','b','d']){
   for(let attempt=0;;attempt++){
    eq(await rpc('drag',next),'hover');if(await ev('dragEvidence'))break;
    eq(await rpc('drag',{action:'r'}),'released');
    ok(!await ev('dragEvidence || session.draft.length || document.querySelector("#composer.dragover")'));ok(attempt<4,'No X11 offer');
    next={action:'n'}
   }
   ok(await p.isVisible('#composer.dragover'));eq(await p.locator('#composer').evaluate(e=>getComputedStyle(e).outlineStyle),'dashed');
   eq(await rpc('drag',{action}),'released');await wait("!document.querySelector('#composer.dragover')");
   if(action!=='d'){ok(await ev("session.draft.length===0&&!session.busy"));eq(await body(),'Sample')}
   await ev('dragEvidence=0');next={action:'n'}
  }
  await rpc('drag',{action:'n',end:true});await wait('session.draft.length===1');
  eq(await p.count('#composer.dragover'),0);eq(await ev('session.draft[0].size'),32200014);
  await wait("document.querySelector('#progress').textContent.startsWith('2 encrypted parts ready')");
  await enter();await wait("session.last?.parts.length===2");
  const pieces=[];
  for(let i=0;i<2;i++){
   const dl=await download(()=>p.evaluate(i=>document.querySelectorAll('#filebar a')[i].click(),i));
   eq(dl.name,tag+'request-0001-p0'+(i+1)+'-of-02.qdb');pieces.push(dl.path)
  }
  result=await frame({op:'open',paths:pieces.reverse()});ok(result.folder);
  eq(await readFile(result.folder+'/'+result.files[0],'hash'),await readFile(d+'/window-drag.bin','hash'))
 }else result=await frame({op:'open',paths:[(await download(enter)).path]});
 eq(result.text,'Sample');eq(await p.count('.bubble.mine'),1);
 ok((await frame({op:'reply',id:result.id,text:'Mock reply'})).report);
 await p.files('#incoming',file('reply-0001.1.asc'));await p.waitForSelector('.bubble:not(.mine)');
 ok(await ev("[...document.querySelectorAll('.bubble time')].every(t=>t.textContent.endsWith(new Date(t.dateTime).toLocaleString('de-DE',{month:'short',day:'numeric',hour:'numeric',minute:'2-digit'})))"));
 for(const selector of ['.mine .showTime','.bubble:not(.mine) .showTime']){
  if(selector.startsWith('.mine '))await p.press(selector,'Enter');else await click(selector);
  ok((await inner('#timeDetails')).includes('Europe/Berlin'));
  await p.keyboard.press('Escape');
  ok(await p.isHidden('#messageTime'));
 }
 for(const [month,offset] of [[0,'UTC+01:00'],[6,'UTC+02:00']]){
  ok(await ev('localTimeDetails(new Date(2026,'+month+',15))').then(value=>value.includes(offset)));
 }
 await click('#tests summary');ok(await p.isVisible('#recall'));await click('#tests summary');await click('#end');
 await ev("document.querySelector('#tabHint').hidden=false");
 const end=await download(()=>click('#requestCleanup'));
 ok(await ev("['roundtrip','loadTest','recall','postCleanup'].every(id=>document.getElementById(id).hidden)"));
 await click('#endErrors summary');
 for(const code of ['END_REJECTED','CLEANUP_FAILED','RECEIPT_WRITE_FAILED','RECEIPT_MISSING'])ok((await inner('#endErrors')).includes(code));
 deep(await frame({op:'end',path:end.path}),{ended:true});await rpc('exit');
 await p.files('#incoming',file('cleanup.asc'));await wait("session.state==='closed'");
 ok(await p.isHidden('#endErrors'));
 ok(await p.isHidden('#tabHint'));
 ok((await inner('#closing')).includes('You can close the chat'));
 ok((await inner('#closing')).includes('receiver reports removing its session directory'));
 eq(await inner('#healthSummary'),'Optional agent report');
 await click('#tests summary');await click('#postCleanup');
 await wait("copied.includes('Cleanup and recall') && copied.includes('13. Was the extracted setup folder removed') && copied.includes('14. Are all expected encrypted replies')");
 ok((await p.textContent('#cert')).includes('Pass'));deep(await readdir(storage),[]);
 ok(await p.isVisible('#health'));await click('#healthSummary');
 await click('#askHealth');await wait('!!session.auditToken');
 const currentToken=await ev('session.auditToken');ok(currentToken.startsWith('v2-'));
 const answers=values=>values.map((v,i)=>'H'+String(i+1).padStart(2,'0')+'='+v).join(' ');
 await p.fill('#healthLine','QD_HEALTH '+currentToken+' '+'PASS '.repeat(24));
 eq(await ev('session.auditToken'),currentToken);eq(await p.count('#healthChecks li'),0);
 ok((await inner('#healthReason')).includes('H01 through H28'));
 await click('#askHealth');await wait('!!session.auditToken');
 eq(await p.count('#healthChecks li'),0);
 const mixed=Array(28).fill('PASS');
 mixed[2]='FAIL';mixed[15]='FAIL';mixed[16]='FAIL';mixed[17]='UNKNOWN';
 await p.fill('#healthLine','QD_HEALTH '+await ev('session.auditToken')+' '+answers(mixed));
 eq(await inner('#healthSummary'),'Agent report · ✗ Failed 1 · ? Unknown 1 · Expected 2 · ✓ Passed 24');
 eq(await p.count('#healthChecks li'),28);
 ok((await inner('#healthChecks')).startsWith('H03 · ✗ Failed'));
 ok((await inner('#healthReason')).includes('conflicts with the signed receipt'));
 ok(!(await inner('#closing')).includes('You can close'));
 for(const [position,label,conflict] of [[8,'staged decrypted attachments',false],[9,'signed encrypted receipt',true]]){
  await click('#askHealth');await wait('!!session.auditToken');
  const flags=Array(28).fill('PASS');flags[position-1]='FAIL';
  await p.fill('#healthLine','QD_HEALTH '+await ev('session.auditToken')+' '+answers(flags));
  ok((await inner('#healthChecks')).startsWith('H0'+position+' · ✗ Failed · '+label));
  eq((await inner('#healthReason')).includes('conflicts with the signed receipt'),conflict);
  eq(await p.getAttribute('#healthSummary','data-light'),'red');
 }
 for(const [flag,color] of [['FAIL','red'],['UNKNOWN','yellow'],['PASS','green']]){
  await click('#askHealth');await wait('!!session.auditToken');
  const token=await ev('session.auditToken');
  await p.fill('#healthLine','QD_HEALTH old '+'PASS '.repeat(6));eq(await ev('session.auditToken'),token);
  await p.fill('#healthLine','QD_HEALTH '+token+' '+answers([...Array(27).fill('PASS'),flag]));
  eq(await p.getAttribute('#healthSummary','data-light'),color);ok(!await ev('session.auditToken'))
 }
 deep(await host('errors',{sid:p.sid}),[])
})
