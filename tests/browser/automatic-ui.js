// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
for(const layout of ['chat','codex','legacy'])test(layout+' · preflight, setup, send and response',async()=>{
 await reset(layout);
 if(layout==='codex')await page.evaluate(u=>document.querySelector('aside').insertAdjacentHTML('beforeend','<a href="'+u+'">Chat</a>'),url);
 await expect('probe','ready');
 const check={names:[],prompt:checkID+"\nCheck",setup:checkID,requestId:checkID};
 await expect('stage','staged',check);await expect('send','submitted',check);
 await page.evaluate(id=>lab.reply(id+"\nQD_READY_1"),checkID);
 assert.equal((await run('preflight',check)).line,'QD_READY_1');
 await page.evaluate(id=>lab.reply(id+"\nQD_READY_1 CODEX=0.0.0 RUNTIME=26.1118.11504"),checkID);
 assert.equal((await run("preflight",check)).line,"QD_READY_1 CODEX=0.0.0 RUNTIME=26.1118.11504");
 await page.evaluate(id=>lab.reply(id+'\nQD_READY_1 CODEX=? RUNTIME=?'),checkID);
 assert.equal((await run('preflight',check)).line,'QD_READY_1 CODEX=? RUNTIME=?');
 await page.evaluate(id=>lab.reply(id+'\nProceed?'),checkID);
 await expect('preflight','attention',check);
 await expect('stage','staged');
 await page.waitForFunction(()=>!document.querySelector('#send').disabled);
 await expect('send','submitted');await expect('send','draft');
 assert.deepEqual(await page.evaluate(()=>lab.sent[1].names),[name]);
 assert.equal(await page.evaluate(()=>lab.uploads[0].text()),'sample');
 await expect('connect','waiting');
 await page.evaluate(l=>lab.reply(l),head+line);
 assert.equal((await run('connect')).line,line);
});
for(const [label,mutation,expected] of [
 ['logged out',()=>lab.auth(false),'login'],
 ['missing composer',()=>document.querySelector('#edit').remove(),'editor'],
 ['duplicate composer',()=>document.querySelector('#edit').append(editor.cloneNode(true)),'ambiguous'],
 ['existing draft',()=>editor.innerText='keep me','draft'],
 ['existing file',()=>document.querySelector('#chips').innerHTML='<span data-testid="attachment">file</span>','draft'],
 ['duplicate input',()=>document.querySelector('#box').append(input.cloneNode()),'ambiguous'],
 ['busy',()=>document.body.insertAdjacentHTML('beforeend','<button data-testid=stop-button>Stop</button>'),'working'],
 ['failed upload',()=>document.querySelector('#box').insertAdjacentHTML('beforeend','<div role=alert>Failed</div>'),'uploadError']
])test('stop on '+label,async()=>{
 await page.reload();
 const frameId=(await cdp.send('Page.getFrameTree')).frameTree.frame.id;
 contextId=(await cdp.send('Page.createIsolatedWorld',{frameId,worldName:'Quilldrop'})).executionContextId;
 await page.evaluate(mutation);
 await expect('stage',expected);
 assert.equal(await page.evaluate(()=>lab.sent.length),0)
});
test('wrong origin, tag and thread never stage',async()=>{
 for(const data of [{url:url+'x'},{url:url.replace('chatgpt.com','example.com')},{tag:'invalid'}])await expect('stage','wrong',data);
});
test('multipart, disabled send, missing button and changed prompt',async()=>{
 await page.evaluate(()=>document.querySelector('[role=alert]').remove());await reset();
 const data={names:[1,2].map(i=>tag+'-request-0001-p0'+i+'-of-02.qdb')};
 await expect('stage','staged',data);
 await page.evaluate(()=>document.querySelector('#send').disabled=true);
 await expect('send','uploading',data);
 await page.evaluate(()=>document.querySelector('#send').hidden=true);
 await expect('send','button',data);
 await page.evaluate(()=>editor.innerText+=' added');await expect('send','draft',data);
});
test('reject stale, hidden, busy, malformed and ambiguous replies',async()=>{
 await reset();
 await page.evaluate(([name,line])=>{lab.reply(line);editor.innerText=name;document.querySelector('#send').click()},[head+name,head+line]);
 await expect('connect','waiting');
 await page.evaluate(l=>lab.reply(l),head+line+"\n"+line);await expect('connect','ambiguous');
 await page.evaluate(l=>lab.reply(l),head+"QD_CONNECT invalid");await expect('connect','response');
 await page.evaluate(l=>lab.reply(l),head+"QD_BLOCKED_1 PREVIEW");await expect('connect','blocked');
 await page.evaluate(()=>document.querySelector('#log').lastChild.setAttribute('aria-busy','true'));await expect('connect','working');
 await page.evaluate(()=>document.querySelector('#log').lastChild.hidden=true);await expect('connect','response');
});
test('only session reply links and expected cleanup, once',async()=>{
 await reset();
 const reply=tag+'-reply-0001.1.asc',cleanup=tag+'-cleanup.asc';
 await page.evaluate(([name,reply,cleanup,head])=>{
  editor.innerText=name;document.querySelector('#send').click();
  lab.reply(head+'Done',[{name:reply,href:'https://example.org/backend-api/files/1'},{name:cleanup,href:'/backend-api/files/2'},{name:reply,href:'/backend-api/files/3'}]);
  window.clicks=[];document.addEventListener('click',e=>{if(e.target instanceof HTMLAnchorElement){e.preventDefault();clicks.push(e.target.pathname)}},{capture:true});
 },[head+name,reply,cleanup,head]);
 assert.equal((await run('collect')).name,reply);
 await expect('collect','response',{seen:[reply]});
 assert.equal((await run('collect',{ending:true,seen:[reply]})).name,cleanup);
 assert.deepEqual(await page.evaluate(()=>clicks),['/backend-api/files/3','/backend-api/files/2']);
});
for(const [w,h] of [[400,560],[660,800],[1100,740]])test('mode switch and Downloads guide '+w,async()=>{
 const p=await desktop(w,h);
 assert.equal(await p.innerText("#autoMode"),"Automatic (experimental)");
 assert.ok(await p.evaluate(()=>document.body.scrollWidth<=innerWidth&&document.body.scrollHeight<=innerHeight));
 const id=await p.evaluate(()=>session.id);
 await p.click('#inboxHelp');
 for(let n=1;n<=4;n++){assert.match(await p.innerText('#inboxStep'),new RegExp('Step '+n));await p.click('#inboxNext')}
 await p.click('#inboxRetry');await p.click('#basicMode');
 assert.ok(await p.isVisible('#guide'));assert.equal(await p.evaluate(()=>session.id),id);await p.close();
});
for(const error of ['missing','profile','missingProfile','network','downloads','closed','timeout'])test('launch failure · '+error,async()=>{
 const p=await desktop();await p.evaluate(e=>window.fail=e,error);await p.click('#autoLaunch');
 await p.waitForSelector('#autoStatus[data-light=red]');
 assert.ok(await p.isVisible('#autoLaunch'));await p.close();
});
test('new chat binds its reference, pairs via verifier and preserves failed proof for Manual',async()=>{
 const p=await desktop();await p.click('#autoLaunch');await p.click('#autoNext');await p.click('#autoStart');
 await p.waitForFunction(()=>window.challenge);
 assert.equal(await p.inputValue('#challengeURL'),url);
 assert.deepEqual(await p.evaluate(()=>challenge),{config:line+' '+url,automatic:true});
 assert.deepEqual(await p.evaluate(()=>calls.filter(a=>a.kind==='send').map(a=>a.names.length)),[0,2]);
 assert.equal(await p.evaluate(()=>session.state),'waiting');
 await p.click('#basicMode');assert.equal(await p.inputValue('#challengeConfig'),line);await p.close();
});
test('existing chat, login wait and blocked prerequisites prevent file transfer',async()=>{
 const p=await desktop();await p.evaluate(()=>{window.pre='QD_BLOCKED_1 SHELL';window.login=true});
 await p.click('#autoLaunch');await p.waitForFunction(()=>document.querySelector('#autoStatus').innerText.includes('sign-in'));
 await p.evaluate(()=>window.login=false);await p.selectOption('#autoChat',url);await p.click('#autoNext');await p.click('#autoStart');
 await p.waitForSelector('#autoStatus[data-light=red]');
 assert.equal(await p.innerText('#autoChatName'),'Sample thread (existing chat)');
 assert.match(await p.innerText('#autoStatus'),/Linux shell/);
 assert.deepEqual(await p.evaluate(()=>calls.filter(a=>a.kind==='stage').map(a=>[a.url,a.names.length])),[[url,0]]);await p.close();
});
test('cancel before submit never sends',async()=>{
 const p=await desktop();await p.click('#autoLaunch');await p.click('#autoNext');await p.click('#autoStart');
 await p.waitForFunction(()=>calls.some(a=>a.kind==='stage'));await p.click('#basicMode');
 await p.waitForTimeout(750);assert.equal(await p.evaluate(()=>calls.some(a=>a.kind==='send')),false);await p.close();
});
test('successful proof, user review, encrypted send, cleanup and no plaintext browser payload',async()=>{
 const p=await desktop();await p.evaluate(()=>window.pair=true);
 await p.click('#autoLaunch');await p.click('#autoNext');await p.click('#autoStart');await p.waitForSelector('#review[open]');
 assert.ok(await p.evaluate(()=>challenge.automatic&&challenge.config.startsWith('ACK ')));
 await p.press('#pairAdvice summary','Enter');
 assert.ok(await p.isVisible('#proceed')&&await p.isVisible('#reviewEnd'));
 assert.ok(await p.evaluate(()=>document.querySelector('#receiverCode').textContent===session.engine.status().peerFingerprint));
 await p.press('#pairGuide summary','Enter');await p.press('#pairNext','Enter');
 assert.match(await p.innerText('#pairCaption'),/independently/);
 await p.click('#proceed');await p.waitForFunction(()=>autoUI.connected());
 await p.evaluate(()=>{window.notices=[];new MutationObserver(()=>notices.push(document.querySelector('#note').textContent)).observe(document.querySelector('#note'),{childList:true,subtree:true})});
 assert.equal(await p.innerText('#chromeResult'),'⚠ Paired · Identity unconfirmed');assert.equal(await p.evaluate(()=>session.degraded),false);
 await p.click('#autoFinish');assert.ok(!await p.isVisible('#autoWizard'));
 assert.ok(await p.isVisible('#autoBrowserVersion')&&await p.isVisible('#autoChatName'));
 assert.equal(await p.innerText('#autoChatName'),'Sample thread (new chat)');
 const trust=()=>p.evaluate(()=>[session.engine.requiresPin,session.engine.status().peerFingerprint,session.degraded]);
 const before=await trust();
 await p.press('#chromeResult','Enter');await p.waitForSelector('#pairInfo[open]');
 assert.match(await p.innerText('#pairSummary'),/No independent receiver pin/);
 await p.keyboard.press('Escape');
 assert.ok(await p.evaluate(()=>document.activeElement.id==='chromeResult'));
 assert.deepEqual(await trust(),before);
 await p.fill('#body','secret test sentence');await p.press('#body','Enter');
 await p.waitForFunction(()=>calls.filter(a=>a.kind==='send').length===3);
 const request=await p.evaluate(()=>calls.filter(a=>a.kind==='send').at(-1));
 assert.match(request.names[0],/-request-0001.asc$/);assert.ok(!JSON.stringify(request).includes('secret test sentence'));
 await p.waitForFunction(()=>!session.busy);
 await p.click('#end');await p.click('#requestCleanup');
 await p.waitForFunction(()=>calls.filter(a=>a.kind==='send').length===4);
 assert.match(await p.evaluate(()=>calls.filter(a=>a.kind==='send').at(-1).names[0]),/-end.asc$/);
 await p.waitForFunction(()=>document.querySelector('#closing').dataset.stage==='waiting');
 assert.doesNotMatch(await p.evaluate(()=>notices.join(' ')+document.querySelector('#filebar').textContent),/Prompt copied|Drag again|Drag cleanup/);
 assert.equal(await p.evaluate(()=>new Set(calls.filter(a=>a.kind==='send').map(a=>a.requestId)).size),4);
 await p.close();
});
test('manual sign-in waits for Chrome close then starts the provider once',async()=>{
 const p=await desktop();await p.click('#manualSign');await p.waitForSelector('#autoNext');
 assert.deepEqual(await p.evaluate(()=>calls.slice(0,5).map(a=>a.kind)),['profiles','rules','prepare','signed','launch']);
 assert.ok(await p.evaluate(()=>!calls.some(a=>a.kind==='send')));await p.close();
});
test('invalid selector override stops before browser launch',async()=>{
 const p=await desktop();await p.evaluate(()=>window.localOverride={schema:'v99'});
 await p.click('#autoLaunch');await p.waitForSelector('#autoStatus[data-light=red]');
 assert.match(await p.innerText('#autoStatus'),/Invalid browser rules/);
 assert.ok(await p.evaluate(()=>!calls.some(a=>a.kind==='launch')));await p.close();
});
test('bare UUID is prefixed and an unsupported origin fails before staging',async()=>{
 const p=await desktop();
 for(const input of ['https://chatgpt.com.example.com/c/id',url.split('/').pop()]){
  await p.click('#autoLaunch');await p.selectOption('#autoChat','paste');await p.fill('#autoURL',input);await p.click('#autoNext');if(!input.includes('/'))await p.click('#autoStart');
  await p.waitForSelector('#autoStatus[data-light=red]');
  if(input.includes('/')){assert.equal(await p.evaluate(()=>calls.some(a=>a.kind==='stage')),false);await p.click('#autoStop')}
  else assert.equal(await p.inputValue('#challengeURL'),url);
 }
 await p.close();
});
test('receiver status file is separate from proof and encrypted replies',async()=>{
 await reset();const status=tag+'-status.txt';
 await page.evaluate(([name,status,head])=>{
  editor.innerText=name;document.querySelector('#send').click();
  lab.reply(head+'Report',[{name:status,href:'/backend-api/files/status'}]);
 },[head+name,status,head]);
 assert.deepEqual(await run('connect'),{state:'report',name:status});
 await expect('connect','response',{seen:[status]});
});
test('unrecognized prose does not cross the response boundary',async()=>{
 await reset();
 await page.evaluate(([user,r])=>{editor.innerText=user;document.querySelector("#send").click();lab.reply(r)},[head+name,head+"other content"]);
 assert.deepEqual(await run('preflight'),{state:'response'});
});
test('fresh setup blocks restart until unlocked, even after a manual check',async()=>{
 const p=await desktop(400,560);
 await p.evaluate(()=>{window.freshProfile=window.locked=true});
 await p.click('#autoLaunch');await p.click('#loginCheck');
 await p.waitForFunction(()=>calls.some(a=>a.kind==='signed'&&a.confirmed));
 assert.equal(await p.evaluate(()=>calls.some(a=>a.kind==='launch')),false);
 assert.ok(await p.evaluate(()=>calls.find(a=>a.kind==='prepare').test));
 await p.evaluate(()=>window.locked=false);await p.waitForSelector('#autoNext:enabled');
 assert.equal(await p.evaluate(()=>calls.filter(a=>a.kind==='launch').length),1);
 await p.close();
});
test('Advanced waits for both quits, shows video and verifies session without sending',async()=>{
 const p=await desktop(400,560);await p.click('#basicMode');await p.click('#advanced summary');
 await p.evaluate(()=>{window.locked=true;window.login=true});
 await p.click('#browserTest');await p.waitForSelector('#loginCheck');
 await p.click('#loginGuide [data-movie=login]');await p.waitForSelector('#stepMovie[open]');
 if(await p.evaluate(()=>!!films.login)) await p.waitForFunction(()=>document.querySelector('#lesson').duration===30,null,{timeout:5000});
 else {assert.ok(await p.isHidden('#lesson'));assert.match(await p.innerText('#movieCaption'),/Quit twice/);}
 await p.click('#stepMovie button');await p.evaluate(()=>window.locked=false);
 await p.waitForFunction(()=>document.querySelector('#loginText').textContent.includes('Sign-in required'));
 await p.evaluate(()=>window.login=false);
 await p.waitForFunction(()=>document.querySelector('#loginTitle').textContent.includes('Codex detected'));
 await p.evaluate(()=>window.finished=true);await p.waitForSelector('#loginGuide',{state:'hidden'});
 assert.match(await p.innerText('#autoStatus'),/Test passed/);
 assert.ok(await p.evaluate(()=>!calls.some(a=>['stage','send'].includes(a.kind))));await p.close();
});
test('cancel stops polling and never starts CDP',async()=>{
 const p=await desktop();await p.evaluate(()=>window.locked=true);
 await p.click('#manualSign');await p.waitForSelector('#loginCheck');await p.keyboard.press('Escape');
 await p.evaluate(()=>window.locked=false);await p.waitForTimeout(1100);
 assert.ok(await p.evaluate(()=>!calls.some(a=>a.kind==='launch')));await p.close();
});
test('no account evidence blocks actions, including hidden account controls',async()=>{
 await reset();await page.evaluate(()=>{document.querySelector('#account').hidden=true;document.querySelectorAll('aside a').forEach(a=>a.remove())});
 for(const kind of ['probe','stage','send'])await expect(kind,'account');
 await page.evaluate(()=>document.querySelector('#account').hidden=false);
 await expect('probe','ready');
});
test('lost login after success invalidates the Advanced test',async()=>{
 const p=await desktop();await p.click('#autoAdvanced summary');await p.click('#autoTest');
 await p.waitForFunction(()=>document.querySelector('#loginTitle').textContent.includes('Codex detected'));
 await p.evaluate(()=>window.login=true);
 await p.waitForFunction(()=>document.querySelector('#loginText').textContent.includes('Sign-in required'));
 await p.evaluate(()=>window.finished=true);
 await p.waitForSelector('#autoStatus[data-light=red]');
 assert.match(await p.innerText('#autoStatus'),/incomplete/);await p.close();
});
test('early quit never passes and the user can opt out of a remembered profile',async()=>{
 const p=await desktop();await p.uncheck('#useTest');await p.evaluate(()=>window.finished=true);
 await p.click('#autoAdvanced summary');await p.click('#autoTest');
 await p.waitForSelector('#autoStatus[data-light=red]');
 assert.equal(await p.evaluate(()=>calls.find(a=>a.kind==='prepare').test),false);
 assert.match(await p.innerText('#autoStatus'),/incomplete/);await p.close();
});
test('login takes priority over visible account and composer, read-only composer blocks',async()=>{
 await reset();await page.evaluate(()=>editor.setAttribute('aria-disabled','true'));
 await expect('probe','editor');
 await page.evaluate(()=>{editor.removeAttribute('aria-disabled');document.body.insertAdjacentHTML('beforeend','<button>Sign in</button>')});
 await expect('probe','login');await expect('stage','login');
});
test('ordinary ChatGPT root requires a Codex workspace signal',async()=>{
 await page.evaluate(()=>{document.body.lastElementChild.remove();history.replaceState({},'','/')});
 const data={url:'https://chatgpt.com'};
 await expect('probe','workspace',data);
 await page.evaluate(()=>document.querySelector('header').dataset.testid='codex-header');
 await expect('probe','ready',data);
 await page.evaluate(u=>history.replaceState({},'',u),url);
});
async function churn(p,t){
 const dev=await p.context().newCDPSession(p);
 const {windowId}=await dev.send('Browser.getWindowForTarget');
 const start=performance.now();
 for(let i=0;i<12;i++){
  await Promise.all([
   dev.send('Browser.setWindowBounds',{windowId,bounds:{left:20+i*4,top:26+i*3,width:680+i*9,height:620+i*7}}),
   p.setViewportSize(i%2?{width:660,height:800}:{width:400,height:560}),
   p.mouse.move(40+i*20,60+i*8,{steps:3})
  ]);
  assert.ok(await p.evaluate(()=>document.body.scrollWidth<=innerWidth&&document.body.scrollHeight<=innerHeight));
 }
 const elapsed=performance.now()-start;
 t.diagnostic('12 window moves and resizes in '+Math.round(elapsed)+' ms');
 assert.ok(elapsed<15000,'window did not respond within 15 s');
 await dev.detach();
}
test('stress · repeated launches, resizes and stale completion after switching tabs',async t=>{
 const p=await desktop(),errors=[];p.on('pageerror',e=>errors.push(e.message));
 await p.evaluate(()=>window.hold='launch');
 await burst(p,'autoLaunch');await p.waitForFunction(()=>window.resumeStep!==undefined);
 assert.ok(await p.isDisabled('#autoLaunch'));assert.ok(await p.isDisabled('#autoChat'));
 await Promise.all([churn(p,t),burst(p,'manualSign'),burst(p,'autoStart')]);
 await burst(p,'basicMode');await p.evaluate(()=>window.resumeStep());
 await p.waitForTimeout(100);
 assert.deepEqual(await p.evaluate(()=>calls.map(a=>a.kind)),['profiles','rules','prepare','launch']);
 assert.ok(await p.isVisible('#guide'));assert.ok(await p.isEnabled('#autoLaunch'));
 assert.deepEqual(await host('errors',{sid:p.sid}),[]);assert.deepEqual(errors,[]);await p.close();
});
async function checkManualWorkspace(p){
 assert.ok(await p.isHidden('#filebar'));
 await p.click('#copyCheck');
 await p.evaluate(()=>prerequisite(session,'QD_READY_1'));
 await p.click('#copyIntro');
}
test('stress · native drag held during window moves, copy shortcuts and repeated pointer gestures',async t=>{
 const p=await desktop();await p.click('#basicMode');
 await checkManualWorkspace(p);
 const bar=p.locator('#filebar');await bar.scrollIntoViewIfNeeded();
 const drag=async()=>{
  const {x,y}=await bar.boundingBox();await p.mouse.move(x+20,y+12);
  await p.mouse.down();await p.mouse.move(x+55,y+15,{steps:4});await p.mouse.up();
 };
 await drag();await p.waitForFunction(()=>window.exportsSeen?.length===1);
 assert.ok(await p.isDisabled('#autoMode'));
 await Promise.all([churn(p,t),burst(p,'autoMode'),p.keyboard.press('Control+c')]);
 await bar.scrollIntoViewIfNeeded();await drag();
 assert.equal(await p.evaluate(()=>exportsSeen.length),1);
 await p.evaluate(()=>exportsSeen[0].report.onmessage('Cancelled or refused'));
 assert.ok(await p.isEnabled('#autoMode'));await drag();
 assert.equal(await p.evaluate(()=>exportsSeen.length),2);
 await p.evaluate(()=>exportsSeen[0].report.onmessage('Drop accepted by OS'));
 assert.ok(await p.isDisabled('#autoMode'));
 await p.evaluate(()=>exportsSeen[1].report.onmessage('Drop failed'));
 assert.ok(await p.isEnabled('#autoMode'));await p.close();
});
test('stress · pairing clicks and mode switches during a pending proof',async t=>{
 const p=await desktop();await p.evaluate(()=>window.holdProof=true);
 await p.click('#autoLaunch');await p.waitForSelector('#autoNext:enabled');
 await p.click('#autoNext');await p.waitForSelector('#autoStart:enabled');await burst(p,'autoStart');await p.waitForFunction(()=>!!window.resumeProof);
 assert.ok(await p.isVisible('#previewWait[open]'));
 assert.match(await p.innerText('#previewWait'),/new preview tab/);
 assert.match(await p.innerText('#previewWait'),/Sign in yourself only if prompted/);
 await p.keyboard.press('Escape');assert.ok(await p.isVisible('#previewWait[open]'));
 for(const id of ['autoStart','autoStop','autoChat','basicMode'])assert.ok(await p.isDisabled('#'+id),id);
 await Promise.all([churn(p,t),burst(p,'basicMode'),burst(p,'autoStop'),burst(p,'autoStart')]);
 assert.equal(await p.evaluate(()=>calls.filter(a=>a.kind==='send').length),2);
 await p.evaluate(()=>window.resumeProof());await p.waitForSelector('#autoLaunch:enabled');
 assert.ok(await p.isEnabled('#basicMode'));await p.close();
});
test('stress · repeated Enter and cleanup while an encrypted send is pending',async()=>{
 const p=await desktop();await p.evaluate(()=>window.pair=true);
 await p.click('#autoLaunch');await p.click('#autoNext');await p.click('#autoStart');await p.click('#review[open] #proceed');
 await p.waitForFunction(()=>autoUI.connected());await p.evaluate(()=>window.hold='send');
 await p.fill('#body','Exactly once');await p.press('#body','Enter');
 await p.waitForFunction(()=>!!window.resumeStep);
 assert.ok(await p.evaluate(()=>session.busy&&document.querySelector('#body').readOnly));
 assert.ok(await p.isDisabled('#end'));
 await Promise.all([burst(p,'end'),p.keyboard.press('Enter'),burst(p,'autoStart')]);
 assert.ok(!await p.isVisible('#nextChat'));
 await p.evaluate(()=>window.resumeStep());await p.waitForFunction(()=>!session.busy);
 assert.equal(await p.evaluate(()=>calls.filter(a=>a.kind==='send').length),3);
 assert.ok(await p.isEnabled('#end'));
 assert.equal(await p.evaluate(()=>session.requests.size),1);await p.close();
});
test('certificate failures pause before the first stage, including during guided setup',async()=>{
 const p=await desktop();
 for(const code of ['issuer','hostname','expired','future','chain','tls','noCertificate','policy']){
  await p.evaluate(e=>window.trustFailure=e,code);
  await p.click(code==='issuer'?'#manualSign':'#autoLaunch');
  await p.waitForSelector('#autoStatus[data-light=red]');
  assert.match(await p.innerText('#autoStatus'),/Blocked/);
  assert.ok(!await p.isVisible('#autoStart'));
 }
 assert.ok(await p.evaluate(()=>!calls.some(a=>['stage','send'].includes(a.kind))));
 await p.close();
});
test('Chrome exit during uncertain send offers a single restart and never resubmits',async()=>{
 const p=await desktop();await p.evaluate(()=>window.disconnect='send');
 await p.click('#autoLaunch');await p.click('#autoNext');await p.click('#autoStart');
 await p.waitForSelector('#autoStatus[data-light=red]');
 assert.match(await p.innerText('#autoLaunch'),/Restart/);
 await p.evaluate(()=>window.disconnect=null);await burst(p,'autoLaunch');await p.waitForSelector('#autoNext:enabled');
 assert.equal(await p.evaluate(()=>calls.filter(a=>a.kind==='send').length),1);
 assert.equal(await p.evaluate(()=>calls.filter(a=>a.kind==='launch').length),2);
 await p.close();
});
test('lost browser during download reconnects to paired chat and permits explicit download retry only',async()=>{
 const p=await desktop();await p.evaluate(()=>{window.pair=true;window.downloadName=session.tag+'-reply-0001.asc'});
 await p.click('#autoLaunch');await p.click('#autoNext');await p.click('#autoStart');await p.click('#review[open] #proceed');
 await p.waitForFunction(()=>session.awaitingFile);await p.evaluate(()=>window.disconnect='collect');
 await p.waitForSelector('#autoStatus[data-light=red]');
 await p.evaluate(()=>window.disconnect=null);await p.click('#autoLaunch');
 await p.waitForSelector('#retryDownload');await burst(p,'retryDownload');
 await p.waitForFunction(()=>session.awaitingFile&&document.querySelector('#retryDownload').hidden);
 assert.equal(await p.evaluate(()=>calls.filter(a=>a.kind==='collect'&&!a.seen.includes(downloadName)).length),2);
 assert.equal(await p.evaluate(()=>calls.filter(a=>a.kind==='send').length),2);
 await p.close();
});
test('Destination appears only while a signed-in Codex composer is ready',async()=>{
 const p=await desktop();
 const fields=p.locator('#destinationFields');
 assert.equal(await p.innerText('#autoLaunch'),'Start');
 assert.ok(await fields.isHidden());
 await p.evaluate(()=>window.login=true);await p.click('#autoLaunch');
 await p.waitForFunction(()=>document.querySelector('#autoStatus').innerText.includes('sign-in'));
 assert.ok(await fields.isHidden());
 await p.evaluate(()=>window.login=false);await fields.waitFor({state:'visible'});
 await p.selectOption('#autoChat','paste');assert.ok(await p.isVisible('#autoURL'));
 await p.evaluate(()=>window.probeState='workspace');await fields.waitFor({state:'hidden'});
 assert.ok(await p.isDisabled('#autoStart'));assert.ok(!await p.isVisible('#autoURL'));
 await p.evaluate(()=>window.probeState='ready');await fields.waitFor({state:'visible'});
 await p.click('#autoStop');assert.ok(await fields.isHidden());await p.close();
});
test('bulk · reject 21 files then encrypt 20, split, upload exact bytes through CDP once',async t=>{
 const p=await desktop(960,880),published=new Map();
 try{
  await p.evaluate(()=>{window.capture=[];window.saveEncrypted=async ({name,data})=>capture.push({name,data})});
  await p.evaluate(()=>window.pair=true);
  await p.click('#autoLaunch');await p.click('#autoNext');await p.click('#autoStart');
  await p.click('#review[open] #proceed');await p.waitForFunction(()=>autoUI.connected());await p.click('#autoFinish');
  const sizes=await p.evaluate(()=>{
   const files=Array.from({length:21},(_,i)=>new File(['fixture-sensitive-'+i,new Uint8Array(1610000)],'fixture-sensitive-'+i+'.bin'));
   stageFiles(files);const rejected=session.draft.length;
   const dataTransfer=new DataTransfer();
   files.slice(0,20).forEach(file=>dataTransfer.items.add(file));
   window.dispatchEvent(new DragEvent("drop",{dataTransfer,cancelable:true}));return [rejected,session.draft.length];
  });
  assert.deepEqual(sizes,[0,20]);
  await p.fill('#body','confidential test body');await p.press('#body','Enter');
  await p.waitForFunction(()=>!session.busy&&calls.filter(a=>a.kind==='send').length===3,null,{timeout:60000});
  const action=await p.evaluate(()=>calls.filter(a=>a.kind==='send').at(-1));
  for(const {name,data} of await p.evaluate(()=>capture)){assert.match(name,/^Quilldrop-[a-f0-9]{16}-request-0001-p0[12]-of-02.qdb$/);assert.ok(!published.has(name));published.set(name,await host('save',{name,data}))}
  assert.deepEqual(action.names,[...published.keys()]);assert.equal(published.size,2);
  assert.doesNotMatch(JSON.stringify(action),/fixture-sensitive|confidential test body/);
  await reset();
  const data={...action,url};delete data.kind;
  await expect('stage','staged',data);await page.waitForFunction(()=>!document.querySelector('#send').disabled);
  await expect('send','submitted',data);await expect('send','draft',data);
  const received=await page.evaluate(async()=>Promise.all(lab.uploads.map(async file=>[file.name,Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',await file.arrayBuffer())),b=>b.toString(16).padStart(2,'0')).join('')])));
  assert.deepEqual(received,[...published]);
  assert.equal(await page.evaluate(()=>lab.sent.length),1);
  t.diagnostic('20 synthetic attachments, 32.2 MB, two encrypted parts, matching upload digests');
 }finally{await p.close()}
});
test('redirected Codex home · nested composer, decoy Send, absent and duplicate controls',async()=>{
 await reset();
 const root={url:'https://chatgpt.com',names:[],prompt:'Check reference first'};
 await page.evaluate(()=>{
  history.pushState(null,'','/');
  document.body.innerHTML='<button aria-label="Profile">Account</button><button aria-label="Send">Decoy</button><div data-composer-surface-variant><div data-composer-body><div><div><div contenteditable="true" role="textbox"></div></div></div></div><button id="real" aria-label="Send">Send</button></div>';
  window.clicks=[];document.querySelectorAll('button').forEach(b=>b.onclick=()=>clicks.push(b.id));
 });
 try{
  await expect('probe','workspace',root);
  await page.evaluate(()=>document.documentElement.dataset.codexWindowType='browser');
  await expect('probe','ready',root);await expect('stage','staged',root);
  await page.evaluate(()=>document.querySelector('#real').hidden=true);
  assert.deepEqual(await run('send',root),{state:'button',check:'send',count:0});
  await page.evaluate(()=>{const b=document.querySelector('#real');b.hidden=false;b.after(b.cloneNode(true))});
  await expect('send','ambiguous',root);
  await page.evaluate(()=>document.querySelectorAll('#real')[1].remove());
  await expect('send','submitted',root);
  assert.deepEqual(await page.evaluate(()=>clicks),['real']);
 }finally{await page.evaluate(u=>history.replaceState(null,'',u),url)}
});
test('live markup · setup answers require the right visible reference and never supply chat history',async()=>{
 await page.evaluate(([name,head])=>{
  document.body.innerHTML='<div data-markdown-text-style="assistant-message">stale</div><div data-markdown-text-tone="user-message"></div><div data-markdown-text-style="assistant-message">QD_BLOCKED_1 PROCESS</div>';
  document.querySelector('[data-markdown-text-tone]').textContent=head+name+' …';
  document.body.lastChild.textContent=head+"QD_BLOCKED_1 PROCESS";
 },[name,head]);
 await expect('bind','bound');
 const opts={diagnostics:true};
 assert.deepEqual(await run('preflight',opts),{state:'status',line:'QD_BLOCKED_1 PROCESS',answer:ref+' '+"QD_BLOCKED_1 PROCESS"});
 assert.equal((await run('preflight',{...opts,setup:'missing'})).answer,undefined);
 assert.equal((await run('collect',opts)).answer,undefined);
 await page.evaluate(l=>document.body.lastChild.textContent=l,head+"unexpected <script>reply</script>");
 assert.equal((await run('preflight',opts)).answer,ref+' '+'unexpected <script>reply</script>');
 await page.evaluate(()=>document.body.lastChild.hidden=true);
 assert.equal((await run('preflight',opts)).answer,undefined);
});
test('wizard · navigation, help, timings, category filter and blocked prerequisite',async()=>{
 const p=await desktop(940,830);
 const step=async n=>assert.match(await p.innerText('#autoSteps [aria-current]'),new RegExp('step '+n,'i'));
 await step(1);assert.equal(await p.innerText('#autoBrowserVersion'),'Chrome · Not connected');
 await p.click('#autoLaunch');await p.waitForSelector('#autoNext');await step(2);
 const version=async()=>assert.equal(await p.innerText('#autoBrowserVersion'),'Chrome 159.0.8154.113');
 await version();
 await p.selectOption('#autoChat',url);await p.click('#autoNext');await step(3);await version();
 await p.waitForFunction(()=>document.querySelector('#autoChatName').textContent==='Sample thread (existing chat)');
 assert.ok(!await p.evaluate(()=>document.getElementById('autoRetry')));
 assert.equal(await p.innerText('#autoStart'),'Start secure pairing');
 await p.click('#autoPrevious');await step(2);assert.equal(await p.inputValue('#autoChat'),url);
 await p.click('#autoNext');assert.equal(await p.innerText('#autoSummary'),'Existing chat · '+url);
 await p.evaluate(()=>window.pre='QD_BLOCKED_1 PROCESS');
 await p.click('#autoStart');await step(4);await version();assert.ok(await p.isVisible('#autoProgress'));
 await p.waitForSelector('#autoLaunch');await p.click('#autoExplain');
 assert.equal(await p.innerText('#errorId'),'ERROR-WORKSPACE-PROCESS-001');
 assert.match(await p.innerText('#cause'),/receiver/);assert.match(await p.innerText('#remedy'),/foreground/);
 await p.click('#autoHelp button');
 await p.click('#autoDiagnostics summary');await p.selectOption('#autoFilter','Response');
 assert.match(await p.innerText('#autoLog'),/QD_BLOCKED_1 PROCESS/);
 assert.match(await p.innerText('#autoLog'),/\+\d+ ms/);
 assert.doesNotMatch(await p.innerText('#autoLog'),/QD_CHECK_|browser_step|launch/);
 await p.selectOption('#autoFilter','Send');assert.match(await p.innerText('#autoStats'),/Send \d+/);
 assert.doesNotMatch(await p.innerText('#autoLog'),/PROCESS/);
 await p.click('#autoClear');assert.equal(await p.innerText('#autoLog'),'');
 await p.click('#autoLaunch');await p.waitForSelector('#autoNext');
 assert.equal(await p.inputValue('#autoChat'),url);
 assert.equal(await p.evaluate(()=>calls.filter(a=>a.kind==='send').length),1);
 await p.click('#autoPrevious');await step(1);await p.close();
});
test('stress · distinct chats, single sends, signed end, rejected receipt and key release',async t=>{
 const times=[];
 for(let i=0;i<5;i++){
  const thread='https://chatgpt.com/local/'+crypto.randomUUID();
  const p=await desktop(900,800,thread,undefined,undefined,i===0);
  try{
   const errors=[];p.on('pageerror',e=>errors.push(e.message));
   await p.evaluate(r=>{window.pair=true;window.navigationRace=r;window.streaming=r},i===0);
   const start=performance.now();
   await burst(p,'autoLaunch');await p.waitForSelector('#autoNext:enabled');
   await burst(p,'autoNext');await p.waitForSelector('#autoStart:enabled');
   await burst(p,'autoStart');
   if(!i){
    await p.click('#autoWhy');assert.match(await p.innerText('#stepHelp'),/private preview/);
    await p.click('#stepHelp button');await churn(p,t);
   }
   await p.click('#review[open] #proceed');await p.waitForFunction(()=>autoUI.connected());
   times.push(Math.round(performance.now()-start));
   assert.equal(await p.innerText('#autoBoundChat'),'Chat · '+thread);
   assert.equal(await p.innerText('#autoChatName'),'Sample thread (new chat)');
   assert.equal(await p.innerText('#autoBrowserVersion'),'Chrome 159.0.8154.113');
   assert.ok(await p.evaluate(()=>session.engine.status().hasKey&&session.engine.status().phase==='active'&&session.inbox.active));
   assert.doesNotMatch(await p.innerText('#autoWizard'),/Fixture progress text|QD_READY_1|QD_CONNECT/);
   await p.click('#autoDiagnostics summary');
   await p.waitForFunction(()=>document.getElementById('autoLog').textContent.length>0);
   const log=await p.innerText('#autoLog');
   if(!i)assert.match(log,/Fixture progress text/);
   assert.match(log,/Prerequisite response completed in \d+ ms/);
   assert.doesNotMatch(log,/ · poll /);
   const sends=await p.evaluate(()=>calls.filter(a=>a.kind==='send'));
   assert.deepEqual(sends.map(a=>a.names.length),[0,2]);
   assert.equal(new Set(sends.map(a=>a.requestId)).size,2);
   for(const a of sends){assert.match(a.requestId,/^QD-[0-9a-f]{20}$/);assert.ok(a.prompt.startsWith(a.requestId+"\n"))}
   assert.match(sends[0].prompt,/CODEX_THREAD_ID/);assert.doesNotMatch(sends[0].prompt,/FILES/);
   assert.match(sends[1].prompt,/README.txt/);assert.doesNotMatch(sends[1].prompt,/Base64|P-256/);
   assert.ok(sends[1].prompt.includes(sends[1].names[0]));assert.match(sends[1].names[1],/-Verify-[a-f0-9]{16}[.]txt$/);
   if(!i){
    const [zipName,verifyName]=sends[1].names;
    const [raw,encoded]=await p.evaluate(names=>names.map(n=>directOutbox[n]),sends[1].names);
    const intro=new TextDecoder().decode(un64(encoded));
    const prompt=sends[1].prompt;
    assert.ok(prompt.includes(verifyName)&&prompt.includes(await hash(un64(encoded))));
    assert.ok(prompt.indexOf('verify the ZIP')<prompt.indexOf('follow README.txt'));
    assert.ok(intro.includes(zipName)&&intro.includes('follow README.txt'));
    const digest=await hash(un64(raw));
    assert.ok(intro.includes('ZIP SHA-256 '+digest));
    const key=intro.split('P-256 key (Base64 SEC1) ')[1].split('\n')[0];
    const sig=intro.split('Signature (Base64 DER) ')[1].split('\n')[0];
    const verify=bytes=>host('verify',{raw:bytes,digest,public:key,sig,pin:key});
    assert.equal(await verify(raw),true);
    const tampered=un64(raw);tampered[0]^=1;
    assert.equal(await verify(bytes64(tampered)),false);
   }
   await burst(p,'autoFinish');await p.click('#end');await p.click('#requestCleanup');
   await p.waitForFunction(()=>calls.filter(a=>a.kind==='send').length===3&&!session.busy);
   const result=await p.evaluate(async()=>{
    const s=session;
    const {nonce}=await QD.open(mockReceiver,mockClient,s.engine.id,await s.end.parts[0].blob.text(),'end');
    const seal=n=>QD.seal(mockReceiver,mockClient,s.engine.id,{kind:'cleanup',nonce:n,removed:true});
    const name=s.tag+'-cleanup.asc';
    try{await receive(s,await seal('bad'),()=>true,name)}catch{}
    if(s.confirmed||!s.engine.status().hasKey)throw Error('accepted incorrect nonce');
    await receive(s,await seal(nonce),()=>true,name);
    return [s.engine.status().hasKey,s.engine.status().phase,s.confirmed,s.inbox.active,calls.filter(a=>a.kind==='send').length];
   });
   assert.deepEqual(result,[false,'closed',true,false,3]);
   await p.waitForFunction(()=>!autoUI.connected());
   assert.deepEqual(await host('errors',{sid:p.sid}),[]);assert.deepEqual(errors,[]);
   t.diagnostic('Chat '+(i+1)+' paired in '+times.at(-1)+' ms, receipt verified and key released');
  }finally{await p.close()}
 }
 const sorted=[...times].sort((a,b)=>a-b);
 t.diagnostic('Fixture consistency 5/5, median '+sorted[2]+' ms, p95 '+sorted[4]+' ms');
});
test('missing proof download · retry only proof without resending files',async()=>{
 const p=await desktop();
 try{
  await p.evaluate(()=>{window.pair=true;window.proofErrors=['timeout']});
  await p.click('#autoLaunch');await p.click('#autoNext');await p.click('#autoStart');
  await p.waitForSelector('#retryProof:enabled');
  assert.doesNotMatch(await p.innerText('#autoStatus'),/404|Proof expired/);
  await p.press('#autoPreviewHelp','Enter');
  await p.waitForSelector('#previewHelp[open]');
  assert.match(await p.innerText('#previewHelp'),/same OpenAI account and workspace/);
  await p.keyboard.press('Escape');
  await p.waitForFunction(()=>document.activeElement.id==='autoPreviewHelp');
  assert.ok(await p.isDisabled('#autoLaunch'));
  await p.click('#autoExplain');assert.match(await p.innerText('#cause'),/separate OpenAI sign-in/);
  await p.click('#autoHelp button');
  await burst(p,'retryProof');await p.waitForSelector('#review[open]');
  assert.ok(await p.isHidden('#autoPreviewHelp'));
  assert.deepEqual(await p.evaluate(()=>[challengeCount,calls.filter(a=>a.kind==='send').length]),[3,2]);
 }finally{await p.close()}
});
for(const [error,reason] of [['time',/response expired/],['tls',/System TLS/],['pin',/signing key changed/],['binding',/did not match/]]){
 test('Automatic proof failure · '+error+' stays distinct from a missing download',async()=>{
  const p=await desktop();
  try{
   await p.evaluate(code=>{window.pair=true;window.proofErrors=[code]},error);
   await p.click('#autoLaunch');await p.click('#autoNext');await p.click('#autoStart');
   await p.waitForSelector('#autoRecovery');
   assert.match(await p.innerText('#autoStatus'),reason);
   assert.ok(await p.isHidden('#autoPreviewHelp'));
   assert.equal(await p.isVisible('#retryProof'),error==='time');
   assert.ok(await p.evaluate(()=>session.state===State.WAIT));
  }finally{await p.close()}
 });
}
test('question interrupts the wizard until Resume and never resends',async()=>{
 const p=await desktop();
 try{
  await p.evaluate(()=>{window.question=true;window.pre='QD_BLOCKED_1 SHELL'});
  await p.click('#autoLaunch');await p.click('#autoNext');await p.click('#autoStart');
  await p.waitForSelector('#autoResume');
  assert.equal(await p.evaluate(()=>calls.filter(a=>a.kind==='send').length),1);
  await burst(p,'autoResume');await p.waitForSelector('#autoLaunch');
  assert.equal(await p.evaluate(()=>calls.filter(a=>a.kind==='send').length),1);
  assert.ok(await p.evaluate(()=>calls.some(a=>a.kind==='focus')));
 }finally{await p.close()}
});
test('receipt viewer requires correlated file, unambiguous menu and owned Save as',async()=>{
 const expected=tag+'-cleanup.asc',setup=tag+'-end.asc',data={setup,ending:true,diagnostics:true};
 await page.evaluate(({setup,expected,head})=>{
  document.body.innerHTML='<div class="user">'+head+setup+'</div><div class="assistant">'+head+'<button>Download encrypted receipt</button></div><section><span>'+expected+'</span><button aria-haspopup="menu" aria-expanded="true" aria-controls="save">Open</button></section><div role="menu" id="save" hidden><button role="menuitem">Save as…</button></div>';
  window.saved=0;document.querySelector('section button').onclick=()=>document.querySelector('#save').hidden=false;
  document.querySelector('#save button').onclick=()=>saved++;
 },{setup,expected,head});
 await expect('collect','viewer',data);
 await expect('collect','attention',{...data,viewer:'wrong'});
 data.viewer=expected;
 await expect('collect','menu',data);data.menu=true;
 await page.evaluate(()=>document.querySelector('section button').removeAttribute('aria-controls'));
 await expect('collect','attention',data);
 assert.equal(await page.evaluate(()=>saved),0);
 await page.evaluate(()=>document.querySelector('section button').setAttribute('aria-controls','save'));
 await expect('collect','download',data);
 await expect('collect','response',{...data,seen:[expected]});
 assert.equal(await page.evaluate(()=>saved),1);
 await page.evaluate(()=>{
  const menu=document.querySelector('section button');
  menu.remove();document.querySelector('#save').hidden=true;
  document.querySelector('section').insertAdjacentHTML('beforeend','<button aria-label="More controls" aria-expanded="false" aria-controls="panel"></button>');
  document.body.insertAdjacentHTML('beforeend','<div id="panel" hidden></div>');
  const panel=document.querySelector('#panel'),more=document.querySelector('section button');
  more.onclick=()=>{more.setAttribute('aria-expanded','true');panel.hidden=false};
  panel.append(menu);menu.onclick=null;menu.setAttribute('aria-label','Open options');menu.setAttribute('aria-expanded','false');
  menu.onpointerdown=e=>{e.preventDefault();menu.setAttribute('aria-expanded','true');document.querySelector('#save').hidden=false};
 });
 data.menu=false;
 await expect('collect','more',data);data.more=true;
 await page.evaluate(()=>document.querySelector('section button').removeAttribute('aria-controls'));
 await expect('collect','viewWait',data);
 await page.evaluate(()=>document.querySelector('section button').setAttribute('aria-controls','panel'));
 await expect('collect','menu',data);data.menu=true;
 await expect('collect','download',data);
 assert.equal(await page.evaluate(()=>saved),2);
 await page.evaluate(()=>document.body.insertAdjacentHTML('beforeend','<div class="user">private</div><div class="assistant">personal answer</div>'));
 assert.equal((await run('collect',{...data,resume:true})).answer,undefined);
});
test('green, yellow and red handshake decisions keep invalid proof and signatures blocked',async()=>{
 const p=await desktop();
 try{
  const states=await p.evaluate(()=>{
   const good={proof:true,ack:'verified',pinned:true,clean:true};
   return [{},{pinned:false},{clean:false},{ack:'timeout'},{ack:'invalid'},{proof:false}].map(change=>assessHandshake({...good,...change}).light);
  });
  assert.deepEqual(states,['green','yellow','yellow','yellow','red','red']);
  await p.evaluate(()=>{window.pair=true;window.ackFailure='binding'});
  await p.click('#autoLaunch');await p.click('#autoNext');await p.click('#autoStart');
  await p.waitForSelector('#review[open]');
  assert.equal(await p.getAttribute('#reviewTitle','data-light'),'red');
  assert.ok(await p.isDisabled('#proceed'));assert.ok(await p.isHidden('#composer'));
  await p.press('#pairAdvice summary','Enter');
  assert.ok(await p.isHidden('#pairFacts')&&await p.isDisabled('#chromeResult'));
  await burst(p,'proceed');await p.keyboard.press('Escape');
  assert.ok(await p.isVisible('#review'));assert.ok(await p.evaluate(()=>session.blocked&&!session.degraded));
  assert.equal(await p.evaluate(()=>calls.filter(a=>a.kind==='send').length),2);
 }finally{await p.close()}
});
test('degraded mode preserves session and inbox across UI drift, failed retry, recovery and Manual',async()=>{
 const p=await desktop(950,830);
 try{
  await p.evaluate(()=>{window.pair=true;window.ackFailure='timeout'});
  await p.click('#autoLaunch');await p.click('#autoNext');await p.click('#autoStart');
  await p.waitForSelector('#review[open]');assert.equal(await p.getAttribute('#reviewTitle','data-light'),'yellow');
  await burst(p,'proceed');await p.waitForFunction(()=>autoUI.connected());
  assert.equal(await p.innerText('#chromeResult'),'⚠ Degraded mode');
  assert.match(await p.getAttribute('#chromeResult','title'),/No shutdown receipt/);
  await p.evaluate(()=>{window.savedEngine=session.engine;window.brokenPage='layout'});
  await p.waitForSelector('#manualOffer');
  const preserved=()=>p.evaluate(()=>savedEngine===session.engine&&session.engine.status().hasKey&&session.inbox.active&&session.state==='chat');
  assert.ok(await preserved());assert.ok(!await p.evaluate(()=>autoUI.connected()));
  await p.evaluate(()=>window.probeState='ambiguous');await burst(p,'checkChat');
  await p.waitForSelector('#checkChat:enabled');assert.ok(await preserved());
  const n=await p.evaluate(()=>calls.filter(a=>a.kind==='probe').length);
  await p.evaluate(()=>{window.brokenPage=null;window.probeState=null});
  await burst(p,'checkChat');await p.waitForFunction(()=>autoUI.connected());
  assert.equal(await p.evaluate(()=>calls.filter(a=>a.kind==='probe').length),n+1);
  assert.ok(await preserved());
  await p.evaluate(()=>window.brokenPage='newUnknownState');
  await p.waitForSelector('#manualOffer');
  await burst(p,'browseManually');assert.equal(await p.getAttribute('#basicMode','aria-pressed'),'true');
  assert.ok(await preserved());
  assert.equal(await p.evaluate(()=>calls.filter(a=>a.kind==='send').length),2);
 }finally{await p.close()}
});
test('unrecognized page cannot silently count as a healthy chat',async()=>{
 await page.evaluate(()=>document.body.innerHTML='<main>Something changed</main>');
 await expect('collect','layout',{setup:tag+'-end.asc',ending:true});
});
async function reportPage(key){
 const p=await desktop(950,850,url,key);
 await p.evaluate(()=>{window.fail='missing';session.transcript=[{label:'You',text:'PRIVATE SAMPLE'}]});
 await p.click('#autoLaunch');await p.waitForSelector('#autoStatus[data-light=red]');
 await p.click('#autoDiagnostics summary');await p.click('#sscOpen');
 await p.waitForFunction(()=>document.querySelector('#sscStatus').textContent.includes('verified')||!document.querySelector('#sscConsent').disabled);
 return p;
}
test('SSC refuses absent and mismatched public keys',async()=>{
 for(const key of [null,{kid:'F'.repeat(64),n:'_'.repeat(512)}]){
  const p=await reportPage(key);
  assert.ok(await p.isDisabled('#sscConsent'));await burst(p,'sscSave');
  assert.equal(await p.evaluate(()=>window.savedReports),undefined);await p.close();
 }
});
test('SSC reviews metadata, opts into messages, retries denied writes and saves once',async()=>{
 const {n}=await crypto.subtle.exportKey('jwk',(await crypto.subtle.generateKey({name:'RSA-OAEP',modulusLength:3072,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['encrypt','decrypt'])).publicKey);
 const kid=(await hash(un64(n))).toUpperCase();
 const p=await reportPage({kid,n}),preview=()=>p.inputValue('#sscPreview');
 const raw=await preview(),data=JSON.parse(raw);
 assert.equal(data.platform.version,'1.2.3');assert.match(data.version,/^\d+\.\d+/);assert.ok(data.timeline.length);
 assert.ok(!raw.includes('PRIVATE SAMPLE'));assert.ok(await p.isDisabled('#sscSave'));
 await p.check('#sscConsent');await p.fill('#sscNotes','private note');assert.ok(await p.isDisabled('#sscSave'));
 await p.check('#sscConsent');await p.check('#sscMessages');assert.ok(await p.isDisabled('#sscSave'));
 assert.match(await preview(),/PRIVATE SAMPLE/);
 await p.evaluate(()=>window.denySave=true);await p.check('#sscConsent');await burst(p,'sscSave');
 await p.waitForSelector('#sscConsent:enabled');assert.ok(await p.isDisabled('#sscSave'));
 await p.evaluate(()=>window.denySave=false);await p.check('#sscConsent');await burst(p,'sscSave');
 await p.waitForFunction(()=>window.savedReports?.length);
 const reports=await p.evaluate(()=>savedReports);assert.equal(reports.length,1);
 assert.match(reports[0].name,/\.jwe$/);
 const jwe=text(un64(reports[0].data));
 assert.doesNotMatch(jwe,/PRIVATE SAMPLE|private note/);
 assert.equal(jwe.split('.').length,5);assert.equal(JSON.parse(text(un64(jwe.split('.')[0]))).kid,kid);
 assert.equal(await preview(),'');await p.close();
});
test('SSC structural snapshot omits private data and skips authentication',async()=>{
 await page.evaluate(()=>document.body.innerHTML='<main id="PRIVATE"><button title="PRIVATE">PRIVATE</button></main>');
 const sample=await run('collect',{structure:true});
 assert.equal(sample.state,'layout');assert.equal(sample.dom.controls.editor.count,0);
 assert.doesNotMatch(JSON.stringify(sample.dom),/PRIVATE/);
 assert.equal((await run('collect')).dom,undefined);
 await page.evaluate(()=>document.body.appendChild(document.createElement('input')).type='password');
 assert.equal((await run('collect',{structure:true})).dom,undefined);
});
test('Downloads health icon explains outages, filters, restored access and retry without duplication',async()=>{
 const p=await desktop(660,800);
 await p.waitForSelector('#inboxHealth[data-light=green]');
 const id=await p.evaluate(()=>session.id);
 await p.evaluate(async()=>{window.realList=session.provider.list;session.provider.list=async()=>{throw Error('permission')};await session.inbox.tick()});
 await p.waitForSelector('#inboxHealth[data-light=red]');
 await burst(p,'inboxHealth');
 assert.equal(await p.innerText('#healthCode'),'ERROR-SESSION-DOWNLOAD-002');
 assert.match(await p.innerText('#healthNames'),/Quilldrop-[a-f0-9]{16}-pairing-reply\.json/);
 assert.match(await p.innerText('#healthWhy'),/Downloads/);
 const expectedName=(await p.innerText("#healthNames")).split("\n")[0];
 for(const [name,pattern] of [[expectedName,/Matches/],[expectedName+".crdownload",/Incomplete/],["foreign.txt",/Ignored/]]){await p.fill("#healthFilename",name);assert.match(await p.innerText("#healthMatch"),pattern)}
 await p.evaluate(async()=>{session.provider.list=realList;await session.inbox.tick()});
 await p.waitForSelector('#inboxHealth[data-light=green]');
 assert.match(await p.innerText('#inboxSummary'),/Watching/);
 await burst(p,'healthCheck');await p.waitForSelector('#healthPanel',{state:'hidden'});
 await p.waitForSelector('#inboxHealth[data-light=green]');
 assert.equal(await p.evaluate(()=>session.id),id);
 await p.evaluate(async()=>{session.provider.list=async()=>[{name:session.tag+'-status.txt',size:5,stamp:Date.now()-2000}];session.provider.read=async()=>{throw 'denied'};await session.inbox.tick()});
 await p.waitForSelector('#inboxHealth[data-light=amber]');await p.click('#inboxHealth');
 assert.equal(await p.innerText('#healthCode'),'ERROR-SESSION-DOWNLOAD-003');
 assert.match(await p.innerText('#healthFix'),/read access/);
 await p.click('#healthGuide');await p.waitForSelector('#inboxGuide');await p.close();
});
for(const failure of ['invitation_identity','missingIdentity','sign_setup'])test('Keychain startup guard · '+failure,async()=>{
 const p=await desktop(660,800,url,undefined,failure);
 assert.match(await p.innerText('#keyReason'),/ERROR-STARTUP-KEYCHAIN-001/);
 await p.keyboard.press('Escape');await p.keyboard.press('Control+o');
 for(const id of ['autoMode','autoLaunch','projectLink','copyIntro','end'])await burst(p,id);
 assert.ok(await p.isVisible('#keyGate'));
 assert.ok(await p.evaluate(()=>!session.engine&&!session.inbox.active&&!nativeLog.some(x=>['watch','reveal','list_projects'].includes(x))&&!calls.some(x=>x.kind==='launch')));
 await p.evaluate(()=>window.block=null);await burst(p,'keyRetry');
 await p.waitForFunction(()=>!session.busy&&session.last?.prompt&&session.inbox.active);
 assert.ok(await p.isHidden('#keyGate'));
 assert.deepEqual(await p.evaluate(()=>['invitation_identity','watch','reveal'].map(name=>nativeLog.filter(v=>v===name).length)),[2,1,1]);
 await p.close();
});
test('Projects guard · denied writes, unavailable key, changed key, retry and single deletion',async()=>{
 const p=await desktop();
 await p.evaluate(url=>{session.projectURL=url;session.transcript=[{label:'You',text:'sample',time:1}]},url);
 await p.click('#projectLink');await p.waitForSelector('#projectSave:enabled');
 const problem=async(msg,action,id)=>{
  await p.evaluate(msg=>window.projectError=msg,msg);
  await burst(p,action);await p.waitForSelector('#projectWhy');
  assert.ok((await p.textContent('#projectCause')).includes(id));assert.equal(await p.innerText('#projectView'),'');
 };
 await problem('Keychain unavailable. Project was not saved.','projectSave','KEYCHAIN-001');
 await p.evaluate(()=>window.projectError=null);await burst(p,'projectSave');await p.waitForSelector('#projectOpen:enabled');
 await problem('Project key unavailable','projectOpen','KEYCHAIN-002');
 await problem('Project authentication failed','projectOpen','VERIFY-001');
 await p.evaluate(()=>window.projectError=null);await burst(p,'projectOpen');await p.waitForSelector('#projectView p');
 await p.click('#projectDelete');await problem('Project key access denied','projectErase','KEYCHAIN-001');
 await p.evaluate(()=>window.projectError=null);await p.click('#projectDelete');await burst(p,'projectErase');
 await p.waitForFunction(()=>document.querySelector('#projectStatus').textContent.includes('removed'));
 assert.deepEqual(await p.evaluate(()=>['save_project','open_project','delete_project'].map(name=>nativeLog.filter(v=>v===name).length)),[2,3,2]);
 await p.close();
});
test('Port 3000 conflict before or after upload stops pairing and explains recovery',async()=>{
 for(const late of [false,true]){
  const p=await desktop(950,860);
  await p.evaluate(late=>{if(late)window.portConflict=true;else window.pre='QD_BLOCKED_1 PORT'},late);
  await p.click('#autoLaunch');await p.click('#autoNext');await p.waitForSelector("#autoStart:enabled");await burst(p,'autoStart');
  await p.waitForSelector('#autoStatus[data-light=red]');
  assert.match(await p.innerText('#autoStatus'),/Port 3000/);
  assert.equal((await p.innerText('#autoStatus')).includes('ZIP not sent'),!late);
  await p.click('#autoExplain');assert.equal(await p.innerText('#errorId'),'ERROR-WORKSPACE-PORT-001');
  assert.match(await p.innerText('#remedy'),/Leave that service running/);
  await p.keyboard.press('Escape');await p.click('#autoDiagnostics summary');
  await p.waitForFunction(()=>document.getElementById("autoLog").textContent.length>0);
  assert.match(await p.innerText('#autoLog'),/QD_BLOCKED_1 PORT/);
  assert.deepEqual(await p.evaluate(()=>calls.filter(a=>a.kind==='send').map(a=>a.names.length)),late?[0,2]:[0]);
  assert.ok(await p.evaluate(()=>!window.challenge&&session.state==='waiting'&&session.inbox.active));
  await p.close();
 }
});

test('Manual hover and self-drop never accept our own export',async()=>{
 const p=await desktop();
 try{
  await p.click('#basicMode');
 await checkManualWorkspace(p);
  const bar=p.locator('#filebar');
  await bar.scrollIntoViewIfNeeded();await bar.hover();
  await p.locator('#dragTip').waitFor({state:'visible',timeout:3000});
  assert.equal(await bar.evaluate(e=>getComputedStyle(e).cursor),'grab');
  await p.mouse.move(1,1);await p.locator('#dragTip').waitFor({state:'hidden'});
  const {x,y}=await bar.boundingBox();
  await p.mouse.move(x+20,y+12);await p.mouse.down();
  await p.mouse.move(x+70,y+15,{steps:5});await p.mouse.up();
  await p.waitForFunction(()=>window.exportsSeen?.length===1);
  const before=await p.evaluate(()=>session.state);
  const result=await p.evaluate(()=>{
   const dt=new DataTransfer();dt.items.add(new File(['stub'],exportsSeen[0].names[0]));
   for(const type of ['dragover','drop'])document.body.dispatchEvent(new DragEvent(type,{bubbles:true,cancelable:true,dataTransfer:dt}));
   exportsSeen[0].report.onmessage('Drop accepted by OS');
   return [session.state,!!session.exporting,session.draft.length,document.querySelector('#composer').classList.contains('dragover')];
  });
  assert.deepEqual(result,[before,false,0,false]);
  assert.ok(await p.isEnabled('#autoMode'));
 }finally{await p.close()}
});
test('request IDs reject stale, absent, quoted, duplicate and unrelated replies before clicking',async()=>{
 await page.reload();
 const frameId=(await cdp.send('Page.getFrameTree')).frameTree.frame.id;
 contextId=(await cdp.send('Page.createIsolatedWorld',{frameId,worldName:'Quilldrop'})).executionContextId;
 await reset();
 const setup=tag+'-request-0001.asc',opts={setup,diagnostics:true};
 await page.evaluate(message=>{
  editor.innerText=message;document.querySelector('#send').click();
  window.linkClicks=0;
  document.addEventListener('click',e=>{if(e.target.closest('a')){e.preventDefault();linkClicks++}},true);
 },head+setup);
 const reply=async value=>page.evaluate(([value,name])=>lab.reply(value,[{name,href:'/backend-api/files/test'}]),[value,tag+'-reply-0001.1.asc']);
 for(const bad of ['QD_READY_1',checkID+' QD_READY_1','quoted '+head+'QD_BLOCKED_1 PORT',ref+'x '+line,head+head+line]){
  await reply(bad);
  for(const kind of ['preflight','connect','collect']){
   const r=await run(kind,opts);
   assert.deepEqual(r,{state:'attention',check:'reference'});
  }
 }
 await page.evaluate(()=>{editor.innerText='unrelated personal question';document.querySelector('#send').click()});
 await reply(head+'Done');
 await expect('collect','attention',opts);
 await reply('private response');
 await expect('collect','attention',{...opts,resume:true});
 assert.equal(await page.evaluate(()=>linkClicks),0);
 await reply(head+'Done');
 const recovered=await run('collect',{...opts,resume:true});
 assert.equal(recovered.state,'download');assert.equal(recovered.answer,undefined);
 assert.equal(await page.evaluate(()=>linkClicks),1);
 await expect('collect','attention',{...opts,requestId:undefined});
});

async function tlsFixture(p,scope,system=true,strict=false){
 await p.evaluate(({scope,system,strict})=>{
  window.policy={strict,revision:(window.policy?.revision||0)+1,reports:scope?{[scope]:{system,reference:false,chainLength:3,fingerprint:'abcdef01'.repeat(8)}}:{}};
  window.quilldropTLS(structuredClone(window.policy))
 },{scope,system,strict})
}
for(const scope of ['chat','preview','openai'])test('OS-trusted '+scope+' shows a nonblocking warning with local details',async t=>{
 const p=await desktop(400,560);t.after(()=>p.close());
 assert.ok(await p.isHidden('#tlsBanner'));
 await tlsFixture(p,scope);
 assert.equal(await p.getAttribute('#tlsBanner','data-level'),'amber');
 assert.match(await p.innerText('#tlsText'),/may be able to inspect/);
 if(scope==='chat'){
  await p.media('reduce');
  await p.click('#tlsWhy');await p.waitForSelector('#stepMovie[open]');
  assert.equal(await p.innerText('#movieTitle'),'Why did this happen?');
  assert.match(await p.innerText('#movieCaption'),/Strict mode/);
  assert.ok(await p.evaluate(()=>films.tls?lesson.src.startsWith('blob:')&&lesson.paused:lesson.hidden&&!lesson.hasAttribute('src')));
  await p.click('#stepMovie .plain');
  await p.waitForFunction(()=>!lesson.hasAttribute('src'));
 }
 await p.click('#tlsDetails summary');
 assert.match(await p.innerText('#tlsList'),/abcdef01/);
 assert.ok(await p.evaluate(()=>document.body.scrollWidth<=innerWidth&&document.body.scrollHeight<=innerHeight));
 await p.click('#tlsAdvanced');await p.click('#tlsStrict');
 await p.waitForFunction('policy.strict');
 assert.equal(await p.getAttribute('#tlsBanner','data-level'),'red');
 assert.match(await p.innerText('#tlsTitle'),/strict mode/);
 await p.click('#tlsDone');await p.click('#tlsSettings');await p.click('#tlsStrict');await p.click('#tlsDone');
 assert.equal(await p.getAttribute('#tlsBanner','data-level'),'amber');
 assert.ok(!await p.evaluate(()=>calls.some(a=>['stage','send'].includes(a.kind))));
 await tlsFixture(p,null);assert.ok(await p.isHidden('#tlsBanner'))
});
test('OS failure remains red with either preference and stale results ignored',async t=>{
 const p=await desktop();t.after(()=>p.close());
 for(const strict of [false,true]){
  await tlsFixture(p,'chat',false,strict);
  assert.ok(await p.isHidden('#tlsWhy'));
  await p.evaluate(()=>window.quilldropTLS({revision:0,reports:{},strict:false}));
  assert.equal(await p.getAttribute('#tlsBanner','data-level'),'red');
  assert.match(await p.innerText('#tlsTitle'),/verification failed/)
 }
});
test('TLS preference write failure restores last saved choice',async t=>{
 const p=await desktop();t.after(()=>p.close());
 await tlsFixture(p,'openai',true,true);
 await p.evaluate('window.failPolicy=true');await p.click('#tlsSettings');await p.click('#tlsStrict');
 await p.waitForFunction("document.querySelector('#tlsSave').textContent.includes('Could not save')");
 assert.ok(await p.evaluate("document.querySelector('#tlsStrict').checked"));
 assert.equal(await p.getAttribute('#tlsBanner','data-level'),'red')
});

test('question before a file link pauses until Resume without a second send',async()=>{
 await reset();
 const setup=tag+'-request-0002.asc',opts={setup,diagnostics:true},file=tag+'-reply-0002.1.asc';
 await page.evaluate(([prompt,head,file])=>{
  editor.innerText=prompt;document.querySelector('#send').click();
  window.questionClicks=0;
  document.addEventListener('click',e=>{if(e.target.closest('a')){e.preventDefault();questionClicks++}},true);
  lab.reply(head+'Should I continue？',[{name:file,href:'/backend-api/files/q'}])
 },[head+setup,head,file]);
 await expect('collect','attention',opts);
 assert.equal(await page.evaluate(()=>questionClicks),0);
 assert.equal((await run('collect',{...opts,resume:true})).name,file);
 await expect('collect','response',{...opts,resume:true,seen:[file]});
 assert.equal(await page.evaluate(()=>questionClicks),1);
 assert.equal(await page.evaluate(()=>lab.sent.length),1)
});

test('silence, an unrelated question and a newer request cannot complete the old turn',async()=>{
 await reset();
 const setup=tag+'-request-0003.asc',opts={setup,diagnostics:true};
 const ask=msg=>page.evaluate(msg=>{editor.innerText=msg;document.querySelector('#send').click()},msg);
 await ask(head+setup);
 for(let i=0;i<5;i++)await expect('collect','waiting',opts);
 assert.equal(await page.evaluate(()=>lab.sent.length),1);
 await ask('What is the time?');
 await page.evaluate(()=>lab.reply('Which time zone?'));
 await expect('collect','attention',{...opts,resume:true});
 await ask(checkID+'\n'+tag+'-request-0004.asc');
 await page.evaluate(([text,name])=>lab.reply(text,[{name,href:'/backend-api/files/late'}]),[head+'Delayed answer',tag+'-reply-0003.1.asc']);
 assert.deepEqual(await run('collect',{...opts,resume:true}),{state:'attention',check:'reference'});
 assert.equal(await page.evaluate(()=>lab.sent.length),3)
});
test('About credits the authors and offers no software update',async()=>{
 const p=await desktop();
 await p.click('#aboutLink');
 assert.ok(await p.isVisible('#about'));
 assert.ok(await p.evaluate(()=>{
  const logo=document.querySelector('#about .sscLogo');
  return logo.src.startsWith('data:image/png;base64,')&&logo.naturalWidth>0;
 }));
 assert.deepEqual(await p.evaluate(()=>[2025,2026,2027,2030].map(copyrightYears)),['2026','2026','2026–2027','2026–2030']);
 assert.ok(await p.evaluate(()=>document.querySelector('#aboutYears').textContent===copyrightYears(new Date().getFullYear())));
 for(const width of [390,660]){
  await p.setViewportSize({width,height:650});
  assert.ok(await p.evaluate(()=>{
   const dialog=document.querySelector('#about'),brand=dialog.querySelector('strong'),tag=dialog.querySelector('.tagline');
   return !dialog.textContent.includes('Bundled rules')&&dialog.scrollWidth<=dialog.clientWidth+1&&
    brand.getBoundingClientRect().top-dialog.querySelector('button').getBoundingClientRect().bottom>=16&&
    getComputedStyle(brand).textAlign==='center'&&getComputedStyle(tag).color==='rgb(187, 48, 57)';
  }));
 }
 assert.ok(await p.evaluate(()=>document.querySelector('#about').textContent.includes('MIT License')&&!document.querySelector('#about').querySelector('a,button:not([autofocus])')));
 await p.close();
});
test('API preflight hides Chrome controls and cannot start a session',async()=>{
 const p=await desktop();
 await p.click('#apiTab');
 assert.ok(await p.isVisible('#apiReadiness'));
 assert.ok(!await p.isVisible('#autoLaunch'));
 await p.click('#chromeTab');
 assert.ok(await p.isVisible('#autoLaunch'));
 await p.close();
});
test('API credentials stay out of chat and failure text',async()=>{
 const p=await desktop();
 await p.click('#apiTab');
 await p.waitForSelector('#apiKey:enabled');
 await p.evaluate(()=>{
  const field=document.getElementById('apiKey');
  window.pasted=false;
  document.addEventListener('paste',()=>window.pasted=true);
  field.dispatchEvent(new Event('paste',{bubbles:true}));
  field.value='sk-fixture-for-ui-only';
  field.dispatchEvent(new Event('input'));
 });
 assert.ok(!await p.evaluate(()=>window.pasted));
 await p.click('#apiSave');
 await p.waitForSelector('#apiTest:enabled');
 for(const reason of ['auth','sk-fixture-for-ui-only']){
  await p.evaluate(s=>window.apiFailure=s,reason);
  await p.click('#apiTest');
  assert.ok(!(await p.textContent('#apiTLSResult')).includes('sk-fixture'));
  assert.ok(await p.evaluate(()=>document.querySelector('#apiConnect').disabled));
 }
 await p.click('#apiForget');
 assert.ok(await p.evaluate(()=>document.querySelector('#apiKey').value===''&&document.querySelector('#apiTest').disabled));
 await p.close();
});
for(const width of [390,800])test('Desktop page boundaries and key clearing at '+width+'px',async t=>{
 const p=await desktop(width,780);
 t.after(()=>p.close());
 const shown=async ids=>{
  const actual=await p.evaluate(()=>{
   const visible=id=>{const el=document.getElementById(id);return !!el&&el.checkVisibility()&&!!el.getClientRects().length};
   return ['chromeTab','apiTab','cliTab','directTab','autoLaunch','autoSteps','autoAdvanced','apiKey','apiSave','apiForget','apiTest','apiTLS','apiBudget','apiModel','apiConnect','guide'].filter(visible);
  });
  assert.deepEqual(actual,ids);
 };
 const chrome=['chromeTab','apiTab','autoLaunch','autoSteps','autoAdvanced'];
 await shown(chrome);
 await p.click('#apiTab');
 await shown(['chromeTab','apiTab','apiKey','apiSave','apiForget','apiTest','apiTLS','apiBudget','apiModel','apiConnect']);
 assert.ok(await p.isHidden('#autoStatus')&&await p.isHidden('#autoDiagnostics')&&await p.isHidden('#autoChecks'));
 assert.equal(await p.inputValue('#apiBudget'),'0.00');
 assert.ok(await p.isDisabled('#apiConnect')&&await p.isDisabled('#apiSave'));
 assert.ok(await p.evaluate(()=>document.querySelector('#apiPanel').scrollWidth<=document.querySelector('#apiPanel').clientWidth));
 await p.fill('#apiKey','sk-example-for-ui-test-only');
 await p.click('#apiShow');
 await p.click('#basicMode');
 await shown(['guide']);
 await p.click('#autoMode');
 await shown(chrome);
 await p.click('#apiTab');
 assert.equal(await p.inputValue('#apiKey'),'');
 assert.equal(await p.getAttribute('#apiKey','type'),'password');
});
test('version fallback and pause clear the connected Chrome version',async()=>{
 const p=await desktop(660,800);
 await p.evaluate(()=>window.testProduct='unknown');
 await p.click('#autoLaunch');await p.waitForSelector('#autoNext:enabled');
 assert.equal(await p.innerText('#autoBrowserVersion'),'Chrome · Version unavailable');
 await p.click('#autoNext');await p.waitForSelector('#autoStart:enabled');
 assert.equal(await p.innerText('#autoSummary'),'New chat');
 assert.ok(await p.evaluate(()=>document.querySelector('.wizardButtons').scrollWidth<=document.querySelector('.wizardButtons').clientWidth+1));
 await p.click('#autoStop');
 assert.equal(await p.innerText('#autoBrowserVersion'),'Chrome · Not connected');
 await p.close();
});
test('approval continues automatically without repeating the prerequisite',async()=>{
 const p=await desktop();
 try{
  await p.evaluate(()=>window.approval=true);
  await p.click('#autoLaunch');await p.click('#autoNext');await p.click('#autoStart');
  await p.waitForFunction(()=>document.getElementById('autoStatus').textContent.includes('Codex needs approval'));
  assert.ok(!await p.isVisible('#autoResume'));
  await p.click('#approvalFilm button');
  assert.match(await p.innerText('#movieCaption'),/Commands can vary/);
  assert.ok(await p.evaluate(()=>films.approval&&lesson.src.startsWith('blob:')));
  assert.match(await p.evaluate(()=>calls.find(a=>a.kind==='stage').prompt),/Respect all approval requests/);
  await p.click('#stepMovie button');
  await p.evaluate(()=>window.approval=false);
  await p.waitForFunction(()=>window.challenge);
  assert.deepEqual(await p.evaluate(()=>calls.filter(a=>a.kind==='send').map(a=>a.names.length)),[0,2]);
 }finally{await p.close()}
});
test('selected title is opt-in and a pending command never triggers a click',async()=>{
 await page.reload();
 const frameId=(await cdp.send('Page.getFrameTree')).frameTree.frame.id;
 contextId=(await cdp.send('Page.createIsolatedWorld',{frameId,worldName:'Quilldrop'})).executionContextId;
 await reset();
 await page.evaluate(t=>{
  document.title='Sample thread';
  editor.innerText=t;document.querySelector('#send').click();
  const box=document.createElement('section');
  box.id='permission';box.innerHTML='<button>Deny</button><button>Allow once</button>';
  document.body.append(box);window.clicked=false;box.onclick=()=>window.clicked=true;
 },head+name);
 try{
  assert.deepEqual(await run('preflight'),{state:'attention',check:'approval'});
  assert.equal((await run('preflight',{displayTitle:true})).chatTitle,'Sample thread');
  assert.ok(!await page.evaluate(()=>window.clicked));
 }finally{await page.evaluate(()=>document.querySelector('#permission').remove())}
});
test('selected history title stays local to one unambiguous selection',async()=>{
 await page.reload();
 const frameId=(await cdp.send('Page.getFrameTree')).frameTree.frame.id;
 contextId=(await cdp.send('Page.createIsolatedWorld',{frameId,worldName:'Quilldrop'})).executionContextId;
 await reset();
 await page.evaluate(u=>{
  const link=document.createElement('a');link.href=u;link.textContent='Chosen thread';
  document.querySelector('aside').prepend(link);
 },url);
 const selected={displayTitle:true,selectedChat:url};
 assert.equal((await run('probe',{selectedChat:url})).selectedTitle,undefined);
 assert.equal((await run('probe',selected)).selectedTitle,'Chosen thread');
 assert.equal((await run('probe',{...selected,selectedChat:url.slice(0,-1)+'d'})).selectedTitle,undefined);
 await page.evaluate(()=>{const a=document.querySelector('aside a');a.after(a.cloneNode(true))});
 assert.equal((await run('probe',selected)).selectedTitle,undefined);
});
test('Manual back to Automatic shows Start without Previous or a send',async()=>{
 const p=await desktop();
 try{
  await p.click('#autoLaunch');await p.selectOption('#autoChat',url);await p.click('#autoNext');
  await p.waitForSelector('#autoStart');
  await p.click('#basicMode');await p.click('#autoMode');
  assert.equal(await p.innerText('#autoLaunch'),'Start');
  assert.ok(await p.isHidden('#autoPrevious'));
  assert.equal(await p.innerText('#autoBrowserVersion'),'Chrome · Not connected');
  await p.click('#autoLaunch');await p.waitForSelector('#autoNext');
  assert.equal(await p.inputValue('#autoChat'),url);
  assert.equal(await p.evaluate(()=>calls.filter(a=>a.kind==='send').length),0);
 }finally{await p.close()}
});
