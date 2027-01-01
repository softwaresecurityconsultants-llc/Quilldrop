// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
test('CDP isolated-world routing, staging and download integrity',async()=>{
 const thread=crypto.randomUUID(),url='https://chatgpt.com/local/'+thread;
 const tag='Quilldrop-'+'a'.repeat(16),name=tag+'-Setup-'+'b'.repeat(16)+'.zip',prompt='Pair with '+name+'\nVerify the signature before extraction.';
 const p=await browser.newPage();
 const go=async u=>{await host('route',{url:u.split('#')[0],body:asset('tests/fixtures/qa/ChatMock.html')});await p.goto(u)};
 const run=(kind='health',id=thread,data={})=>adapter(p,{kind,id,tag,...data});
 const setup=()=>run('setup',thread,{prompt,name,data:btoa('PK synthetic')});
 const ev=s=>p.evaluate(s);
 for(const bad of ['https://chatgpt.com.evil.test/local/'+thread,'https://chatgpt.com/c/'+thread,url+'?other=1',url+'#hash','https://chatgpt.com/local/'+crypto.randomUUID()]){
  await go(bad);assert.equal(await setup(),'wrong')
 }
 await go('https://chatgpt.com/c/'+thread);assert.equal(await run('health','c/'+thread),'ready');assert.equal(await run(),'wrong');
 await go('https://chatgpt.com/');assert.equal(await run('health',''),'codex');await ev("document.querySelector('#product').remove()");assert.equal(await run('health',''),'codex');
 await go(url);assert.equal(await run(),'ready');
 for(const path of ['c/'+thread,'local/'+thread]){
  await go('https://chatgpt.com/'+path);
  const state=async expected=>assert.equal(await run('health',path.replace(/^local\//,'')),expected);
  await p.evaluate(()=>{document.querySelector('#account').innerHTML='<button hidden aria-label="Profile" aria-haspopup="menu"></button><button hidden aria-label="Account menu" aria-haspopup="menu"></button><a href="'+location.pathname+'">Recent</a>'});
  await state('unknown');
  await p.evaluate(()=>document.querySelector('main').insertAdjacentHTML('beforeend','<button data-testid="profile-button">Fake</button>'));await state('unknown');
  await p.evaluate(()=>document.body.insertAdjacentHTML('beforeend','<div role="menu"><button>Settings</button><button>Log out</button></div>'));await state('ready');
  await ev("document.querySelector('[role=menu]').hidden=true");await state('unknown');
  await ev("document.querySelector('#account button').hidden=false");await state('ready');
  await ev("document.querySelector('#account a').href='/other'");await state('unknown');
  await ev("document.querySelector('#account a').href=location.href;document.querySelector('#account button').innerText='Log in'");await state('login')
 }
 await go(url);await ev("lab.reset('codex')");
 assert.deepEqual(await p.evaluate(()=>['#prompt-textarea','[contenteditable=true]','input[type=file]','[data-testid=accounts-profile-button]','[data-message-author-role=assistant]','[data-testid=send-button]','[aria-label*=profile i],[aria-label*=account i]','article','a[download]'].map(s=>document.querySelectorAll(s).length)),[0,1,0,0,0,0,2,0,0]);
 assert.equal(await run(),'manual');assert.equal(await setup(),'manual');assert.equal(await ev('lab.sent.length'),0);
 await ev("lab.auth(false)");assert.equal(await run(),'login');
 await p.reload();await ev("lab.reply('Previous answer')");assert.equal(await run('connect'),'wait');
 await p.reload();assert.equal(await p.innerText('#prompt-textarea'),'');assert.equal(await ev("document.querySelector('input').files.length"),0);
 for(const [q,state] of [['#account button','unknown'],['#prompt-textarea','changed'],['input','changed']]){
  await p.reload();await p.locator(q).evaluate(e=>e.remove());assert.equal(await run(),state);assert.equal(await setup(),state);assert.equal(await ev('lab.sent.length'),0)
 }
 await p.reload();await ev("document.querySelector('#account button').dataset.testid='login-button'");assert.equal(await run(),'login');
 await ev("document.querySelector('#account button').removeAttribute('data-testid');document.querySelector('#account button').innerText='Log in'");assert.equal(await run(),'login');
 await p.reload();await ev("document.querySelector('input').insertAdjacentHTML('beforebegin','<input type=file>')");assert.equal(await setup(),'changed');
 await p.reload();await p.fill('#prompt-textarea','personal draft');assert.equal(await setup(),'draft');assert.equal(await p.innerText('#prompt-textarea'),'personal draft');
 await p.reload();assert.equal(await setup(),'filled');assert.equal((await p.innerText('#prompt-textarea')).trim(),prompt);
 assert.equal(await ev("document.querySelector('input').files[0].text()"),'PK synthetic');assert.equal(await ev("document.querySelector('input').files[0].name"),name);
 assert.equal(await ev('lab.sent.length'),0);assert.equal(await setup(),'draft');
 const line='QD_CONNECT '+'d'.repeat(32)+'--3000--preview.chatgpt.site '+'e'.repeat(64);
 await p.evaluate(s=>{let e=document.createElement('div');e.dataset.messageAuthorRole='assistant';e.innerText=s;document.body.append(e)},line);
 assert.equal(await run('connect'),line);await ev("document.body.lastChild.setAttribute('aria-busy','true')");assert.equal(await run('connect'),'wait');
 await ev("document.body.lastChild.removeAttribute('aria-busy');document.body.lastChild.hidden=true");assert.equal(await run('connect'),'wait');
 await p.evaluate(s=>{document.body.lastChild.hidden=false;document.body.lastChild.innerText+='\n'+s},line);assert.equal(await run('connect'),'wait');
 const link=(label,href)=>p.evaluate(([name,path])=>{let e=document.createElement('a');e.innerText=name;e.href=path;document.body.lastChild.append(e)},[label,href]);
 const reply=tag+'-reply-0002.1.asc';
 await link(reply,'https://example.test/backend-api/files/x');await link('Quilldrop-'+'f'.repeat(16)+'-reply-0002.1.asc','/backend-api/files/x');await link(tag+'-cleanup.asc','/backend-api/files/early');
 assert.equal(await run('collect'),'wait');
 await host('route',{url:'https://chatgpt.com/backend-api/files/x',name:reply,body:'synthetic ciphertext'});
 await link(reply,'/backend-api/files/x');
 const file=await download(async()=>assert.equal(await run('collect'),'clicked'));
 assert.equal(file.name,reply);assert.equal(await host('downloadText',reply),'synthetic ciphertext');assert.equal(await run('collect'),'wait');await p.close()
})
