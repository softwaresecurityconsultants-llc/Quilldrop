// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
'use strict';
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const {Conversation}=require('./conversation');
const key=process.env.OPENAI_API_KEY;
delete process.env.OPENAI_API_KEY;
const args=process.argv.slice(2),check=args[0]==='--check';
if(check)args.shift();
const model=args[1],root=path.resolve(__dirname,'../..');
async function main(){
 if(args.length&&(args.length!==2||args[0]!=='--live'||!['gpt-5.4','gpt-5.4-mini'].includes(model)||!key))throw Error('Usage: [--check] [--live MODEL]');
 const read=f=>fs.readFileSync(path.join(root,f),'utf8');
 const site='http://127.0.0.1:18766/';
 const html=read('crates/desktop/web/index.html').replace('/*interactiveTest*/null','new InteractiveResponsesProtocol()');
 assert.ok(html.includes('new InteractiveResponsesProtocol()'));
 const browser=await require('playwright').chromium.launch({headless:check,executablePath:process.env.QD_CHROMIUM||(process.platform==='linux'?'/usr/bin/chromium':undefined)});
 let current,failed=false,active=false,starts=0;
 const close=()=>{const c=current;current=null;c?.close()};
 try{
  const page=await browser.newPage({viewport:{width:760,height:900}});
  await page.route('**/*',r=>r.request().url()===site?r.fulfill({contentType:'text/html',body:html.replace('const chatLab=new InteractiveResponsesProtocol()',()=>read('tests/api/chat-ui.js')+'\nconst chatLab=new InteractiveResponsesProtocol()')}):r.abort());
  await page.addInitScript(m=>{window.chatModel=m},model||'');
  await page.exposeBinding('chatBridge',({frame},op,data)=>{
   if(frame!==page.mainFrame()||frame.url()!==site||active||failed)throw Error('Unavailable');
   active=true;
   if(model)process.env.OPENAI_API_KEY=key;
   try{
    if(op==='abort'){close();return}
    if(op==='pair'&&!current&&++starts<=3){
     current=new Conversation(model);
     return current.pair(data);
    }
    if(op!=='transfer'||!current)throw Error('Invalid transition');
    const result=current.transfer(data);
    if(data.end)close();
    return result;
   }catch(e){
    failed=true;console.error('Stopped',e.name,e.stack.split('\n').find(x=>x.includes('at ')&&x.includes('.js:'))?.trim());
    close();throw Error('Chat unavailable');
   }finally{active=false;delete process.env.OPENAI_API_KEY}
  });
  const errors=[];
  page.on('pageerror',e=>{errors.push(e.name);if(check)console.error(e.name,e.message.slice(0,80))});
  await page.goto(site);
  if(!check&&page.isClosed())return;
  if(!check){await new Promise(resolve=>{page.once("close",resolve);browser.once("disconnected",resolve)});return}
  const wait=async fn=>{await page.waitForFunction(fn,null,{timeout:model?180000:25000});assert.ok(!failed&&await page.evaluate(()=>!session.failed))};
  await page.click('#connectChat',{timeout:10000});
  await wait(()=>session.failed||session.state==='chat');
  assert.ok(await page.isVisible('#attachChat')&&!await page.isVisible('#autoLaunch'));
  console.log('PASS paired API Chat');
  const values=[13+Math.floor(Math.random()*30),11+Math.floor(Math.random()*20)];
  const expected=values[0]+values[1],note=values.join(' and '),binary=require('node:crypto').randomBytes(1010000);
  if(model)console.log("Generated numbers.txt",note,"expected",expected,"then",expected+7);
  await page.evaluate(text=>{
   const d=new DataTransfer();d.items.add(new File([text],'numbers.txt',{type:'text/plain'}));
   document.querySelector('#body').dispatchEvent(new DragEvent('drop',{dataTransfer:d,bubbles:true,cancelable:true}));
  },note);
  async function turn(n,text,answer){
   await page.fill('#body',text);await page.press('#body','Enter');
   await page.waitForFunction(n=>session.failed||(!session.busy&&session.turn===n),n,{timeout:model?180000:25000});assert.ok(!failed&&await page.evaluate(()=>!session.failed));
   const reply=await page.evaluate(()=>document.querySelector('#messages').lastElementChild.childNodes[1].textContent);
   assert.ok(model?reply.trim()===String(answer):reply.includes('Local echo:'));
   assert.equal(await page.evaluate(()=>session.turn),n);
   console.log('PASS verified answer',n);
  }
  await turn(1,'Add the two numbers in numbers.txt. Reply with digits only.',expected);
  await page.setInputFiles('#uploads',[{name:'sample.bin',buffer:binary,mimeType:'application/octet-stream'},{name:'empty.txt',buffer:Buffer.alloc(0),mimeType:'text/plain'}]);
  await turn(2,'Add 7 to your last answer. Reply with digits only.',expected+7);
  const links=page.locator("a.attachment");assert.equal(await links.count(),3);
  for(const [i,expectedFile] of [Buffer.from(note),binary,Buffer.alloc(0)].entries()){
   const [download]=await Promise.all([page.waitForEvent("download"),links.nth(i).click()]);
   assert.ok(fs.readFileSync(await download.path()).equals(expectedFile));await download.delete();
  }
  console.log('PASS drop, picker, 3 returned files and byte comparisons');
  if(process.env.QD_CHAT_SHOT)await page.screenshot({path:process.env.QD_CHAT_SHOT});
  await page.click('#end');await page.click('#requestCleanup');
  await wait(()=>session.failed||session.confirmed&&!session.busy);
  assert.ok(await page.evaluate(()=>!session.engine.status().hasKey&&session.state==='closed'));
  assert.equal(errors.length,0);console.log('PASS signed cleanup and key release');
 }finally{
  if(model)process.env.OPENAI_API_KEY=key;
  try{close()}finally{delete process.env.OPENAI_API_KEY;await browser.close()}
 }
}
main().catch(e=>{console.error('Chat failed',e.name,e.stack.split('\n').filter(x=>x.includes('chat.js:')).slice(-2));process.exitCode=1});
