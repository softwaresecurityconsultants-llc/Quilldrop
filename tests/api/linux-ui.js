// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// Called by linux-ui.sh inside a disposable keyring. The browser never inherits the key.
// Substitute only Tauri IPC for API operations. Other desktop commands use the UI fixture.
'use strict';
const live=process.argv[2]==='--live',model=process.argv[3]||'gpt-5.4';
let secret=live?require('fs').readFileSync(0,'utf8'):null;
delete process.env.OPENAI_API_KEY;
const {chromium}=require('playwright'),fs=require('fs'),assert=require('node:assert/strict');
const {spawnSync}=require('node:child_process');
const read=file=>fs.readFileSync(file,'utf8');
const sample='sk-example00000000000000000000';
let step='initialization',paid=0;
function native(args){
 if(args.action==='pair'&&(!live||++paid>1||args.cents!==10))throw Error();
 if(args.action==='test'&&!live)throw Error();
 const r=spawnSync(process.env.CARGO_TARGET_DIR+'/debug/qd-ui-test',[],{
  input:JSON.stringify(args),encoding:'utf8',timeout:180000
 });
 if(r.status!==0)throw Error();
 if(r.stderr.includes('TLS report updated'))console.log('TLS diagnostic on',args.action);
 const response=JSON.parse(r.stdout);
 if(response.err)console.log('Native error code',response.err);
 return response;
}
async function run(){
 const b=await chromium.launch({executablePath:process.env.QD_CHROMIUM||'/usr/bin/chromium'});
 try{
 const p=await b.newPage({viewport:{width:680,height:900}});
 const fixture=read('tests/browser/desktop-fixture.js'),driver=read('tests/browser/driver.js');
 const between=(s,a,z)=>s.slice(s.indexOf(a),s.indexOf(z,s.indexOf(a)));
 await p.exposeFunction('apiTestBridge',native);
 await p.addInitScript(between(driver,'function bytes64','function un64')+between(driver,'async function signer','const {TrustProvider')+
  'const localIdentity=signer();async function signed(t){return (await localIdentity).signed(t)};const url="",line="",block=null;'+
  between(fixture,'window.block=block',' },{url:thread')+`
  const original=window.__TAURI__.core.invoke;
  window.__TAURI__.core.invoke=async(cmd,args)=>{
   if(cmd!=='openai_control')return original(cmd,args);
   const r=await apiTestBridge(args);
   if(r.err)throw r.err;
   return r.ok;
  };`);
 const site='http://127.0.0.1:18766/';
 await p.route('**/*',r=>r.request().url()===site?r.fulfill({contentType:'text/html',body:read('crates/desktop/web/index.html')}):r.abort());
 p.setDefaultTimeout(10000);
 const click=id=>p.click('#api'+id);
 const ready=()=>p.waitForSelector('#apiKey:enabled');
 const open=async()=>{
  await p.goto(site);await p.waitForFunction(()=>!session.busy&&session.last?.prompt);
  await p.click('#autoMode');await click('Tab');await ready();
 };
 const save=async value=>{
  await p.fill('#apiKey',value);await click('Save');await ready();
  assert.ok(await p.evaluate(()=>!document.querySelector('#apiKey').value));
 };
 step='empty keyring';await open();
 assert.ok(await p.isDisabled('#apiForget')&&await p.isDisabled('#apiConnect'));
 step='mask and reset';
 await p.fill('#apiKey',sample);await click('Show');assert.equal(await p.getAttribute('#apiKey','type'),'text');
 await p.click('#chromeTab');await click('Tab');await ready();
 assert.equal(await p.inputValue('#apiKey'),'');assert.equal(await p.getAttribute('#apiKey','type'),'password');
 step='invalid format';await save('bad');
 assert.ok(await p.isDisabled('#apiTest'));
 step='save and reload';await save(sample);await open();
 assert.ok(await p.isEnabled('#apiTest'));
 assert.equal(await p.inputValue('#apiKey'),'');
 assert.ok(!(await p.content()).includes(sample));
 step='invalid replacement';await save('bad');
 assert.ok(await p.isEnabled('#apiForget'));
 step='replace';await save(sample+'b');
 assert.equal(native({action:'status'}).ok,true);
 console.log('PASS masking, tab reset, invalid key, save, reopen and replace');
 if(live){
  step='live credential entry';
  if(!secret)throw Error();
  await save(secret);secret=null;
  await open();
  await p.selectOption('#apiModel',model);
  step='live model access';await click('Test');await ready();
  assert.ok((await p.textContent('#apiTLSResult')).includes('confirmed'));
  console.log('PASS authenticated model access');
  step='budget and model gates';
  for(const amount of ['0','0.09','-1','0.101','101']){
   await p.fill('#apiBudget',amount);assert.ok(await p.isDisabled('#apiConnect'));
  }
  await p.fill('#apiBudget','0.10');assert.ok(await p.isEnabled('#apiConnect'));
  await p.selectOption('#apiModel',model==='gpt-5.4'?'gpt-5.4-mini':'gpt-5.4');assert.ok(await p.isDisabled('#apiConnect'));
  await p.selectOption('#apiModel',model);await click('Test');await ready();
  step='live receiver';
  console.log('Pairing with',model);
  await click('Connect');await p.waitForSelector('#apiKey:enabled',{timeout:190000});
  assert.ok((await p.textContent('#apiTLSResult')).includes('proof verified'));
  assert.equal(paid,1);assert.ok(await p.isDisabled('#apiConnect'));
  console.log('PASS model change, budget, pairing proof and confirmed deletion');
 }
 step='forget';await click('Forget');await ready();await open();
 assert.ok(await p.isDisabled('#apiTest')&&await p.isDisabled('#apiForget'));
 assert.equal(native({action:'status'}).ok,false);
 console.log('PASS forget and reopen');
 }finally{
  try{assert.equal(native({action:'forget'}).ok,false)}finally{await b.close()}
 }
}
run().catch(()=>{console.error('FAIL',step);process.exitCode=1});
