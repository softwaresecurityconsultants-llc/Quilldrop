// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// Optional bridge for the test build. No HTTP listener, file picker or API key in the page.
'use strict';
const {spawn}=require('node:child_process');
const fs=require('node:fs');
const path=require('node:path');
const {createInterface}=require('node:readline');
const args=process.argv.slice(2);
const check=args[0]==='--check';
if(check) args.shift();
const model=args[1];
const key=process.env.OPENAI_API_KEY;
delete process.env.OPENAI_API_KEY;
async function main(){
 if(args.length&&(args.length!==2||args[0]!=='--live'||!['gpt-5.4','gpt-5.4-mini'].includes(model)||!key)){
  throw Error('Use [--check] [--live MODEL] with a private environment key for live runs');
 }
 const url='http://127.0.0.1:18766/';
 const html=fs.readFileSync(path.resolve(__dirname,'../../dist/Connection.html'),'utf8');
 const browser=await require('playwright').chromium.launch({
  headless:check,executablePath:process.env.QD_CHROMIUM||(process.platform==='linux'?'/usr/bin/chromium':undefined)
 });
 try{
  const page=await browser.newPage({viewport:{width:800,height:760}});
  await page.route('**/*',route=>route.request().url()===url?route.fulfill({contentType:'text/html',body:html}):route.abort());
  let started=false;
  await page.addInitScript(value=>{window.testModel=value},model||'');
  await page.exposeBinding('runQuilldropTest',async({frame})=>{
   if(started||frame!==page.mainFrame()||frame.url()!==url)return false;
   started=true;
   const env={...process.env};
   if(model)env.OPENAI_API_KEY=key;
   const child=spawn(process.execPath,[path.join(__dirname,'session.js'),...args],{env,stdio:['ignore','pipe','pipe']});
   const lines=[];let stage=0;
   const show=(text,next=stage)=>{
    stage=next;
    lines.push(text);
    page.evaluate(data=>window.updateTest(...data),[lines.join("\n"),stage]).catch(()=>{});
   };
   let warning=false;
   createInterface({input:child.stderr}).on('line',line=>{
    console.error(line);
    if(!warning&&line.includes('TLS warning')){
     warning=true;
     show('⚠ Only system trust passed. HTTPS may be inspected.');
    }
   });
   createInterface({input:child.stdout}).on('line',line=>{
    console.log(line);
    if(line.startsWith('Direct proof'))show('✓ Pairing proof verified',1);
    if(line.startsWith('Verified encrypted message 1'))show('✓ First message returned');
    if(line.startsWith('Verified encrypted message 2'))show('✓ Second message and all three files matched',2);
    if(line.startsWith('Signed cleanup'))show('✓ Signed cleanup verified');
    if(line.startsWith('Container deletion'))show('✓ Container deletion confirmed');
   });
   return new Promise(resolve=>{
    child.once('error',()=>resolve(false));
    child.once('close',code=>resolve(code===0));
   });
  });
  await page.goto(url);
  await page.click('#apiTab');
  if(check){
   const labels=()=>page.locator("#automatic li").evaluateAll(items=>items.map(li=>li.lastChild.textContent).join("|"));
   if(await labels()!=="Pair|Transfer|Verify cleanup")throw Error("API steps");
   await page.click("#chromeTab");
   if(await labels()!=="Connection|Chat|Review")throw Error("Chrome steps");
   await page.click("#apiTab");
  }
  if(check){
   await page.click('#runSession');
   await page.waitForSelector('#runSession[data-result]',{timeout:600000});
   if(await page.getAttribute('#runSession','data-result')!=='pass')throw Error('Session failed');
   if(process.env.QD_TEST_SCREENSHOT)await page.screenshot({path:process.env.QD_TEST_SCREENSHOT,fullPage:true});
  }else await new Promise(resolve=>page.once('close',resolve));
 }finally{await browser.close()}
}
main().catch(e=>{console.error(e.message);process.exitCode=1});
