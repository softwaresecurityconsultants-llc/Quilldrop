// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// Browser-side fixtures. Only the controller can submit requests to the Rust process.
const pending=[],tests=[],setup=[],teardown=[],pause=ms=>new Promise(r=>setTimeout(r,ms));
let ready,active;
function host(op,arg=null){return new Promise(resolve=>{pending.push({resolve,request:[op,arg]});ready?.()})}
async function nextCommand(reply){
 if(active)active.resolve(reply);
 if(!pending.length)await new Promise(resolve=>ready=resolve);
 ready=null;active=pending.shift();return active.request
}
function test(title,fn){tests.push({title,fn})}
function before(fn){setup.push(fn)}
function after(fn){teardown.push(fn)}
async function start(){
 try{
  await register();
  for(const fn of setup)await fn();
  for(const {title,fn} of tests){
   const cleanup=[],start=performance.now();let error='';
   try{await fn({after:f=>cleanup.push(f),diagnostic:s=>host('log',s)})}
   catch(e){error=String(e.stack||e)}
   for(const f of cleanup.reverse())try{await f()}catch(e){error+=e.stack||e}
   await host('result',{title,error,seconds:(performance.now()-start)/1000})
  }
  for(const fn of teardown)await fn()
 }catch(e){await host('result',{title:'Fixture setup or shutdown',error:String(e.stack||e),seconds:0})}
 finally{await host('done')}
}
function fail(msg){throw Error(msg)}
function same(a,b){return Object.is(a,b)||!!(a&&b&&typeof a==='object'&&typeof b==='object'&&Object.getPrototypeOf(a)===Object.getPrototypeOf(b)&&Object.keys(a).length===Object.keys(b).length&&Object.keys(a).every(k=>Object.hasOwn(b,k)&&same(a[k],b[k])))}
function rejected(e,m){if(m instanceof RegExp&&!m.test(String(e))||typeof m==='function'&&!m(e)||m?.code&&e.code!==m.code)throw e}
const assert={fail,ok:(v,m)=>v||fail(m||'Expected truthy value'),
 equal:(a,b,m)=>Object.is(a,b)||fail(m||String(a).slice(0,200)+' !== '+String(b).slice(0,200)),
 deepEqual:(a,b,m)=>same(a,b)||fail(m||JSON.stringify(a)?.slice(0,250)+' != '+JSON.stringify(b)?.slice(0,250)),
 match:(v,r)=>r.test(v)||fail(String(v).slice(0,200)+' does not match '+r),
 doesNotMatch:(v,r)=>!r.test(v)||fail('Unexpected '+r),
 throws:(f,m)=>{try{f()}catch(e){return rejected(e,m)}fail('Expected exception')},
 rejects:async(f,m)=>{try{await (typeof f==='function'?f():f)}catch(e){return rejected(e,m)}fail('Expected rejection')}};
function asset(p){return fixtures[p]??fail('Missing '+p)}
function bytes64(b){return new Uint8Array(b).toBase64()}
function un64(s){return Uint8Array.fromBase64(s.replaceAll('-','+').replaceAll('_','/'))}
const utf=s=>new TextEncoder().encode(s),text=b=>new TextDecoder().decode(b);
async function hash(b){return new Uint8Array(await crypto.subtle.digest('SHA-256',typeof b==='string'?utf(b):b)).toHex()}
async function signer(){
 const keys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 const raw=bytes64(await crypto.subtle.exportKey('raw',keys.publicKey)),spki=bytes64(await crypto.subtle.exportKey('spki',keys.publicKey));
 async function sign(message,der=false){
  let buf=new Uint8Array(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},keys.privateKey,new TextEncoder().encode(message)));
  if(der){
   function integer(b){while(b.length>1&&!b[0])b=b.slice(1);let a=[...b];if(a[0]&128)a.unshift(0);return [2,a.length,...a]}
   const both=[...integer(buf.slice(0,32)),...integer(buf.slice(32))];buf=Uint8Array.of(48,both.length,...both)
  }
  return buf.toBase64()
 }
 return {spki,raw,sign,signed:async s=>({public:raw,signature:await sign(s,true)})}
}
const {TrustProvider,PinnedKeyProvider}=QuilldropTrust;
const registry=JSON.parse(asset('protocol/receivers/registry.json')),engine=createQuilldrop(registry);
const createSession=options=>engine.createSession({storageRoot:JSON.parse(asset('protocol/profiles/linux.json')).storageRoot,...options});
async function read(name,encoding){const value=asset(name);if(value&&typeof value==='object'&&value.base64)return Uint8Array.fromBase64(value.base64);return encoding?value:utf(value)}
const json=async name=>JSON.parse(asset(name));
async function until(fn,timeout=15000,label='condition'){
 const end=performance.now()+timeout;do{if(await fn())return true;await pause(45)}while(performance.now()<end);fail('Timeout: '+label)
}
function visible(e){return !!e&&e.checkVisibility()&&e.getClientRects().length>0&&getComputedStyle(e).visibility!=='hidden'}
class Page {
 constructor(info){
  Object.assign(this,info);
  let x=0,y=0,held=false;
  const pointer=(type,x,y)=>this.send('Input.dispatchMouseEvent',{type,x,y,button:held?'left':'none',buttons:held?1:0,clickCount:type==='mouseMoved'?0:1});
  this.mouse={move:async(a,b,{steps=1}={})=>{for(let i=1;i<=steps;i++)await pointer('mouseMoved',x+(a-x)*i/steps,y+(b-y)*i/steps);x=a;y=b},
   down:()=>{held=true;return pointer('mousePressed',x,y)},up:async()=>{held=false;await this.send('Input.dispatchMouseEvent',{type:'mouseReleased',button:'left',clickCount:1,x,y})}};
  this.keyboard={press:async key=>{
   const parts=key.split('+'),k=parts.at(-1),n=({Escape:27,Enter:13,Tab:9})[k]||k.toUpperCase().charCodeAt(0);
   for(const type of ['keyDown','keyUp'])await this.send('Input.dispatchKeyEvent',{type,key:k,code:k.length===1?'Key'+k.toUpperCase():k,windowsVirtualKeyCode:n,modifiers:parts[0]==='Shift'?8:parts.length>1?2:0,text:type==='keyDown'&&k==='Enter'?'\r':''})
  }};
 }
 send(method,params={}){return host('cdp',{sid:this.sid,method,params})}
 context(){return {newCDPSession:async()=>this}}
 async detach(){}
 async goto(url){this.url=url;await host('goto',{sid:this.sid,url})}
 async reload(){await this.goto(this.url)}
 async close(){if(this.handler)for(const e of await host('errors',{sid:this.sid}))this.handler(Error(e));await host('close',{ctx:this.ctx})}
 on(name,handler){assert.equal(name,'pageerror');this.handler=handler}
 setViewportSize(view){return this.send('Emulation.setDeviceMetricsOverride',{...view,deviceScaleFactor:1,mobile:false})}
 addInitScript(f,v){return this.send('Page.addScriptToEvaluateOnNewDocument',{source:typeof f==='string'?f:'('+f+')('+JSON.stringify(v)+')'})}
 async evaluate(fn,arg){if(typeof fn==='string'&&/^(async )?(\([^)]*\)|\w+)=>/.test(fn))fn='('+fn+')('+JSON.stringify(arg)+')';
  const expression=typeof fn==='string'?fn:'('+fn+')('+JSON.stringify(arg)+')';
  const r=await this.send('Runtime.evaluate',{expression,awaitPromise:true,returnByValue:true,userGesture:true});
  if(r.exceptionDetails)fail(r.exceptionDetails.exception?.description||r.exceptionDetails.text);
  return r.result.value
 }
 waitForFunction(fn,arg,{timeout}={}){return until(()=>this.evaluate(fn,arg),timeout,String(fn))}
 waitForTimeout(ms){return pause(ms)}
 waitForSelector(q,{state='visible',timeout}={}){return until(()=>state==='hidden'?this.isHidden(q):this.isVisible(q),timeout,q+' '+state)}
 locator(q){return {isHidden:()=>this.isHidden(q),isVisible:()=>this.isVisible(q),waitFor:o=>this.waitForSelector(q,o),boundingBox:()=>this.box(q),evaluate:f=>this.evaluate('('+f+')(document.querySelector('+JSON.stringify(q)+'))'),scrollIntoViewIfNeeded:()=>this.box(q),hover:async()=>{const b=await this.box(q);await this.mouse.move(b.x+b.width/2,b.y+b.height/2)}}}
 isVisible(q){return this.locator(q).evaluate(visible)}
 async isHidden(q){return !await this.isVisible(q)}
 isDisabled(q){return this.locator(q).evaluate(e=>e.matches(':disabled'))}
 async isEnabled(q){return !await this.isDisabled(q)}
 innerText(q){return this.locator(q).evaluate(e=>e.innerText)}
 textContent(q){return this.locator(q).evaluate(e=>e.textContent)}
 inputValue(q){return this.locator(q).evaluate(e=>e.value)}
 getAttribute(q,k){return this.evaluate(([q,k])=>document.querySelector(q).getAttribute(k),[q,k])}
 async box(q){await this.waitForSelector(q);return this.locator(q).evaluate(e=>{e.scrollIntoView({block:'nearest'});return e.getBoundingClientRect().toJSON()})}
 async click(q){
  await until(()=>this.evaluate(q=>{const e=document.querySelector(q);if(!e||e.matches(':disabled'))return false;e.scrollIntoView({block:'nearest'});const b=e.getBoundingClientRect();return e.contains(document.elementFromPoint(b.x+b.width/2,b.y+b.height/2))},q),15000,q+' clickable');
  const b=await this.box(q);await this.mouse.move(b.x+b.width/2,b.y+b.height/2);await this.mouse.down();await this.mouse.up()
 }
 async check(q){if(!await this.locator(q).evaluate(e=>e.checked))await this.click(q)}
 async uncheck(q){if(await this.locator(q).evaluate(e=>e.checked))await this.click(q)}
 async press(q,k){await this.locator(q).evaluate(e=>e.focus());await this.keyboard.press(k)}
 async fill(q,v){await this.waitForSelector(q);await this.evaluate(([q,v])=>{const e=document.querySelector(q);e.focus();if(e.isContentEditable)e.innerText=v;else e.value=v;e.dispatchEvent(new Event('input',{bubbles:true}));e.dispatchEvent(new Event('change',{bubbles:true}))},[q,v])}
 async selectOption(q,v){await this.fill(q,v)}
}
const browser={newPage:async({viewport}={})=>{const p=new Page(await host('page'));if(viewport)await p.setViewportSize(viewport);return p}};

async function loadPackage(session,{signSetup,readPrompts,localJar=false}={}){
 const {method}=session;
 if(!registry.methods.includes(method))throw Error('Unknown method');
 const dir='protocol/receivers/'+method+'/';
 const spec=await json(dir+'method.json');
 const files=Object.create(null);
 for(const name of [...spec.shared,...spec.runtime]){
  if(!name||name.startsWith('/')||name.split('/').includes('..')||Object.hasOwn(files,name)||
    ['README.txt','invitation.json'].includes(name))throw Error('Invalid package manifest');
  files[name]=await read(spec.shared.includes(name)?'web/engine/'+name:dir+name);
 }
 let defaults=await read(dir+spec.templates,'utf8');
 // Only the offline regression harness can substitute a compiled comparison fixture.
 if(localJar){
  delete files['Receiver.java'];
  files['Receiver.jar']=await read(dir+'Receiver.jar');
  defaults=defaults.replace('Receiver.java is the original unobfuscated source.', 'Local compiled comparison fixture.')
   .replaceAll('java Receiver.java','java -jar Receiver.jar');
 }
 const packages=globalThis.createQuilldropPackages({
  assets:{[method]:{files,defaults}},signSetup,readPrompts
 });
 return Object.freeze({
  setup:()=>packages.setup(session),
  prompt:(kind,options)=>packages.promptFor(session,kind,options)
 });
}
Page.prototype.count=function(q){return this.evaluate(q=>document.querySelectorAll(q).length,q)};
Page.prototype.files=async function(q,files){
 const r=await this.send('Runtime.evaluate',{expression:'document.querySelector('+JSON.stringify(q)+')'});
 assert.ok(r.result.objectId,'No input '+q);await this.send('DOM.setFileInputFiles',{objectId:r.result.objectId,files:[files].flat()})
};
Page.prototype.media=function(value){return this.send('Emulation.setEmulatedMedia',{features:[{name:'prefers-reduced-motion',value}]})}
async function download(fn){
 const before=(await host('downloads')).length;
 await fn();let name;
 await until(async()=>{const e=(await host('downloads')).slice(before),first=e.find(d=>d.suggestedFilename);if(!first)return false;
 name=first.suggestedFilename;return e.some(d=>d.guid===first.guid&&d.state==='completed')},25000,'download');
 return {name,path:work+'/downloads/'+name}
}
async function adapter(p,data){
 const frameId=(await p.send('Page.getFrameTree')).frameTree.frame.id;
 const {executionContextId}=await p.send('Page.createIsolatedWorld',{frameId,worldName:'Quilldrop'});
 const r=await p.send('Runtime.callFunctionOn',{executionContextId,functionDeclaration:asset('crates/preflight/src/chat.js'),arguments:[{value:data}],returnByValue:true,silent:true});
 assert.ok(!r.exceptionDetails,r.exceptionDetails?.exception?.description);return r.result.value
}
const rpc=(op,args={})=>host('receiver',{op,...args}),join=(...a)=>a.join('/');
function exists(v){if(v===null)throw Object.assign(Error('missing file'),{code:'ENOENT'});return v}
async function readFile(path,type){const v=exists(await rpc('read',{path,type}));return type?v:un64(v)}
const writeFile=(path,data,o)=>rpc('write',{path,data:bytes64(typeof data==='string'?utf(data):data),exclusive:o?.flag==='wx'});
const readdir=async path=>exists(await rpc('list',{path}));
const frame=async input=>JSON.parse(await rpc('line',{input:JSON.stringify(input)}));
