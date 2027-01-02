// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
function from85(s){
 const alphabet="0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_"+String.fromCharCode(96)+"{|}~",out=[];
 for(let i=0;i<s.length;i+=5){
  const part=s.slice(i,i+5);assert.ok(part.length>1);
  let n=0;for(const c of part.padEnd(5,'~')){const k=alphabet.indexOf(c);assert.ok(k>=0);n=n*85+k}
  assert.ok(n<=0xffffffff);for(let j=0;j<part.length-1;j++)out.push(n>>>(24-j*8)&255)
 }
 return new Uint8Array(out)
}
test('Desktop setup, invitation identity, verification and manual pairing',async()=>{
 const p=await browser.newPage({viewport:{width:1280,height:720}});
 await p.addInitScript('const bytes64='+bytes64+';const signer='+signer+';const anchor=signer();async function proof(d){return (await anchor).signed("Quilldrop setup ZIP v1\\n"+d)}async function identity(a){return [await (await anchor).signed("Quilldrop Mac invitation v1\\n"+a.id+"\\n"+a.fingerprint),null]}');
 await p.addInitScript("async function makeFixtureZip(files){ const encode=s=>new TextEncoder().encode(s);\n const chunks=[],index=[];\n let offset=0;\n const little=(n,len=4)=>Array.from({length:len},(_,i)=>(n>>>(8*i))&255);\n const table=Array.from({length:256},(_,c)=>{\n   for(let i=0;i<8;i++)c=(c>>>1)^((c&1)?0xedb88320:0);\n   return c;\n });\n for(const [name,bytes] of Object.entries(files)){\n   const key=encode(name);\n   let crc=-1;\n   for(const b of bytes)crc=(crc>>>8)^table[(crc^b)&255];\n   let stored=bytes,method=0;\n   if(typeof CompressionStream==='function'){\n    const stream=new Blob([bytes]).stream().pipeThrough(new CompressionStream('deflate'));\n    // ZIP needs raw DEFLATE without the zlib header and checksum.\n    const compressed=new Uint8Array(await new Response(stream).arrayBuffer()).subarray(2,-4);\n    if(compressed.length<bytes.length){stored=compressed;method=8}\n   }\n   const meta=[20,0,0,0,method,0,0,0,33,0,...little(~crc),...little(stored.length),...little(bytes.length),...little(key.length,2),0,0];\n   const head=Uint8Array.of(80,75,3,4,...meta,...key);\n   chunks.push(head,stored);\n   index.push(Uint8Array.of(80,75,1,2,20,0,...meta,...new Array(10).fill(0),...little(offset),...key));\n   offset+=head.length+stored.length;\n }\n const count=little(index.length,2);\n return new Blob([...chunks,...index,Uint8Array.of(80,75,5,6,0,0,0,0,...count,...count,\n    ...little(index.reduce((n,b)=>n+b.length,0)),...little(offset),0,0)],{type:'application/zip'});\n}\nwindow.__TAURI__={core:{Channel:class{},invoke:async(cmd,args)=>{\n   switch(cmd){\n    case 'tls_policy':return {strict:false,revision:0,reports:{}};case 'save_project': window.saved=args.data;return 'a'.repeat(32)\n    case 'list_projects':return window.saved?[['a'.repeat(32),1700000000]]:[]\n    case 'open_project':if(window.locked)throw 'Keychain locked';return window.saved\n    case 'delete_project':if(window.failDelete)throw 'Key removal unconfirmed';window.saved=null;return\n    case 'retire_download':(window.retired??=[]).push(args.kind);return;\n    case 'browser_challenge':window.labConfig=args.config;if(window.noBrowser)return \"browser\";\n    if(window.proofData){\n     if('links' in args)throw Error('unexpected URL channel');\n     (window.opens??=[]).push(args.config.startsWith('ACK ')?2:1);\n     await new Promise(resolve=>window.advance=resolve);\n    }\n    return args.config.startsWith('ACK ')?JSON.stringify({receipt:true,file:{}}):window.proofData||'pin';\n    case 'connection_preflight':throw Error('obsolete');\n    case 'invitation_identity':window.signCalls=(window.signCalls||0)+1;return identity(args);\n    case 'sign_setup':if(window.deny)throw Error();return proof(args.digest);\n    case 'read_prompts':return assets[args.method].defaults;\n    case 'reveal':window.released=args.name;return;\n    case 'list':return [];\n    case 'watch':return 'Downloads';\n    case 'disconnect_outbox':return true;\n    case 'copy_prompt':window.intro=args.text;return;\n    default:throw Error(cmd);\n   }\n }}}");
 const site='http://127.0.0.1:18766/';
 await host('route',{url:site,desktop:true});await p.goto(site);
 const ev=s=>p.evaluate(s),click=q=>p.click(q),inner=q=>p.innerText(q),wait=s=>p.waitForFunction(s,undefined,{timeout:60000});
 const ready=async()=>{
  await wait('!!window.released && !session.busy');
  for(const id of ['copyIntro','setupSlot','connectView','fallback'])assert.ok(await p.isHidden('#'+id));
  await ev("document.dispatchEvent(new ClipboardEvent('paste',{clipboardData:new DataTransfer(),bubbles:true}))");
  assert.ok(await p.isHidden('#copyIntro'));
  await click('#copyCheck');
  await ev("prerequisite(session,'QD_READY_1')");
  assert.ok(await p.isVisible('#copyIntro'));
 };
 await ready();
 assert.equal(await p.count('#method'),0);assert.equal(await ev('session.method'),'01-java21');assert.equal(await p.textContent('#copyLabel'),'Copy introduction');
 async function preview(key){
  await click('[data-movie="'+key+'"]');assert.ok(await p.isVisible('#stepMovie')&&await inner('#movieCaption'));
  if(!await p.evaluate(k=>!!films[k],key)){
   assert.ok(await p.isHidden('#lesson'));
   const expected={intro:/introduction/,zip:/setup ZIP/,url:/address/,line:/QD_CONNECT/,send:/Press Send/,finish:/Save attachments/,projects:/Keychain/};
   assert.match(await inner('#movieCaption'),expected[key]);
   await p.keyboard.press('Escape');await p.waitForSelector('#stepMovie',{state:'hidden'});return
  }
  const b=await p.box('#lesson');assert.ok(b.width>0&&b.x>=0&&b.x+b.width<=await ev('innerWidth')+1);
  await wait("document.querySelector('#lesson').currentTime>0");
  assert.ok(await ev("document.querySelector('#lesson').src.startsWith('blob:')"));
  await ev("document.querySelector('#lesson').pause()");await p.keyboard.press('Escape');await p.waitForSelector('#stepMovie',{state:'hidden'})
 }
 await click('#aboutLink');assert.match(await inner('#about'),/protects the journey/);await p.keyboard.press('Escape');
 for(const proof of [false,true])for(const ack of ['verified','invalid','timeout'])for(const pinned of [false,true])for(const clean of [false,true]){
  const r=await p.evaluate(o=>assessHandshake(o),{proof,ack,pinned,clean});assert.ok(r.reason);
  for(const manual of [true,false]){
   await p.evaluate(({r,manual})=>showTabHint(r,manual),{r,manual});
   assert.equal(await p.isVisible('#tabHint'),manual&&proof&&ack==='verified');
  }
  assert.equal(r.light,!proof||ack==='invalid'?'red':clean&&pinned&&ack==='verified'?'green':'yellow')
 }
 await p.setViewportSize({width:410,height:580});await preview('intro');
 await p.setViewportSize({width:1280,height:720});await preview('zip');
 await click('#copyIntro');assert.match(await inner('#chromeResult'),/Awaiting challenge/);
 assert.ok(!await p.isVisible('#challengePanel'));assert.equal(await inner('#copyIntro'),'✓ Introduction copied');
 const intro=await ev('window.intro'),cur=(await ev('session.fingerprint')).toUpperCase(),label='QD-'+cur.slice(0,4)+'-'+cur.slice(4,8);
 assert.equal(await p.inputValue('#prompt'),intro);assert.equal((await inner('#eyebrow')).toUpperCase(),label);
 assert.ok(intro.split('\n')[1].startsWith(label+' · '));
 for(const str of ['QD_CONNECT','README.txt','Session fingerprint '+cur,'Mac signing P-256 key','Quilldrop keys v2','Java 11+'])assert.ok(intro.includes(str),str);
 assert.ok(!intro.includes('Verify TXT')&&intro.length<3000&&!intro.includes('verify_setup'));
 assert.ok(await ev("session.last.parts.length===1 && session.last.parts[0].name.endsWith('.zip')"));
 assert.ok(!await p.isVisible('#copyWelcome'));await click('#fileOption > summary');await click('#copyWelcome');
 const welcome=await ev('window.intro'),filename=await ev('session.last.parts[0].name');
 assert.equal(welcome,await p.inputValue('#prompt'));assert.doesNotMatch(welcome,/[^\x00-\x7f]/);
 assert.equal(filename,await ev('window.released'));assert.equal(filename,await inner('#filebar b'));
 for(const t of [intro,welcome]){
  assert.ok(t.includes('follow README.txt')&&t.includes('review Receiver.java'));
  assert.ok(t.includes('stop without extracting and reply exactly QD_BLOCKED_1 VERIFY'));
  assert.ok(t.includes('verified ZIP will not open or extract, stop and reply exactly QD_BLOCKED_1 FILES'));
  assert.doesNotMatch(t,/Answer verified requests|bridge HOST|My verified signed end request/);
  for(const rule of ['At most two retries total','transient tool failure (once)','identical inputs',
   'Stop on any failed check','Never retry a failed signature','Before extraction','no X.509 wrapper',
   'new ECGenParameterSpec("secp256r1")','new ECPublicKeySpec','b.length!=65','new BigInteger(1,b,33,32)'])
   assert.ok(t.includes(rule),rule);
  assert.ok(t.startsWith('Quilldrop works in Codex Cloud only.')&&t.includes(filename))
 }
 assert.equal(intro.split(filename).length,2);
 const end=await ev("promptFor(session,'end')"),post=await ev("promptFor(session,'postcleanup')");
 for(const q of ['Do not ask for a second confirmation','if the signed end request verifies','-cleanup.asc','-status.txt','After process exit','five times','Preserve originals'])assert.ok(end.includes(q),q);
 for(const q of ['temporary working copies','13. Was the extracted setup folder removed','14. Are all expected encrypted replies','encrypted cleanup receipt still present','Use metadata only'])assert.ok(post.includes(q),q);
 assert.match(await ev("promptFor(session,'request',1)"),/without asking for confirmation/);
 const field=k=>intro.split(k)[1].split('\n')[0];
 const digest=field('ZIP SHA-256 '),key=field('P-256 key (Base64 SEC1) '),sig=field('Signature (Base64 DER) ');
 assert.equal(key,await ev('anchor.then(k=>k.raw)'));assert.ok(welcome.includes(sig));
 assert.equal(filename,'Quilldrop-'+cur.slice(0,16).toLowerCase()+'-Setup-'+digest.slice(0,16)+'.zip');
 assert.ok(welcome.length<20000);assert.equal(await ev('session.last.inlineSetup'),false);assert.ok(!welcome.includes('-----BEGIN QUILLDROP ZIP-----'));assert.ok((await inner('#pasteHint')).includes('attach the setup ZIP'));
 const raw=await ev('session.last.parts[0].blob.arrayBuffer().then(bytes64)');
 assert.equal(raw,await ev('session.last.parts[0].blob.arrayBuffer().then(bytes64)'));assert.equal(await hash(un64(raw)),digest);
 const verify=(opts={},ok=false)=>host('verify',{raw,digest,public:key,sig,pin:key,...opts}).then(v=>assert.equal(v,ok));
 await verify({},true);await verify({pin:null},true);
 const originalBytes=un64(raw),bad=new Uint8Array(originalBytes.length+1);bad.set(originalBytes);bad[bad.length-1]=88;await verify({raw:bad.toBase64()});await verify({raw:bad.toBase64(),digest:await hash(bad)});
 const other=(await signer()).raw;await verify({pin:other});await verify({sig:''});await verify({sig:(await p.evaluate(d=>proof(d),'0'.repeat(64))).signature});
 for(const [name,id] of [['../escape',key],['Setup.txt',other]]){
  const zip=await p.evaluate(async([name,id])=>bytes64(await (await makeFixtureZip({[name]:new TextEncoder().encode('test'),'invitation.json':new TextEncoder().encode(JSON.stringify({identity:{public:id}}))})).arrayBuffer()),[name,id]);
  const d=await hash(un64(zip));await verify({raw:zip,digest:d,sig:(await p.evaluate(v=>proof(v),d)).signature})
 }
 await click('#fileOption > summary');await p.reload();await ready();await click('#copyIntro');
 assert.match(await ev('intro'),/Method 1/);assert.doesNotMatch(await ev('intro'),/session.mjs/);assert.ok(await p.isDisabled('#challengeRun'));
 const url='https://chatgpt.com/local/12345678-1234-1234-1234-123456789abc';
 await click('#connectView');
 await p.fill('#challengeURL','https://chatgpt.com/');
 assert.match(await inner('#challengeStatus'),/Check the conversation URL/);
 assert.ok(await p.isDisabled('#challengeRun')&&await p.isHidden('#challengeProgress'));
 assert.equal(await ev("document.querySelector('#challengeURL').getAttribute('aria-invalid')"),'true');
 await p.fill('#challengeURL',url);
 assert.equal(await ev("document.querySelector('#challengeURL').getAttribute('aria-invalid')"),'false');
 await preview('url');await preview('line');
 await p.media('reduce');await click('[data-movie="url"]');assert.ok(await ev("document.querySelector('#lesson').paused"));await click('#stepMovie .plain');await p.media('no-preference');
 assert.equal(await p.inputValue('#challengeURL'),url);assert.ok(!await p.inputValue('#challengeConfig'));
 assert.ok(await p.isVisible('#challengeProgress'));assert.match(await inner('#challengeStatus'),/Watch your chat/);
 const original=await ev('session.id');
 const paste=t=>p.evaluate(t=>{const d=new DataTransfer();d.setData('text/plain',t);document.querySelector('#challengeConfig').dispatchEvent(new ClipboardEvent('paste',{clipboardData:d,bubbles:true,cancelable:true}))},t);
 for(const reason of 'CODEX FILES SHELL RUNTIME PROCESS STORAGE VERIFY THREAD PORT PREVIEW UNKNOWN'.split(' ')){
  await paste('QD_BLOCKED_1 '+reason);assert.ok((await inner('#challengeStatus')).includes('['+reason+']'));
  if(reason==='CODEX')assert.match(await inner('#challengeStatus'),/Quilldrop works in Codex Cloud only/);
  assert.ok(await ev('session.state===State.ISSUE')&&await p.isDisabled('#challengeRun'))
 }
 await paste('QD_BLOCKED_1 RUNTIME');assert.ok(await p.isHidden('#challengeProgress'));
 const line='QD_CONNECT '+'a'.repeat(32)+'--3000--preview.chatgpt.site '+'b'.repeat(64);
 await paste(line.slice(0,-1));assert.ok(await p.isDisabled('#challengeRun')&&await ev('session.state===State.ISSUE'));
 await paste(line+'\n');assert.ok(await p.isHidden('#challengeProgress')&&await p.isEnabled('#challengeRun'));assert.match(await inner('#challengeStatus'),/Downloads/);
 assert.equal(await p.inputValue('#challengeURL'),url);assert.equal(await p.inputValue('#challengeConfig'),line);assert.equal(await ev('session.id'),original);
 await p.fill("#challengeURL","https://chatgpt.com/");
 assert.ok(await p.isDisabled("#challengeRun"));assert.equal(await p.inputValue("#challengeConfig"),line);
 await p.fill("#challengeURL",url);assert.ok(await p.isEnabled("#challengeRun"));assert.equal(await ev("session.id"),original);
 assert.ok(await ev("session.state===State.WAIT&&session.engine.status().phase==='pairing'"));assert.equal(await inner('#challengeRun'),'Open in browser');
 const simulate=code=>p.evaluate(async code=>{
  const collect=manualBrowserProvider.collect;
  try{
   manualBrowserProvider.collect=async()=>code;
   await document.querySelector('#challengeRun').onclick();
  }finally{manualBrowserProvider.collect=collect}
 },code);
 await simulate('timeout');
 assert.doesNotMatch(await inner('#challengeStatus'),/404|expired/i);
 await p.press('#manualPreviewHelp','Enter');
 await p.waitForSelector('#previewHelp[open]');
 const guide=await inner('#previewHelp');
 for(const hint of ['same OpenAI account and workspace','browser profile','Downloads','Retry verification','60-second','10 minutes','New Chat'])assert.ok(guide.includes(hint),hint);
 await p.keyboard.press('Escape');
 await wait("document.activeElement.id==='manualPreviewHelp'");
 for(const [code,reason] of [['tls',/System TLS/],['issuer',/Strict mode/],['pin',/signing key changed/],['binding',/did not match/],['time',/response expired/]]){
  await simulate(code);
  assert.match(await inner('#challengeStatus'),reason);
  assert.ok(await p.isHidden('#manualPreviewHelp'));
  assert.ok(await ev("session.state===State.WAIT&&session.engine.status().phase==='pairing'"));
 }
 await ev('window.noBrowser=true');await click('#challengeRun');await wait("!session.busy&&document.querySelector('#challengeStatus').textContent.includes('default browser')");
 assert.ok(await p.isHidden('#manualPreviewHelp'));
 assert.ok(await ev("session.engine.status().phase==='pairing'"));await ev('window.noBrowser=false');await click('#challengeRun');assert.ok(await ev("session.engine.status().phase==='pairing'"));
 await p.evaluate(async()=>{
   const api=session.engine, me=await QD.generate(),invite=JSON.parse(api.invitation);
   const peer=await QD.publicKeys(invite.key);
   const proof=await QD.seal(me,peer,api.id,{kind:'proof',ready:'QD_READY_1',method:api.method,expires:invite.expires});
   const raw=JSON.stringify({format:'qd2',key:me.key,proof});
   try{await api.pair('proof',raw);throw Error('bypass')}catch(e){if(!e.message.includes('Browser challenge'))throw e}
   window.proofData=JSON.stringify({file:{},proof:raw,method:api.method,id:api.id,ready:'QD_READY_1',nonce:'c'.repeat(64),fingerprint:me.fp});
  });
 await simulate('timeout');
 assert.ok(await p.isVisible('#manualPreviewHelp'));
 const prev=await ev('intro');await click('#challengeRun');
 assert.ok(await ev("document.querySelector('#manualPreviewHelp').hidden"));
 assert.equal(await ev('session.id'),original);
 for(const n of [1,2]){
  await wait('window.opens?.length==='+n);assert.ok((await inner('#challengeRun')).startsWith(n+' of 2'));
  assert.ok(await p.isDisabled('#challengeRun'));assert.equal(await p.count('#copyPairLink'),0);assert.deepEqual(await ev('window.opens'),[1,2].slice(0,n));assert.equal(await ev('intro'),prev);await ev('window.advance()')
 }
 await wait("window.labConfig.startsWith('ACK ')&&!session.busy");assert.ok(await p.isVisible('#review'));assert.match(await inner('#reviewReason'),/unconfirmed/);
 await click('#proceed');await preview('send');await preview('finish');assert.ok(await p.isVisible('#composer'));assert.deepEqual(await ev('window.retired'),['proof','shutdown']);
 await p.evaluate(()=>{
  const file={number:'0001',parts:[{name:'example.asc'}],prompt:'sample'};
  const queue=session.queue,enabled=dragMotion.checked;
  try{
   session.queue=[file];dragMotion.checked=true;drawQueue(session,false,file);
   if(!$('filebar').querySelector('.dragCue.pulse'))throw Error('Missing drag cue');
   dragMotion.checked=false;drawQueue(session,false,file);
   if($('filebar').querySelector('.pulse')||!$('filebar').textContent.includes('Drag 1 file to chat'))throw Error('Static reminder');
   dragMotion.checked=true;drawQueue(session);
   if($('filebar').querySelector('.pulse'))throw Error('Repeated cue');
  }finally{session.queue=queue;dragMotion.checked=enabled;drawQueue(session)}
 });
 await p.evaluate(()=>{bubble('You · #1','Blue Lantern',true);bubble('Verified · #1','<img src=x>');document.querySelector('#body').value='private draft'});
 assert.match(await inner('#tabHint'),/Keep your Codex chat open/);
 await click('#showTabs');assert.ok(await p.isVisible('#tabGuide'));
 await click('#tabGuide button');await click('#dismissTabs');assert.ok(await p.isHidden('#tabHint'));
 await click('#projectLink');await preview('projects');await click('#projectSave');await p.waitForSelector('#projectOpen:enabled');
 const saved=JSON.parse(await ev('window.saved'));assert.equal(saved.url,url);assert.deepEqual(Object.keys(saved).sort(),['messages','url','v']);assert.equal(saved.messages.length,2);assert.doesNotMatch(JSON.stringify(saved),/private draft/);
 await ev('window.locked=true');await click('#projectOpen');assert.match(await p.textContent('#projectCause'),/ERROR-PROJECT-KEYCHAIN-001/);
 await ev('window.locked=false');await click('#projectOpen');assert.match(await inner('#projectView'),/Blue Lantern/);assert.equal(await p.count('#projectView img'),0);
 await click('#projectDelete');await click('#projectCancel');assert.ok(await ev('!!window.saved'));
 await ev('window.failDelete=true');await click('#projectDelete');await click('#projectErase');assert.match(await p.textContent('#projectCause'),/ERROR-PROJECT-DELETE-001/);
 await ev('window.failDelete=false');await click('#projectDelete');await click('#projectErase');assert.ok(!await ev('window.saved')&&await p.isDisabled('#projectOpen'));
 await p.keyboard.press('Escape');assert.equal(await p.inputValue('#body'),'private draft');assert.ok(await ev('session.state===State.CHAT'));
 await ev('window.released=null;window.deny=true;start(false,true)');await wait("!session.busy&&document.querySelector('#keyGate').open&&!document.querySelector('#keyRetry').disabled");
 assert.ok(!await ev('window.released')&&await p.isDisabled('#copyIntro')&&!await p.isVisible('#copyWelcome'));await p.close()
})

test('Small setup bundles retain bounded inline Base85 delivery',async t=>{
 const api=await createSession({storageRoot:'/dev/shm'});t.after(()=>api.dispose());
 const method='01-java21',defaults=await read('protocol/receivers/'+method+'/Prompts.txt','utf8');
 const tiny=createQuilldropPackages({assets:{[method]:{defaults,files:{'Receiver.java':utf('class Receiver {}'),'Protocol.txt':utf('fixture')}}}});
 const result=await tiny.setup(api);assert.equal(result.inlineSetup,true);assert.ok(result.welcome.length<=20000);
 const payload=result.welcome.split('-----BEGIN QUILLDROP ZIP-----')[1].split('-----END QUILLDROP ZIP-----')[0].trim();
 assert.equal(from85(payload).toBase64(),bytes64(await result.parts[0].blob.arrayBuffer()));
});

test('Setup refuses compiled receiver files even alongside the original source',async t=>{
 const api=await createSession();t.after(()=>api.dispose());
 const method='01-java21',defaults=await read('protocol/receivers/'+method+'/Prompts.txt','utf8');
 for(const name of ['Receiver.jar','Receiver.class']){
  const files={'Receiver.java':utf('class Receiver {}'),[name]:utf('fixture')};
  const kit=createQuilldropPackages({assets:{[method]:{defaults,files}}});
  await assert.rejects(kit.setup(api),/requires Receiver.java/);
 }
});
