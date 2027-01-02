// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// Run against intercepted fixtures only. Exercise the same isolated-world CDP
// calls as the Rust provider, without a browser account or a network request.
const read=asset;
const rules=JSON.parse(read('protocol/rules/browser.json')),script=read('crates/desktop/src/browser/browser.js');
const tag='Quilldrop-'+'a'.repeat(16),name=tag+'-Setup-'+'f'.repeat(16)+'.zip';
const url='https://chatgpt.com/local/12345678-1234-1234-1234-123456789abc';
const ref="QD-11223344556677889900",head=ref+"\n",checkID="QD-00112233445566778899";
const line='QD_CONNECT '+'a'.repeat(32)+'--3000--preview.chatgpt.site '+'b'.repeat(64);
const fixture=read('tests/fixtures/qa/ChatMock.html');
let page,cdp,contextId;
before(async()=>{
 page=await browser.newPage();
 await host('route',{url,body:fixture});
 await page.goto(url);
 cdp=await page.context().newCDPSession(page);
 const frameId=(await cdp.send('Page.getFrameTree')).frameTree.frame.id;
 contextId=(await cdp.send('Page.createIsolatedWorld',{frameId,worldName:'Quilldrop'})).executionContextId;
});
after(()=>page.close());
const reset=async(layout='legacy')=>page.evaluate(x=>{lab.reset(x);const send=document.querySelector('#send');send.hidden=send.disabled=false},layout);
const evaluate=async(expression,returnByValue=true)=>{
 const r=await cdp.send('Runtime.evaluate',{expression,returnByValue,contextId,userGesture:true});
 assert.ok(!r.exceptionDetails,r.exceptionDetails?.exception?.description);
 return r.result;
};
async function run(kind,data={},policy=rules){
 const a={url,tag,kind,requestId:ref,names:[name],prompt:head+'Test\nPair '+name,setup:name,...data};
 const result=(await evaluate('('+script+')('+JSON.stringify(a)+','+JSON.stringify(policy)+')')).value;
 if(result.state!=='attach')return result;
 const objectId=(await evaluate('globalThis.qdInput',false)).objectId;
 const files=await Promise.all(a.names.map(n=>host('sample',n)));
 await cdp.send('DOM.setFileInputFiles',{objectId,files});
 return run('fill',data);
}
const expect=async(kind,state,data)=>assert.equal((await run(kind,data)).state,state);
async function desktop(width=660,height=800,thread=url,recipient,block,captureSetup=false){
 const p=await browser.newPage({viewport:{width,height}});
 await p.addInitScript('const bytes64='+bytes64+';const signer='+signer+';const localIdentity=signer();async function signed(t){return (await localIdentity).signed(t)}');
 await p.addInitScript(({url,line,block,captureSetup})=>{
  if(captureSetup)window.directOutbox={};
  window.block=block;window.nativeLog=[];window.calls=[];window.pre='QD_READY_1';
  window.__TAURI__={core:{Channel:class{},invoke:async(cmd,args)=>{
   nativeLog.push(cmd);
   if(cmd==='openai_control'){
    if(args.action==='save')window.hasApiKey=true;
    if(args.action==='forget')window.hasApiKey=false;
    if(args.action==='test'&&window.apiFailure)throw window.apiFailure;
    return !!window.hasApiKey;
   }
   if(cmd==="tls_policy"){if(window.failPolicy)throw Error("read-only");window.policy??={strict:false,reports:{},revision:0};if(typeof args.strict==="boolean"){policy.strict=args.strict;policy.revision++}return structuredClone(policy)}
   if(window.block===cmd)throw "Access denied";
   if(window.block==="missingIdentity"&&cmd==="invitation_identity")return [null,null];
   if(cmd.endsWith("_project")||cmd==="list_projects"){
    if(window.projectError)throw window.projectError;
    if(cmd==="list_projects")return [["a".repeat(32),12345678]];
    if(cmd==="save_project")return "a".repeat(32);
    if(cmd==="open_project")return JSON.stringify({v:1,url,messages:[{label:"You",text:"Test project",time:1}]});
    return true;
   }
   if(cmd==="diagnostic_platform")return {os:"Test OS",version:"1.2.3",architecture:"test"};
   if(cmd==="save"){if(window.denySave)throw Error("Denied");(window.savedReports??=[]).push(args);return [args.name,true]}
   if(cmd==='invitation_identity')return [await signed('Quilldrop Mac invitation v1\n'+args.id+'\n'+args.fingerprint),null];
   if(cmd==='sign_setup')return signed('Quilldrop setup ZIP v1\n'+args.digest);
   if(cmd==='read_prompts')return assets[args.method].defaults;
   if(cmd==='export_files'){(window.exportsSeen??=[]).push(args);return true}
   if(cmd==='reveal'&&window.directOutbox){window.directOutbox[args.name]=args.data;return true}
   if(cmd==='reveal'&&window.saveEncrypted&&args.name.includes('-request-'))return saveEncrypted(args);
   if(cmd==='watch')return 'Downloads';
   if(cmd==='list')return [];
   if(cmd==='browser_challenge'){
    window.challenge=args;
    window.challengeCount=(window.challengeCount||0)+1;
    if(window.proofErrors?.length&&!args.config.startsWith('ACK '))return window.proofErrors.shift();
    if(window.holdProof)await new Promise(resolve=>window.resumeProof=resolve);
    if(window.directProof&&!args.config.startsWith('ACK '))return JSON.stringify(await window.directProof);
    if(!window.pair&&!window.directProof)return 'pin';
    if(args.config.startsWith('ACK ')&&window.ackFailure)return window.ackFailure;
    if(args.config.startsWith('ACK '))return JSON.stringify({receipt:true,file:{}});
    const api=session.engine,me=await QD.generate(),invite=JSON.parse(api.invitation);
    window.mockReceiver=me;window.mockClient=await QD.publicKeys(invite.key);
    const proof=await QD.seal(me,await QD.publicKeys(invite.key),api.id,{kind:'proof',ready:'QD_READY_1',method:api.method,expires:invite.expires});
    return JSON.stringify({file:{},proof:JSON.stringify({format:'qd2',key:me.key,proof}),method:api.method,id:api.id,ready:'QD_READY_1',nonce:'c'.repeat(64),fingerprint:me.fp});
   }
   if(cmd!=='browser_step')return true;
   const a=args.action;
   if(a.kind==='catalog')return null;
   calls.push(a);
   if(a.kind==='focus')return {state:'focused'};
   if(a.kind==='preflight'&&a.url===url&&window.approval)return {state:'attention',check:'approval'};
   if(a.kind==='preflight'&&a.url===url&&window.question&&!a.resume)return {state:'attention',answer:'Approve?'};
   if(a.kind===window.hold)await new Promise(resolve=>window.resumeStep=resolve);
   if(window.disconnect===a.kind)throw 'closed';
   if(window.trustFailure&&a.kind==='probe')throw window.trustFailure;
   if(a.kind==='collect'){
    if(window.directEvent)return window.directEvent;
    if(window.brokenPage)return {state:window.brokenPage};
    if(window.downloadName&&!a.seen.includes(window.downloadName))return {state:'download',name:window.downloadName};
    return {state:'waiting'};
   }
   if(a.kind==='rules')return window.localOverride||null;
   if(a.kind==='launch'){if(window.fail)throw window.fail;return {target:'tab',product:window.testProduct||'Chrome/159.0.8154.113'}}
   if(a.kind==='pages')return [{id:'tab',url:'https://chatgpt.com/codex/cloud'},{id:'existing',url}];
   if(a.kind==='probe')return {selectedTitle:a.selectedChat===url?'Sample thread':'',state:window.login?'login':window.probeState||'ready'};
   if(a.kind==='stage')return {state:'staged'};
   if(a.kind==='send')return {state:'submitted'};
   if(a.kind==='bind')return {state:'bound'};
   if(a.kind==="preflight"&&window.navigationRace){window.navigationRace=false;return {state:"wrong"}}
   if(a.kind==="preflight"&&window.streaming){window.streaming=false;return {state:"working",activity:"Fixture progress text"}}
   if(a.kind==='preflight')return a.url===url?{state:'status',line:window.pre,chatTitle:'Sample thread'}:{state:'moved',url};
   if(a.kind==='connect'&&window.portConflict)return {state:'blocked',code:'PORT'};
   if(a.kind==='connect')return {state:'connect',line};
   if(a.kind==='profiles')return {available:true,selected:true};
   if(a.kind==='prepare'){if(window.fail==='missingProfile')throw window.fail;return !a.manual&&!window.freshProfile}
   if(a.kind==='signed')return !window.locked;
   if(a.kind==='closed')return !!window.finished;
   throw new Error(a.kind)
  }}};
 },{url:thread,line,block,captureSetup});
 const site='http://127.0.0.1:18766/';
 await host('route',{url:site,desktop:true,recipient:recipient===undefined?undefined:'recipient('+JSON.stringify(recipient)+').catch'});
 await p.goto(site);if(block){await p.waitForSelector("#keyRetry:enabled");return p}await p.waitForFunction(()=>!session.busy&&session.last?.prompt);
 assert.equal(await p.getAttribute('#basicMode','aria-pressed'),'true');
 assert.equal(await p.textContent('#basicMode'),'Manual');assert.equal(await p.textContent('#manualSign'),'Reinitialize');
 await p.click('#autoMode');
 assert.equal(await p.isVisible('#guide'),false);
 return p;
}
const burst=(p,id)=>p.evaluate(id=>{for(let n=0;n<40;n++)document.getElementById(id).click()},id);
