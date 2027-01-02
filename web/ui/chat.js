// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
'use strict';
const assets=/*assets*/{}, defaults=/*defaults*/null;
const $=id=>document.getElementById(id);
const invoke=window.__TAURI__?.core.invoke;
const pinnedBuild=/*pinned-build*/false;
let engine;
const makeEngine=limits=>createQuilldrop({limits,defaultMethod:/*defaultMethod*/null,methods:Object.keys(assets)});
const packages=createQuilldropPackages({assets,
 readPrompts:invoke?method=>pinnedBuild?assets[method].defaults:invoke("read_prompts",{method}):undefined,
 signSetup:invoke?digest=>invoke('sign_setup',{digest}):undefined});
function base64(bytes){
 let text='';
 for(let i=0;i<bytes.length;i+=16384)text+=String.fromCharCode(...bytes.subarray(i,i+16384));
 return btoa(text);
}
const State=Object.freeze({START:'starting',WAIT:'waiting',CHECK:'checking',ISSUE:'pairing-failed',CHAT:'chat',ENDING:'ending',CLOSED:'closed',FAIL:'failed'});
function copyrightYears(year){
 return year>2026?'2026–'+year:'2026';
}
$('aboutLink').onclick=()=>{
 $('aboutYears').textContent=copyrightYears(new Date().getFullYear());
 $('about').showModal();
};
function showTabHint(check,manual){
 $('tabHint').hidden=!(manual&&check.verified);
}
$('showTabs').onclick=()=>$('tabGuide').showModal();
$('dismissTabs').onclick=()=>{$('tabHint').hidden=true;$('body').focus()};
function assessHandshake({proof,ack,pinned,clean}){
 if(!proof)return {light:'red',reason:'Receiver proof failed. Check the invitation and chat address.'};
 if(ack!=='verified'&&ack!=='timeout')return {light:'red',reason:'The acknowledgment or shutdown receipt failed verification. End this session and start again.'};
 const reasons=[];
 if(ack==='timeout')reasons.push('No shutdown receipt arrived. Check that the pairing listener closed.');
 if(!pinned)reasons.push('No independent receiver pin was configured. Receiver identity is unconfirmed.');
 if(!clean)reasons.push('Check Downloads for a remaining pairing file.');
 return {verified:ack==='verified',light:reasons.length?'yellow':'green',reason:(ack==='verified'?'Receiver proof, signed acknowledgment and shutdown receipt verified. ':'Receiver proof verified. ')+reasons.join(' ')};
}
function resetPairHelp(){
 $('chromeResult').disabled=true;
 $('pairInfo').close();
 $('review').append($('pairAdvice'));
 $('pairAdvice').open=$('pairGuide').open=false;
 $('receiverCode').textContent=$('pairSummary').textContent=$('pairCaption').textContent='';
}
function showPairHelp(s,check){
 resetPairHelp();
 const blocked=check.light==='red';
 $('pairFacts').hidden=blocked;
 $('pairChoices').textContent=blocked?'Sending is blocked. Prepare end request starts cleanup. Wait for the signed receipt before starting again.':
  'Continue allows messaging with these warnings unresolved. Prepare end request starts cleanup. Send the request and wait for the signed cleanup receipt.';
 if(blocked)return;
 $('receiverCode').textContent=s.engine.status().peerFingerprint;
 const captions=[
  check.reason,
  s.engine.requiresPin?'The configured receiver pin passed verification.':'Verify the fingerprint independently before sharing anything sensitive.',
  !s.shutdownVerified?'Ask the receiver to confirm the pairing listener has closed.':
   !s.pairFilesRemoved?'Check Downloads for leftover pairing files.':'The pairing listener closed and the pairing files were removed.',
  'If any check is uncertain, end the session and pair again with a trusted pin.'
 ];
 let step=0;
 function caption(){
  $('pairCaption').textContent=(step+1)+' of '+captions.length+' · '+captions[step];
  $('pairNext').textContent=step===captions.length-1?'Replay':'Next';
 }
 caption();
 $('pairNext').onclick=()=>{step=(step+1)%captions.length;caption()};
}
$('chromeResult').onclick=()=>{
 if($('chromeResult').disabled||session?.state!==State.CHAT||session.blocked)return;
 $('pairSummary').textContent=$('chromeResult').title;
 $('pairDetail').append($('pairAdvice'));
 $('pairAdvice').open=true;
 $('pairChoices').textContent='Use End Session to request cleanup if you are unsure. Wait for the signed cleanup receipt.';
 $('pairInfo').showModal();
};
$('review').oncancel=e=>e.preventDefault();
$('proceed').onclick=()=>{
 if(!$('review').open||session?.blocked||session?.state!==State.CHAT||$('reviewTitle').dataset.light!=='yellow')return;
 session.degraded=session.pairingDegraded;
 $('chromeResult').disabled=false;
 $('chromeResult').textContent=session.degraded?'⚠ Degraded mode':'⚠ Paired · Identity unconfirmed';
 $('review').close();
};
$('reviewEnd').onclick=()=>{$('review').close();beginEnd(session)};
$('noticesLink').onclick=()=>{
 const terms=/*notices*/{};
 for(const [id,value] of Object.entries(terms))$(id).textContent=value;
 $('notices').showModal();
};
let session;
const gate=$('keyGate');
gate.oncancel=e=>e.preventDefault();
document.addEventListener('click',e=>{
 if(gate.open&&!gate.contains(e.target)){e.preventDefault();e.stopImmediatePropagation()}
},true);
function signingGate(blocked=false){
 if(!invoke)return;
 window.quilldropReady=false;document.querySelector('main').inert=true;
 $('keyTitle').textContent=blocked?'Signing key unavailable':'Checking your signing key…';
 $('keyPending').hidden=blocked;$('keyFailure').hidden=!blocked;
 $('keyRetry').disabled=!blocked;
 if(blocked){
  const issue=window.autoUI.error('keyAccess');
  $('keyReason').textContent=issue.id+' · '+issue.cause;
  $('keyFix').textContent=issue.fix;
 }
 if(!gate.open)gate.showModal();
}
function signingReady(){
 if(!invoke)return;
 gate.close();window.quilldropReady=true;document.querySelector('main').inert=false;
 window.autoUI?.loadProfiles();
}
$('keyRetry').onclick=()=>{
 if(!gate.open||$('keyRetry').disabled||session?.busy)return;
 $('keyRetry').disabled=true;start();
};
const challengeHint='In your default browser, use the same OpenAI account and workspace as this Codex chat. Two verification requests will open automatically. Keep both files in Downloads.';
const codex=globalThis.QuilldropCodex;
const {connectPattern,scoreReport,finalChecks}=codex;
const bundledRules=/*rules-defaults*/null;
let threadPattern=QDRules.pattern(bundledRules);
function needsWorkspace(s){
 return s?.state===State.WAIT&&!s.connection.interactive&&!s.workspaceReady;
}
function workspaceReady(s,ready){
 s.workspaceReady=ready;
 document.body.classList.toggle('workspacePending',needsWorkspace(s));
 if(!ready)$('compatibility').open=true;
 $('headline').textContent=ready?'Invite this chat':'Check your workspace';
}
function viewPairing(connect){
 if(connect&&needsWorkspace(session))return;
 if(connect&&session)session.workspaceCheck=false;
 if(!invoke)return;
 $('stageNav').hidden=false;
 $('steps').classList.toggle('connecting',connect);
 $('steps').classList.toggle('issue',connect&&session.state===State.ISSUE);
 $('challengePanel').hidden=!connect;
 $('status').hidden=connect;
 $('toConnect').hidden=connect;
 $('inviteView').setAttribute('aria-pressed',String(!connect));
 $('connectView').setAttribute('aria-pressed',String(connect));
 $('headline').textContent=connect?(session.state===State.ISSUE?'Retry pairing':'Connect this chat'):needsWorkspace(session)?'Check your workspace':'Invite this chat';
 $('scroll').scrollTop=0;
}
$('connectView').onclick=$('toConnect').onclick=()=>viewPairing(true);
$('inviteView').onclick=()=>viewPairing(false);
$('pairHelp').onclick=()=>$('helpDialog').showModal();
const movie=$('stepMovie'),lesson=$('lesson'),films=/*films*/{};
const topics={approval:'Review Codex commands',tls:'Why did this happen?',pairing:'What happens during pairing?',automatic:'Automatic setup',login:"Chrome sign-in and restart",send:'Send and receive',finish:'End the session',projects:'Saved projects',intro:'Copy the introduction',zip:'Attach the setup ZIP',url:'Copy the conversation address',line:'Paste the complete connection line',all:'Quilldrop walkthrough'};
function playMovie(key){
 $('movieTitle').textContent=topics[key];
 $('movieCaption').textContent=({tls:'A company can use its own certificates for internal sites or to inspect traffic. Choose Advanced → Strict mode to connect only when your device and Quilldrop agree.',approval:'Commands can vary during the handshake. Expand each request. Choose Allow once only for an expected, verified step. Deny unexpected requests. Quilldrop keeps checking automatically.',pairing:'Expand any Codex command and review it. Choose Allow once only for an expected setup command. Quilldrop keeps checking. Approve for me may allow commands without individual review and is optional.',automatic:'Quilldrop clicks Send. Keep Chrome open and leave its draft unchanged.',login:"Quit twice for the Chrome sign-in test. During transfers, leave the second window open.",finish:'Save attachments before clearing the conversation.',send:'Press Enter in Quilldrop to prepare. Press Send in the paired chat.',projects:'Each saved copy has its own Keychain key.'})[key]||'Stop if the chat reports QD_BLOCKED.';
 lesson.hidden=!films[key];
 if(lesson.hidden){
   const steps={intro:'Copy the introduction into the checked chat.',zip:'Attach the setup ZIP to that same chat before sending.',url:'Copy the address of this conversation from Chrome.',line:'Paste the entire QD_CONNECT line, including its prefix.',all:'Select Automatic and Chrome. Sign in, select a cloud workspace and follow the pairing prompts. Send a sample and end the session when finished.'};
   if(steps[key]) $('movieCaption').textContent=steps[key];
   movie.showModal();return;
 }
 const bytes=Uint8Array.from(atob(films[key]),c=>c.charCodeAt(0));
 lesson.src=URL.createObjectURL(new Blob([bytes],{type:'video/mp4'}));
 movie.showModal();
 if(!matchMedia('(prefers-reduced-motion: reduce)').matches)lesson.play().catch(()=>{});
}
lesson.onerror=()=>{if(lesson.hasAttribute('src')&&![topics.tls,topics.approval].includes($('movieTitle').textContent))$('movieCaption').textContent='Video unavailable. See the written steps in Pairing help.'};
movie.onclose=()=>{
 lesson.pause();URL.revokeObjectURL(lesson.src);lesson.removeAttribute('src');lesson.load();
};
$('watchGuide').onclick=()=>playMovie('all');
for(const button of document.querySelectorAll('[data-movie]'))button.onclick=()=>playMovie(button.dataset.movie);
for(const id of ['manualPreviewHelp','autoPreviewHelp']){
 $(id).onclick=()=>$('previewHelp').showModal();
}
function refreshChallenge(recover=false){
 $('manualPreviewHelp').hidden=true;
 const s=session;
 if(!invoke||!s)return;
 const line=$('challengeConfig').value.trim();
 const valid=connectPattern.test(line);
 const address=$('challengeURL').value.trim();
 const url=threadPattern.test(address);
 const invalidURL=!!address&&!url;
 $('challengeURL').setAttribute('aria-invalid',String(invalidURL));
 if(recover&&valid&&!s.busy&&s.state===State.ISSUE&&s.engine?.status().phase==='pairing'){
  transition(State.WAIT);
  s.retryReason='';
  $('combined').hidden=!s.last?.welcome;
  $('bar').hidden=true;
  $('status').replaceChildren();
  $('checkResult').textContent='';
  notice('');
  viewPairing(true);
  $('challengePanel').scrollIntoView({block:'center'});
 }
 const ready=valid&&url&&s.state===State.WAIT;
 $('challengeRun').disabled=s.busy||!ready;
 if(!s.busy){
  const waiting=s.state===State.WAIT&&!line&&!invalidURL;
  $('challengeProgress').hidden=!waiting;
  $('challengeRun').textContent=ready?'Open in browser':invalidURL?'Check URL':valid?'Waiting for URL':'Waiting for QD_CONNECT';
  $('challengeStatus').textContent=s.state===State.ISSUE?'Paste the complete QD_CONNECT line here when the receiver is ready.':
   !valid&&line?'Check the connection line. Paste only QD_CONNECT, the preview host and the key pin.':
   invalidURL?'Check the conversation URL. Copy the address of the same chat that received the ZIP, not the preview link.':
   !url&&valid?'Paste the full chatgpt.com conversation URL from the address bar.':
   waiting?'Setup may take a few minutes. Watch your chat for updates, then paste the QD_CONNECT line here.':challengeHint;
 }
}
$('challengeConfig').oninput=()=>refreshChallenge(true);
$('challengeURL').oninput=()=>refreshChallenge();
// Transfers only. Providers never decide whether proof or receipt is valid.
// Only the test launcher supplies a bounded conversation bridge.
const chatLab=/*interactiveTest*/null;
const protocols=protocolRegistry(invoke,packages,chatLab);
const newTransport=()=>protocols.select('cdp').connect().provider;
const manualBrowserProvider={
 collect(config){return session.provider.collect(config,false)}
};
$('challengeRun').onclick=async()=>{
 const s=session,status=$('challengeStatus'),button=$('challengeRun');
 if(needsWorkspace(s))return;
 if(!invoke||!s?.engine||s.busy||s.state!==State.WAIT)return;
 const url=$('challengeURL').value.trim(),line=$('challengeConfig').value.trim();

 const match=connectPattern.exec(line),thread=threadPattern.exec(url);
 if(!match||!thread){refreshChallenge();return}
 // The native verifier binds the UUID. Only normalize an approved alias.
 const config=line+' '+(url.startsWith('https://chatgpt.com/local/')||url.startsWith('https://chatgpt.com/c/')?url:'https://chatgpt.com/local/'+thread[1]);
 const busy=value=>{
  button.disabled=$('challengeConfig').disabled=$('challengeURL').disabled=s.busy=value;
  lockSettings(value);$('inviteView').disabled=$('connectView').disabled=$('end').disabled=value;
  $('challengeProgress').hidden=!value;
 };
 busy(true);
 $('manualPreviewHelp').hidden=true;
 delete status.dataset.light;
 button.textContent="1 of 2 · Waiting for proof…";
 status.textContent='Checking the preview and opening your default browser. Allow the proof download within 60 seconds.';
 const messages={
  closed:'Quilldrop Chrome closed during the download. Reopen Chrome and review the chat before retrying verification.',
  settings:'Check the host, pin and conversation URL.',
  browser:s.automaticProof?'Could not navigate Quilldrop Chrome to the verification page. Check the connection and retry.':'Could not open the verification page. Check your default browser and retry.',
  network:'Cannot reach the private preview. Check your network, VPN and proxy settings.',
  tls:'System TLS verification failed for the preview. No link was issued.',
  issuer:'Strict mode blocked the preview certificate. Review certificate diagnostics.',
  access:'Allow access to Downloads and try again.',
  timeout:'No matching download arrived within 60 seconds. Check the preview tab in Chrome and Downloads. Retry verification requests a fresh proof without resending setup files.',
  time:'The response expired. Check the system clock and retry.',
  pin:'The signing key changed. Stop and check the receiver.',
  binding:'The signed response did not match this challenge, thread or hostname.'
 };

 try{
  const provider=s.automaticProof||manualBrowserProvider;
  const raw=await provider.collect(config);
  if(s!==session||s.state!==State.WAIT)return;
  if(Object.hasOwn(messages,raw)){
   $('manualPreviewHelp').hidden=!!s.automaticProof||raw!=='timeout';
   status.dataset.light='red';status.textContent='Blocked · '+messages[raw];return
  }
  button.textContent="Verifying signature…";
  const data=JSON.parse(raw);
  if(data.id!==s.id||data.method!==s.method||data.ready!=='QD_READY_'+Number(s.method.slice(0,2))||
     !/^[a-f0-9]{64}$/.test(data.nonce)||typeof data.proof!=='string'||typeof data.fingerprint!=='string')throw Error();
  const current=()=>s===session&&s.state===State.WAIT;
  const result=await s.engine.pairBrowser(data,{current});
  if(!current()||!result?.paired)throw Error();
  const signature=await s.engine.acknowledge(data.nonce);
  if(!current())return;
  const retire=async(kind,meta)=>{
   if(!meta)return false;
   try{await invoke('retire_download',{nonce:data.nonce,kind,digest:meta.digest,inode:meta.inode,modified:meta.modified});return true}
   catch{return false}
  };
  let clean=await retire('proof',data.file);
  button.textContent='Waiting for receipt…';
  button.textContent='2 of 2 · Waiting for confirmation…';
  status.textContent='Opening confirmation in your default browser. Allow the receipt download within 60 seconds.';
  const ack=await provider.collect(['ACK',match[1],data.nonce,signature,match[2],thread[1]].join(' ')).catch(()=>'failed');
  if(!current())return;
  let receipt;
  try{receipt=JSON.parse(ack)}catch{}
  if(receipt?.receipt===true)clean=(await retire('shutdown',receipt.file))&&clean;
  if(!current())return;
  s.shutdownVerified=receipt?.receipt===true;s.pairFilesRemoved=s.shutdownVerified&&clean;
  s.projectURL=url;s.last=null;transition(State.CHAT);
  const check=assessHandshake({proof:true,ack:receipt?.receipt===true?'verified':ack==='timeout'?'timeout':'invalid',clean,pinned:s.engine.requiresPin});
  if(ack==='browser')check.reason='Could not open the confirmation page. Pairing server shutdown is unconfirmed. Check the receiver in Codex.';
  s.pairingDegraded=check.light==='yellow'&&(!s.shutdownVerified||!s.pairFilesRemoved);
  $('proceed').textContent=s.pairingDegraded?'Continue in degraded mode':'Continue';
  const label={red:'Blocked',yellow:'Check warnings',green:'Checks passed'}[check.light];
  $('chromeResult').dataset.light=check.light;
  $('chromeResult').textContent=(check.light==='green'?'🔒 ':'⚠ ')+label;
  $('chromeResult').title=check.reason;
  if(check.light==='red'){
   $('composer').hidden=true;
   $('body').disabled=true;
   s.blocked=true;
  }
  await protectSession(true);
  if(s!==session)return;
  notice(check.reason,check.light!=='green');
  showTabHint(check,provider===manualBrowserProvider);
  if(check.light!=='green'){
   showPairHelp(s,check);
   $('reviewTitle').dataset.light=check.light;
   $('reviewTitle').textContent=label;
   $('reviewReason').textContent=check.reason;
   $('proceed').disabled=$('proceed').hidden=check.light==='red';
   $('review').showModal();
  }
 }catch{
  if(s===session){status.dataset.light='red';status.textContent=assessHandshake({proof:false}).reason}
 }finally{if(s===session){busy(false);button.textContent='Retry verification'}}
};
const desktopMethod='01-java21';
$('storageRoot').value=assets[desktopMethod].profile.storageRoot;
function updateInvitation(){
 const s=session;
 if(!s)return;
 if(s.busy||![State.WAIT,State.CHECK,State.ISSUE].includes(s.state)){
  $('storageRoot').value=s.storageRoot;return;
 }
 if($('storageRoot').value===s.storageRoot)return;
 const root=$('storageRoot').value;
 if(!engine.validRoot(root)){
  $('storageRoot').value=s.storageRoot;
  notice('Use an absolute tmpfs folder path without spaces or traversal.',true);return;
 }
 start(true);
}
$('storageRoot').onchange=updateInvitation;
function lockSettings(locked){
 $('storageRoot').disabled=locked;
}
function testStage(){
 const active=session?.state===State.CHAT,ended=session?.state===State.CLOSED;
 for(const id of ['loadTest','roundtrip','recall'])$(id).hidden=!active;
 $('recall').hidden=!active||!session.hasVerifiedReply;
 $('postCleanup').hidden=!ended;
 $('cert').hidden=active;
 $('testHint').textContent=active?'Review a draft before pressing Enter. Automatic sends it to your paired chat. In Manual, drag the encrypted row into chat.':ended?'Copy the inspection request into the original chat as plain text.':'Waiting for the signed cleanup receipt.';
}
async function reviewSession(kind='during'){
 const s=session;
 if(s?.state!==State.CHAT||(kind==='recall'&&!s.hasVerifiedReply))return;
 try{
  const text=await promptFor(s,kind);
  if(s!==session)return;
  if(s.state!==State.CHAT||s.busy||$('body').readOnly||$('body').value||s.draft.length){notice('Use an empty draft in an active chat.');return}
  $('body').value=text.trim();fitDraft();$('tests').open=false;
  $('body').focus();$('body').setSelectionRange(0,0);$('body').scrollTop=0;
  notice('Review or edit the questions. Press Enter to prepare.');
 }catch{notice('Check the during section in Prompts.txt.',true)}
}
$('postCleanup').onclick=async()=>{
 if(session?.state!==State.CLOSED)return;
 const s=session,feedback=$('postFeedback'),manual=$('manualQuestions');
 manual.hidden=feedback.hidden=true;
 try{
  const text=(await promptFor(s,'postcleanup')).trim();
  if(session!==s)return;
  try{
   await clipboard(text);
   if(s!==session)return;
   feedback.textContent='Copied. Paste into the original chat in plain text after cleanup.';
  }catch{
   if(s!==session)return;
   manual.value=text;manual.hidden=false;manual.select();
   feedback.textContent='Clipboard unavailable. Copy the selected questions manually.';
  }
 }catch{if(session!==s)return;feedback.textContent='Check the postcleanup section in Prompts.txt.'}
 feedback.hidden=false;
};
$('loadTest').onclick=()=>reviewSession();
$('roundtrip').onclick=()=>reviewSession('roundtrip');
$('recall').onclick=()=>reviewSession('recall');
function notice(text,error=false){$('note').textContent=text;$('note').classList.toggle('error',error)}
function transition(state){
 if(state!==State.CHAT)resetPairHelp();
 session.state=state;
 document.body.classList.toggle('workspacePending',needsWorkspace(session));
 $('tabHint').hidden=true;
 if($('tabGuide').open)$('tabGuide').close();
 $('endDrag').hidden=state!==State.CHAT||!invoke;
 disableDrag($('endDrag'));
 if(state===State.CHAT&&invoke)enableDrag($('endDrag'),session,{kind:'end',parts:[{name:session.tag+'-end.asc'}]});
 if(state!==State.CHECK)$('combined').hidden=true;
 const chat=state===State.CHAT;
 $('steps').classList.remove('issue');
 $('end').classList.add('plain');
 $('end').textContent=chat?'End Session':'New Chat';
 $('end').title=chat?'Choose verified cleanup or end locally':'Replace this invitation';
 $('closing').hidden=true;$('endErrors').hidden=true;
 const waiting=state===State.WAIT||state===State.CHECK;
 $('compatibility').hidden=state!==State.WAIT;
 $('endHelp').hidden=!chat;
 $('dragMotionSetting').hidden=!chat||!invoke||!!session.connection?.interactive;
 $('guide').hidden=chat;$('thread').hidden=$('composer').hidden=!chat;
 $('steps').hidden=!waiting;$('end').hidden=state===State.START;
 $('hint').hidden=!chat&&!!invoke;
 if(chat)$('note').after($('filebar'));else $('setupSlot').append($('filebar'));
 $('headline').textContent=waiting?'Start a new chat':state===State.FAIL?'Could not create keys':'Preparing your invitation…';
 $('eyebrow').textContent=waiting?(session.engine?.chatLabel||'Pair Quilldrop'):'';
 if(state===State.CHECK){$('bar').hidden=false;$('bar').setAttribute('aria-valuenow','1')}
 else $('bar').removeAttribute('aria-valuenow');
 if(chat){
  testStage();
  if(invoke&&session.automaticChecks&&!$('automatic').hidden)$('autoChecks').append($('tests'));
  $('tests').querySelector('summary').textContent=$('autoChecks').contains($('tests'))?'Optional questions':'Checks';
  $('tests').hidden=false;$('tests').open=false;$('loadTest').hidden=false;
  $('connection').textContent=session.engine.requiresPin?'Paired · Trusted receiver':'Paired · Receiver unconfirmed';
  $('identityInfo').textContent=session.mac?'Mac signing key · public only':'Temporary sender key only';
  $('identityKey').textContent=session.mac||'';
  $('chatLabel').textContent=session.engine.chatLabel;
  $('theirs').textContent=session.engine.status().peerFingerprint;
  $('filebar').replaceChildren();disableDrag($('filebar'));$('fallback').hidden=true;$('prompt').value='';
  fitDraft();notice('Paired. Write a message and press Enter.');$('body').focus();
 }
}
function promptFor(s,kind,number,reason){
 return s.connection.packages.promptFor(s.engine,kind,{number,reason,count:s.last?.parts.length||1});
}
window.editPrompts=async()=>{
 if(pinnedBuild){notice("This build uses bundled prompts. Local editing is disabled.");return}
 try{await invoke('edit_prompts',{method:session.method})}
 catch{notice('Could not open Prompts.txt. Check your application support folder.',true)}
};
async function clipboard(text){

 if(invoke)return invoke('copy_prompt',{text});
 return navigator.clipboard.writeText(text);
}
function saveLink(file){
 const a=document.createElement('a');
 a.download=file.name;a.href=URL.createObjectURL(file.blob);a.textContent=file.name;
 session.urls.push(a.href);return a;
}
$('copyWelcome').onclick=async()=>{
 if(needsWorkspace(session))return;
 const s=session,file=s.last;
 if(file?.kind!=='setup'||!file.welcome||s.state===State.ISSUE)return;
 s.workspaceCheck=false;
 try{
  await clipboard(file.welcome);
  if(s!==session||s.last!==file||s.state===State.ISSUE)return;
  $('steps').classList.remove('copied');
  $('copyLabel').textContent='Copy introduction';
  $('prompt').value=file.welcome;$('copyWelcome').textContent=file.inlineSetup?'✓ Setup copied':'✓ Introduction copied';
  $('checkResult').textContent='';$('manualCheck').hidden=true;
  $('bar').hidden=false;$('status').textContent='Waiting for QD_CONNECT…';
  $('pasteHint').textContent=file.inlineSetup?'Paste in the same chat and send. Paste the connection line below.':'Paste in chat, attach the setup ZIP and send. Paste the connection line below.';
  $('fallback').open=false;
  notice('');
 }catch{if(s===session&&s.last===file)notice('Could not copy the full welcome. Use the introduction and setup ZIP instead.',true)}
};
function setupSent(s,dropped=false){
 if(s!==session||s.state!==State.WAIT)return;
 s.workspaceCheck=false;
 notice('');
 $('bar').hidden=false;
 if(dropped&&invoke)viewPairing(true);
 $('status').textContent=(dropped?'✓ Setup dropped · ':'')+'Waiting for QD_CONNECT…';
 $('pasteHint').textContent='Send the introduction with the ZIP. Paste the connection line below.';
}
$('copyCheck').onclick=async()=>{
 const s=session;
 if(!s?.engine||s.busy||s.state!==State.WAIT)return;
 const valid=()=>session===s&&s.state===State.WAIT&&!s.busy;
 const feedback=$('checkResult'),manual=$('manualCheck');
 manual.hidden=true;
 try{
  const question=await promptFor(s,'compatibility');
  if(!valid())return;
  s.workspaceCheck=true;
  workspaceReady(s,false);
  try{
   await clipboard(question);
   if(!valid())return;
   $('steps').classList.remove('copied');
   $('copyLabel').textContent='Copy introduction';
   $('copyWelcome').textContent='Copy setup';
   feedback.textContent='Question copied. Send it alone. Wait for the reply and paste the full status line anywhere in the Quilldrop window.';
  }catch{
   if(!valid())return;
   manual.value=question;manual.hidden=false;manual.select();
   feedback.textContent='Select and copy the question manually.';
  }
 }catch{if(valid())feedback.textContent='Check the prompt templates and try again.'}
};
$('copyIntro').onclick=async()=>{
 if(needsWorkspace(session))return;
 const s=session,file=s.last;
 if(file?.kind!=='setup'||!file.prompt)return;
 s.workspaceCheck=false;
 const valid=()=>s===session&&s.last===file&&s.state!==State.ISSUE;
 $('prompt').value=file.prompt;
 try{
  await clipboard(file.prompt);
  if(!valid())return;
  $('copyWelcome').textContent='Copy setup';
  $('steps').classList.add('copied');
  $('compatibility').open=false;
  $('checkResult').textContent='';$('manualCheck').hidden=true;
  $('copyLabel').textContent='✓ Introduction copied';
  $('pasteHint').textContent='Paste in chat, attach the setup ZIP and send. Dragging the ZIP opens Connect automatically.';
  notice('');
 }catch{
  if(!valid())return;
  $('steps').classList.remove('copied');
  $('copyLabel').textContent='Copy introduction';
  $('fallback').open=true;$('prompt').select();
  notice('Copy the selected introduction manually, then attach the setup ZIP.',true);
 }
};
// A queue entry is an entire request. A multipart request never straddles two drags.
function queuedBatch(queue){
 const files=[];
 let count=0;
 for(const file of queue){
  if(count+file.parts.length>20)break;
  files.push(file);count+=file.parts.length;
 }
 return files;
}
$('composer').append($('dragMotionSetting'));
const dragMotion=$('dragMotion');
const motionKey='quilldrop.dragMotion';
try{dragMotion.checked=localStorage.getItem(motionKey)!=='off'}catch{}
dragMotion.onchange=()=>{
 if(!dragMotion.checked)$('filebar').querySelector('.dragCue')?.classList.remove('pulse');
 try{localStorage.setItem(motionKey,dragMotion.checked?'on':'off')}catch{}
};
function drawQueue(s,copy=false,prepared=null){
 if(!invoke||s!==session||s.state!==State.CHAT)return;
 const bar=$('filebar'),files=queuedBatch(s.queue);
 disableDrag(bar);bar.replaceChildren();
 if(!files.length){$('fallback').hidden=true;$('prompt').value='';return}
 const names=files.flatMap(f=>f.parts.map(p=>p.name));
 const title=document.createElement('b'),hint=document.createElement('small');
 title.textContent=files.length===1?'Message #'+files[0].number:files.length+' messages';
 hint.textContent='Drag '+names.length+' file'+(names.length===1?'':'s')+(names.length>1?' together':'');
 if(!window.autoUI?.connected()){
  hint.textContent+=' to chat';
  hint.classList.add('dragCue');
  if(dragMotion.checked&&files.includes(prepared))hint.classList.add('pulse');
 }
 if(files.length<s.queue.length)hint.textContent+=' · '+(s.queue.length-files.length)+' more queued';
 bar.append(title,hint);
 const text=files.map(f=>f.prompt).join('\n\n');
 $('prompt').value=text;$('fallback').hidden=false;
 if(copy&&!window.autoUI?.connected())clipboard(text).catch(()=>{if(s===session)notice('Open Show prompt to copy manually.',true)});
 enableDrag(bar,s,files.at(-1),files);
 bar.setAttribute('aria-label',title.textContent+' · '+hint.textContent);
}
function markTransfer(file,state){
 const div=file.div;
 if(!div||file.answered||(file.transfer==='dropped'&&state==='copied'))return;
 const labels={submitted:'Send clicked',ready:invoke?'Ready':'Prepared',copied:'Copied',dropped:'✓ Dropped',answered:'✓✓ Answered'};
 const hint=div.querySelector('.dragHint');
 if(hint){
  const next={ready:window.autoUI?.connected()?'Preparing upload':invoke?'Drag to chat':'Attach to chat',copied:'Paste into chat',dropped:'Drag again if needed',answered:''};
  hint.textContent=file.summary+(next[state]?' · '+next[state]:'');
 }
 if(state==='dropped'||state==='copied'){
  const time=div.querySelector('time');
  const prepared=time.dataset.prepared||time.title;
  time.dataset.prepared=prepared;
  stampTime(time,state==='dropped'?'Dropped':'Copied');
  time.title+=' · '+prepared;
 }
 file.transfer=state;
 const badge=div.querySelector('.transferStatus');
 badge.textContent=labels[state];
 badge.dataset.state=state;
 badge.title={ready:'Prepared locally',copied:'Clipboard only. Paste the files into chat.',dropped:'Drop accepted by the system. Check the attachment and send it in chat.',submitted:'Waiting for verified reply',answered:'Verified reply received'}[state];
}
function retire(s,files){
 if(!files.some(f=>s.queue.includes(f)))return;
 s.queue=s.queue.filter(f=>!files.includes(f));
 drawQueue(s);
}
async function present(s,file,reveal=false){
 if(s!==session)return;
 s.last=file;
 const bar=$('filebar');bar.replaceChildren();
 disableDrag(bar);
 const title=document.createElement('b');title.textContent=file.parts.length===1?file.parts[0].name:file.parts.length+' encrypted parts · #'+file.number;bar.append(title);
 const hint=document.createElement('small');hint.textContent=invoke?'Drag files · ⌘/Ctrl J to reveal':'⌘/Ctrl J to retry';if(file.kind==='setup'){$('combined').hidden=true;file.prompt=null;file.welcome=null;title.textContent='Preparing setup…';
 $('zipLabel').textContent='Drag the ZIP into the same message, then send';$('copyIntro').disabled=true;}else bar.append(hint);
 let text;
 try{
  text=await promptFor(s,file.kind,file.number);
  if(file.kind==='setup'){
   try{
    const result=await s.connection.packages.setup(s.engine,text);
    file.parts=result.parts;title.textContent=file.parts[0].name;file.welcome=result.welcome;file.inlineSetup=result.inlineSetup;text=result.introduction;
   }
   catch{
    if(s===session){s.trustPending=!!invoke;bar.replaceChildren();$('fallback').hidden=true;$('prompt').value='';notice('Setup signing failed. Check Keychain access and retry with ⌘/Ctrl J. No ZIP released.',true)}
    return;
   }
   if(s!==session||s.last!==file)return;
   if(file.prompt!==text){
    $('steps').classList.remove('copied');
    $('copyLabel').textContent='Copy introduction';
   }
   file.prompt=text;
   $('combined').hidden=false;
   $('copyWelcome').textContent='Copy setup';
   $('sizeHint').textContent=file.welcome.length.toLocaleString()+(file.inlineSetup?' characters · No setup attachment needed':' characters · Attach the setup ZIP');

  }
 }
 catch{
  $('prompt').value='';$('fallback').hidden=true;
  notice('Cannot read Prompts.txt. Check its sections and placeholders, then press ⌘/Ctrl J to retry. Clipboard unchanged.',true);
  return;
 }
 if(s!==session||s.last!==file)return;
 $('prompt').value=text;$('fallback').hidden=false;$('fallback').open=false;
 let copied=true;
 if(file.kind!=='setup'&&!window.autoUI?.connected())try{await clipboard(text)}catch{copied=false}
 if(s!==session)return;
 $('fallback').open=false;
 if(file.kind==='setup'){
  $('fileOption').open=false;
  $('pasteHint').textContent='Send both together. If Connect does not open, choose Connect.';
  notice('');
 }else if(window.autoUI?.connected())notice('Preparing encrypted upload…');
 else notice(copied?'Prompt copied. Attach the file, paste and send.':'Open Show prompt to copy manually, then attach the file.',!copied);
 if(!invoke)bar.replaceChildren(...file.parts.map(saveLink));
 try{
  const progress=(done,total)=>{
   if(file.kind!=='setup'&&s===session&&s.last===file&&total>1)notice(done===total?
    (window.autoUI?.connected()?'Encrypted parts ready.':copied?'Drag all '+total+' parts together.':'All parts ready. Open Show prompt to copy manually.'):
    'Preparing part '+(done+1)+' of '+total+'…');
  };
  if(file.kind==='setup'&&!invoke){
   const link=bar.firstChild;
   link.textContent=file.parts[0].name;
   link.onclick=()=>setupSent(s);$('copyIntro').disabled=false;
   return;
  }
  await s.provider.publish({session:s.id,batch:file.number||'Setup',parts:file.parts,reveal,progress});
  if(s!==session)return;
  if(invoke){
   if(file.div){
    file.prompt=text;
    enableDrag(file.div.querySelector('.dragHint'),s,file);
    if(!file.answered&&!s.queue.includes(file))s.queue.push(file);
    drawQueue(s,true,reveal?null:file);
    if(s.queue.length>1&&!window.autoUI?.connected())notice('Drag the batch below or an encrypted file row above.');
   }else{enableDrag(bar,s,file);if(file.kind==='setup')$('copyIntro').disabled=false}
  }
 }
 catch{if(s===session)notice('Could not show the file. Press ⌘/Ctrl + J to retry.',true)}
}
function inboxKind(s){
 return s.state===State.ENDING?'closing':canRead(s)?'reply':'pair';
}
async function prepareEnd(s){
 if(s.end)return s.end;
 if(!s.preparingEnd)s.preparingEnd=(async()=>{
  const prompt=s.connection.interactive?'End this API session and return signed cleanup.':(await promptFor(s,'end')).replaceAll(s.tag+'-end.txt',s.tag+'-end.asc').replaceAll(s.tag+'-cleanup.txt',s.tag+'-cleanup.asc');
  const end=await s.engine.prepareEnd(prompt);
  const file={kind:'end',end,prompt,parts:end.parts};
  if(s.connection.interactive){s.end=file;return file}
  if(invoke)await s.provider.publish({session:s.id,batch:'End',parts:file.parts});
  if(s!==session)return;
  s.end=file;

  return file;
 })().finally(()=>{s.preparingEnd=null});
 return s.preparingEnd;
}
function canRead(s){return [State.CHAT,State.ENDING,State.CLOSED].includes(s.state)}
function hasPending(s){return s.engine.status().pending.length>0}
$('askHealth').onclick=async()=>{
 const s=session;
 if(s?.state!==State.CLOSED)return;
 const token=codex.healthToken();
 const text=codex.healthPrompt(token);
 try{await clipboard(text)}catch{$('healthReason').textContent='Clipboard unavailable. Retry copying.';return}
 if(s!==session)return;
 s.auditToken=token;
 describeReceipt(s);
 $('healthLine').value='';$('askHealth').textContent='Copy fresh checks';
 $('healthChecks').replaceChildren();
 $('healthSummary').textContent='Optional agent report · Waiting for reply';
 $('healthSummary').dataset.light='yellow';
 $('healthReason').textContent='Paste into the original chat and send. Bring the QD_HEALTH reply back here.';
};
$('healthLine').oninput=()=>{
 const s=session;if(s?.state!==State.CLOSED)return;
 const result=scoreReport($('healthLine').value,s.auditToken);
 if(!result){$('healthReason').textContent='Paste the latest QD_HEALTH line with all 28 answers in order, H01 through H28.';return}
 $('healthSummary').dataset.light=result.light;
 const labels={FAIL:'✗ Failed',UNKNOWN:'? Unknown',EXPECTED:'Expected',PASS:'✓ Passed'};
 const counts=Object.keys(labels).map(flag=>labels[flag]+' '+result.results.filter(x=>x===flag).length);
 $('healthSummary').textContent='Agent report · '+counts.join(' · ');
 const rows=[];
 for(const flag of Object.keys(labels))result.results.forEach((value,i)=>{
  if(value!==flag)return;
  const row=document.createElement('li');
  row.dataset.result=flag;
  const check=flag==='EXPECTED'?(i===15?'Recipient saw plaintext':'Earlier details were recalled'):finalChecks[i];
  row.textContent=codex.checkId(i)+' · '+labels[flag]+' · '+check;
  rows.push(row);
 });
 $('healthChecks').replaceChildren(...rows);
 const conflict=result.results[2]==='FAIL'||result.results[8]==='FAIL';
 $('healthReason').textContent=conflict?'The report conflicts with the signed receipt. Keep the original chat open and investigate the failed checks.':
  result.light==='red'?'Review failed checks before closing the chat.':
  result.light==='yellow'?'Unknown means evidence was unavailable.':'No failures reported.';
 s.reportFailed=result.light==='red';
 window.autoUI?.report(s,result);s.auditToken=null;describeReceipt(s);$('healthLine').value='';
};
function describeReceipt(s){
 if(s!==session||!s.confirmed)return;
 const next=hasPending(s)?'Keep the chat open for outstanding replies. New Chat discards the local key.':
  s.reportFailed?'Review the failed checks before closing the chat.':
  s.auditToken?'Keep the chat open if you want the optional report.':
  'You can close the chat. Save attachments before choosing New Chat.';
 $('closing').textContent='✓ Signed receipt verified. The receiver reports removing its session directory. This does not cover chat history, downloads or logs. '+next;
}
function showClosed(s){
 if(s!==session||s.state!==State.CLOSED)return;
 $('endErrors').hidden=true;
 $('health').hidden=false;
 const pending=hasPending(s);
 $('tabHint').hidden=true;
 describeReceipt(s);
 if(!pending){
  window.autoUI?.released(s);
  s.inbox.stop();
  $('watch').textContent='Inbox paused';
  $('hint').hidden=true;
 }
}
function liveSession(s){
 return !!s&&[State.CHAT,State.ENDING].includes(s.state);
}
async function protectSession(active){
 if(invoke)try{await invoke('set_session_active',{active})}
 catch{notice('Could not update the desktop quit guard. End the session before closing.',true)}
}
window.requestSessionEnd=()=>{
 const s=session;
 if(!liveSession(s)){protectSession(false);return}
 if(document.querySelector('dialog[open]'))return;
 if(s.busy){notice('Wait for the current operation, then end the session.');return}
 if(s.state===State.ENDING)confirmReset();
 else newChat();
};
if(!invoke)window.addEventListener('beforeunload',event=>{
 if(liveSession(session)){event.preventDefault();event.returnValue=''}
});
function newChat(){
 const s=session;
 if(s.busy||s.exporting)return;
 if(s.state!==State.CHAT){beginEnd(s);return}
 $('draftAlert').hidden=!$('body').value&&!s.draft.length;
 $('requestCleanup').textContent=invoke?'Careful · Prepare end request':'Careful · Download end request';
 const help=$('carefulHelp');help.dataset.manual??=help.textContent;
 help.textContent=help.dataset.manual;
 if(s.connection.interactive||window.autoUI?.connected()){
  $('requestCleanup').textContent='Careful · Send end request';
  help.textContent='Quilldrop sends the encrypted end request and waits for a verified receipt. You can still read this conversation afterward.';
 }
 $('nextChat').showModal();
}
$('stay').onclick=()=>$('nextChat').close();
$('requestCleanup').onclick=()=>{$('nextChat').close();beginEnd(session)};
$('local').onclick=()=>{$('nextChat').close();confirmReset()};
$('fresh').onclick=()=>confirmReset();
function confirmReset(){
 const s=session;
 if(s.busy)return;
 if(s.confirmed&&!hasPending(s)&&!$('body').value&&!s.draft.length){start();return}
 const live=s.state===State.CHAT;
 $('leave').querySelector('.light').textContent=live?'Cancel':'Keep waiting';
 $('leaveTitle').textContent=s.confirmed?'Start a new chat?':'End locally without a receipt?';
 $('confirmNew').textContent=s.confirmed?'Start New Chat':'End locally';
 $('warning').textContent=(live?'This clears your local key, draft and conversation. The remote key may remain because no cleanup was requested. Save any attachments first. ':s.confirmed?'Save any draft or outstanding replies first. ':'Remote cleanup is unconfirmed. The remote key may remain. Keep waiting to verify the signed receipt. ')+
  (live?'':'Starting over clears the conversation and local key. You will lose access to unsaved replies and attachments.');
 const dialog=$('leave');
 dialog.returnValue='cancel';
 dialog.onclose=()=>{if(dialog.returnValue==='new'&&session===s&&!s.busy)start(false,true)};
 dialog.showModal();
}
function endProgress(s,dropped,submitted=false){
 if(s!==session||s.state!==State.ENDING||s.confirmed)return;
 const status=$('closing');
 status.dataset.stage=dropped?'waiting':'ready';
 const title=document.createElement('strong'),detail=document.createElement('small');
 title.textContent=dropped?'Waiting for signed receipt…':'Cleanup request ready';
 detail.textContent=submitted?'Quilldrop is watching for the signed receipt.':dropped?'Press Send in the paired chat, then save the receipt to your inbox.':
  window.autoUI?.connected()?'Preparing the signed cleanup upload…':invoke?'Drag the file below into the paired chat and press Send.':'Send the downloaded file in the paired chat, then save the receipt.';
 status.replaceChildren(title,detail);
 if(dropped){
  const label=$('filebar').querySelector('b');
  if(label)label.textContent=submitted?'Cleanup request submitted':'✓ Cleanup request dropped · Drag again if needed';
 }
 notice('');
}
async function beginEnd(s,dropped=false){
 if(s!==session||[State.ENDING,State.CLOSED].includes(s.state))return;
 if(s.state!==State.CHAT){if(!s.busy)await start();return}
 if(s.busy){notice('Wait for the current message to finish preparing.');return}
 let file;
 s.busy=true;
 try{file=await prepareEnd(s)}catch{notice('Could not prepare cleanup. Check Prompts.txt and try again.',true);return}
 finally{s.busy=false}
 if(!file||s!==session||s.state!==State.CHAT)return;
 s.engine.beginEnd(file.end);
 clearTimeout(s.timer);s.revision++;s.state=State.ENDING;s.last=file;testStage();
 s.draft=[];s.prepared=null;s.encryption=null;
 $('body').value='';$('staged').replaceChildren();$('progress').textContent='';
 for(const request of s.requests.values()){
  disableDrag(request.div.querySelector('.dragHint'));
  request.div.querySelector('.dragHint')?.remove();
 }
 disableDrag($('end'));disableDrag($('endDrag'));$('endDrag').hidden=true;
 $('loadTest').hidden=true;
 $('connection').textContent='Ending chat';
 $('fresh').textContent='End locally…';$('fresh').hidden=false;
 $('fresh').classList.add('plain');
 $('composer').hidden=true;$('end').hidden=true;$('closing').hidden=false;
 $('endErrors').hidden=!!s.connection.interactive;$('endErrors').open=false;
 const bar=$('filebar');disableDrag(bar);bar.replaceChildren();
 $('prompt').value=file.prompt;$('fallback').hidden=false;$('fallback').open=false;
 if(s.connection.interactive){
  $('fallback').hidden=true;$('fresh').disabled=true;
  await s.connection.exchange(s,file,true);return;
 }
 if(invoke){
  const label=document.createElement('b');label.textContent=window.autoUI?.connected()?'Signed cleanup request':'Drag cleanup request into the current chat';
  bar.append(label);enableDrag(bar,s,file);
 }else{
  bar.append(saveLink(file.parts[0]));bar.firstChild.click();
 }
 endProgress(s,dropped);
 if(!dropped)await window.autoUI?.send(s,file);
 if(!s.inbox.active&&invoke)await s.inbox.start({resume:s.inbox.label});
}
async function repeatFile(){
 if(needsWorkspace(session))return;
 const s=session;
 if(!s?.last||s.busy)return;
 if(s.state===State.ENDING){
  try{await s.provider.publish({session:s.id,batch:'End',parts:s.end.parts,reveal:true})}
  catch{notice('Unable to reveal the cleanup file.',true)}
  return;
 }
 s.busy=true;lockSettings(true);try{await present(s,s.last,true)}finally{s.busy=false;if(s===session){lockSettings(false);refreshChallenge()}}
}
function pause(){session?.inbox.stop()}
async function watch(pick){if(!gate.open&&session.engine&&(session.state!==State.CLOSED||session.engine.status().hasKey))await session.inbox.start({pick})}
async function start(apply=false,localConfirmed=false){
 const old=session;
 if(liveSession(old)&&!localConfirmed)return;
 signingGate();
 if(old)window.autoUI?.reset();
 if(liveSession(old))protectSession(false);
 $('health').hidden=true;$('health').open=false;$('healthLine').value='';$('healthReason').textContent='';
 $('healthChecks').replaceChildren();$('healthSummary').textContent='Optional agent report';delete $('healthSummary').dataset.light;
 $('askHealth').textContent='Copy final checks';
 $('fresh').classList.remove('plain');$('fresh').textContent='New Chat';
 if(!apply&&old){$('storageRoot').value=old.storageRoot}
 $('fresh').hidden=true;$('fresh').disabled=false;$('leave').close();
 $('advanced').open=false;
 $('compatibility').open=false;$('checkResult').textContent='';
 $('manualCheck').hidden=true;$('manualCheck').value='';
 $('thread').querySelector('details').open=false;
 $('scroll').scrollTop=0;
 eventsLog.length=0;$('report').value='';$('diagnostics').close();disableDrag($('filebar'));
 if(old){
  clearTimeout(old.timer);old.inbox.stop();old.engine?.dispose();old.requests.clear();$('body').readOnly=false;
  old.urls.forEach(url=>URL.revokeObjectURL(url));
 }
 disableDrag($('end'));disableDrag($('endDrag'));$('endDrag').hidden=true;
 $('closing').textContent='Waiting for a signed cleanup receipt…';
 for(const key of ['body','prompt','incoming'])$(key).value='';
 for(const key of ['staged','progress','mine','theirs','messages','filebar','status'])$(key).replaceChildren();
 $('fallback').hidden=true;notice('');
 const connection=protocols.select(chatLab?'api':invoke?'cdp':'manual').connect();
 const {provider}=connection;
 provider.restore?.(old?.provider);
 $('thread').append($('tests'));$('tests').open=false;$('tests').hidden=true;
 $('manualQuestions').hidden=$('postFeedback').hidden=true;$('manualQuestions').value='';
 $('cert').textContent='Inconclusive · Waiting for a signed receipt.';
 lockSettings(true);
 $('copyIntro').disabled=true;
 $('steps').classList.remove('copied');
 $('copyLabel').textContent='Copy introduction';
 const s=session={connection,method:desktopMethod,storageRoot:$('storageRoot').value,provider,queue:[],draft:[],revision:0,requests:new Map(),urls:[],busy:true};
 s.inbox=new InboxLoop(provider,{
  kind:()=>inboxKind(s),
  receive:(raw,current,name,item)=>receive(s,raw,current,name,item),
  status:(text,health)=>{if(s===session&&health)window.autoUI?.inboxHealth(s,health);if(s===session&&$('watch').textContent!==text){
    $('watch').textContent=text;record(text.startsWith('Watching')?'Inbox watching':'Check inbox status');
  }}
 });
 $('challengePanel').hidden=true;$('status').hidden=false;
 $('challengeProgress').hidden=true;
 $('challengeRun').disabled=$('challengeConfig').disabled=$('challengeURL').disabled=false;
 $('challengeRun').textContent='Open in browser';
 $('manualPreviewHelp').hidden=true;
 $('challengeStatus').textContent=challengeHint;
 $('challengeConfig').value='';
 if(!apply)$('challengeURL').value='';
 $('body').disabled=false;delete $('challengeStatus').dataset.light;delete $('chromeResult').dataset.light;
 resetPairHelp();
 $('chromeResult').hidden=!invoke;$('chromeResult').title='';$('chromeResult').textContent='🔓 Awaiting challenge';
 transition(State.START);
 let cleaned=true;
 if(old?.id&&!old.outboxClean){
  try{cleaned=await old.provider.disconnect(old.id)}catch{cleaned=false}
 }
 try{
  if(connection.interactive){
   await connection.offer(s);
   return;
  }
  if(!invoke && /*desktopRequired*/true){
   $('eyebrow').textContent='CONNECTION CHECK';
   $('headline').textContent='Open the installed Mac app';
   notice('Native verification is unavailable. No invitation created.',true);
   return;
  }

  const api=await engine.createSession({
   browserRequired:s.connection.browserRequired,method:s.method,storageRoot:s.storageRoot,
   identityFor:invoke?async args=>{
    s.trustPending=true;
    const signed=await invoke("invitation_identity",args);
    if(!Array.isArray(signed)||signed.length!==2||!/^[A-Za-z0-9+/]{87}=$/.test(signed[0]?.public)||!/^[A-Za-z0-9+/]{90,98}={0,2}$/.test(signed[0]?.signature))throw Error("Signing unavailable");
    return signed;
   }:undefined
  });
  if(s!==session){api.dispose();return}
  s.engine=api;s.trustPending=false;
  s.id=api.id;s.fingerprint=api.fingerprint;s.mac=api.mac;
  $('mine').textContent=api.fingerprint;
  provider.tag=s.tag=api.tag;
  $('trustMode').textContent=api.requiresPin?'Trusted receiver proof required':api.mac?'Desktop signed · Receiver identity unconfirmed':'';

  $('bar').hidden=true;$('status').textContent='';
  transition(State.WAIT);workspaceReady(s,false);viewPairing(false);
  await present(s,{parts:[],kind:'setup'});
  if(s!==session)return;
  if(s.trustPending)throw Error("Setup signature unavailable");
  signingReady();
  if(!s.last?.prompt)return;
  if(old?.confirmed)notice('New invitation ready.');
  else if([State.CHAT,State.ENDING].includes(old?.state))notice('New invitation ready. Previous remote cleanup was not confirmed.',true);
  if(!cleaned)notice('Some outgoing files were changed or could not be moved to Trash.',true);
  await s.inbox.start({resume:old?.inbox.label});
 }catch{
  if(s===session){if(s.trustPending){s.engine?.dispose();s.engine=null;s.last=null;s.tag=null;signingGate(true)}else signingReady();transition(State.FAIL);notice(s.trustPending?'Check Keychain access and the Trust folder. Signing stopped. No replacement key was requested for a saved identity.':'Check Web Crypto support and use New Chat to retry.',true)}
 }finally{s.busy=false;if(s===session){lockSettings(false);refreshChallenge()}}
}
function localTimeDetails(d){
 const minutes=-d.getTimezoneOffset(),pad=n=>String(n).padStart(2,'0');
 const offset='UTC'+(minutes<0?'-':'+')+pad(Math.floor(Math.abs(minutes)/60))+':'+pad(Math.abs(minutes)%60);
 const zone=Intl.DateTimeFormat().resolvedOptions().timeZone;
 return [d.toLocaleString(undefined,{dateStyle:'full',timeStyle:'long'}),zone,offset].filter(Boolean).join(' · ');
}
function stampTime(time,event){
 const d=new Date();
 time.dateTime=d.toISOString();
 time.textContent=event+' '+d.toLocaleString(undefined,{month:'short',day:'numeric',hour:'numeric',minute:'2-digit'});
 time.title=event+' · '+localTimeDetails(d);
}
function bubble(label,text,mine=false){
 if(session.projectURL)(session.transcript??=[]).push({label,text,time:Date.now()});
 const div=document.createElement('div'),tag=document.createElement('small');
 div.className=mine?'bubble mine':'bubble';
 if(mine)div.addEventListener('dragstart',event=>event.preventDefault());
 const time=document.createElement('time');
 const showTime=document.createElement('button');
 showTime.type='button';showTime.className='showTime';
 showTime.setAttribute('aria-haspopup','dialog');
 showTime.title='Show date and time zone';
 showTime.append(time);
 showTime.onclick=()=>{
  $('timeDetails').textContent=time.title;
  $('messageTime').showModal();
 };
 tag.append(document.createTextNode(label+' · '),showTime);
 stampTime(time,mine?'Prepared':'Received');
 if(!mine&&text){
  const copy=document.createElement('button');
  copy.type='button';copy.className='copyReply';copy.textContent='Copy';
  copy.title='Copy plaintext reply to the system clipboard';
  copy.setAttribute('aria-label','Copy reply text for '+label);
  copy.setAttribute('aria-live','polite');
  let reset;
  copy.onclick=async()=>{
   clearTimeout(reset);
   copy.disabled=true;
   try{
    await clipboard(text);
    copy.textContent='Copied';
   }catch{
    copy.textContent='Retry';
    if(copy.isConnected)notice('Clipboard unavailable. Select the reply text and copy manually.',true);
   }finally{
    copy.disabled=false;
    reset=setTimeout(()=>{copy.textContent='Copy'},2200);
   }
  };
  tag.className='replyHeading';tag.append(copy);
 }
 div.append(tag,document.createTextNode(text));$('messages').append(div);
 $('scroll').scrollTop=$('scroll').scrollHeight;return div;
}
const eventsLog=[];
function record(event){
 eventsLog.push(new Date().toLocaleTimeString()+'  '+event);
 if(eventsLog.length>25)eventsLog.shift();
 if($('diagnostics').open)$('report').value=eventsLog.join('\n');
}
window.showDragReport=()=>{
 $('report').value=eventsLog.join('\n')||'No transfer events yet.';
 $('diagnostics').showModal();$('report').select();
};
let tipTarget,tipTimer;
function hideDragTip(){
 clearTimeout(tipTimer);
 tipTarget=null;$('dragTip').hidden=true;
}
function showDragTip(el){
 hideDragTip();tipTarget=el;
 tipTimer=setTimeout(()=>{
  if(!el.isConnected||!el.dataset.transfer||!el.getClientRects().length)return;
  const tip=$('dragTip'),area=el.getBoundingClientRect();
  tip.textContent=el.dataset.dragHint;tip.hidden=false;
  tip.style.left=Math.max(12,Math.min(innerWidth-tip.offsetWidth-12,(area.left+area.right-tip.offsetWidth)/2))+'px';
  const above=area.top-tip.offsetHeight-9;
  tip.style.top=Math.max(8,Math.min(innerHeight-tip.offsetHeight-8,above>=8?above:area.bottom+9))+'px';
 },260);
}
document.addEventListener('scroll',hideDragTip,true);
window.addEventListener('resize',hideDragTip);
window.addEventListener('blur',hideDragTip);
document.addEventListener('keydown',e=>{if(e.key==='Escape')hideDragTip()});
function disableDrag(el){
 if(tipTarget===el)hideDragTip();
 delete el.dataset.dragHint;el.removeAttribute('aria-description');
 if(el.id==='filebar')el.removeAttribute('aria-label');
 el.onpointerenter=el.onpointerleave=el.onfocus=el.onblur=null;
 delete el.dataset.transfer;el.draggable=false;el.removeAttribute('tabindex');el.removeAttribute('title');
 el.onpointerdown=el.onpointermove=el.onlostpointercapture=el.onpointercancel=el.onpointerup=el.onkeydown=el.ondragstart=null;
}
function enableDrag(el,s,file,files=[file]){
 const options={session:s.id,batches:files.flatMap(f=>f.parts.map(()=>f.kind==='end'?'End':f.number||'Setup')),names:files.flatMap(f=>f.parts.map(p=>p.name))};
 const setup=file.kind==='setup',ending=file.kind==='end';
 el.dataset.transfer='ready';el.tabIndex=0;
 const direct=el.id==='endDrag';
 const n=options.names.length;
 const hint=setup?'Drag '+file.parts[0].name+' into the chat with the copied introduction.':
  ending?'Drag this encrypted end request into the paired chat, then press Send.':
  'Drag '+(n===1?'this encrypted file':n+' encrypted files together')+' into the paired chat, then press Send.';
 el.dataset.dragHint=hint;el.setAttribute('aria-description',hint);
 el.onpointerenter=el.onfocus=()=>showDragTip(el);
 el.onpointerleave=el.onblur=()=>{if(tipTarget===el)hideDragTip()};
 let origin;
 async function transfer(dragging){

  if(s!==session||!el.isConnected||!el.dataset.transfer||s.exporting||s.busy||
     document.querySelector('dialog[open]')||!el.getClientRects().length)return;
  if(ending&&s.busy){notice('Wait for preparation to finish.');return}
  if(direct){
   if(!dragging||s.state!==State.CHAT)return;
   if($('body').value||s.draft.length){notice('Finish or clear your draft before ending this session.');return}
   s.busy=true;$('body').readOnly=true;
   try{file=await prepareEnd(s)}
   catch{notice('Could not prepare cleanup. Try End Session.',true);return}
   finally{if(s===session){s.busy=false;$('body').readOnly=false}}
   if(!file||s!==session||s.state!==State.CHAT||s.confirmed)return;
  }
  if(!ending)s.last=file;
  if(dragging&&setup)notice('');
  if(dragging&&!setup)clipboard(direct?file.prompt:files.map(f=>f.prompt).join('\n\n')).catch(()=>{if(s===session)notice('Could not copy the prompt.',true)});
  const mode=dragging?'Drag':'Copy';
  record(mode+' · '+options.names.length+' × '+(setup?'setup':'Encrypted')+' · native file list');
  const report=new window.__TAURI__.core.Channel();
  clearFileHover();s.exporting=report;
  const buttons=[$('autoMode'),$('browserTest'),$('end')].filter(b=>b&&!b.disabled);
  buttons.forEach(b=>b.disabled=true);
  el.setAttribute('aria-busy','true');
  function release(){
   if(s.exporting!==report)return;
   clearTimeout(timer);delete s.exporting;delete s.returnedExport;
   el.removeAttribute('aria-busy');
   buttons.forEach(b=>b.disabled=false);
  }
  const timer=setTimeout(()=>{release();if(s===session)notice('Drag timed out. Check the destination before retrying.',true)},120000);
  report.onmessage=msg=>{
   if(s.exporting!==report)return;
   if(msg==='Drop accepted by OS'&&s.returnedExport===report)msg='Cancelled or refused';
   if(msg==='Drop accepted by OS'||/refused|failed|unavailable|missing|Unsupported/i.test(msg))release();
   if(s!==session)return;
   record(msg);
   if(ending){
    if(direct&&s.state===State.CHAT&&msg==='Drop accepted by OS'){beginEnd(s,true);return}
    if(msg==='Drop accepted by OS'&&s.state===State.ENDING)endProgress(s,true);
    else if(/refused|failed|unavailable|missing|Unsupported/i.test(msg))notice('Cleanup drop incomplete. Drag again.',true);
    return;
   }
   if(msg==='Drop accepted by OS'&&setup)setupSent(s,true);
   if(msg==='Drop accepted by OS'&&!setup&&dragging&&s.state===State.CHAT){
    files.forEach(f=>markTransfer(f,'dropped'));
    retire(s,files);
    notice('Drop accepted. Check the attachments before sending.');
   }
   if(s.last===file&&/refused|failed|unavailable|missing|Unsupported/i.test(msg))notice('Drop incomplete. Press ⌘/Ctrl J to reveal the files.',true);
  };
  invoke('export_files',{...options,dragging,report}).then(()=>{
   if(!dragging)release();
   if(!dragging&&s===session){if(ending){beginEnd(s);return}if(setup){notice('Setup copied. Paste the files into chat.');return}files.forEach(f=>markTransfer(f,'copied'));retire(s,files);record('Files copied');notice('Files copied. Use ⌘/Ctrl J to restore the prompt.')}
  }).catch(()=>{
   release();
   if(s===session){record(mode+' failed');notice('Use ⌘/Ctrl J to reveal the files.',true)}
  });
 }
 el.ondragstart=e=>e.preventDefault();
 el.onpointerdown=e=>{
  if(!e.isPrimary||e.button!==0)return;

  e.preventDefault();el.focus({preventScroll:true});el.setPointerCapture(e.pointerId);
  hideDragTip();origin=e;record('Pointer down');
 };
 el.onpointerup=el.onpointercancel=el.onlostpointercapture=()=>{origin=null};
 el.onpointermove=e=>{
  if(!origin||origin.pointerId!==e.pointerId||!(e.buttons&1)||Math.hypot(e.clientX-origin.clientX,e.clientY-origin.clientY)<6)return;

  origin=null;el.releasePointerCapture(e.pointerId);transfer(true);
 };
 el.onkeydown=e=>{
  if(direct){if(e.key==='Enter'||e.key===' '){e.preventDefault();newChat()}return}
  if(setup&&e.shiftKey&&(e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='c'){
   e.preventDefault();
   $('copyIntro').click();
   return;
  }
  if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='c'){e.preventDefault();transfer(false)}
  if(e.key==='Enter'){e.preventDefault();if(ending){beginEnd(s);return}s.last=file;repeatFile()}
 };
}
function readableSize(size){
 return size<1024?size+' B':size<1048576?(size/1024).toFixed(1)+' KB':(size/1048576).toFixed(1)+' MiB';
}
function stageFiles(files){
 const s=session;
 if(s.busy||s.state!==State.CHAT)return;
 const list=s.draft.concat(Array.from(files));
 const total=list.reduce((sum,f)=>sum+f.size,0);
 if(list.length>engine.limits.maxFiles)return notice(list.length+' files selected. Choose up to '+engine.limits.maxFiles+' per message.',true);
 if(total>engine.limits.maxBytes)return notice(readableSize(total)+' selected. The limit is '+readableSize(engine.limits.maxBytes)+' per message, including all attachments.',true);
 notice('');
 try{for(const f of list){engine.validName(f.name);if(/\.key$/i.test(f.name))throw Error()}}
 catch{return notice('Remove key files or files with unsafe names.',true)}
 s.draft=list;refreshDraft();$('body').focus();
}
function refreshDraft(){
 const s=session;
 if(s.busy)return;
 clearTimeout(s.timer);s.prepared=null;s.revision++;
 $('staged').replaceChildren();$('progress').textContent='';
 s.draft.forEach((f,i)=>{
  const chip=document.createElement('button');chip.className='chip';chip.title='Remove '+f.name;
  chip.textContent=f.name+' · '+readableSize(f.size)+'  ×';
  chip.onclick=()=>{if(!s.busy){s.draft.splice(i,1);refreshDraft()}};
  $('staged').append(chip);
 });
 if(!s.draft.length)return;
 const total=s.draft.reduce((sum,f)=>sum+f.size,0);
 $('progress').textContent='Encrypting '+readableSize(total)+(total>=engine.limits.partSize?' · Splitting into ' + readableSize(engine.limits.partSize) + ' parts…':'…');
 if(total>128*1024*1024){
  $('progress').textContent=readableSize(total)+' · Enter to encrypt and split into ' + readableSize(engine.limits.partSize) + ' parts';
  return;
 }
 s.timer=setTimeout(()=>prepare(s).catch(()=>{}),450);
}
function prepare(s){
 if(s.blocked)throw Error("Pairing blocked");
 if(s.prepared)return s.prepared;
 const revision=s.revision,body=$('body').value,files=s.draft.slice();
 const work=async()=>{
  if(s.encryption)await s.encryption.catch(()=>{});
  if(s!==session||revision!==s.revision)throw Error();
  const draft=await s.engine.prepare(body,files);
  const {parts,n,number}=draft;
  if(s===session&&revision===s.revision&&files.length)$('progress').textContent=parts.length+' encrypted part'+(parts.length===1?'':'s')+' ready · Enter to finish';
  return {parts,number,n,draft,body,files,kind:'request'};
 };
 s.prepared=work().catch(e=>{
  if(s===session&&revision===s.revision){s.prepared=null;$('progress').textContent='Check the selected files and remove private keys.'}
  throw e;
 });
 s.encryption=s.prepared;
 return s.prepared;
}
async function compose(){

 const s=session;
 if(window.autoUI?.waiting()){notice('Finish the pending step in Codex and choose Resume.');return}
 if(s.state!==State.CHAT||s.busy||s.exporting||(!$('body').value.trim()&&!s.draft.length))return;
 clearTimeout(s.timer);s.busy=true;$('body').readOnly=true;
 const endDisabled=$('end').disabled;$('end').disabled=true;
 try{
  if(s.connection.interactive&&!s.connection.allowed(s))return;
  if(s.draft.length)$('progress').textContent='Encrypting and splitting files…';
  const file=await prepare(s);
  if(s!==session)return;
  const {n,body,files,number}=file;
  s.engine.commit(file.draft);delete file.draft;
  const div=bubble('You · #'+n,body,true);
  const badge=document.createElement('span');
  badge.className='transferStatus';badge.setAttribute('role','status');
  div.firstChild.className='outgoingHeading';div.firstChild.append(badge);
  const caption=document.createElement('small');caption.className='dragHint';if(invoke)caption.setAttribute('role','button');
  file.summary=(files.length?files.length+(files.length===1?' file · ':' files · '):'')+file.parts.length+' encrypted part'+(file.parts.length===1?'':'s');
  div.append(caption);file.div=div;markTransfer(file,'ready');s.requests.set(n,{div,file});
  $('body').value='';fitDraft();s.draft=[];s.prepared=null;s.revision++;$('staged').replaceChildren();$('progress').textContent='';
  $('scroll').scrollTop=$('scroll').scrollHeight;
  if(s.connection.interactive){await s.connection.exchange(s,file,false);return}
  await present(s,file);
  if(s.queue.includes(file))await window.autoUI?.send(s,file);
  if(invoke&&session===s&&await invoke('keep_originals').catch(()=>false)){
   try{
    const originals=[new File([body],'message.txt'),...files];
    for(const f of originals)await invoke('original',{session:s.id,batch:number,name:f.name,data:base64(new Uint8Array(await f.arrayBuffer()))});
   }catch{notice('Encrypted files prepared. Could not save all readable originals.',true)}
  }
  delete file.files;delete file.body;
 }catch{if(s===session)notice('Could not encrypt. Check the draft for private keys, inaccessible files or text over 256 KiB.',true)}
 finally{if(s===session){s.busy=false;s.encryption=null;$('body').readOnly=false;$('end').disabled=endDisabled}}
}
const afterPaint=()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));
function prerequisite(s,raw){
 const result=codex.parseStatus(raw);
 if(result?.reportedVersions)s.reportedVersions=result.reportedVersions;
 if(!result)return false;
 if(result.kind==='invalid'){
  if(s.workspaceCheck&&s.state===State.WAIT){
   $('checkResult').textContent='Unrecognized reply. Paste the exact status line, including the reason after QD_BLOCKED_1, or repeat the test question.';
   return true;
  }
  notice('Unrecognized prerequisite reply. Copy just the exact status line from Codex Cloud.',true);return true;
 }
 if(s.workspaceCheck&&s.state===State.WAIT){
  const help={
   CODEX:'Open a Codex Cloud chat.',
   FILES:'Check that this workspace supports ZIP uploads, extraction and downloadable replies.',
   RUNTIME:'The Cloud workspace needs Java 11+ with source-file support. Choose a workspace with a full JDK or install one there.',
   VERIFY:'The workspace needs ZIP extraction and Java signature verification. Check both tools in Codex Cloud.'
  };
  const ready=result.kind==='ready';
  workspaceReady(s,ready);
  $('compatibility').open=true;
  $('manualCheck').hidden=true;
  $('checkResult').textContent=ready
   ?'Workspace reports ready. Choose Copy introduction and send it with the ZIP in the same chat. Pairing is still required.'
   :'Workspace blocked ['+result.reason+']. '+(help[result.reason]||codex.reasons[result.reason])+' Then choose Copy test question to check again.';
  notice('');
  return true;
 }
 if(result.kind==='ready'){
  if(s.state===State.ISSUE){transition(State.WAIT);$('combined').hidden=!s.last?.welcome;}
  $('checkResult').textContent='Prerequisites reported ready. Pairing still required.';
  refreshChallenge();notice('Ready to pair · Waiting for the browser challenge.');
 }else pairingIssue(s,'Quilldrop setup failed ['+result.reason+']');
 return true;
}
document.addEventListener('paste',event=>{
 if(gate.open||$("projects").open)return;
 const s=session;
 if(!s||s.busy||![State.WAIT,State.ISSUE,State.CHECK].includes(s.state))return;
 const text=(event.clipboardData?.getData('text/plain')||'').trim();
 if(needsWorkspace(s)){
  if(document.body.classList.contains('automatic')||event.target===$('storageRoot'))return;
  event.preventDefault();
  if(!s.workspaceCheck||!prerequisite(s,text)){
   $('compatibility').open=true;
   $('checkResult').textContent=s.workspaceCheck?'Paste the full workspace status line.':'Choose Copy test question first.';
  }
  return;
 }
 if(invoke&&threadPattern.test(text)){
  event.preventDefault();viewPairing(true);$('challengeURL').value=text;refreshChallenge();
  $(connectPattern.test($('challengeConfig').value.trim())?'challengeRun':'challengeConfig').focus();
 }else if(invoke&&connectPattern.test(text)){
  viewPairing(true);
  event.preventDefault();
  $('challengeConfig').value=text;
  refreshChallenge(true);
  $(threadPattern.test($('challengeURL').value.trim())?'challengeRun':'challengeURL').focus();
 }else if(prerequisite(s,text))event.preventDefault();
});
function pairingIssue(s,raw){
 const reasons=codex.reasons;
 const code=/^Quilldrop setup failed \[([A-Z]+)\]$/.exec(raw.trim())?.[1];
 s.retryReason=reasons[code]?'Reported step ['+code+']. '+reasons[code]:'The unsigned status did not identify the failed step.';
 $('combined').hidden=true;
 s.state=State.ISSUE;
 $('challengeConfig').value='';refreshChallenge();
 $('eyebrow').textContent='Setup';
 $('headline').textContent=code==='CODEX'?'Codex Cloud required':'Pairing failed';
 $('steps').classList.add('issue');viewPairing(true);
 $('end').classList.remove('plain');
 $('end').title='Generate a fresh invitation and discard the current local key';
 $('challengeStatus').textContent=s.retryReason+' Paste QD_CONNECT when ready.';
 $('status').textContent=reasons[code]||'The other chat reported a setup error without a recognized reason.';
 const detail=document.createElement('small');
 detail.textContent='Unsigned report'+(reasons[code]?' · '+code:'')+'. Paste QD_CONNECT to resume this invitation.';
 $('status').append(detail);
 $('scroll').scrollTop=0;
 notice('');
}
$('retry').onclick=async()=>{
 const s=session;
 if(s.state!==State.ISSUE)return;
 const current=()=>s===session&&s.state===State.ISSUE;
 let text;
 try{text=(s.mac?'For any new extraction first repeat the external ZIP verification using the original introduction or full welcome. Stop if unavailable.\n':'')+await promptFor(s,'retry',undefined,s.retryReason)}
 catch{if(current())notice('Check the retry section of Prompts.txt and try again.',true);return}
 if(!current())return;
 $('prompt').value=text;$('fallback').hidden=false;
 try{
  await clipboard(text);
  if(current())notice('Retry message copied. Paste it in the same chat and send. Keep this window open.');
 }catch{
  if(current()){
   $('fallback').open=true;$('prompt').select();
   notice('Copy the selected message and paste it into the same chat.',true);
  }
 }
};
async function receive(s,raw,current=()=>true,name="",item){
 if(needsWorkspace(s))return false;
 const receipt=item&&{item,raw,generation:s.inbox.generation};
 const valid=()=>s===session&&current();
 if(!valid())return;
 if(/-status( \(\d+\))?\.txt$/i.test(name)){
  record('Unsigned status received');
  if(raw.length>65536||!raw.trim())throw Error();
  if([State.WAIT,State.CHECK,State.ISSUE].includes(s.state)){
   if(s.busy||s.engine.status().phase!=='pairing')return false;
   if(!prerequisite(s,raw))pairingIssue(s,raw);
  }
  else notice('Unsigned status · '+raw.trim(),true);
  await afterPaint();
  return valid();
 }
 if(s.state===State.ENDING&&s.provider.accepts(name,'cleanup')){
  if(raw.length>65536)throw Error();
  if(s.confirmed)return false;
  if(s.busy)throw Error('Try again');
  try{
   if(!await s.engine.acceptReceipt(raw,{current:valid}))return;
  }catch(e){
   if(valid()&&!s.confirmed){
    window.autoUI?.receiptFailed(s);$('cert').textContent='Fail · Receipt could not be verified. Cleanup is unconfirmed.';
    $('closing').dataset.stage='error';
    $('closing').textContent='✗ Receipt rejected. Cleanup unconfirmed. Keep the chat open and save the valid signed receipt.';
   }
   throw e;
  }
  if(!valid()||s.confirmed)return;
  $('loadTest').hidden=true;
  $('cert').textContent='Pass · Cleanup receipt verified for this session. Directory removal is receiver-reported.';
  $('leave').returnValue='cancel';$('leave').close();
  s.confirmed=true;s.busy=true;$('fresh').disabled=true;
  $('closing').dataset.stage='verified';$('closing').textContent='Cleanup receipt verified.';
  if(item&&valid())try{await s.provider.presented(item,raw)}catch{record('Receipt retained')}
  if(s!==session)return false;
  disableDrag($('filebar'));$('filebar').replaceChildren();
  $('fallback').hidden=true;$('prompt').value='';
  s.last=null;s.queue=[];s.end=null;
  $('connection').textContent='Chat ended';
  $('chromeResult').textContent='Session closed';$('chromeResult').title='Signed cleanup receipt verified.';delete $('chromeResult').dataset.light;
  notice('');
  try{s.outboxClean=await s.provider.disconnect(s.id)}catch{s.outboxClean=false}
  if(s!==session)return false;
  if(!s.outboxClean)notice('Some outgoing files could not be moved to Trash.',true);
  s.state=State.CLOSED;window.autoUI?.finalized(s);testStage();s.busy=false;$('fresh').disabled=false;
  $('fresh').classList.remove('plain');$('fresh').textContent='New Chat';showClosed(s);await protectSession(false);
  return false;
 }
 record('Checking '+(canRead(s)?'reply':'pairing file'));
 if([State.WAIT,State.CHECK,State.ISSUE].includes(s.state)){
  if(raw.length>65536)throw Error();
  if(invoke)return false;
  const kind=/-fingerprint( \(\d+\))?\.txt$/i.test(name)?'fingerprint':'proof';
  const result=await s.engine.pair(kind,raw,{token:receipt,current:valid});
  if(!result||!valid())return;
  if(result.paired){
   const matched=result.matched;
   record("Paired");s.last=null;transition(State.CHAT);await protectSession(true);

   await afterPaint();
   // Pairing changed the inbox kind. Only the original watcher may retire these receipts.
   for(const r of matched){
    if(!r||s!==session||r.generation!==s.inbox.generation)continue;
    try{await s.provider.presented(r.item,r.raw)}
    catch{if(s===session)notice('Paired. A pairing file could not be moved to Trash.',true)}
   }
   return;
  }
  if(s.state===State.ISSUE)return;
  transition(State.CHECK);
  const status=s.engine.status();
  $('status').textContent=!status.peerFingerprint?'Waiting for pairing-reply.json':status.fingerprintCount?
   'Fingerprint mismatch. Waiting for the correct fingerprint.txt.':'Waiting for fingerprint.txt';
  return;
 }
 if(!canRead(s))throw Error();
 const packet=await s.engine.openReply(raw,{current:valid});
 if(!packet||!valid())return;
 const {route}=packet;
 record("Verified reply");s.hasVerifiedReply=true;testStage();
 for(const ref of route.refs){
  const request=s.requests.get(ref.n);
  markTransfer(request.file,'answered');
  window.autoUI?.verified(s,name);
  request.file.answered=true;
  if(s.state!==State.CHAT)continue;
  if(invoke){retire(s,[request.file]);if(!s.queue.length)notice('')}
  else if(s.last===request.file){
   $('filebar').replaceChildren();disableDrag($('filebar'));$('fallback').hidden=true;notice('');
  }
 }
 const div=bubble('Verified · '+route.refs.map(r=>'#'+r.n).join(', '),packet.body);
 for(const file of packet.files){
  const a=saveLink({name:file.name,blob:new Blob([file.bytes],{type:'application/octet-stream'})});
  a.className='attachment';a.title='Save a plaintext copy in Downloads';
  const name=document.createElement('span'),action=document.createElement('strong');
  const icon=document.createElementNS('http://www.w3.org/2000/svg','svg');
  icon.setAttribute('viewBox','0 0 24 24');
  icon.innerHTML='<path d="M5 2h9l5 5v15H5z M14 2v6h5 M8 12h8 M8 16h6" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/>';
  name.textContent=file.name;
  const detail=document.createElement('small');detail.textContent=readableSize(file.bytes.length)+' · Save plaintext';
  name.append(detail);action.textContent='↓';a.replaceChildren(icon,name,action);
  if(invoke){
   let saved,busy=false;
   a.onclick=async e=>{
    e.preventDefault();if(busy)return;busy=true;
    try{
     if(saved)await invoke('show_saved',{name:saved});
     else{
      const [filename,shown]=await invoke('save',{name:file.name,data:base64(file.bytes)});
      saved=filename;name.firstChild.textContent=saved;detail.textContent=navigator.platform.includes('Mac')?'Show in Finder':'Show in folder';action.textContent='›';
      if(!shown)notice('Saved to Downloads. Select the file again to reveal it.');
     }
    }catch{notice('Could not save or reveal the file. Check Downloads access.',true)}finally{busy=false}
   };
  }
  div.append(a);
 }
 $('scroll').scrollTop=$('scroll').scrollHeight;
 // A background window may not paint. Retire verified ciphertext once the DOM owns the reply.
 if(valid()&&s.state===State.CLOSED){
  // Let the inbox acknowledge the displayed file before pausing it.
  setTimeout(()=>showClosed(s),0);
 }
 return valid()&&div.isConnected;
}
async function manual(files){
 if(!session?.engine)return;
 const s=session;
 for(const file of Array.from(files)){
  try{
   if(!s.provider.accepts(file.name,inboxKind(s)))throw Error();
   if(file.size>(canRead(s)?15728640:65536))throw Error();
   const raw=await file.text();
   const kind=inboxKind(s);
   const generation=s.inbox.generation;
   let item;
   if(invoke&&s.inbox.active){
    try{
     const match=(await s.provider.list(kind)).find(i=>i.name===file.name&&i.size===file.size&&i.stamp===file.lastModified);
     if(match&&generation===s.inbox.generation)item={...match,kind};
    }catch{/* Manual import still works without inbox access. */}
   }
   const displayed=await receive(s,raw,undefined,file.name,item);
   if(displayed&&item&&s===session&&generation===s.inbox.generation){
    try{await s.provider.presented(item,raw)}
    catch{notice('Displayed. Could not move the inbox copy to Trash.',true)}
   }
  }catch{if(s===session)notice('Unable to verify this file for this conversation.',true)}
 }
}
$('incoming').onchange=e=>{manual(e.target.files);e.target.value=''};
// Use whole lines so a long draft never shares a line with the shortcut hint.
function fitDraft(){
 const field=$('body');
 if(!field.clientWidth)return;
 const line=parseFloat(getComputedStyle(field).lineHeight);
 const cap=Math.min(8,Math.max(3,Math.floor(innerHeight*0.24/line)));
 const top=field.scrollTop;
 field.style.height=(3*line)+'px';
 const rows=Math.max(3,Math.min(cap,Math.ceil(field.scrollHeight/line)));
 field.style.height=(rows*line)+'px';
 field.scrollTop=top;
}
window.addEventListener('resize',fitDraft);
$('body').oninput=()=>{fitDraft();refreshDraft()};
$('body').onpaste=e=>{if(e.clipboardData.files.length){e.preventDefault();stageFiles(e.clipboardData.files)}};
let dragDepth=0;
function clearFileHover(){dragDepth=0;$('composer').classList.remove('dragover')}
function acceptsDrop(){
 return session?.engine&&!session.busy&&!session.exporting&&!document.querySelector('dialog[open]');
}
window.ondragenter=e=>{dragDepth++;window.ondragover(e)};
window.ondragover=e=>{
 e.preventDefault();
 const files=e.dataTransfer&&Array.from(e.dataTransfer.types).includes('Files');
 const allowed=files&&acceptsDrop();
 if(e.dataTransfer)e.dataTransfer.dropEffect=allowed?'copy':'none';
 $('composer').classList.toggle('dragover',!!allowed&&session.state===State.CHAT);
};
window.ondragleave=()=>{if(--dragDepth<=0)clearFileHover()};
window.addEventListener('blur',clearFileHover);
window.addEventListener('dragend',clearFileHover);
window.addEventListener('keydown',e=>{if(e.key==='Escape')clearFileHover()});
window.ondrop=e=>{
 e.preventDefault();clearFileHover();
 if(session?.exporting){
  session.returnedExport=session.exporting;
  if(e.dataTransfer)e.dataTransfer.dropEffect='none';
  return;
 }
 if(!acceptsDrop())return;
 const files=Array.from(e.dataTransfer?.files||[]);
 if(!files.length)return;
 // Never mix Quilldrop transport artifacts into an outgoing draft.
 const inbound=files.filter(f=>session.provider.accepts(f.name,inboxKind(session)));
 if(session.connection.interactive&&inbound.length){notice('API retrieves replies directly.',true);return}
 if(inbound.length===files.length){manual(files);return}
 if(inbound.length||files.some(f=>/^Quilldrop-[0-9a-f]{16}-/i.test(f.name))){
  notice('Drop only replies for this chat, separately from attachments.',true);return;
 }
 if(session.state===State.CHAT)stageFiles(files);
 else manual(files);
};
$('uploads').onchange=e=>{stageFiles(e.target.files);e.target.value=''};
$('body').onkeydown=e=>{
 if(e.key==='Enter'&&!e.shiftKey&&!e.isComposing){e.preventDefault();if(!e.repeat)compose()}
};
window.onkeydown=e=>{
 if(document.querySelector('dialog[open]'))return;
 if(!e.metaKey&&!e.ctrlKey)return;
 const key=e.key.toLowerCase();
 if(key==='d'&&e.shiftKey){e.preventDefault();window.showDragReport()}
 if(key==='u'&&session.state===State.CHAT){e.preventDefault();$('uploads').click()}
 if(key==='o'){e.preventDefault();if(e.shiftKey)watch(true);else $('incoming').click()}
 if(key==='j'){e.preventDefault();repeatFile()}
};
$('hint').textContent=invoke?'Drop files anywhere':'Choose folder · Ctrl/⌘ Shift O';
$('end').onclick=newChat;

const catalogs=/*catalogs*/null;
const builtInContent={schema:'v1',automatic:/*automaticCheck*/null,prompts:assets['01-java21'].defaults,locales:{en:catalogs.en,es:catalogs.es}};
const agentContent=builtInContent,contentRevision=0;
threadPattern=QDRules.pattern(bundledRules);
engine=makeEngine(chatLab?{partSize:1000000,maxFiles:3}:QDRules.settings(bundledRules));
start();
