// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
'use strict';
if(invoke)window.autoUI=(()=>{
 const home='https://chatgpt.com/codex/cloud',defaults=/*rules-browser*/null;
 const basic=$('basicMode'),automatic=$('autoMode'),launch=$('autoLaunch'),begin=$('autoStart'),pause=$('autoStop'),picker=$('autoChat');
 const guide=$('inboxGuide'),tips=[
  'Open Downloads in Finder or Files. If the folder is missing, create Downloads in your home folder. Make sure you can save a small file there.',
  'On macOS, open System Settings → Privacy & Security → Files and Folders. Allow Downloads for Quilldrop and Chrome if listed. On Linux, check that your configured Downloads folder exists and is writable.',
  'Check Chrome’s Downloads list. Allow the expected Quilldrop download, keep its original name and wait for it to finish. Pairing files must be in Downloads.',
  'Choose Check again to resume watching Downloads. For a saved encrypted reply, Manual also accepts a dropped file. Retry an expired pairing challenge for a new proof.'
 ];
 let tip=0;
 function renderTip(){
  $('inboxStep').textContent='Step '+(tip+1)+' of '+tips.length;$('inboxTip').textContent=tips[tip];
  $('inboxNext').textContent=tip===tips.length-1?'Replay':'Next';
 }
 $('inboxHelp').hidden=false;
 $('inboxHelp').onclick=()=>{tip=0;renderTip();guide.showModal()};
 $('inboxNext').onclick=()=>{tip=(tip+1)%tips.length;renderTip()};
 $('inboxClose').onclick=()=>guide.close();
 $('inboxRetry').onclick=async()=>{await watch(false);guide.close();if(active&&!run)show($('watch').textContent)};
 const messages={
  missingProfile:'Quilldrop Chrome Test is unavailable. Clear the profile checkbox to use the app profile.',
  network:'Chrome could not load Codex. Check the connection and certificate warning in Chrome. Do not bypass it.',
  missing:'Install Chrome or Chromium, then try again. Manual is available without Chrome.',
  profile:'Close any remaining Quilldrop Chrome window and retry. Check profile permissions.',
  launch:'Chrome could not start. Check the installation and permissions.',
  closed:'Chrome disconnected. Restart and review the chat. Nothing will be resent automatically.',
  issuer:'Blocked. Strict mode requires Quilldrop’s certificate check to pass.',
  hostname:'Blocked. The certificate does not cover chatgpt.com.',
  expired:'Blocked. The chatgpt.com certificate expired. Check the system clock.',
  future:'Blocked. The chatgpt.com certificate is not valid yet. Check the system clock.',
  chain:'Blocked. The chatgpt.com certificate chain could not be verified by your system.',
  policy:'Blocked. Certificate policy unavailable. Check Advanced settings.',
  tls:'Blocked. Chrome or your system could not verify the secure connection.',
  noCertificate:'Blocked. Chrome did not provide certificate evidence for chatgpt.com. Check Chrome and retry.',
  tab:'The selected tab closed. Reopen Chrome to reconnect.',
  changed:'The page changed. Check the selected conversation and any unsent draft.',
  wrong:'Unsupported destination. Choose a Codex Cloud chat with a conversation UUID.',
  draft:'The draft or attachments changed. Check Chrome before sending anything else.',
  ambiguous:'Multiple matching controls or responses. Check the chat and use Manual.',
  uploadError:'Chrome reported an upload problem. Check the file and try Manual.',
  multiple:'This composer cannot attach all parts together. Use Manual.',
  files:'Outbox files unavailable. Check the prepared transfer in Manual.',
  rules:'Invalid browser rules. Check browser.json or remove the local override.',
  layout:'The page layout changed. Check browser rules or use Manual.',
  timeout:'Timed out. Check the selected chat. Nothing will be resent automatically.',
  account:'No visible account menu or chat history. Expand the sidebar or repeat sign-in.',
  workspace:'Open Codex Cloud and select a workspace. A regular ChatGPT page is open.',
  editor:'Waiting for the Codex composer. Sign in and choose a Cloud workspace.',
  working:'Codex is working…',login:'For sign-in, pause, quit Quilldrop Chrome and choose Reinitialize.',
  uploading:'Waiting for Chrome to finish attaching all files…',
  button:'Waiting for the Send button… Quilldrop will click it automatically. Leave the draft unchanged.',
  response:'Codex replied without the expected result. Check the chat or switch to Manual.',
  setup:'Setup is unavailable. Check the invitation and signing status in Manual.',
  downloads:'Check access to Downloads and retry.'
 };
 let active=false,run=null;
 $('autoExplain').onclick=()=>$('autoHelp').showModal();
 const browser=newTransport();
 const presenter=createCheckPresenter(catalogs,navigator.language,async locale=>pinnedBuild?null:browser.step({kind:"catalog",locale}));
 const panel=$('healthPanel'),icon=$('inboxHealth');
 function inboxHealth(s,h,log=true){
  if(!s||!h)return;
  const code=s.awaitingFile&&s.overdue&&h.code==='healthy'?'overdue':h.code;
  const normal={
   healthy:['Watching '+s.inbox.label,'The folder was readable on the last scan. This does not confirm delivery.','Wait for a verified reply. Keep the original filename.'],
   busy:['Checking downloads','Several matching files arrived together. Older waiting files get a turn first.','Leave Quilldrop open while the queue drains.'],
   paused:['Paused','The inbox is stopped or switching folders.','Choose Check again during an open session.'],
   starting:['Starting','Checking folder access.','Wait for the first scan.']
  }[code];
  const issue=normal?null:presenter.error(code);
  if(log&&issue&&s.healthCode!==code)diagnostic('Downloads',issue.id+' · '+issue.title);
  if(log&&!issue&&s.healthCode&&s.healthCode!=='healthy'&&code==='healthy')diagnostic('Downloads','Folder readable · scan complete');
  s.healthCode=code;
  const [title,cause,fix]=normal||[issue.title,issue.cause,issue.fix];
  icon.hidden=false;
  icon.dataset.light=code==='healthy'?'green':code==='access'?'red':issue?'amber':'idle';
  icon.textContent=({green:'✓',amber:'!',red:'×',idle:code==='paused'?'Ⅱ':'…'})[icon.dataset.light];
  icon.title='Downloads health · '+title;icon.setAttribute('aria-label',icon.title);
  $('inboxSummary').textContent=title;
  $('healthStats').textContent=' · '+new Date(h.at).toLocaleTimeString()+(h.matched==null?'':' · '+h.matched+' matching · '+h.pending+' queued · '+h.elapsed+' ms');
  $('healthCode').textContent=issue?.id||'';
  $('healthWhy').textContent=cause;$('healthFix').textContent=fix;
  const kind=inboxKind(s);
  if(panel.open)checkFilename();
  const names=kind==='pair'?['pairing-reply.json','fingerprint.txt']:['reply-<number>.asc',...(kind==='closing'?['cleanup.asc']:[])];
  $('healthNames').textContent=s.awaitingFile||[...names,'status.txt'].map(n=>s.tag+'-'+n).join('\n');
  $('healthCheck').disabled=!s.engine||s.state===State.CLOSED&&!s.engine.status().hasKey;
 }
 function checkFilename(){
  const name=$("healthFilename").value;
  $("healthMatch").textContent=!name?"":session.provider.accepts(name,inboxKind(session))?"Matches this session and step. Contents still need verification.":/\.(part|crdownload|tmp)$/i.test(name)?"Incomplete download. Wait for Chrome to finish.":"Ignored. Check the session prefix, file type and step. Do not rename unrelated files.";
 }
 $("healthFilename").oninput=checkFilename;
 panel.onclose=()=>{$("healthFilename").value="";$("healthMatch").textContent=""};
 icon.onclick=()=>{inboxHealth(session,session?.inbox.health,false);if(!panel.open)panel.showModal()};
 $('healthClose').onclick=()=>panel.close();
 $('healthGuide').onclick=()=>{panel.close();$('inboxHelp').click()};
 $('healthCheck').onclick=async()=>{
  if(!panel.open||$('healthCheck').disabled)return;
  panel.close();await watch(false);
 };
 function diagnostic(area,text){
  const code=text.match(/^(?:TEST|ERROR)-[A-Z]+-[A-Z]+-\d{3}/)?.[0];
  events.push({area,code,result:code?.startsWith('TEST-')?text.split(' · ')[1]:undefined,at:new Date().toISOString(),ms:0,text:new Date().toISOString().slice(11,23)+' UTC  '+text});
  if(events.length>500)events.shift();
  $('autoDiagnostics').hidden=false;
  if($('autoDiagnostics').open)renderLog();
 }
 function explain(text,code){
  const {id,title,cause,fix}=presenter.error(code);
  const l=presenter.labels;
  $('errorId').textContent=id;
  $('problem').textContent=title;
  $('cause').textContent=cause;
  $('remedy').textContent=fix;
  [...$('autoHelp').querySelectorAll('h2,h3,button')].forEach((el,i)=>el.textContent=[l.what,l.why,l.how,l.close][i]);
  diagnostic('Errors',id+' · '+title+' · '+text);
 }
 const show=(text,error=false,code)=>{
  $('retryProof').hidden=$('retryProof').disabled=true;
  $('autoRecovery').hidden=!error||!active;
  $('autoPreviewHelp').hidden=true;
  if(error)explain(text,code);
  const status=$('autoStatus');
  if(status.textContent!==text)status.textContent=text;
  status.dataset.light=error?'red':'';
 };
 const next=$('autoNext'),back=$('autoPrevious'),finish=$('autoFinish');
 const pages=[
  ['Connect to Codex Cloud','Start opens a dedicated Chrome profile. On first use, sign in, then quit Chrome completely. On Mac, choose Chrome → Quit Google Chrome. Keep the reopened window open.'],
  ['Choose a chat','Use an empty composer in a Cloud workspace. Next lets you review before anything is sent.'],
  ['Review your chat','Quilldrop sends a short workspace check first. If it passes, Quilldrop sends the signed setup ZIP and a separate verification file.'],
  ['Pair with Codex','Keep Chrome open. Quilldrop checks for the reply automatically.'],
  ['Connection verified','Finish hides setup. Enter in Quilldrop sends messages and files to your paired chat.']
 ];
 const guidance=[
  'Start uses a separate Chrome profile and remembers it on this device. Reinitialize opens the same profile with automation off so you can sign in again. Quit that Chrome instance to resume.',
  'Choose New chat for a fresh conversation. For an existing chat, select it or paste its address or thread ID. Quilldrop checks the signed-in workspace before continuing.',
  'Start secure pairing sends a short test. Only a ready response allows Quilldrop to attach the ZIP and its verification file. A blocked check leaves both files local.',
  'The private preview connects Chrome to the receiver in this chat. Quilldrop checks the certificate and a signed proof tied to this invitation, chat and host. A second download confirms listener shutdown. Leave Chrome open and inspect any warnings.',
  'Finish hides setup. Enter sends to the displayed chat. End Session requests signed cleanup. A receipt covers the session directory. Chat history, uploads and memory may remain.'
 ];
 for(const [id,title] of Object.entries({autoNext:'Review this chat without sending',autoPrevious:'Go back before sending',autoFinish:'Hide setup and keep the connection open',autoStart:guidance[2],autoChat:guidance[1],autoURL:'Paste the chat address or thread ID',autoStop:'Stop scheduling actions. Check Chrome for any pending send.',autoTest:'Walk through login and confirm that the second window can reach Codex',retryDownload:'Request the missing file again in this chat'}))$(id).title=title;
 $('autoWhy').onclick=()=>{
  const dialog=$('stepHelp');
  dialog.querySelector('h2').textContent=pages[current-1][0];
  dialog.querySelector('p').textContent=guidance[current-1];
  dialog.showModal();
 };
 function browserLabel(product){
  const match=/^Chrome\/(\d+(?:\.\d+){1,3})$/.exec(product);
  $('autoBrowserVersion').textContent=match?'Chrome '+match[1]:
   product?'Chrome · Version unavailable':'Chrome · Not connected';
 }
 function bound(url,title=''){
  if(run)run.boundURL=url;
  const field=$('autoBoundChat');
  field.hidden=!threadPattern.test(url||'');
  field.textContent=field.hidden?'':'Chat · '+url;
  const name=$('autoChatName');
  const route=(run?.review?run.review.value:url||picker.value)?'existing chat':'new chat';
  name.textContent=title?title+' ('+route+')':route==='new chat'?'New chat':'Existing chat';
 }
 let current=0;
 function wizard(n,waiting=false){
  current=n;
  $('autoWhy').textContent=n===4?'Why is this here?':'What is this?';
  $('approvalFilm').hidden=n!==3&&n!==4;
  $('pairFilm').hidden=n!==4;
  $('autoPackage').hidden=n!==4||!!session?.projectURL;
  $('autoPackage').textContent='Setup ZIP pending · Checking prerequisites';
  $('automatic').classList.remove('compact');
  [...$('autoSteps').children].forEach((li,i)=>{
   li.classList.toggle('done',i+1<n);
   if(i+1===n)li.setAttribute('aria-current','step');else li.removeAttribute('aria-current');
  });
  $('wizardTitle').textContent=pages[n-1][0];
  $('wizardHint').textContent=pages[n-1][1];
  $('autoProgress').hidden=!waiting;
  $('autoElapsed').hidden=true;
  $('destinationFields').hidden=picker.disabled=$('autoURL').disabled=n!==2;
  $('autoSummary').hidden=n!==3;
  next.hidden=next.disabled=n!==2;
  back.hidden=back.disabled=n!==2&&n!==3;
  begin.hidden=begin.disabled=n!==3;
  finish.hidden=finish.disabled=n!==5;
 }
 back.onclick=()=>{
  if(!run||run.chosen||back.disabled)return;
  if(current===2)stop('Choose Start to check Chrome again.');
  else if(current===3){
   run.review=null;wizard(2);back.disabled=true;
   const c=run;
   setTimeout(()=>{if(c===run&&current===2)back.disabled=false},350);
   show('Choose a chat. No message sent.');
  }
 };
 next.onclick=()=>{
  if(!run||run.chosen||current!==2||next.disabled)return;
  const value=picker.value==='paste'?$('autoURL').value.trim():picker.value;
  if((!value&&picker.value==='paste')||(value&&!threadPattern.test(value.includes('/')?value:'https://chatgpt.com/local/'+value))){
   run.invalid=true;show(messages.wrong,true,'wrong');$('autoURL').focus();return;
  }
  run.invalid=false;run.review={value};
  $('autoSummary').textContent=value?'Existing chat · '+value:'New chat';
  wizard(3);show('Review the chat before sending.');
  // Next and Start secure pairing can occupy the same screen position.
  const review=run.review;
  begin.disabled=true;
  setTimeout(()=>{if(current===3&&run?.review===review){begin.disabled=false;begin.focus()}},350);
 };
 finish.onclick=()=>{
  if(!run?.connected||finish.disabled||$('review').open)return;
  finish.disabled=finish.hidden=true;
  $('automatic').classList.add('compact');
  $('body').focus();
 };
 function choose(c,ready){
  if(c.chosen||c!==run)return;
  if(!ready){c.review=null;c.invalid=false}
  const n=ready?(c.review?3:2):1;
  if(n!==current)wizard(n,!ready);
 }
 const api=protocols.select('api'),key=$('apiKey'),budget=$('apiBudget'),model=$('apiModel');
 const result=$('apiTLSResult'),storage=$('apiStorage');
 let saved=false,busy=false,tested='',known=false;
 const cents=()=>budget.validity.valid&&/^\d+(\.\d{1,2})?$/.test(budget.value)?Math.round(Number(budget.value)*100):0;
 function refreshAPI(){
  key.disabled=model.disabled=budget.disabled=$('apiTLS').disabled=busy;
  $('apiShow').disabled=busy||!key.value;
  $('apiSave').disabled=busy||!key.value;
  $('apiForget').disabled=busy||!saved;
  $('apiTest').disabled=busy||!saved||!!key.value;
  $('apiConnect').disabled=$('apiTest').disabled||tested!==model.value||cents()<10;
  key.placeholder=saved?'Paste a replacement key':'Paste your API key';
  $('apiSave').textContent=saved?'Replace key':'Save securely';
  storage.textContent=saved?'Saved in your system keyring. The saved key cannot be shown.':'Uses macOS Keychain or Linux Secret Service.';
 }
 function mask(){key.type='password';$('apiShow').textContent='Show'}
 function clearKey(){key.value='';mask();refreshAPI()}
 for(const event of ['copy','cut','dragstart','drop'])key.addEventListener(event,e=>{e.stopPropagation();e.preventDefault()});
 key.onpaste=e=>e.stopPropagation();
 key.onkeydown=e=>{e.stopPropagation();if(e.key==='Escape')clearKey()};
 key.oninput=()=>{if(!key.value)mask();refreshAPI()};
 window.addEventListener('blur',mask);
 window.addEventListener('pagehide',clearKey);
 $('apiShow').onclick=()=>{if(key.type==='text')mask();else{key.type='text';$('apiShow').textContent='Hide'}};
 model.onchange=()=>{tested='';result.textContent='Test access to the selected model.';refreshAPI()};
 budget.oninput=refreshAPI;
 const errors={storage:'Unlock your system keyring and try again.',invalid:'Check the key format and try again.',auth:'OpenAI rejected the key.',access:'Model access denied or unavailable.',quota:'OpenAI reported a usage or rate limit.',missing:'Save a key first.',cleanup:'Container deletion unconfirmed. Check your OpenAI account.',execution:'The receiver command was not confirmed.',artifact:'Receiver files were unavailable.',metadata:'Unexpected container or file details.'};
 async function apiAction(action){
  if(busy)return;
  busy=true;refreshAPI();
  const status=action==='status';
  if(!status)result.textContent=action==='pair'?'Testing a temporary receiver…':'Checking…';
  try{
   if(action==='tls'){
    await api.checkCertificate();
    result.textContent='Certificate allowed by current TLS policy. Review any warning above.';
   }else if(action==='test'){
    tested='';
    if(await api.control('test',{model:model.value})!==true)throw Error();
    tested=model.value;result.textContent='Model access confirmed. Review any TLS warning above.';
   }else if(action==='pair'){
    const amount=cents();budget.value='0.00';
    await api.testPairing(model.value,amount);
    result.textContent='Pairing proof verified. Container deleted. Receiver identity remains unverified.';
   }else{
    tested='';
    const pending=api.control(action,action==='save'?{key:key.value}:{});
    clearKey();
    saved=await pending===true;known=true;
    if(!status)result.textContent=saved?'Key saved. Test the connection before pairing.':'Key removed from this device.';
   }
  }catch(e){
   if(['save','forget','status'].includes(action)){
    saved=known=false;clearKey();
    if(!status)try{saved=await api.control('status')===true;known=true}catch{}
   }
   result.textContent=typeof e==='string'&&Object.hasOwn(errors,e)?errors[e]:'Check failed. Review network and TLS settings. No automatic retry.';
  }finally{busy=false;refreshAPI()}
 }
 for(const [id,action] of Object.entries({apiSave:'save',apiForget:'forget',apiTest:'test',apiConnect:'pair',apiTLS:'tls'})){
  $(id).onclick=()=>apiAction(action);
 }
 const connectionTabs=[$('chromeTab'),$('apiTab')];
 function chooseConnection(tab){
  connectionTabs.forEach(t=>{
   const selected=t===tab;
   t.tabIndex=selected?0:-1;
   t.setAttribute('aria-selected',String(selected));
   $(t.getAttribute('aria-controls')).hidden=!selected;
  });
  const strategy=protocols.select(tab===$('apiTab')?'api':'cdp');
  if(tab!==$('apiTab')){clearKey();budget.value='0.00';refreshAPI()}else if(!known)apiAction('status');
  $('apiReadiness').textContent='Test the connection, then authorize at least USD 0.10 for one paid handshake. This estimate is not a billing cap. No chats or personal files are sent.';
  $('autoStatus').hidden=!active||!!strategy.blocked;
 }
 for(const tab of connectionTabs){
  tab.onclick=()=>chooseConnection(tab);
  tab.onkeydown=e=>{
   if(!['ArrowLeft','ArrowRight','Home','End'].includes(e.key))return;
   e.preventDefault();
   const next=e.key==='Home'?0:e.key==='End'?1:1-connectionTabs.indexOf(tab);
   connectionTabs[next].click();
   connectionTabs[next].focus();
  };
 }
 function controls(mode){
  $('connectionTabs').hidden=mode!=='idle'||!!session?.projectURL||session?.state===State.CLOSED;
  chooseConnection($('chromeTab'));
  $('manualSign').hidden=launch.hidden=mode!=='idle';pause.hidden=pause.disabled=mode==='idle';
  launch.disabled=$('manualSign').disabled=$('autoTest').disabled=mode!=='idle';
  if(session?.state===State.CLOSED){launch.hidden=launch.disabled=$('manualSign').hidden=$('manualSign').disabled=$('autoTest').disabled=true}
  launch.textContent=session?.projectURL?'Reconnect Chrome':'Start';
  $('autoSetup').hidden=!!session?.projectURL||mode==='running';
  $('autoAdvanced').hidden=mode!=='idle';
  $('useTest').disabled=mode!=='idle';
  if(mode==='idle'||mode==='launch')browserLabel();
  $('autoRules').hidden=mode==='running';
  wizard(mode==='running'?4:1,mode!=='idle');
  if(session?.state===State.CLOSED)$('automatic').classList.add('compact');
 }
 function stop(reason,error=false,code){
  $('manualOffer').hidden=true;run?.continueChat?.();$('autoPrompt').hidden=true;run?.cancelRetry?.();$('retryProof').onclick=null;
  $('retryDownload').hidden=true;$('loginGuide').close();run=null;$('enterAction').textContent='Enter to prepare';controls('idle');show(reason,error,code);
 }
 function select(on){
  if(on&&session?.exporting)return;
  active=on;
  if(session?.automaticChecks&&!$('tests').hidden){
   (on?$('autoChecks'):$('thread')).append($('tests'));
   $('tests').querySelector('summary').textContent=on?'Optional questions':'Checks';
  }
  document.body.classList.toggle('automatic',on);
  $('automatic').hidden=$('autoStatus').hidden=!on;
  basic.setAttribute('aria-pressed',String(!on));automatic.setAttribute('aria-pressed',String(on));
  $('scroll').scrollTop=0;
  if(!on)stop('');
  else if(!run)stop(session?.state===State.CLOSED?'Session closed. Choose New Chat to start again.':'Ready to open a dedicated Chrome window.');
 }
 $('modeSwitch').hidden=false;
 basic.onclick=()=>select(false);automatic.onclick=()=>select(true);
 pause.onclick=()=>stop('Paused. Inspect any pending send in Chrome. Manual keeps your session.');
 function selection(){
  const value=picker.value==='paste'?$('autoURL').value.trim():picker.value;
  return value&&!value.includes('/')?'https://chatgpt.com/local/'+value:value;
 }
 picker.onchange=()=>{$('autoURL').hidden=picker.value!=='paste';bound()};
 $('autoURL').oninput=()=>bound();
 function check(c){if(c!==run||c.s!==session)throw 'cancelled'}
 // Only replies bound to a setup question can supply free text. No drafts or chat history.
 const events=[];
 let environment={};
 const closeReport=SSCReport.install({events,presenter,context:()=>environment});
 function renderLog(){
  const filter=$('autoFilter').value,log=$('autoLog');
  const rows=events.filter(row=>!filter||row.area===filter);
  const totals=new Map();
  for(const r of rows)totals.set(r.area,(totals.get(r.area)||0)+r.ms);
  $('autoStats').textContent=rows.length+' events · call time (ms) · '+Array.from(totals,([area,ms])=>area+' '+Math.round(ms)).join(' / ');
  const follow=log.scrollHeight-log.scrollTop-log.clientHeight<12;
  log.textContent=rows.map(r=>r.text).join('\n');
  if(follow)log.scrollTop=log.scrollHeight;
 }
 $('autoFilter').onchange=renderLog;
 $('autoClear').onclick=()=>{events.length=0;closeReport();renderLog()};
 function record(c,kind,result,start=performance.now(),failed=false){
  if(c!==run)return;
  const now=performance.now(),ms=Math.max(0,now-start);
  const area=failed||kind==='stopped'?'Errors':({probe:'Page',pages:'Page',bind:'Page',stage:'Send',send:'Send',preflight:'Response',connect:'Response',proof:'Verification',ack:'Verification',collect:'Downloads'})[kind]||'Browser';
  const code=typeof result==='string'?result:result?.state;
  const state=/^[a-zA-Z]{1,28}$/.test(code||'')?code:'completed';
  const field=result?.check;
  const detail=['user','reference','assistant','order','editor','send','enabled','filename','matched','attachment','draft','text'].includes(field)?' · '+field:'';
  const event=kind+' · '+state+detail+(Number.isInteger(result?.count)?' · found '+result.count:'');
  if(kind!=='pages'&&kind!=='stopped')c.lastCheck=event;
  c.times??=new Map();
  let t=c.times.get(kind);
  if(!t||t.event!==event)t={event,count:0,start};
  c.times.set(kind,t);
  t.count++;
  const reply=['preflight','connect','collect'].includes(kind)?result?.answer||result?.line||result?.activity||(result?.state==='blocked'?'QD_BLOCKED_1 '+result.code:''):
    result?.state==='blocked'?'QD_BLOCKED_1 '+result.code:'';
  if(t.count>1&&t.previous===reply&&events.includes(t.row)&&!failed&&['probe','pages','collect','connect','preflight','signed','closed','bind','send'].includes(kind)&&state!=='submitted'){
   t.row.ms+=ms;t.row.repeats=(t.row.repeats||1)+1;
   return;
  }
  const answer=reply;
  t.previous=reply;
  const row=new Date().toISOString().slice(11,23)+' UTC  +'+Math.round(now-c.started)+' ms  '+area+' / '+event+
    ' · '+Math.round(ms)+' ms'+
    (answer?'\nCodex replied\n'+answer+'\n':'');
  t.row={area,ms,text:row,at:new Date().toISOString(),step:kind,result:state+detail,elapsed:Math.round(now-c.started),dom:result?.dom,answer:!!answer,reply:answer};
  events.push(t.row);
  if(events.length>500){
   const index=events.findIndex(r=>!r.answer);
   events.splice(index<0?0:index,1);
  }
  $('autoDiagnostics').hidden=false;
  if($('autoDiagnostics').open)renderLog();
 }
 $('autoDiagnostics').ontoggle=()=>{if($('autoDiagnostics').open)renderLog()};
 function outcome(id,value){
  const item=presenter.set(id,value);
  diagnostic('Checks',id+' · '+value+' · '+item.name);
  const list=$('checkList'),model=presenter.model();
  list.replaceChildren();
  for(const {id,name,status,mark} of model.rows){
   const row=document.createElement('div'),badge=document.createElement('b');
   row.title=row.dataset.code=id;
   badge.textContent=mark+' · ';
   badge.style.color={PASS:'#155d50',FAIL:'#a42516',UNKNOWN:'#805200',EXPECTED:'#415c75'}[status];
   row.append(badge,name);list.append(row);
  }
  $('autoChecks').hidden=false;
  $('autoChecks').querySelector('summary').textContent=model.summary;
 }
 function report(s,result){
  if(s!==session||!s.automaticChecks)return;
  presenter.agentIds.forEach((id,i)=>outcome(id,result?.results[i]||'UNKNOWN'));
 }
 function resetChecks(){presenter.reset();$('checkList').replaceChildren();$('autoChecks').hidden=true}
 function completed(c,label,start,area){
  check(c);
  const message=label+' completed in '+Math.round(performance.now()-start)+' ms';
  $('autoTask').hidden=false;$('autoTask').textContent=message;
  events.push({area,step:label,at:new Date().toISOString(),elapsed:Math.round(performance.now()-start),ms:0,text:new Date().toISOString().slice(11,23)+' UTC  '+message});
  if(events.length>500)events.shift();
  if($('autoDiagnostics').open)renderLog();
 }
 // Preserve the live session, file watcher and existing outbox. Recheck only
 // browser state. Never replay a submission, even after an ambiguous click.
 function offerManual(c,e){
  if(c!==run||c.s!==session||c.s.state===State.CLOSED)return;
  c.suspended=true;
  c.more=c.viewer=c.menu=null;
  outcome('TEST-SESSION-CONNECTION-001','UNKNOWN');
  $('enterAction').textContent='Enter to prepare';
  show('Automatic paused. Browse manually in the same chat, or check it again. Your session is still open. Check for a pending send first.',true,e);
  $('autoStatus').dataset.light='yellow';
  $('manualOffer').hidden=false;
  $('checkChat').disabled=false;
 }
 $('browseManually').onclick=()=>{
  if(!run?.suspended)return;
  select(false);
  notice('Manual mode. Review the same chat before dragging any pending transfer.');
 };
 $('checkChat').onclick=async()=>{
  const c=run;
  if(!c?.suspended||c.rechecking||c.s.busy||c.s.state===State.CLOSED)return;
  c.rechecking=true;$('checkChat').disabled=true;
  try{
   if(c.url!==c.s.projectURL||!threadPattern.test(c.url))throw 'changed';
   const r=await call(c,'probe');
   if(r.state!=='ready')throw r.state==='moved'?'changed':r.state;
   if(c.s.state===State.CLOSED||!c.s.inbox.active||c.s.blocked)throw 'downloads';
   c.suspended=false;c.layoutMisses=0;
   $('manualOffer').hidden=true;
   $('enterAction').textContent='Enter to send';
   outcome('TEST-SESSION-CONNECTION-001','PASS');
   show('Chat verified. Nothing was resent. Review any pending transfer.');
  }catch(e){fail(c,e)}
  finally{c.rechecking=false}
 };
 function fail(c,e){
  if(c!==run)return;
  record(c,'stopped',e);
  if(c.connected&&['layout','changed','wrong','draft','ambiguous','uploadError','multiple','editor','account','workspace','button','response','timeout','attention','network','login'].includes(e)){
   offerManual(c,e);return;
  }
  outcome(c.connected?'TEST-SESSION-CONNECTION-001':['TEST-BROWSER-SESSION-001','TEST-BROWSER-CHAT-001','TEST-BROWSER-CHAT-001','TEST-PAIRING-PROOF-001','TEST-SESSION-CONNECTION-001'][current-1],['timeout','response','closed','network'].includes(e)?'UNKNOWN':'FAIL');
  const context=e==='timeout'&&c.lastCheck?' Last check · '+c.lastCheck+'. See Diagnostics or switch to Manual.':'';
  stop((messages[e]||'Automatic paused. Check Chrome and continue in Manual.')+context,true,e);
  if(e==='closed'||e==='tab')launch.textContent='Restart Chrome & reconnect';
 }
 async function call(c,kind,extra={}){
  check(c);
  const start=performance.now();
  let result;
  try{result=await c.s.provider.step({kind,structure:true,displayTitle:true,target:c.target,url:c.url,tag:c.s.tag,requestId:c.s.autoRequestId,...extra})}
  catch(e){record(c,kind,e,start,true);throw e}
  check(c);
  if(result?.chatTitle&&threadPattern.test(c.url)&&c.boundURL===c.url){
   bound(c.url,result.chatTitle);
  }
  record(c,kind,['open','rules'].includes(kind)?null:result,start);
  return result;
 }
 $('autoFocus').onclick=async()=>{
  const c=run;
  if(!c?.continueChat||$('autoFocus').disabled)return;
  $('autoFocus').disabled=true;
  try{if((await call(c,'focus')).state!=='focused')throw 'changed'}
  catch(e){fail(c,e)}
  finally{$('autoFocus').disabled=false}
 };
 $('autoResume').onclick=()=>{
  if(!run?.continueChat||$('autoResume').disabled)return;
  $('autoResume').disabled=true;run.continueChat();
 };
 async function attention(c,reference,reason){
  check(c);
  const start=performance.now();
  if(current===4){
   $('wizardHint').textContent='Paused. Check Codex, then choose Resume to recheck this chat.';
   $('autoPackage').hidden=true;
  }
  $('autoPrompt').hidden=false;$('autoResume').disabled=false;
  $('autoProgress').hidden=$('autoElapsed').hidden=true;
  show(reason==="reference"?"The reply did not match "+c.s.autoRequestId+". Check Codex. Resume rechecks without sending.":c.viewer?'Check the file preview in Codex. Save the expected file to Downloads, then choose Resume.':'Needs your attention. Check Codex, then choose Resume. Nothing will be resent.');
  await new Promise(resolve=>{
   c.continueChat=resolve;
   $('autoFocus').click();
  });
  check(c);c.continueChat=null;
  if(current===4){
   $('wizardHint').textContent=pages[3][1];
   $('autoPackage').hidden=!!c.s.projectURL;
  }
  $('autoPrompt').hidden=true;
  c.userWait=(c.userWait||0)+performance.now()-start;
  c.resumeReference=reference;
  show('Rechecking the same chat…');
  if(!c.connected)$('autoProgress').hidden=false;
 }
 const sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms));
 async function poll(c,fn,seconds=180){
  const started=performance.now(),before=c.userWait||0;
  const elapsed=()=>performance.now()-started-((c.userWait||0)-before);
  do{
   check(c);
   if(!$('autoProgress').hidden){
    $('autoElapsed').hidden=false;
    $('autoElapsed').textContent=Math.floor(elapsed()/1000)+' s elapsed · '+seconds+' s limit for this check';
   }
   const result=await fn();
   if(result){if(c===run)$('autoElapsed').hidden=true;return result}
   await sleep(900);
  }while(elapsed()<seconds*1000);
  throw 'timeout';
 }
 function choices(urls){
  const current=picker.value;
  const options=[...new Set(urls.filter(x=>threadPattern.test(x)))];
  if(current&&current!=='paste'&&!options.includes(current))options.unshift(current);
  if(options.join()===picker.dataset.list)return;
  picker.dataset.list=options.join();
  picker.replaceChildren(new Option('New chat',''),new Option('Existing chat · enter address or ID','paste'),
   ...options.map(u=>new Option('Existing · '+u.split('/').pop(),u)));
  picker.value=current;
 }
 async function discover(c){
  await poll(c,async()=>{
   const pages=await call(c,'pages');
   if(c.chosen)return true;
   const page=pages.find(p=>p.id===c.target);
   if(!page)throw 'tab';
   const urls=pages.map(p=>p.url);
   if(page.url)c.url=page.url;
   let r;
   const selected=selection();
   try{ r=await call(c,'probe',threadPattern.test(selected)?{selectedChat:selected}:{});c.transitions=0 }
   catch(e){if(c.chosen)return true;choose(c,false);if(e==='changed'&&(c.transitions=(c.transitions||0)+1)<10){show('Waiting for Codex navigation…');return false}throw e}
   if(c.chosen)return true;
   if(r.state==='network')throw 'network';
   if(r.state==='ambiguous')throw 'ambiguous';
   choices(urls.concat(r.history||[]));
   if(r.state==='ready'&&r.selectedTitle&&selected===selection()){
    c.selection={url:selected,title:r.selectedTitle};
    $('autoChatName').textContent=r.selectedTitle+' (existing chat)';
   }
   if(r.state!=='ready'||(!c.review&&!c.invalid))show(r.state==='ready'?'Certificate verified. Codex detected. Keep Chrome open. Choose a chat and check prerequisites.':messages[r.state]||'Waiting for Codex Cloud…');
   if(current===1&&r.state==='ready'){outcome('TEST-BROWSER-SESSION-001','PASS');completed(c,'Chrome and Codex check',c.started,'Browser')}
   if(current!==1&&r.state!=='ready')outcome('TEST-BROWSER-SESSION-001','UNKNOWN');
   choose(c,r.state==='ready');
   return false;
  },900);
 }
 const modal=$('loginGuide'),previewWait=$('previewWait');
 previewWait.oncancel=e=>e.preventDefault();
 let profiles;const loadProfiles=()=>profiles??=browser.step({kind:'profiles'}).then(p=>{
  $('profileRow').hidden=!p.available&&!p.selected;
  $('useTest').checked=!!p.selected;
  return true;
 }).catch(()=>false);
 function step(number,title,text,wait='',retry=false){
  $('loginStep').textContent=number;
  $('loginTitle').textContent=title;
  $('loginText').textContent=text;
  $('loginWait').textContent=wait;
  $('loginCheck').hidden=!retry;
  if(!modal.open)modal.showModal();
 }
 $('loginCheck').onclick=()=>{
  if(run)run.confirmed=true;
  $('loginWait').textContent='Checking again… If Chrome is still running, quit it completely. Quilldrop will keep checking.';
 };
 $('loginCancel').onclick=()=>stop('Setup stopped. Quit the dedicated Chrome instance before repeating the test.');
 modal.oncancel=e=>{e.preventDefault();$('loginCancel').click()};
 $('browserTools').hidden=false;
 $('browserTest').onclick=()=>{select(true);startBrowser(true,true)};
 $('autoTest').onclick=()=>startBrowser(true,true);
 $('manualSign').onclick=()=>startBrowser(true,false);
 launch.onclick=()=>startBrowser(false,false);
 async function startBrowser(manual,guided){
  if($('apiTab').getAttribute('aria-selected')==='true'||run||!active||session?.exporting||session?.state===State.CLOSED)return;
  const c=run={started:performance.now(),s:session,url:home,seen:session.autoSeen??=new Set()};
  if(!c.s.projectURL)resetChecks();
  bound(c.s.projectURL);$('autoTask').hidden=true;
  controls('launch');show('Starting Chrome and waiting for the browser…');
  try{
   await presenter.ready;check(c);
   if(!c.s?.tag)throw 'setup';
   if(manual||guided)step('Step 1 of 2','Preparing Chrome…','Wait for the dedicated Chrome window. Your usual browser can stay open.');
   if(!await loadProfiles())throw 'profile';
   const local=pinnedBuild?null:await call(c,"rules");
   let policy;
   try{
    policy=local===null?{settings:QDRules.browserSettings(defaults),status:'Bundled rules'}:{settings:QDRules.browserSettings(local),status:'Local rules'};
    if(policy.settings.revision<defaults.revision)throw Error();
   }catch{throw 'rules'}
   check(c);
   environment={contentRevision,ruleRevision:policy.settings.revision,ruleSource:policy.status,route:c.s.projectURL?'existing':'new',profile:$('useTest').checked?'test':'dedicated'};
   $('autoRules').textContent='Browser rules v1 · Revision '+policy.settings.revision+' · '+policy.status;
   const ready=await call(c,'prepare',{test:$('useTest').checked,manual});
   if(!ready){
    step('Step 1 of 2 · Automation off','Sign in, then quit Chrome',
     'Sign in to ChatGPT in the new window. Once you see your account, choose Chrome → Quit Google Chrome on Mac or choose Exit on Linux. Closing one tab won’t quit Chrome.',
     'Waiting for Chrome to quit. Quilldrop will reopen the same profile automatically. If sign-in fails, cancel here before quitting.',true);
    await poll(c,()=>call(c,'signed',{confirmed:!!c.confirmed}),900);
   }
   if(modal.open)step('Step 2 of 2','Reopening Chrome…','Wait for Codex Cloud to appear in the same profile.');
   const opened=await call(c,'launch',{rules:policy.settings});
   environment.browser=opened.product||'unknown';environment.reused=!!opened.reused;
   browserLabel(environment.browser);
   c.target=opened.target;
   if(guided){
    let passed=false,previous='';
    await poll(c,async()=>{
     if(await call(c,'closed'))return true;
     let r;
     try{r=await call(c,'probe')}catch(e){
      if(e!=='tab'&&e!=='closed')throw e;
      if(previous!=='closing')step('Step 2 of 2','Waiting for Chrome to quit','Use ⌘Q on Mac or Exit on Linux to finish the test.');
      previous='closing';
      return false;
     }
     if(r.state==='moved'){passed=false;previous='';c.url=r.url;step('Step 2 of 2','Checking the new page…','Keep Chrome open until the check finishes.');return false}
     passed=r.state==='ready';
     if(previous!==r.state){
      previous=r.state;
      step('Step 2 of 2 · Test only',passed?'Codex detected. Quit again.':'Checking Codex Cloud…',
       passed?'Quilldrop verified the chatgpt.com certificate and found sign-in indicators and a usable composer. Quit this Chrome instance with ⌘Q on Mac or Exit on Linux.':
       r.state==='login'?'Sign-in required. Quit Chrome and repeat the test.':messages[r.state]||'Waiting for the Codex page…',
       'Waiting for the second quit. Use ⌘Q or Exit to finish. This test sends no messages or files.');
     }
     return false;
    },900);
    check(c);
    stop(passed?'Test passed. Choose Start and leave it open for transfers.':'Test incomplete. No usable Codex session detected before Chrome quit. Repeat sign-in.',!passed);
    return;
   }
   modal.close();
   show(opened.reused?'Reusing Quilldrop Chrome…':'Opening Codex Cloud…');
   if(c.s.projectURL){
    controls('running');
    await destination(c,c.s.projectURL);
    await monitor(c);return;
   }
   controls('choose');begin.disabled=true;
   await discover(c);
  }catch(e){fail(c,e)}
 };
 async function destination(c,value){
  if(!value&&c.url==='https://chatgpt.com'&&c.target){
   const status=await call(c,'probe');
   if(status.state!=='ready')throw status.state;
   return;
  }
  if(!value)value=home;
  if(!value.includes('/'))value='https://chatgpt.com/local/'+value;
  if(value!==home&&!threadPattern.test(value))throw 'wrong';
  const pages=await call(c,'pages');
  const existing=pages.find(p=>p.url===value);
  c.target=existing?.id||await call(c,'open',{url:value});
  c.url=value;
  if(threadPattern.test(value))$('challengeURL').value=value;
  await poll(c,async()=>{
   const r=await call(c,'probe');
   if(r.state==='ready')return true;
   if(r.state==='network')throw 'network';
   if(r.state==='moved'&&value===home&&!threadPattern.test(r.url)){c.url=r.url;return false}
   if(!['login','account','workspace','editor','working'].includes(r.state))throw 'changed';
   show(messages[r.state]);return false;
  },600);
 }
 function newReference(){return "QD-"+crypto.randomUUID().replaceAll("-","").slice(0,20)}
 async function transfer(c,file){
  const start=performance.now();
  const requestId=file.requestId||newReference();
  const prompt=requestId+"\nBegin every response with the exact ID above on its own line, including questions, errors and file replies. Put the requested result below it.\n"+file.prompt;
  const data={session:c.s.id,batch:file.kind==="end"?"End":file.number||"Setup",names:file.parts.map(p=>p.name),requestId,prompt};
  show(file.parts.length?'Attaching '+file.parts.length+' file(s) in Chrome…':'Preparing the prerequisite check…');
  diagnostic('Send','Preparing '+file.parts.length+' attachment(s)');
  Object.assign(events.at(-1),{step:'prepare',parts:file.parts.length,bytes:file.parts.reduce((n,p)=>n+(p.blob?.size||0),0)});
  const staged=await call(c,'stage',data);
  if(staged.state!=='staged')throw staged.state;
  await sleep(500);
  await poll(c,async()=>{
   const r=await call(c,'send',data);
   if(r.state==='submitted'){c.s.autoRequestId=requestId;c.resumeReference=null;c.times.get('send').row.sent=data.prompt;c.more=c.viewer=c.menu=null;c.lastSent=c.s.autoReference=data.names[0]||'';show('Sent. Waiting for Codex to respond…');return true}
   if(!['uploading','button'].includes(r.state))throw r.state;
   show(messages[r.state]);return false;
  },file.parts.length?180:45);
  completed(c,!file.parts.length?'Prerequisite send':file.kind==='end'?'Cleanup request':file.number?'Message send':'Setup upload and send',start,'Send');
 }
 async function response(c,kind,setup){
  const start=performance.now();
  let attempts=0,unrecognized=0;
  return poll(c,async()=>{
   if(c.s.state===State.ISSUE){stop(c.s.retryReason||'Check setup in Manual.',true);throw 'cancelled'}
   // A new chat can change location between Target.getTargets and the DOM check.
   // Retry only the read. Binding still requires the unique reference in this tab.
   let r;
   try{r=await call(c,kind,{setup,resume:c.resumeReference===setup,diagnostics:true,seen:[...c.seen]})}
   catch(e){if(e!=='changed')throw e;r={state:'wrong'}}
   if(kind==='preflight'&&!threadPattern.test(c.url)&&r.state==='wrong'&&++attempts<12){
    show('Checking the new chat address…');return false;
   }
   if(r.state==='attention'&&r.check==='approval'){
    show('Codex needs approval. Review the command in Chrome. Pairing will continue automatically.');
    return false;
   }
   if(r.state==='attention'||r.state==='response'){
    if(r.state==='attention'||++unrecognized>=10){
     unrecognized=0;
     await attention(c,setup,r.check);
     return false;
    }
   }else unrecognized=0;
   if(r.state==='login'&&!threadPattern.test(c.url)){
    show('Waiting for the new chat address…');return false;
   }
   if(r.state==='report'){c.seen.add(r.name);show('Checking the receiver’s status file…');return false}
   if(r.state==='moved'&&kind==='preflight'&&!threadPattern.test(c.url)&&threadPattern.test(r.url)){
    const binding=await call(c,'bind',{url:r.url,setup});
    if(binding.state==='bound'){show('Chat verified. Waiting for the prerequisite result…');c.url=r.url;bound(c.url);$('challengeURL').value=r.url}
    else if(++attempts>=45)throw 'timeout';
    else show('Checking the latest message for the test reference… Expand it in Chrome if collapsed.');
    return false;
   }
   if(r.state==='connect'||r.state==='status'){completed(c,kind==='connect'?'Receiver response':'Prerequisite response',start,'Response');return r}
   if(r.state==='network'||r.state==='ambiguous')throw r.state;
   if(r.state==='blocked')throw r.code;
   if(!['waiting','login','working','response'].includes(r.state))throw 'changed';
   show(r.state==='working'||r.state==='waiting'?(kind==='preflight'?'Checking Cloud, shell, Java, storage and preview…':'Waiting for the receiver to start…'):messages[r.state]);
   return false;
  },600);
 }
 begin.onclick=pair;
 async function pair(){
  const c=run;if(!c||c.chosen||begin.disabled||begin.hidden)return;
  c.chosen=true;controls('running');
  const s=c.s;
  try{
   if(s.busy||s.state!==State.WAIT||!s.last?.prompt||$('copyIntro').disabled)throw 'setup';
   const file=s.last;
   const value=c.review.value;environment.route=value?'existing':'new';
   show('Waiting for the selected Cloud chat…');
   const start=performance.now();
   await destination(c,value);completed(c,'Chat selection',start,'Page');
   bound(c.url,c.selection?.url===c.url?c.selection.title:'');
   outcome('TEST-BROWSER-CHAT-001','PASS');
   const marker=newReference();
   await transfer(c,{parts:[],requestId:marker,prompt:'Quilldrop. Require a real Codex Cloud CODEX_THREAD_ID UUID (keep private) or stop with QD_BLOCKED_1 CODEX.\nGroup related read-only checks when practical. Avoid redundant commands. Keep both stdin calls separate. Respect all approval requests and wait for the user when required.\n'+agentContent.automatic.replaceAll('{storageRoot}',s.storageRoot)});
   const result=await response(c,'preflight',marker);
   const parsed=codex.parseStatus(result.line);
   s.reportedVersions=parsed?.reportedVersions;
   outcome('TEST-PAIRING-WORKSPACE-001',parsed?.kind==='ready'?'PASS':parsed?.reason==='UNKNOWN'?'UNKNOWN':'FAIL');
   if(parsed?.kind!=='ready'){c.preflightBlocked=true;throw parsed?.reason||'response'}
   if(!threadPattern.test(c.url)||file!==s.last||s.state!==State.WAIT)throw 'changed';
   workspaceReady(s,true);s.workspaceCheck=false;
   show('Prerequisites passed. Sending signed setup…');
   $('autoPackage').textContent='Prerequisites passed · Attaching setup ZIP';
   // Keep the independent verification material outside the ZIP. Bind it to this turn.
   const bytes=new TextEncoder().encode(file.prompt);
   const hash=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),b=>b.toString(16).padStart(2,'0')).join('');
   const verify={name:s.tag+'-Verify-'+hash.slice(0,16)+'.txt',blob:new Blob([bytes],{type:'text/plain'})};
   check(c);
   await s.provider.publish({session:s.id,batch:'Setup',parts:[verify]});
   check(c);
   if(file!==s.last||s.state!==State.WAIT)throw 'changed';
   await transfer(c,{parts:[...file.parts,verify],prompt:'Pair Quilldrop using '+file.parts[0].name+'. First verify '+verify.name+' (SHA-256 '+hash+'). Stop on mismatch. Follow that file to verify the ZIP before opening. Only after verification, review Receiver.java and follow README.txt.'});
   c.s.automaticChecks=true;outcome('TEST-PAIRING-UPLOAD-001','PASS');
   $('autoPackage').textContent='Setup ZIP submitted · Waiting for receiver proof';
   const reply=await response(c,'connect',file.parts[0].name);
   if(!connectPattern.test(reply.line)||file!==s.last||s.state!==State.WAIT||s.busy)throw 'changed';
   $('challengeURL').value=c.url;$('challengeConfig').value=reply.line;
   viewPairing(true);refreshChallenge();
   while(true){
    c.proofError=null;
    s.automaticProof={async collect(config){
     const start=performance.now(),kind=config.startsWith('ACK ')?'ack':'proof';
     show(kind==='ack'?'Proof verified. Checking listener shutdown…':'Waiting for proof. Sign in to the private preview in Chrome if asked.');
     $('previewAction').textContent=kind==='ack'?'Waiting for the preview shutdown receipt.':'Waiting for the private preview to provide a signed proof.';
     previewWait.showModal();
     const tick=()=>{
      const elapsed=Math.floor((performance.now()-start)/1000);
      previewWait.querySelector('progress').value=elapsed;
      $('previewTime').textContent=elapsed+' s elapsed · 60 s download window';
      $('autoElapsed').hidden=false;
      $('autoElapsed').textContent=Math.floor((performance.now()-start)/1000)+' s elapsed · 60 s download window';
     };
     tick();
     const interval=setInterval(tick,1000);
     try{
      const result=await s.provider.collect(config);
      const error=['closed','settings','browser','network','tls','issuer','access','timeout','time','pin','binding','failed','file'].includes(result);
      if(error)c.proofError=result==='network'?'previewNetwork':result;
      record(c,kind,error?result:null,start,error);
      if(result==='closed'||result==='browser')c.disconnected=true;
      return result;
     }catch(e){record(c,kind,e,start,true);throw e}
     finally{clearInterval(interval);previewWait.close();$('autoElapsed').hidden=true}
    }};
    basic.disabled=pause.disabled=true;
    const verifyStart=performance.now();
    try{await $('challengeRun').onclick()}finally{s.automaticProof=null;basic.disabled=pause.disabled=false}
    check(c);
    outcome('TEST-PAIRING-PROOF-001',s.state===State.CHAT?'PASS':['timeout','access','time','previewNetwork','closed'].includes(c.proofError)?'UNKNOWN':'FAIL');
    if(s.state===State.CHAT){
     outcome('TEST-PAIRING-PROOF-002',s.engine.requiresPin?'PASS':'UNKNOWN');
     outcome('TEST-PAIRING-PROOF-003',s.shutdownVerified?'PASS':s.blocked?'FAIL':'UNKNOWN');
     outcome('TEST-PAIRING-FILES-001',s.pairFilesRemoved?'PASS':'UNKNOWN');
     if(!s.blocked&&!c.proofError)completed(c,'Pairing',verifyStart,'Verification');
     break;
    }
    if(!['timeout','time','access','previewNetwork'].includes(c.proofError)){
     stop($('challengeStatus').textContent,true,c.proofError||'failed');
     if(c.disconnected)launch.textContent='Restart Chrome & reconnect';
     return;
    }
    const expired=['timeout','time'].includes(c.proofError);
    show($('challengeStatus').textContent,true,expired?'previewWait':c.proofError);
    $('autoPreviewHelp').hidden=c.proofError!=='timeout';
    $('autoProgress').hidden=true;
    const retry=$('retryProof');
    retry.hidden=retry.disabled=false;
    await new Promise(resolve=>{
     c.cancelRetry=resolve;
     retry.onclick=()=>{if(c===run&&!retry.disabled){retry.disabled=true;resolve()}};
    });
    check(c);
    retry.onclick=null;c.cancelRetry=null;
    if(file!==s.last||s.state!==State.WAIT||s.busy||$('challengeConfig').value!==reply.line||$('challengeURL').value!==c.url)throw 'changed';
    show('Checking the original chat…');
    if((await call(c,'probe')).state!=='ready')throw 'changed';
    $('autoProgress').hidden=false;
   }
   await monitor(c);
  }catch(e){
   if(c!==run)return;
   if(Object.hasOwn(codex.reasons,e)){
    record(c,'stopped',e);
  if(c.connected&&['layout','changed','wrong','draft','ambiguous','uploadError','multiple','editor','account','workspace','button','response','timeout','attention','network','login'].includes(e)){
   offerManual(c,e);return;
  }
    stop(codex.reasons[e]+(c.preflightBlocked?' Setup ZIP not sent.':''),true,e);
   }else fail(c,e);
   if(!run&&active&&c.s===session&&c.preflightBlocked&&threadPattern.test(c.url)){
    choices([c.url]);picker.value=c.url;$('autoURL').hidden=true;
   }
  }
 };
 $('retryDownload').onclick=()=>{
  const c=run;
  if(!c?.connected||c.sending||c.s.busy||!c.s.awaitingFile||$('retryDownload').hidden)return;
  c.seen.delete(c.s.awaitingFile);
  c.s.overdue=false;c.s.awaitingFile=null;$('retryDownload').hidden=true;
  show('Checking the chat for the missing download…');
 };
 async function monitor(c){
  const s=c.s;
  if(s.blocked){stop('Verification failed. End this session.',true,'failed');return}
  await watch(false);check(c);
  if(!s.inbox.active)throw 'downloads';
  c.connected=true;c.layoutMisses=0;wizard(5);outcome('TEST-SESSION-CONNECTION-001','PASS');
  if(s.awaitingFile)$('retryDownload').hidden=false;
  $('enterAction').textContent='Enter to send';
  while(c===run){
   if(s.state===State.CLOSED&&s.confirmed){
    outcome('TEST-SESSION-RECEIPT-001','PASS');
    outcome('TEST-SESSION-KEY-001',s.engine.status().hasKey?'UNKNOWN':'PASS');
    outcome('TEST-SESSION-FILES-001',s.outboxClean?'PASS':'UNKNOWN');
    if(s.finalReport&&scoreReport(s.finalReport,s.auditToken)){$('healthLine').value=s.finalReport;$('healthLine').oninput()}
    else report(s,null);
    if(c.endingAt)completed(c,'Cleanup receipt',c.endingAt,'Verification');
    stop('Session closed. Signed receipt verified. See Checks for details.');return
   }
   if(!c.suspended&&!c.sending&&!s.busy&&!$('review').open){
    if(!s.inbox.active)throw 'downloads';
    const setup=c.lastSent||s.autoReference||'';
    let r;
    try{r=await call(c,'collect',{viewer:c.viewer,menu:c.menu,more:c.more,diagnostics:true,setup,resume:!!setup&&c.resumeReference===setup,seen:[...c.seen],ending:s.state===State.ENDING})}
    catch(e){fail(c,e);continue}
    if(c.suspended||c.sending||s.busy||s.state===State.CLOSED||setup!==(c.lastSent||s.autoReference||''))continue;
    if(r.state==='layout'){
     if(++c.layoutMisses>=3)offerManual(c,'layout');
     else await sleep(1000);
     continue;
    }
    c.layoutMisses=0;
    if(!['waiting','working','download','viewer','more','menu','viewWait','attention','report','blocked','response','login'].includes(r.state)){
     offerManual(c,r.state==='moved'?'changed':r.state==='network'?'network':'layout');continue;
    }
    if(s.state===State.ENDING&&s.auditToken&&r.answer){
     const lines=r.answer.split('\n').map(x=>x.trim()).filter(x=>x.startsWith('QD_HEALTH '));
     const line=lines.length===1?lines[0]:'';
     s.finalReport=scoreReport(line,s.auditToken)?line:null;
    }
    if(!c.sending&&!s.busy&&s.state!==State.CLOSED&&setup===(c.lastSent||s.autoReference||'')){
     if(r.state==='viewer'){c.viewer=r.name;c.viewStart=Date.now();show('Checking the file preview…');continue}
     if(r.state==='more'){c.more=true;show('Checking file controls…');continue}
     if(r.state==='menu'){c.menu=true;show('Checking the save option…');continue}
     if(r.state==='viewWait'&&Date.now()-c.viewStart<12000){await sleep(500);continue}
     if(r.state==='response'&&r.answer&&setup&&!s.awaitingFile)c.misses=(c.misses||0)+1;else c.misses=0;
     if((['attention','viewWait'].includes(r.state)||c.misses>=7)&&setup&&(hasPending(s)||s.state===State.ENDING)){
      c.misses=0;await attention(c,setup,r.check);c.more=c.viewer=c.menu=null;continue
     }
     if(r.state==='report'){c.seen.add(r.name);stop('Codex returned an unsigned status file. Check the report in Manual.',true);return}
     if(r.state==='download'){c.more=c.menu=c.viewer=null;c.seen.add(r.name);s.awaitingFile=r.name;$('retryDownload').hidden=true;c.download=Date.now();show('Downloading and verifying '+r.name+'…')}
     else if(r.state==='blocked'){stop(codex.reasons[r.code]||messages.response,true,r.code);return}
     else if(r.state==='network')throw 'network';
     else if(r.state==='moved')throw 'changed';
     else if(r.state==='login'||r.state==='working')show(messages[r.state]);
     else if(s.awaitingFile){
      const retry=!c.download||Date.now()-c.download>60000;
      s.overdue=retry;$('retryDownload').hidden=!retry;
      show(retry?'Check Downloads. Retry only if the file is missing.':'Waiting for file verification…');
     }
     else if(s.state===State.ENDING)show('Waiting for the signed cleanup receipt…');
     else if(hasPending(s))show(r.state==='response'?messages.response:'Waiting for an encrypted reply…');
     else show(c.verified?'Reply verified · Enter sends to the paired chat.':'Connected · Enter sends to the paired chat.');
    }
   }
   await sleep(1500);
  }
 }
 async function send(s,file){
  const c=run;
  if(!active||c?.suspended)return;
  if(!c?.connected||c.continueChat||c.s!==s||c.sending||!s.inbox.active||s.blocked||$('review').open){show('Prepared only. Use Manual to send this file.',true);return}
  c.sending=true;
  try{
   const ending=file.kind==='end';
   if(ending)s.auditToken=codex.healthToken();
   const prompt=ending?'Follow Protocol.txt to verify '+file.parts[0].name+' and end this session. Return the receipt and final checks. Checks reference '+s.auditToken:
    'Follow Protocol.txt for '+file.parts[0].name+(file.parts.length>1?' ('+file.parts.length+' parts)':'')+'. Verify before opening. Encrypted reply only.';
   await transfer(c,{...file,prompt});check(c);
   if(ending)c.endingAt=performance.now();
   if(file.kind==='end')endProgress(s,true,true);
   else{markTransfer(file,'submitted');retire(s,[file])}
   notice('');show('Send clicked. Waiting for Codex…');
  }catch(e){fail(c,e)}finally{c.sending=false}
 }
 return {send,report,inboxHealth,loadProfiles,error:presenter.error,
  released(s){if(s===session&&s.automaticChecks&&!s.engine.status().hasKey)outcome('TEST-SESSION-KEY-001','PASS')},
  finalized(s){if(run?.s===s)run.continueChat?.()},
  receiptFailed(s){
   if(run?.s!==s)return;
   outcome('TEST-SESSION-RECEIPT-001','FAIL');
   show('Receipt rejected. Still waiting for a valid signed receipt.',true,'receipt');
  },waiting:()=>!!run?.continueChat,connected:()=>!!run?.connected&&!run.suspended,reset:()=>{environment={};resetChecks();bound();$('autoTask').hidden=true;$('autoClear').click();select(false);picker.value='';picker.onchange();$('autoURL').value='';choices([])},verified(s,name){if(s.awaitingFile===name){s.overdue=false;s.awaitingFile=null;$('retryDownload').hidden=true}if(run?.s===s){run.verified=true;run.continueChat?.()}}};
})();
