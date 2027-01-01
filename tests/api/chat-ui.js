// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// Included exclusively by the API test launcher. Uses the shared Chat composer.
class InteractiveResponsesProtocol extends ResponsesProtocol {
 constructor(){super(null);this.interactive=true;this.provider=new FileSystemProvider(null)}
 connect(){return this}
 async offer(s){
  const model=window.chatModel;
  $('guide').hidden=false;$('steps').hidden=true;$('status').hidden=true;
  $('headline').textContent='Chat with encrypted attachments';
  $('eyebrow').textContent='API TEST  /  '+(model||'LOCAL JAVA ECHO');
  $('end').hidden=true;$('hint').hidden=true;$('watch').hidden=true;
  const box=document.createElement('div');box.id='chatConsent';
  box.innerHTML='<p><b>Receiver identity unconfirmed.</b> Use non-sensitive files only. Java opens messages in temporary storage. The host, model and logs may see plaintext, including tool calls and answers.</p><p>Up to six messages. Attach up to three files totaling 1.1 MB per message. Java returns the originals. The model gets short text previews only.</p><p id="billing"></p><button id="connectChat"></button><p id="chatState" role="status"></p>';
  $('guide').append(box);
  $('billing').textContent=model?'Paid session · One container and up to eight Responses calls. Review terminal TLS warnings before starting.': 'Offline test · Local echo without a model or API charges.';
  const connect=$('connectChat');
  connect.textContent=model?'Start paid API chat':'Start local chat';
  connect.onclick=async()=>{
   if(s.busy||session!==s)return;
   s.busy=true;connect.disabled=true;$('chatState').textContent='Starting Java and checking the pairing proof…';
   try{
    const a=await engine.createSession({method:'01-java21'});
    s.engine=a;s.id=a.id;s.tag=this.provider.tag=a.tag;s.fingerprint=a.fingerprint;
    const r=await window.chatBridge('pair',{tag:a.tag,invitation:a.invitation,fingerprint:a.fingerprint});
    if((await a.pair('proof',r.proof)).paired||!(await a.pair('fingerprint',r.fingerprint)).paired)throw Error();
    box.remove();s.turn=0;transition(State.CHAT);
    $('tests').hidden=$('endHelp').hidden=true;
    $('chromeResult').hidden=false;$('chromeResult').textContent='API · Receiver identity unconfirmed';
    $('enterAction').textContent='Enter to send';
    $('hint').hidden=true;$('composer').querySelector('[data-movie]').hidden=true;
    if(!$('attachChat')){
     const add=document.createElement('button');add.id='attachChat';add.textContent='Attach files';add.onclick=()=>$('uploads').click();
     $('composer').querySelector('small:last-child').prepend(add,' ');
    }
    notice('API paired · 6 messages left. Use non-sensitive samples only.');
   }catch{this.fail(s)}
   finally{s.busy=false}
  };
 }
 allowed(s){
  if(s.turn>=6||s.failed){notice('End this session before starting another.',true);return false}
  if(s.draft.reduce((t,f)=>t+f.size,0)>1100000||$('body').value.length>1800){
   notice('Use up to 1,800 characters and 1.1 MB of attachments.',true);return false;
  }
  return true;
 }
 fail(s){
  s.failed=true;s.engine?.dispose();
  window.chatBridge('abort',{}).catch(()=>{});
  $('composer').hidden=$('end').hidden=true;
  const label=$('chatState')||$('closing');label.hidden=false;label.dataset.stage='error';
  label.textContent='API stopped. Cleanup unconfirmed. Check the terminal and restart the launcher. No automatic retry.';
 }
 async exchange(s,file,end){
  try{
   if(end)$('closing').textContent='Waiting for signed cleanup and container deletion…';
   else{notice('Sending encrypted parts and waiting for the reply…');file.div.querySelector('.dragHint').textContent='Encrypted · awaiting verification'}
   const parts=[];
   for(const part of file.parts)parts.push({name:part.name,data:base64(new Uint8Array(await part.blob.arrayBuffer()))});
   const {name,raw}=await window.chatBridge('transfer',{parts,end});
   if(session!==s||!s.provider.accepts(name,end?'cleanup':'reply'))throw Error();
   await receive(s,raw,()=>session===s,name);
   if(end){
    if(!s.confirmed||s.engine.status().hasKey)throw Error();
    $('health').hidden=true;$('watch').hidden=true;
    $('closing').textContent='Signed cleanup verified · Session key released.'+(window.chatModel?' Container deletion acknowledged.':'');
   }else{
    if(!file.answered)throw Error();
    s.turn++;notice('Reply verified · '+(6-s.turn)+' messages left. End Session to request cleanup.');
    if(s.turn===6)$('composer').hidden=true;
   }
  }catch{this.fail(s)}
 }
}
