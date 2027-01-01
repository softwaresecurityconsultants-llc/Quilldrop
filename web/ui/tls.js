// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// The native process owns the policy. This view only displays snapshots and requests changes.
(()=>{
 const el=id=>document.getElementById(id),api=window.__TAURI__?.core?.invoke;
 if(!api)return;
 const banner=el('tlsBanner'),panel=el('tlsPanel'),toggle=el('tlsStrict'),button=el('tlsSettings');
 const names={openai:'OpenAI API · api.openai.com',chat:'Chat · chatgpt.com',preview:'Private preview · *.preview.chatgpt.site'};
 let current=null,saving=false;
 function show(){
  if(!panel.open)panel.showModal()
 }
 button.onclick=el('tlsAdvanced').onclick=show;
 el('tlsDone').onclick=()=>panel.close();
 function render(state){
  if(!state||typeof state.strict!=='boolean'||!state.reports||state.revision<(current?.revision??0))return;
  current=state;button.hidden=false;
  toggle.checked=state.strict;toggle.disabled=saving;
  button.textContent=state.strict?'Strict mode':'TLS settings';
  const entries=Object.entries(state.reports).filter(([key])=>Object.hasOwn(names,key));
  const invalid=entries.some(([,r])=>!r.system);
  const blocked=invalid||state.strict;
  banner.hidden=!entries.length&&!state.unreadable;
  el('tlsWhy').hidden=!entries.some(([,r])=>r.system);
  banner.dataset.level=blocked?'red':'amber';
  const subject=entries.length===1?names[entries[0][0]].split(' · ')[0]:'Connections';
  el('tlsTitle').textContent=state.unreadable?'Strict mode active · Settings unreadable':
   invalid?subject+' · TLS verification failed':blocked?subject+' · Blocked by strict mode':subject+' · Only your device trusts this certificate';
  el('tlsText').textContent=state.unreadable?'Quilldrop could not read your preference. Review and save it in Advanced.':
   invalid?'A secure connection could not be verified. The affected request was blocked. Check your clock. If a VPN or proxy inspects HTTPS, ask IT to verify the trusted certificate authority on your device.':
   blocked?'Your device trusts this certificate, but Quilldrop couldn’t verify it. Strict mode blocks the connection until the certificate passes both checks.':
   'Quilldrop couldn’t verify this certificate using its own list of trusted authorities. Your organization may be able to inspect HTTPS traffic. To block this connection next time, turn on Strict mode in Advanced.';
  const list=el('tlsList');list.replaceChildren();
  for(const [scope,r] of entries){
   const title=document.createElement('b');title.textContent=names[scope];list.append(title);
   const dl=document.createElement('dl');
   function row(label,value){
    const dt=document.createElement('dt'),dd=document.createElement('dd');
    dt.textContent=label;dd.textContent=value;dl.append(dt,dd)
   }
   row('Your device',r.system?'Passed':'Failed or incomplete');
   row('Quilldrop',r.system?'Did not pass':'Not evaluated');
   row('Current policy',!r.system||state.strict?'Block':'Allow with warning');
   if(r.chainLength)row('Chain length',String(r.chainLength));
   if(r.fingerprint)row('Leaf SHA-256',r.fingerprint.match(/.{1,8}/g).join(' '));
   list.append(dl)
  }
 }
 window.quilldropTLS=render;
 async function save(strict){
  if(saving)return;
  saving=true;toggle.disabled=true;el('tlsSave').textContent='Saving…';
  try{
   const next=await api('tls_policy',{strict});
   if(next?.strict!==strict)throw Error();
   render(next);
   el('tlsSave').textContent='Saved on this device. The next check uses this setting. No files were resent.'
  }catch{
   toggle.checked=current.strict;el('tlsSave').textContent='Could not save. Your previous setting is still active.'
  }finally{saving=false;toggle.disabled=false}
 }
 toggle.onchange=()=>save(toggle.checked);
 api('tls_policy',{}).then(render).catch(()=>{
  if(!current){banner.hidden=false;banner.dataset.level='red';el('tlsTitle').textContent='TLS settings unavailable';el('tlsText').textContent='Restart Quilldrop to reload the native policy.';el('tlsAdvanced').hidden=true}
 })
})();
