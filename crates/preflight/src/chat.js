// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
function quilldrop(action){
 const {kind,id,tag}=action
 if(location.origin!=='https://chatgpt.com'||((kind!=='health'||id)&&location.href!==(id?'https://chatgpt.com/'+(id.startsWith('c/')?id:'local/'+id):'https://chatgpt.com/')))return 'wrong'
 if(!/^Quilldrop-[a-f0-9]{16}$/.test(tag))return 'wrong'
 const visible=e=>e?.getClientRects().length&&getComputedStyle(e).visibility==='visible'
 const has=selector=>[...document.querySelectorAll(selector)].some(visible)
 if(has('[data-testid="login-button"],[data-testid="signup-button"],a[href*="/auth/login"]'))return 'login'
 if([...document.querySelectorAll('a,button')].some(e=>visible(e)&&/^(log in|sign in|sign up)$/i.test(e.innerText.trim())))return 'login'
 const prose='div.ProseMirror[contenteditable="true"][role="textbox"]'
 if(id&&has(prose)&&!has('#prompt-textarea')&&!document.querySelector('input[type=file]'))return 'manual'
 // Only consider account controls outside user-generated content. Never read account names.
 const shell=e=>visible(e)&&!e.closest('main,article,[contenteditable],[data-message-author-role],[aria-hidden="true"],[inert]')
 const known='[data-testid="accounts-profile-button"],[data-testid="profile-button"],[data-testid="user-menu-button"],[data-testid="account-menu-button"],[data-testid="accounts-profile-button-desktop"]'
 const account=[...document.querySelectorAll(known)].some(shell)
 const sidebar='aside,nav,[role="navigation"],#stage-slideover-sidebar'
 const current=id&&[...document.querySelectorAll('a[href]')].some(e=>e.href===location.href&&e.closest(sidebar)&&shell(e))
 const menuButton=e=>shell(e)&&e.closest(sidebar)&&!e.disabled&&
   /^(?:(?:open|show) )?(?:user )?(?:profile|account)(?: menu)?$/i.test(e.getAttribute('aria-label')?.trim()||'')
 const named=[...document.querySelectorAll('button[aria-haspopup="menu"]')].some(menuButton)
 const openAccount=[...document.querySelectorAll('[role="menu"]')].some(m=>{
   if(!shell(m))return false
   const items=[...m.querySelectorAll('[role="menuitem"],button,a')].filter(shell)
   return items.some(e=>/^(log out|sign out)$/i.test(e.innerText.trim()))&&
          items.some(e=>/^settings$/i.test(e.innerText.trim()))
 })
 if(!account&&!(current&&(named||openAccount)))return 'unknown'
 if(document.visibilityState!=='visible'&&id)return 'background'
 const editors=[...document.querySelectorAll('#prompt-textarea')].filter(visible)
 const el=editors[0],inputs=[...document.querySelectorAll('input[type=file]:not([accept^="image"]):not([disabled])')]
 if(!id)return 'codex'
 if(!/^(?:c\/)?[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(id))return 'wrong'
 if(editors.length!==1||inputs.length!==1||(!el.isContentEditable&&el.tagName!=='TEXTAREA')||el.disabled||el.readOnly)return 'changed'
 if(kind==='health'){
  if(typeof File!=='function'||typeof DataTransfer!=='function'||!crypto.subtle)return 'changed'
  const dt=new DataTransfer()
  dt.items.add(new File(['test'],'check.zip'))
  const clone=document.createElement('input');clone.type='file';clone.files=dt.files
  return clone.files[0]?.size===4?'ready':'changed'
 }
 if(kind==='part'){
  const {batch,index,count,data,name,last}=action
  if(!/^[a-f0-9-]{36}$/.test(batch)||!Number.isInteger(count)||count<1||count>20||
     !name.startsWith(tag+'-')||!/^request-\d{4,}(?:\.asc|-p\d+-of-\d+\.qdb)$/.test(name.slice(tag.length+1))||
     !data||data.length>450000||typeof last!=='boolean')return 'wrong'
  if(index===0){
   clearTimeout(globalThis.qdBatch?.timer)
   globalThis.qdBatch={id,tag,batch,count,next:0,files:[],pieces:[],size:0}
  }
  const b=globalThis.qdBatch
  if(!b||b.id!==id||b.tag!==tag||b.batch!==batch||b.next!==index||b.count!==count||
    b.files.length>=count||b.files.some(f=>f.name===name)||(b.name&&b.name!==name))return 'wrong'
  const bytes=Uint8Array.from(atob(data),x=>x.charCodeAt(0))
  if(b.size+bytes.length>128000000)return 'wrong'
  b.pieces.push(bytes);b.size+=bytes.length;b.name=name;b.next++
  if(last){b.files.push(new File(b.pieces,name,{type:'application/octet-stream'}));b.pieces=[];b.name=null}
  clearTimeout(b.timer);b.timer=setTimeout(()=>{if(globalThis.qdBatch===b)delete globalThis.qdBatch},30000)
  return 'stored'
 }
 if(kind==='setup'||kind==='stage'){
  const {prompt,name,data}=action
  if(kind==='setup'&&(!name.startsWith(tag+'-Setup-')||!/^Quilldrop-[a-f0-9]{16}-Setup-[a-f0-9]{16}\.zip$/.test(name)||!prompt.includes(name)))return 'wrong'
  const input=inputs[0],read=()=>('value' in el?el.value:el.innerText).trim()
  if(read()||inputs.some(i=>i.files.length)||document.querySelector('[data-testid="stop-button"],[data-testid="attachment"],[aria-label*="Remove"],[data-testid*="remove-file"]'))return 'draft'
  globalThis.qdEarlier=new Set([...document.querySelectorAll('[data-message-author-role="assistant"]')].map(e=>e.innerText))
  const files=new DataTransfer()
  if(kind==='stage'){
   const b=globalThis.qdBatch
   if(!b||b.batch!==action.batch||b.id!==id||b.tag!==tag||b.files.length!==b.count||b.pieces.length||
      b.next!==action.index||!prompt||(b.count>1&&!input.multiple))return 'wrong'
   clearTimeout(b.timer);delete globalThis.qdBatch
   for(const f of b.files)files.items.add(f)
  }else files.items.add(new File([Uint8Array.from(atob(data),x=>x.charCodeAt(0))],name,{type:'application/zip'}))
  el.focus()
  if(el.tagName==='TEXTAREA'){
   Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype,'value').set.call(el,prompt)
   el.dispatchEvent(new Event('input',{bubbles:true}))
  }else document.execCommand('insertText',false,prompt)
  if(!input.isConnected||read().replace(/\s+/g,' ')!==prompt.trim().replace(/\s+/g,' '))return 'changed'
  input.files=files.files
  input.dispatchEvent(new Event('change',{bubbles:true}))
  return 'filled'
 }
 if(!id)return 'wrong'
 if(has('[data-testid="stop-button"],[aria-busy="true"][data-message-author-role="assistant"]'))return 'wait'
 const last=[...document.querySelectorAll('[data-message-author-role="assistant"]')].at(-1)
 if(!last||!visible(last))return 'wait'
 if(kind==='connect'){
  if(globalThis.qdEarlier?.has(last.innerText))return 'wait'
  const lines=last.innerText.split('\n').map(x=>x.trim()).filter(x=>/^QD_CONNECT [a-f0-9]{32}--3000--preview\.chatgpt\.site [a-f0-9]{64}$/.test(x))
  return lines.length===1?lines[0]:'wait'
 }
 if(kind!=='collect')return 'wrong'
 const seen=globalThis.qdSeen??=new Set()
 for(const a of last.querySelectorAll('a[href]')){
  const name=a.textContent.trim(),url=new URL(a.href)
  if(!visible(a)||seen.has(name)||!name.startsWith(tag+'-')||url.origin!==location.origin||url.username||url.password||!url.pathname.startsWith('/backend-api/files/'))continue
  const file=name.slice(tag.length+1)
  if(!/^reply-\d+(?:\.\d+)*(?:\+\d+(?:\.\d+)*)*\.asc$/.test(file)&&!(action.ending&&file==='cleanup.asc'))continue
  seen.add(name);a.click();return 'clicked'
 }
 return 'wait'
}
