// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// Runs in a CDP isolated world. Only bounded status, approved URLs and protocol
// fields, the selected thread title for local display and a bounded answer to our matched setup question leave the page.
// Never return page HTML, account controls, unrelated chat text or drafts.
function observe(a,rules){
 const {kind,url,tag,names=[],prompt='',setup,seen=[]}=a
 // Only describe control structure. Never collect HTML, values, attributes,
 // free text, credentials, URLs or page-specific identifiers.
 const shape=()=>{
  const tag=e=>['BUTTON','FORM','TEXTAREA','INPUT','DIV','SPAN','A','MAIN','SECTION','NAV','HEADER','FOOTER'].includes(e?.tagName)?e.tagName:'other'
  const describe=e=>({tag:tag(e),parents:[tag(e.parentElement),tag(e.parentElement?.parentElement)],
   disabled:!!e.disabled||e.getAttribute('aria-disabled')==='true',editable:e.isContentEditable,visible:visible(e)})
  const controls={}
  for(const key of ['editor','composer','send','file','attachment','upload','busy','attention','fileLink','fileMenu','saveItem']){
   const nodes=document.querySelectorAll(rules.selectors[key])
   controls[key]={count:nodes.length,sample:Array.from(nodes).slice(0,2).map(describe)}
  }
  return {controls,ready:document.readyState,viewport:[innerWidth,innerHeight],visible:document.visibilityState==='visible'}
 }
 let chatTitle
 const state=(value,extra)=>{
  const result={state:value,...extra}
  if(chatTitle)result.chatTitle=chatTitle
  if(a.structure===true&&!['login','wrong','working','waiting','attach','ready','submitted','staged'].includes(value)){
   try{if(!document.querySelector('input[type=password],input[autocomplete=username],input[autocomplete=one-time-code]'))result.dom=shape()}catch{}
  }
  return result
 }

 if(location.origin!=='https://chatgpt.com'||location.origin+location.pathname.replace(/\/$/,'')!==url||
    !/^Quilldrop-[a-f0-9]{16}$/.test(tag))return state('wrong')
 const visible=e=>e.getClientRects().length&&getComputedStyle(e).visibility==='visible'&&!e.closest('[hidden],[inert],[aria-hidden=true]')
 const all=(key,root=document)=>Array.from(root.querySelectorAll(rules.selectors[key])).filter(visible)
 const text=e=>e.innerText.trim()
 const label=e=>(e.getAttribute('aria-label')||text(e)).trim().toLowerCase()
 if(all('login').length||all('loginControls').some(e=>rules.loginLabels.includes(label(e))))return state('login')
 const thread=u=>/^https:\/\/chatgpt\.com\/(local|c)\/[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(u)
 const history=()=>[...new Set(all('history').map(e=>e.href).filter(thread))].slice(0,40)
 if(rules.selectors.attention&&all('attention').length&&!['bind','preflight','connect','collect'].includes(kind))return state('attention')
 if(['probe','stage','fill','send'].includes(kind)){
  if(!all('account').length&&!history().length)return state('account')
  if(!['/codex/cloud','/codex'].includes(location.pathname.replace(/\/$/,''))&&!url.startsWith('https://chatgpt.com/local/')&&!all('codex').length)return state('workspace')
 }
 // Display only the current thread title. Never use it for routing or verification.
 if(a.displayTitle===true&&['preflight','connect','collect'].includes(kind)&&thread(url)){
  const title=document.title.replace(/[\u0000-\u001f\u202a-\u202e\u2066-\u2069]/g,' ').trim().slice(0,120)
  if(title&&!/^(ChatGPT|Codex|New chat)$/i.test(title))chatTitle=title
 }
 const users=all('user'),lastUser=users.at(-1)
 const assistant=all('assistant').at(-1)
 const after=(x,y)=>!!(x&&y&&(x.compareDocumentPosition(y)&Node.DOCUMENT_POSITION_FOLLOWING))
 const requestId=a.requestId
 const validId=typeof requestId==='string'&&/^QD-[a-f0-9]{20}$/.test(requestId)
 const carriesId=e=>validId&&text(e).split(/\s+/).includes(requestId)
 const originals=setup?users.filter(u=>carriesId(u)&&text(u).includes(setup)):[]
 const original=originals.length===1&&originals[0]
 const ours=!!original&&(original===lastUser||(a.resume===true&&thread(url)&&
  !users.slice(users.indexOf(original)+1).some(u=>/QD-[a-f0-9]{20}|QD_CHECK_|Quilldrop-[a-f0-9]{16}-/.test(text(u)))))
 const raw=assistant?text(assistant):''
 const prefixed=validId&&raw.split(/\s+/,1)[0]===requestId&&(raw.match(/\bQD-[a-f0-9]{20}\b/g)||[]).length===1
 const body=prefixed?raw.slice(requestId.length).trim():''
 const missing=()=>!lastUser?'user':!ours&&kind!=='collect'?'reference':!assistant?'assistant':'order'
 if(kind==='bind')return state(thread(url)&&ours?'bound':'waiting',{check:ours?'matched':missing()})
 if(kind==='preflight'||kind==='connect'||kind==='collect'){
  if(!thread(url))return state('waiting')
  const matched=kind!=='collect'||(setup?.startsWith(tag+'-')&&/-(request-[0-9]+(?:-p[0-9]+-of-[0-9]+)?|end)\.(asc|qdb)$/.test(setup))
  // A pending command needs a human decision. Observe only, without clicking
  // or returning any command text. Keep other questions on the manual path.
  if(kind!=='collect'&&ours&&original===lastUser){
   const buttons=Array.from(document.querySelectorAll('button')).filter(visible)
   if(buttons.some(e=>/^allow once(?:\s*↵)?$/.test(label(e)))&&
      buttons.some(e=>/^deny(?:\s*esc)?$/.test(label(e))))return state('attention',{check:'approval'})
  }
  if(rules.selectors.attention&&all('attention').length){
   return state('attention',prefixed&&a.diagnostics&&original===lastUser&&ours&&matched&&after(lastUser,assistant)?{activity:text(assistant).slice(0,350)}:{})
  }
  if(all('busy').length){
   const progress=prefixed&&a.diagnostics&&original===lastUser&&ours&&matched&&after(lastUser,assistant)
   return state('working',progress?{activity:text(assistant).slice(0,350)}:{})
  }
  if(kind==='collect'&&!all('editor').length&&(!lastUser||!assistant))return state('layout',{check:'editor'})
  if(kind==='collect'&&setup&&!lastUser)return state('layout',{check:'user'})
  if(!validId||originals.length>1||(original&&!ours))return state("attention",{check:"reference"})
  if(!ours||!after(lastUser,assistant))return state("waiting",{check:missing()})
  if(!prefixed)return state("attention",{check:"reference"})
  const answer=original!==lastUser||!ours||!matched?undefined:text(assistant).length>8192?text(assistant).slice(0,8192)+'… [truncated]':text(assistant)
  const reply=(status,extra)=>state(status,{...(a.diagnostics&&answer?{answer}:{}),...extra})
  const lines=body.split('\n').map(l=>l.trim())
  if(kind==='preflight'){
   const line=body
   return /^QD_(READY_1|BLOCKED_1 [A-Z]{1,24})(?: CODEX=[0-9.?]{1,35} RUNTIME=[0-9.?]{1,35})?$/.test(line)?reply('status',{line}):reply(/[?？]$/.test(body)?'attention':'response')
  }
  // File labels can follow a question. Pause before the first click. Only an
  // explicit resume of this bound request may collect the accompanying file.
  const question=lines.some(l=>/[?？]$/.test(l))
  if(ours&&matched&&question&&!(kind==='collect'&&a.resume===true))return reply('attention')
  const blocked=lines.find(l=>/^QD_BLOCKED_1 [A-Z]{1,24}$/.test(l))
  if(blocked)return reply('blocked',{code:blocked.split(' ')[1]})
  if(kind==='connect'){
   const matches=lines.filter(l=>/^QD_CONNECT [a-f0-9]{32}--3000--preview\.chatgpt\.site [a-f0-9]{64}$/.test(l))
   if(matches.length===1)return reply('connect',{line:matches[0]})
   if(matches.length)return reply('ambiguous')
  }
  for(const e of all('link',assistant)){
   if(!(e instanceof HTMLAnchorElement))continue
   const name=e.textContent.trim(),u=new URL(e.href)
   if(!name.startsWith(tag+'-')||seen.includes(name)||name.length>220||u.username||u.password||
      u.origin!==location.origin||!/^\/backend-api\/files\//.test(u.pathname))continue
   const suffix=name.slice(tag.length+1)
   if(suffix==='status.txt'){e.click();return reply('report',{name})}
   if(kind!=='collect')continue
   if(!/^reply-\d+(?:\.\d+)*(?:\+\d+(?:\.\d+)*)*\.asc$/.test(suffix)&&!(a.ending&&suffix==='cleanup.asc'))continue
   e.click()
   return reply('download',{name})
  }
  // Codex may render a file viewer instead of a direct download link.
  // Only open a file associated with the current request. Require an exact
  // filename in a separate viewer before touching its menu.
  if(kind==='collect'&&ours&&matched&&rules.selectors.fileLink){
   const request=setup.slice(tag.length).match(/^-request-(\d+)(?:-p\d+-of-\d+)?\.(asc|qdb)$/)
   const expected=a.ending&&setup===tag+'-end.asc'?tag+'-cleanup.asc':
     !a.ending&&request?tag+'-reply-'+request[1]+'.1.asc':null
   if(!expected||seen.includes(expected))return reply('response')
   const clean=e=>label(e).replace(/(?:\.\.\.|…)$/,'').trim()
   if(!a.viewer){
    const aliases=a.ending?rules.receiptLabels:rules.replyLabels
    const files=all('fileLink',assistant).filter(e=>!e.closest('a,form')&&
      !e.disabled&&e.getAttribute('aria-disabled')!=='true'&&
      (text(e)===expected||aliases.includes(label(e)))&&
      (!e.dataset.filePath||e.dataset.filePath.split('/').pop()===expected))
    if(files.length!==1)return reply(files.length?'attention':'response')
    files[0].click()
    return reply('viewer',{name:expected})
   }
   if(a.viewer!==expected)return reply('attention')
   const titles=all('fileTitle').filter(e=>!assistant.contains(e)&&!users.some(u=>u.contains(e))&&
    (text(e)===expected||e.title===expected||e.dataset.filePath?.split('/').pop()===expected))
   const controls=all('fileMenu').filter(e=>!e.disabled&&e.getAttribute("aria-disabled")!=="true"&&!e.closest("form,a"))
   const nearby=controls.filter(menu=>titles.some(title=>{
    let box=title.parentElement
    for(let depth=0;box&&box!==document.body&&depth<7;depth++,box=box.parentElement){
     if(box.contains(assistant)||box.contains(lastUser))break
     if(box.contains(menu))return true
    }
    return false
   }))
   // A narrow preview can put Open options inside an owned popover.
   const isOpen=e=>rules.openLabels.includes(clean(e))
   const more=nearby.filter(e=>rules.moreLabels?.includes(clean(e)))
   let paired=nearby.filter(isOpen)
   if(!paired.length&&more.length===1){
    const button=more[0]
    if(button.getAttribute('aria-expanded')!=='true'){
     if(a.more||a.menu||all('saveItem').length)return reply('viewWait')
     button.click()
     return reply('more')
    }
    const panel=document.getElementById(button.getAttribute('aria-controls')||'')
    if(!panel||panel.contains(lastUser)||panel.contains(assistant))return reply('viewWait')
    paired=controls.filter(e=>panel.contains(e)&&isOpen(e))
   }
   if(paired.length!==1)return reply('viewWait')
   const menu=paired[0]
   if(!a.menu){
    if(all('saveItem').length)return reply('attention')
    // Some menu triggers listen to pointerdown instead of click.
    if(menu.getAttribute('aria-expanded')==='false'){
     const down=new PointerEvent('pointerdown',{bubbles:true,cancelable:true,pointerType:'mouse',button:0,buttons:1})
     if(menu.dispatchEvent(down)&&menu.getAttribute('aria-expanded')!=='true')menu.click()
    }else menu.click()
    return reply('menu')
   }
   const items=all('saveItem').filter(e=>rules.saveLabels.includes(clean(e))&&!e.disabled&&
    !e.closest('a,form')&&e.getAttribute('aria-disabled')!=='true')
   if(items.length!==1||menu.getAttribute('aria-expanded')!=='true')return reply('viewWait')
   const owner=menu.getAttribute('aria-controls')
   if(!owner||!document.getElementById(owner)?.contains(items[0]))return reply('attention')
   items[0].click()
   return reply('download',{name:expected})
  }
  return reply('response')
 }
 const editors=all('editor')
 if(editors.length!==1)return state(editors.length?'ambiguous':'editor',{check:'editor',count:editors.length,history:history()})
 const el=editors[0]
 if((!el.isContentEditable&&!(el instanceof HTMLTextAreaElement))||el.disabled||el.readOnly||el.getAttribute('aria-disabled')==='true'||el.getAttribute('aria-readonly')==='true')return state('editor')
 const box=el.closest(rules.selectors.composer)||el.parentElement?.parentElement
 if(!box||box===document.body||box===document.documentElement)return state('editor')
 const value=()=>('value' in el?el.value:el.innerText).trim().replace(/\s+/g,' ')
 const chips=all('attachment',box)
 const inputs=Array.from(box.querySelectorAll(rules.selectors.file)).filter(i=>i instanceof HTMLInputElement&&i.type==='file'&&!i.disabled&&!i.accept.startsWith('image'))
 if(all('busy').length)return state('working')
 if(all('error',box).length)return state('uploadError')
 if(kind==='probe'){
  const result={history:history()}
  if(a.displayTitle===true&&thread(a.selectedChat)&&result.history.includes(a.selectedChat)){
   const links=all('history').filter(e=>e.href===a.selectedChat)
   if(links.length===1)result.selectedTitle=text(links[0]).replace(/[\u0000-\u001f\u202a-\u202e\u2066-\u2069]/g,' ').trim().slice(0,120)
  }
  return state('ready',result)
 }
 if(!prompt.trim()||!names.every(n=>n.startsWith(tag+'-')))return state('wrong')
 if(kind==='stage'){
  if(inputs.length>1)return state('ambiguous')
  if(value()||chips.length||inputs.some(i=>i.files.length)||all('upload',box).length)return state('draft',{check:value()?'draft':'attachment'})
  if(names.length>1&&inputs.length&&!inputs[0].multiple)return state('multiple')
  // Detached input keeps local paths out of the DOM, including on navigation.
  if(!names.length)return observe({...a,kind:'fill'},rules)
  globalThis.qdInput=document.createElement('input')
  qdInput.type='file';qdInput.multiple=true
  return state('attach')
 }
 if(kind==='fill'){
  if(value()||chips.length||inputs.length>1||inputs.some(i=>i.files.length))return state('draft')
  const files=names.length?globalThis.qdInput.files:[]
  if(files.length!==names.length||names.some((n,i)=>files[i].name!==n))return state('wrong')
  el.focus()
  if(el instanceof HTMLTextAreaElement){
   Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype,'value').set.call(el,prompt)
   el.dispatchEvent(new Event('input',{bubbles:true}))
  }else document.execCommand('insertText',false,prompt)
  if(!el.isConnected||value()!==prompt.trim().replace(/\s+/g,' '))return state('draft')
  if(!names.length)return state('staged')
  if(inputs.length){
   if(!inputs[0].isConnected)return state('editor')
   inputs[0].files=files
   inputs[0].dispatchEvent(new Event('change',{bubbles:true}))
  }else{
   const dataTransfer=new DataTransfer()
   for(const f of files)dataTransfer.items.add(f)
   el.dispatchEvent(new DragEvent('drop',{dataTransfer,bubbles:true,cancelable:true}))
  }
  delete globalThis.qdInput
  return state('staged')
 }
 if(kind!=='send'||value()!==prompt.trim().replace(/\s+/g,' '))return state('draft',{check:'text'})
 if(all('upload',box).length)return state('uploading')
 if(inputs.length>1)return state('ambiguous')
 const shown=box.cloneNode(true)
 shown.querySelectorAll(rules.selectors.editor).forEach(e=>e.remove())
 const labels=[shown.textContent,...Array.from(shown.querySelectorAll('[title],[aria-label]'),e=>e.title||e.getAttribute('aria-label'))].join('\n')
 if(!names.every(n=>labels.includes(n)))return state('uploading',{check:'filename'})
 if(chips.length>names.length||inputs.some(i=>Array.from(i.files).some(f=>!names.includes(f.name))))return state('draft')
 const buttons=all('send',box).filter(b=>b instanceof HTMLButtonElement&&
  (rules.sendLabels.includes(label(b))||b.dataset.testid==='send-button'))
 if(buttons.length!==1)return state(buttons.length?'ambiguous':'button',{check:'send',count:buttons.length})
 if(buttons[0].disabled||buttons[0].getAttribute('aria-disabled')==='true')return state('uploading',{check:'enabled'})
 buttons[0].click()
 return state('submitted')
}
