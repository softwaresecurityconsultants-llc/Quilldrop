// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
async function transport(layout,t,origin){
 assert.ok(['chat','legacy','codex'].includes(layout));
 const manual=layout==='codex',page=await browser.newPage({viewport:{width:1060,height:735}});
 t.after(()=>page.close());
 let id,tag,index=0;
 const run=(kind='health',data={})=>adapter(page,{id,tag,kind,...data});
 return async ({op,uuid,tag:label,path,prompt,paths,line})=>{
  const name=path?.split('/').pop();
  if(op==='capture'){
   assert.equal(paths.length,1);
   const bytes=await page.evaluate(async()=>new Uint8Array(await lab.uploads[0].arrayBuffer()).toBase64());
   const copy=join(work,'captured.qdb');
   await writeFile(copy,un64(bytes),{flag:'wx'});
   assert.equal(await readFile(copy,'hash'),await readFile(paths[0],'hash'));
   return [copy];
  }
  if(op==='preview'||op==='download'){
   const preview=op==='preview',ending=name.endsWith('-cleanup.asc');
   const url=preview?'https://'+origin+'/'+name:'https://chatgpt.com/backend-api/files/mock-'+index++;
   if(preview)assert.match(name,/^Quilldrop-[a-f0-9]{64}-(proof|shutdown)[.]json$/);
   else assert.ok(name.startsWith(tag+'-'));
   await host('route',{url,name,body:await readFile(path,'utf8')});
   const file=await download(async()=>{
    if(preview){
     const tab=await browser.newPage();t.after(()=>tab.close());
     await tab.send('Page.navigate',{url});return
    }
    await page.evaluate(f=>lab.reply('Your file is ready.',[f]),{name,href:url});
    if(ending&&!manual)assert.equal(await run('collect',{ending:false}),'wait');
    const result=await run('collect',{ending});
    if(manual){
     assert.ok(['changed','unknown','manual'].includes(result));
     await page.click('a[href="'+url+'"]')
    }else assert.equal(result,'clicked')
   });
   assert.equal(file.name,name);
   assert.equal(await readFile(file.path,'hash'),await readFile(path,'hash'));
   if(!preview&&!manual)assert.equal(await run('collect',{ending}),'wait');
   return file.path
  }
  if(op==='line'){
   await page.evaluate(s=>lab.reply(s),line);
   const result=await run('connect');
   if(manual){
    assert.ok(['changed','unknown','manual'].includes(result));
    return page.evaluate("Array.from(document.querySelectorAll('.assistant')).at(-1).innerText")
   }
   assert.equal(result,line);return line
  }
  if(op==='setup'){
   tag=label;id=(layout==='chat'?'c/':'')+uuid;
   const url='https://chatgpt.com/'+(layout==='chat'?id:'local/'+id);
   await host('route',{url,body:asset('tests/fixtures/qa/ChatMock.html')});
   await page.goto(url);await page.evaluate(s=>lab.reset(s),layout);
   assert.equal(await run(),manual?'manual':'ready');
   assert.equal(await run('setup',{name,prompt,data:bytes64(await readFile(path))}),manual?'manual':'filled');
   if(manual){
    assert.ok(!await page.innerText('.ProseMirror'));
    await page.fill('.ProseMirror',prompt);
    await page.send('Page.setInterceptFileChooserDialog',{enabled:true});
    await page.click('#add');await page.files('input[type=file]',path)
   }
   assert.equal(await page.evaluate('lab.sent.length'),0);paths=[path]
  }else{
   assert.equal(op,'upload');await page.files('input[type=file]',paths)
  }
  const before=await page.evaluate('lab.sent.length');await page.click('#send');
  assert.equal(await page.evaluate('lab.sent.length'),before+1);
  if(prompt)assert.deepEqual((await page.evaluate('lab.sent.at(-1).text')).trim().split(/\s+/),prompt.trim().split(/\s+/));
  assert.deepEqual(await page.evaluate('lab.sent.at(-1).names'),paths.map(f=>f.split('/').pop()));
  const hashes=await page.evaluate(async()=>Promise.all(lab.uploads.map(async f=>new Uint8Array(await crypto.subtle.digest('SHA-256',await f.arrayBuffer())).toHex())));
  assert.deepEqual(hashes,await Promise.all(paths.map(path=>readFile(path,'hash'))))
 }
}
