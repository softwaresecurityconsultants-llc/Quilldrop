// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
function fixture(t){
 let clock=100000;
 const entries=[],events=[],states=[];
 const provider={async start(){return 'Downloads'},stop(){},async list(){return entries.slice()},async read(item){return item.name}};
 const loop=new InboxLoop(provider,{kind:()=>'pair',receive:async raw=>events.push(raw),status:s=>states.push(s),now:()=>clock});
 loop.active=true;loop.label='Downloads';loop.failures=0;
 t.after(()=>loop.stop());
 return {entries,events,states,provider,loop,advance:(n=2000)=>clock+=n};
}
test('folder unavailable, exponential retry and automatic recovery',async t=>{
 const {loop,provider,states}=fixture(t);
 provider.list=async()=>{throw Error()};
 for(let i=0;i<8;i++)await loop.tick();
 assert.match(states[0],/2s/);assert.match(states[1],/3s/);assert.match(states.at(-1),/30s/);
 provider.list=async()=>[];await loop.tick();assert.equal(loop.failures,0);assert.equal(states.at(-1),'Watching · Downloads');
});
test('incomplete, oversized and old files ignored, failed reads retried, duplicate suppressed',async t=>{
 const {loop,provider,entries,events,advance}=fixture(t);
 entries.push({name:'partial',stamp:100000,size:10},{name:'big',stamp:90000,size:70000},{name:'old',stamp:2,size:10});
 let reads=0;
 provider.read=async item=>{if(++reads===1)throw Error();return item.name};
 await loop.tick();assert.equal(reads,0);advance();await loop.tick();await loop.tick();assert.equal(reads,1);
 advance();await loop.tick();await loop.tick();assert.deepEqual(events,['partial']);
});
test('bad file cannot starve a good one, retries bounded until modification',async t=>{
 const {loop,provider,entries,events,advance}=fixture(t);
 entries.push({name:'bad',stamp:99000,size:12},{name:'ok',stamp:98000,size:10});
 let attempts=0;
 provider.read=async item=>{if(item.name==='bad'&&item.size===12){attempts++;throw Error()}return item.name};
 for(let i=0;i<8;i++){await loop.tick();advance(5000)}
 assert.equal(attempts,4);assert.deepEqual(events,['ok']);
 entries[0].size=18;await loop.tick();assert.deepEqual(events,['ok','bad']);
});
test('slow read cannot cross disconnect or run twice',async t=>{
 const {loop,entries,provider,events}=fixture(t);
 entries.push({name:'late',size:5,stamp:99000});
 let release,count=0;provider.read=()=>new Promise(resolve=>{release=resolve;count++});
 const running=loop.tick();await Promise.resolve();await loop.tick();
 loop.stop();release('late');await running;assert.equal(count,1);assert.deepEqual(events,[]);
});
test('file provider selects default first and switches on request',async()=>{
 const provider=new FileSystemProvider((cmd,{pick})=>{assert.equal(cmd,'watch');return pick?'Custom':'Downloads'});
 assert.equal(await provider.start(),'Downloads');assert.equal(await provider.start({pick:true}),'Custom');
});
test('foreign tag rejected before browser file read, Trash offered only after display',async t=>{
 const reads=[];
 const p=new FileSystemProvider(async(cmd,opts)=>{reads.push(cmd);if(cmd==='list')return [{name:'ffffffffffffffff-reply-0001.1.asc'},{name:'Quilldrop-aaaaaaaaaaaaaaaa-reply-0001.1.asc'}]});
 p.tag='Quilldrop-aaaaaaaaaaaaaaaa';
 assert.equal((await p.list('reply')).length,1);
 await assert.rejects(p.read({name:'ffffffffffffffff-reply-0001.1.asc',kind:'reply'}));
 assert.deepEqual(reads,['list']);
 const {loop,entries,provider,advance}=fixture(t);
 let count=0;
 provider.presented=async()=>{count++};
 loop.receive=async raw=>raw==='verified';
 entries.push({name:'failed',size:1,stamp:96000},{name:'verified',size:2,stamp:97000});
 await loop.tick();advance();await loop.tick();assert.equal(count,1);
});
test('closing only accepts replies, receipts and status files for this session',()=>{
 const p=new FileSystemProvider(null);p.tag='Quilldrop-aaaaaaaaaaaaaaaa';
 for(const name of ['reply-0001.1.asc','cleanup.asc','cleanup (1).asc','status.txt']){
  assert.ok(p.accepts(p.tag+'-'+name,'closing'));
  assert.ok(!p.accepts('ffffffffffffffff-'+name,'closing'));
 }
 for(const name of ['request-0001.asc','fingerprint.txt','pairing-reply.json','cleanup.asc.part','expired.json','expired (2).json','expired.json.part','expired.asc'])
  assert.ok(!p.accepts(p.tag+'-'+name,'closing'));
});
test('verified second reply retires once in Downloads, including during end',async t=>{
 for(const kind of ['reply','closing']){
  const tag='Quilldrop-0123456789abcdef',name=tag+'-reply-0002.1.asc';
  const retired=[];
  const provider=new FileSystemProvider(async(cmd,args)=>{
   if(cmd==='list')return [name,tag+'-reply-0003.1.asc',name+'.part','notes.txt','Quilldrop-aaaaaaaaaaaaaaaa-reply-0002.1.asc'].map(name=>({name,stamp:98000,size:5}));
   if(cmd==='read_reply')return args.name===name?'valid':'wrong';
   if(cmd==='presented'){retired.push(args);return true}
   throw Error(cmd);
  });
  provider.tag=tag;
  const loop=new InboxLoop(provider,{kind:()=>kind,now:()=>100000,status:()=>{},receive:async raw=>raw==='valid'});
  t.after(()=>loop.stop());loop.active=true;
  await loop.tick();await loop.tick();
  assert.deepEqual(retired,[{tag,name,stamp:98000,raw:'valid'}]);
 }
});
test('desktop transport v1 swaps the browser adapter without changing the inbox',async()=>{
 const calls=[],native=async(...args)=>calls.push(args);
 const cdp=desktopTransport(native);
 assert.ok(cdp instanceof FileSystemProvider);
 await cdp.step({kind:'profiles'});await cdp.collect('sample',false);
 assert.deepEqual(calls,[['browser_step',{action:{kind:'profiles'}}],['browser_challenge',{config:'sample',automatic:false}]]);
 class TestAdapter extends CdpProvider {step(){return 'fixture'}}
 assert.equal(desktopTransport(native,TestAdapter).step(),'fixture');
 assert.throws(()=>desktopTransport(native,FileSystemProvider),/step/);
});
test('presenter v1 validates local overrides, fallback, localized IDs and guide coverage',async()=>{
 const catalogs=Object.fromEntries(['registry','en','es'].map(k=>[k,JSON.parse(asset('web/locales/'+k+'.json'))]));
 const calls=[],p=createCheckPresenter(catalogs,'es-MX',async lang=>{
  calls.push(lang);return {schema:'v1',labels:{PASS:'BIEN',FAIL:'<b>bad</b>'},checks:{fake:'bad'}};
 });
 await p.ready;assert.deepEqual(calls,['es','es-mx']);
 assert.equal(p.labels.FAIL,'FALLO');
 assert.equal(p.set(p.agentIds[0],'PASS').mark,'BIEN');
 assert.match(p.model().summary,/correctas/);assert.throws(()=>p.set('fake','PASS'));
 assert.match(p.error('PROCESS').fix,/primer plano/);
 const fallback=createCheckPresenter(catalogs,'de',async()=>{throw Error()});
 await fallback.ready;assert.equal(fallback.labels.PASS,'PASS');
 for(const [key,doc] of [['checks','Checks'],['errors','Errors']]){
  const ids=Object.values(catalogs.registry[key]),guide=asset('docs/'+doc+'.md','utf8');
  assert.equal(new Set(ids).size,ids.length);
  for(const id of ids)assert.ok(catalogs.en[key][id]&&catalogs.es[key][id]&&guide.includes(id),id);
 }
});
test('Downloads flood rotates pending work despite sustained new arrivals',async t=>{
 const {loop,entries,events,advance}=fixture(t);
 entries.push({name:'expected',stamp:90000,size:5});
 for(let round=0;round<10;round++){
  for(let i=0;i<30;i++)entries.push({name:round+'-'+i,stamp:loop.now()-700,size:10});
  const before=events.length;await loop.tick();assert.ok(events.length-before<=12);advance();
 }
 assert.ok(events.includes('expected'));assert.equal(new Set(events).size,events.length);
 entries.length=0;await loop.tick();assert.equal(loop.records.size,0);
});
test('Downloads permission restored without changing file metadata',async t=>{
 const {loop,provider,entries,events,advance}=fixture(t);
 entries.push({name:'expected',stamp:99000,size:5});
 let denied=true;provider.read=async()=>{if(denied)throw 'denied';return 'valid'};
 for(let i=0;i<6;i++){await loop.tick();advance(32000)}
 assert.equal(loop.health.code,'unreadable');assert.deepEqual(events,[]);
 denied=false;await loop.tick();assert.deepEqual(events,['valid']);assert.equal(loop.health.code,'healthy');
});
test('Downloads removal during read, reappearance and Trash failure',async t=>{
 const {loop,provider,entries,events,advance}=fixture(t);
 const item={name:'expected',stamp:99000,size:5};entries.push(item);
 provider.read=async()=>{entries.pop();throw 'gone'};
 await loop.tick();assert.equal(loop.health.code,'vanished');assert.equal(events.length,0);
 await loop.tick();entries.push(item);advance();provider.read=async()=> 'ok';
 provider.presented=async()=>{throw Error()};await loop.tick();await loop.tick();
 assert.deepEqual(events,['ok']);assert.equal(loop.health.code,'retained');
});
test('Downloads ignores ten thousand unrelated entries before opening files',async()=>{
 const p=new FileSystemProvider(null);p.tag='Quilldrop-aaaaaaaaaaaaaaaa';let opened=0;
 p.dir={async *values(){
  for(let i=0;i<10000;i++)yield {kind:'file',name:i+'-noise.txt',getFile(){throw Error('unrelated file opened')}};
  for(const suffix of ['reply-1.asc.part','reply-1.asc.crdownload','reply-1.asc'])yield {kind:'file',name:p.tag+'-'+suffix,getFile(){opened++;return {name:this.name,size:5,lastModified:999}}};
 }};
 assert.equal((await p.list('reply')).length,1);assert.equal(opened,1);
});
test('Downloads filename filter validates session, phase, suffix and duplicate format',()=>{
 const p=new FileSystemProvider(null);p.tag='Quilldrop-abcd1234abcd1234';
 for(const [kind,allowed] of Object.entries({pair:['pairing-reply (12).json','fingerprint.txt'],reply:['reply-0001.2+0002.3 (1).asc'],closing:['cleanup.asc','reply-1.asc']})){
  for(const suffix of [...allowed,'status.txt'])assert.ok(p.accepts(p.tag+'-'+suffix,kind));
  for(const suffix of ['reply-1.asc.exe','../reply-1.asc','reply-1 (a).asc','reply-1..2.asc','status (1).txt.part','reply-1.asc\n','reply-1.asc\0','reply-'+'1'.repeat(256)+'.asc'])
   assert.ok(!p.accepts(p.tag+'-'+suffix,kind));
 }
 assert.ok(!p.accepts(p.tag+'-cleanup.asc','reply'));
 p.tag='bad';assert.ok(!p.accepts('bad-status.txt','pair'));
});
test('protocol selection never falls back to Chrome for unverified modes',()=>{
 const pack={},registry=protocolRegistry(()=>{},pack);
 const session=registry.select('cdp').connect();
 assert.ok(Object.isFrozen(session));
 assert.equal(session.packages,pack);
 assert.ok(session.browserRequired);
 assert.ok(registry.select('manual').connect().browserRequired);
 const web=protocolRegistry(null,pack);
 assert.throws(()=>web.select('cdp').connect(),/desktop/);
 assert.ok(!web.select('manual').connect().browserRequired);
 assert.ok(session.provider instanceof CdpProvider);
 assert.throws(()=>registry.select('api').connect(),/verified/);
 for(const mode of ['cli','direct','other'])assert.throws(()=>registry.select(mode),/Unsupported/);
 assert.equal(session.protocol,'codex-cloud');
});
