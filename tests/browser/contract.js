// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
const api=QuilldropCodex;
test('Codex comes first in both handoffs, check and setup README',async()=>{
 const s=await createSession(),kit=await loadPackage(s);
 try{
 const {introduction,welcome}=await kit.setup();
 const question=await kit.prompt('compatibility'),setup=await kit.prompt('setup');
 assert.ok(question.includes("Return exactly QD_READY_1")&&!question.includes("QD_CONNECT"));
 assert.ok(introduction.includes("follow README.txt to QD_CONNECT or QD_BLOCKED_1 <code>"));
 assert.ok(!introduction.includes("QD_READY_1")&&!introduction.includes("exec java"));
 assert.ok(setup.instructions.includes("without replying QD_READY_1"));
 const codes=text=>Array.from(text.matchAll(/^([A-Z]+) = /gm),match=>match[1]).sort();
 const common='FILES PORT PREVIEW PROCESS RUNTIME SHELL STORAGE UNKNOWN VERIFY'.split(' ');
 assert.deepEqual(codes(question),common);
 assert.deepEqual(codes(setup.instructions),[...common,'CODEX','THREAD'].sort());
 for(const reason of codes(setup.instructions)){
  assert.deepEqual(api.parseStatus('QD_BLOCKED_1 '+reason),{kind:'blocked',reason});
 }
 for(const message of [question,introduction,setup.instructions])assert.ok(message.includes('QD_BLOCKED_1 PORT'));
 assert.ok(introduction.includes('stop without extracting and reply exactly QD_BLOCKED_1 VERIFY'));
 assert.ok(introduction.includes('Wait for verification to succeed before extracting into a fresh folder or running Receiver.java'));
 assert.ok(introduction.includes('verified ZIP will not open or extract, stop and reply exactly QD_BLOCKED_1 FILES'));
 for(const message of [introduction,welcome,question,setup.instructions]){
  assert.ok(message.startsWith(api.first));
  assert.match(api.first,/QD_BLOCKED_1 CODEX/);
 }
 }finally{s.dispose()}
});
test('strict single line status contract',()=>{
 assert.deepEqual(api.parseStatus('QD_READY_1\n'),{kind:'ready'});
 for(const reason of 'CODEX SHELL RUNTIME FILES PROCESS STORAGE VERIFY THREAD PORT PREVIEW UNKNOWN'.split(' ')){
  assert.deepEqual(api.parseStatus('QD_BLOCKED_1 '+reason),{kind:'blocked',reason});
  assert.ok(api.reasons[reason]);
 }
 for(const line of ['QD_BLOCKED_1','QD_BLOCKED_1 BAD','QD_READY_2','QD_READY_1 FILES','QD_READY_1\nQD_BLOCKED_1 CODEX','QD_READY_1 extra'])
  assert.equal(api.parseStatus(line).kind,'invalid');
 for(const input of [null,{},'','Ready','I am Codex','https://chatgpt.com/c/','QD_CONNECT abc'])assert.equal(api.parseStatus(input),null);
});
test('connection and health belong to separate phases',()=>{
 const line='QD_CONNECT '+'1'.repeat(32)+'--3000--preview.chatgpt.site '+'f'.repeat(64);
 assert.ok(api.connectPattern.test(line));
 for(const invalid of [line+' suffix',line.slice(0,-1),line.replace('.site','.site.example')])assert.ok(!api.connectPattern.test(invalid));
 const token=crypto.randomUUID(),report='QD_HEALTH '+token+' PASS PASS PASS PASS PASS PASS';
 assert.equal(api.scoreReport(report,token).light,'yellow');
 assert.equal(api.scoreReport(report,'other'),null);
 assert.equal(api.scoreReport(report+' PASS',token),null);
});
test('v1 final report distinguishes expected plaintext and recall from missing or adverse evidence',async()=>{
 const token=crypto.randomUUID(),flags=api.finalChecks.map(()=>'PASS');
 const report=()=>api.scoreReport('QD_HEALTH '+token+' '+flags.join(' '),token);
 assert.equal(flags.length,28);
 const old=api.scoreReport('QD_HEALTH '+token+' '+flags.slice(0,24).join(' '),token);
 assert.equal(old.count,24);
 assert.deepEqual(old.results.slice(24),Array(4).fill('UNKNOWN'));
 assert.equal(old.light,'yellow');
 assert.ok(api.healthPrompt(token).includes('28 space-separated'));
 for(let i=24;i<28;i++){
  flags[i]='FAIL';assert.equal(report().light,'red');
  flags[i]='UNKNOWN';assert.equal(report().count,27);
  flags[i]='PASS'
 }
 const protocol=asset('protocol/receivers/01-java21/Protocol.txt','utf8');
 api.finalChecks.forEach((q,i)=>assert.ok(protocol.includes((i+1)+'. '+q+'.')&&api.healthPrompt(token).includes(q)));
 flags[15]=flags[16]='FAIL';
 assert.equal(report().light,'green');assert.equal(report().count,26);
 assert.deepEqual(report().results.slice(15,17),['EXPECTED','EXPECTED']);
 flags[17]='UNKNOWN';assert.equal(report().light,'yellow');
 flags[13]='FAIL';assert.equal(report().light,'red');
 flags[13]='EXPECTED';assert.equal(report(),null);
 flags.pop();assert.equal(report(),null);
});
test('only optional dotted agent versions, no identity or extra fields',()=>{
 const suffix=' CODEX=0.0.0 RUNTIME=26.1118.11504';
 for(const status of ['QD_READY_1','QD_BLOCKED_1 PORT']){
  const parsed=api.parseStatus(status+suffix);
  assert.equal(parsed.kind,status==='QD_READY_1'?'ready':'blocked');
  assert.deepEqual(parsed.reportedVersions,{CODEX_VERSION:null,CODEX_PRIMARY_RUNTIME_BUNDLE_VERSION:'26.1118.11504'});
 }
 for(const bad of [' CODEX=1.2 RUNTIME=3.4 TOKEN=bad',' CODEX_SESSION_ID=1.2',' CODEX=one RUNTIME=?',' CODEX=1.2 RUNTIME=3..4',' CODEX=1.2 RUNTIME=3.4\nQD_READY_1'])
  assert.equal(api.parseStatus('QD_READY_1'+bad).kind,'invalid');
});

// Exercise the preview with and without a test bridge. No browser account or paid calls.
for(const width of [390,800])for(const linked of [false,true]){
 test('Connection pages · '+width+'px · '+(linked?'test bridge':'standalone'),async t=>{
  const p=await browser.newPage({viewport:{width,height:740}});
  t.after(()=>p.close());
  const url='http://127.0.0.1:18767/';
  await host('route',{url,body:asset('tests/fixtures/qa/Connection.html')});
  if(linked)await p.addInitScript(()=>{
   window.testModel='gpt-5.4-mini';
   window.runQuilldropTest=()=>new Promise(resolve=>window.finishRun=resolve);
  });
  await p.goto(url);
  const expected={
   chrome:['Connection|Chat|Review','Open a new or existing'],
   api:['Pair|Transfer|Verify cleanup','Preview only'],
   cli:['Sign in|Sample chat|Check replies','Test Codex CLI'],
   direct:['Pair|Local transfer|Verify cleanup','Preview local Java']
  };
  async function verify(mode,step=0){
   const state=await p.evaluate(()=>{
    const visible=e=>!!e.getClientRects().length;
    const selected=document.querySelectorAll('[role=tab][aria-selected=true]');
    const steps=[...document.querySelectorAll('#automatic li')];
    return {
     labels:steps.map(e=>e.lastChild.textContent).join('|'),
     current:steps.map(e=>e.hasAttribute('aria-current')),
     shown:steps.map(visible),
     controls:['exercise','hint','help','play','next','why','runSession','manual'].filter(id=>visible(document.getElementById(id))),
     selected:[...selected].map(e=>e.id),
     panel:document.querySelector('#connectionPanel').getAttribute('aria-labelledby'),
     hint:document.querySelector('#hint').textContent,
     overflow:document.documentElement.scrollWidth>innerWidth
    };
   });
   const exercise=mode==='api'&&linked;
   assert.equal(await p.textContent('#automatic .panel h2'),exercise?'API test':'Choose a connection');
   assert.equal(state.labels,expected[mode][0]);
   assert.deepEqual(state.current,[0,1,2].map(i=>i===step));
   assert.deepEqual(state.shown,[0,1,2].map(i=>width>620||i===step));
   assert.deepEqual(state.selected,[mode+'Tab']);
   assert.equal(state.panel,mode+'Tab');
   assert.equal(state.overflow,false);
   assert.deepEqual(state.controls,exercise?['exercise','runSession']:
    ['hint','help',...(['cli','chrome'].includes(mode)?['play']:[]),'next']);
   if(!exercise)assert.ok(state.hint.startsWith(expected[mode][1]));
  }
  await verify('chrome');
  for(const mode of ['cli','direct','api','chrome']){
   await p.click('#'+mode+'Tab');await verify(mode);
   if(linked&&mode==='api'){
    assert.match(await p.innerText('#scope'),/Paid test with gpt-5.4-mini/);
    await p.click('#runSession');
    assert.ok(await p.isDisabled('#runSession'));
    await p.evaluate(()=>window.updateTest('Proof verified',1));
    await verify('api',1);
    await p.click('#chromeTab');await verify('chrome');
    await p.evaluate(()=>window.updateTest('Replies verified',2));
    await verify('chrome');
    await p.click('#apiTab');await verify('api',2);
    await p.evaluate(ok=>window.finishRun(ok),width===800);
    await p.waitForSelector('#runSession[data-result]');
    assert.equal(await p.textContent('#runSession'),width===800?'Passed':'Failed · check terminal');
    assert.ok(await p.isDisabled('#runSession'));
   }else{
    await p.click('#help');
    assert.ok(await p.isVisible('#guide'));
    assert.match(await p.textContent('#info'),{chrome:/Chrome/,api:/OPENAI_API_KEY/,cli:/Codex/,direct:/synthetic/}[mode]);
    await p.click('#guide button');
    await p.click('#next');
    assert.equal(await p.isVisible('#why'),mode==='cli');
    if(mode==='cli')await p.click('#next');
    assert.equal(await p.textContent('#status'),'Preview complete. No message was sent.');
   }
   await p.click('main > nav button:first-child');
   assert.ok(await p.isVisible('#manual'));
   assert.equal(await p.textContent('#manual h2'),'Manual transfer');
   assert.match(await p.innerText('#manual'),/encrypted Quilldrop files/);
   assert.ok(await p.isHidden('#automatic'));
   assert.ok(await p.isHidden('#runSession'));
   await p.click('main > nav button:last-child');
   assert.equal(await p.getAttribute('#'+mode+'Tab','aria-selected'),'true');
  }
 });
}

test('Old JAR setup overrides fall back to reviewable source instructions',async()=>{
 const session=await createSession();
 try{
  const dir='protocol/receivers/'+session.method+'/';
  const legacy=(await read(dir+'Prompts.txt','utf8')).replaceAll('java Receiver.java','java -jar Receiver.jar');
  const kit=await loadPackage(session,{readPrompts:async()=>legacy});
  const {instructions}=await kit.prompt('setup');
  assert.ok(instructions.includes('java Receiver.java bridge HOST'));
  assert.ok(!instructions.includes('Receiver.jar'));
 }finally{session.dispose()}
});

test('new health references require all labeled answers in order',()=>{
 const token='v2-'+crypto.randomUUID(),answers=api.finalChecks.map((_,i)=>'H'+String(i+1).padStart(2,'0')+'=PASS');
 const line=fields=>'QD_HEALTH '+token+' '+fields.join(' ');
 const parse=fields=>api.scoreReport(line(fields),token);
 for(const n of [6,24,27,28,29])assert.equal(parse(Array(n).fill('PASS')),null);
 assert.equal(parse(answers).count,28);
 for(const n of [6,24,27])assert.equal(parse(answers.slice(0,n)),null);
 assert.equal(parse([...answers,answers[0]]),null);
 assert.equal(api.scoreReport(line(answers),'v2-other'),null);
 assert.equal(api.scoreReport(line(answers)+'\n'+line(answers),token),null);
 assert.equal(api.scoreReport(line(answers).replace(' H02','\nH02'),token),null);
 for(let i=0;i<answers.length;i++){
  const values=answers.slice(),j=(i+1)%values.length;
  [values[i],values[j]]=[values[j],values[i]];
  assert.equal(parse(values),null);
  values[j]=answers[j];assert.equal(parse(values),null);
  values[i]=answers[i].replace('PASS','MAYBE');assert.equal(parse(values),null);
  values[i]=answers[i].replace('PASS','UNKNOWN');assert.equal(parse(values).light,'yellow');
 }
 const mixed=answers.slice();mixed[0]='H01=PASS';mixed[1]='H02=FAIL';mixed[27]='H28=UNKNOWN';
 assert.equal(parse(mixed).light,'red');assert.equal(parse(mixed).results[27],'UNKNOWN');
});
