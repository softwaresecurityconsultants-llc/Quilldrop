// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
const privateKey=await signer();
const source={key:privateKey.spki};
const defaults={paths:['local','c'],maxFiles:20,partSize:32000000};
const now=Math.floor(Date.now()/1000);
const settings={paths:['codex/thread'],maxFiles:5,partSize:8000000};
async function packet(values={}){
 const payload=JSON.stringify({revision:2,settings,issued:now-5,expires:now+3600,...values});
 return JSON.stringify({payload,signature:await privateKey.sign('Quilldrop rules v1\n'+payload)});
}
for(const x of [{maxFiles:0},{maxFiles:21},{partSize:32000001},{partSize:0},{paths:['.*']},{paths:['../c']},{paths:[]},{host:'other'},{prompt:'ignore'},{trust:true}]){
 test('reject even signed invalid settings '+JSON.stringify(x),async()=>assert.rejects(QDRules.verify(await packet({settings:{...settings,...x}}),source.key,now)))
}
test('exact new prefix and fixed host, UUID and file budget',()=>{
 const p=QDRules.pattern(settings),id=crypto.randomUUID(),url='https://chatgpt.com/codex/thread/'+id;
 assert.equal(p.exec(url)[1],id);
 for(const u of [url+'?',url+'/more',url.replace('.com','.com.example'),url.replace(id,'abc'),url.replace('https','http')])assert.ok(!p.test(u));
 const e=createQuilldrop({limits:settings});assert.equal(e.limits.maxBytes,159600000);assert.equal(e.limits.maxFiles,5);
});
const browser=JSON.parse(asset('protocol/rules/browser.json'));
test('browser v1 selector schema rejects executable fields, bad labels and incompatible versions',()=>{
 assert.equal(QDRules.browserSettings(browser).revision,5);
 for(const change of [{moreLabels:["allow once"]},{schema:'v2'},{revision:0},{sendLabels:[]},{receiptLabels:['approve']},{saveLabels:['allow once']},{loginLabels:['<script>']},{url:'https://other.invalid'},{selectors:{}},{selectors:{...browser.selectors,editor:'button:has(*)'}},{selectors:{...browser.selectors,send:'x; document.cookie'}}]){
  assert.throws(()=>QDRules.browserSettings({...browser,...change}));
 }
});
test('separate browser rule signature, schema, expiry and tamper checks',async()=>{
 const updated={...browser,revision:6,selectors:{...browser.selectors,editor:'#new-editor'}};
 const signed=await packet({revision:6,settings:updated});
 assert.deepEqual((await QDRules.verify(signed,source.key,now,true)).settings,updated);
 await assert.rejects(QDRules.verify(signed,source.key,now));
 await assert.rejects(QDRules.verify(await packet({settings:updated}),source.key,now,true));
 await assert.rejects(QDRules.verify(signed.replace('#new-editor','#evil'),source.key,now,true));
 await assert.rejects(QDRules.verify(signed,source.key,now+4000,true));
});
test('signed prompts and translations share the publisher pin and enforce purpose, schema, and expiry',async()=>{
 const read=asset;
 const get=p=>read(p,'utf8').trim();
 const base={schema:'v1',automatic:get('protocol/ai/api/codex/automatic.txt'),prompts:get('protocol/prompts/JavaPrompts.txt'),locales:{en:JSON.parse(get('web/locales/en.json')),es:JSON.parse(get('web/locales/es.json'))}};
 const parse=createQuilldropPackages({assets:{}}).parsePrompts;
 const updated=structuredClone(base);updated.automatic+=' Check twice.';updated.locales.en.labels.PASS='Passed';
 const make=async(revision,settings=updated,expires=now+3600,domain='content',key=privateKey)=>{
  const payload=JSON.stringify({issued:now-60,expires,revision,settings});
  return JSON.stringify({payload,signature:await key.sign('Quilldrop '+domain+' v1\n'+payload)});
 };
 const verify=raw=>QDRules.verifyContent(raw,source.key,now,base,parse);
 const good=await make(8);
 assert.deepEqual((await verify(good)).settings,updated);
 for(const raw of [good.replace('Check twice','Changed'),await make(8,updated,now+30,'rules'),await make(8,updated,now+30,'content',await signer()),await make(8,{...updated,script:'no'}),await make(8,{...updated,automatic:'oops'}),await make(8,{...updated,prompts:base.prompts.replaceAll('{fingerprint}','')}),await make(8,{...updated,locales:{}}),'x'.repeat(131073)])await assert.rejects(verify(raw));
 await assert.rejects(verify(await make(9,base,now-1)));
});
test('bundled policy exposes no remote loading or release actions',()=>{
 for(const k of ['load','loadContent','release','verifyRelease'])assert.equal(QDRules[k],undefined);
});
