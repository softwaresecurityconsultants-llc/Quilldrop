// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// Presentation v1. Plain data in, view models out. No DOM, keys or browser authority.
function createCheckPresenter(catalogs,language,load){
 const {registry,en}=catalogs;
 const locale=language.toLowerCase(),base=locale.split('-')[0];
 const copy=structuredClone(Object.hasOwn(catalogs,base)&&base!=='registry'?catalogs[base]:en);
 const valid=t=>typeof t==='string'&&!!t.trim()&&t.length<=600&&!/[<>\u0000-\u001f\u202a-\u202e\u2066-\u2069]/.test(t);
 function overlay(target,data){
  if(!data||typeof data!=='object'||Array.isArray(data))return;
  for(const key of Object.keys(target)){
   if(!Object.hasOwn(data,key))continue;
   if(typeof target[key]==='object')overlay(target[key],data[key]);
   else if(valid(data[key]))target[key]=data[key];
  }
 }
 const ready=(async()=>{
  for(const name of new Set([base,locale])){
   if(!/^[a-z]{2,3}(-[a-z]{2})?$/.test(name))continue;
   try{
    const data=await load(name);
    if(data?.schema==='v1')for(const key of ['labels','checks','errors','expected'])overlay(copy[key],data[key]);
   }catch{/* A missing or broken translation cannot interrupt verification. */}
  }
 })();
 const checks=new Map(),labels=copy.labels;
 function error(code){
  const id=Object.hasOwn(registry.errors,code)?registry.errors[code]:registry.errors.other;
  return {id,...copy.errors[id]};
 }
 function set(id,status){
  if(!Object.hasOwn(copy.checks,id)||!['PASS','FAIL','UNKNOWN','EXPECTED'].includes(status))throw Error('Unknown check');
  checks.set(id,status);
  const name=(id.startsWith('TEST-AGENT-')?labels.report+' · ':'')+(status==='EXPECTED'?copy.expected[id]:copy.checks[id]);
  return {id,name,status,mark:labels[status]};
 }
 function model(){
  const rows=Array.from(checks,([id,status])=>set(id,status));
  const count=key=>rows.filter(r=>r.status===key).length;
  const summary=[labels.checks,...['PASS','FAIL','UNKNOWN','EXPECTED'].filter(k=>k!=='EXPECTED'||count(k))
   .map((k,i)=>count(k)+' '+labels[['passed','failed','unknown','expected'][i]])].join(' · ');
  return {rows,summary};
 }
 return {ready,labels,error,set,model,reset:()=>checks.clear(),agentIds:registry.checks.filter(id=>id.startsWith('TEST-AGENT-'))};
}
if(typeof module!=='undefined')module.exports={createCheckPresenter};
