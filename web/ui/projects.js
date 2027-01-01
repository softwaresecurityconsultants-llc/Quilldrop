// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
"use strict";
if(invoke){
 const panel=$('projects'),list=$('projectList'),view=$('projectView'),status=$('projectStatus'),save=$('projectSave');
 $('projectLink').hidden=false;
 let generation=0;
 let busy=false,saved=false;
 function projectFailure(e){
  const text=String(e);
  const code=/removal unconfirmed|Key removed|Deletion could/.test(text)?'projectRemoval':
   text==='Project key unavailable'?'projectMissing':
   /key access denied|Keychain|Secret Service/.test(text)?'projectLocked':
   /16 MB/.test(text)?'projectLarge':
   /authentication|Invalid project|Invalid text|Unsupported project|SyntaxError/.test(text)?'projectMismatch':'projectFile';
  const issue=window.autoUI.error(code);
  status.textContent=issue.title;
  status.dataset.error='true';
  $('projectWhy').hidden=false;
  $('projectCause').textContent=issue.id+' · '+issue.cause;
  $('projectFix').textContent=issue.fix;
 }
 function lock(value){
  busy=value;buttons(value||!list.value);
  save.disabled=value||saved||!session?.projectURL||!session.transcript?.length||session.busy;
  $('projectErase').disabled=value;
  panel.querySelector('button[autofocus]').disabled=value;
 }
 panel.oncancel=e=>{if(busy)e.preventDefault()};
 function resetProject(){
  generation++;
  $("projectWhy").hidden=true;$("projectWhy").open=false;delete status.dataset.error;
  view.replaceChildren();
  status.textContent='';
  $('projectConfirm').hidden=true;
 }
 function buttons(disabled){
  for(const id of ['projectList','projectOpen','projectDelete'])$(id).disabled=disabled;
 }
 async function refresh(id){
  const ticket=generation;
  const rows=await invoke('list_projects');
  if(ticket!==generation)return;
  list.replaceChildren(...rows.map(([key,t])=>new Option(new Date(t*1000).toLocaleString()+' · '+key.slice(0,8),key)));
  if(id)list.value=id;
  if(!busy)buttons(!rows.length);
  if(!rows.length)status.textContent='No projects saved on this device.';
 }
 panel.onclose=resetProject;
 list.onchange=resetProject;
 $('projectLink').onclick=()=>{
  if(busy||panel.open)return;
  saved=false;resetProject();list.replaceChildren();lock(true);
  panel.showModal();
  refresh().catch(projectFailure).finally(()=>lock(false));
 };
 save.onclick=async()=>{
  if(busy||saved||!session.projectURL||session.busy||!session.transcript?.length)return;
  resetProject();lock(true);
  const ticket=generation;
  const data=JSON.stringify({v:1,url:session.projectURL,messages:session.transcript});
  try{
   const id=await invoke('save_project',{data});
   if(ticket!==generation)return;
   saved=true;status.textContent="Encrypted snapshot saved on this device.";
   await refresh(id);
  }catch(e){if(ticket===generation)projectFailure(e)}finally{lock(false)}
 };
 $('projectOpen').onclick=async()=>{
  if(busy||!list.value)return;lock(true);
  resetProject();
  const ticket=generation;
  try{
   const project=JSON.parse(await invoke('open_project',{id:list.value}));
   if(ticket!==generation||!panel.open)return;
   if(project.v!==1||!/^https:\/\/chatgpt[.]com\/(?:[a-z0-9_-]{1,32}\/){1,3}[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(project.url)||!Array.isArray(project.messages))throw Error('Unsupported project');
   const address=document.createElement('small');
   address.textContent=project.url;
   const rows=project.messages.map(({label,text,time})=>{
    const row=document.createElement('p'),tag=document.createElement('b');
    tag.textContent=label+' · '+new Date(time).toLocaleString();
    row.append(tag,document.createTextNode('\n'+text));return row;
   });
   view.replaceChildren(address,...rows);
   status.textContent='Read only · Your live chat is unchanged.';
  }catch(e){if(ticket===generation)projectFailure(e)}finally{lock(false)}
 };
 $('projectDelete').onclick=()=>{resetProject();$('projectConfirm').hidden=false};
 $('projectCancel').onclick=resetProject;
 $('projectErase').onclick=async()=>{
  if(busy||!list.value||$("projectConfirm").hidden)return;
  const id=list.value;
  resetProject();lock(true);
  const ticket=generation;
  try{
   await invoke('delete_project',{id});
   if(ticket!==generation)return;
   await refresh();status.textContent='Project and Keychain key removed.';
  }catch(e){if(ticket===generation)projectFailure(e)}finally{lock(false)}
 };
}
