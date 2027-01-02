// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// Only the agent can inspect its own runtime. Unauthenticated status is advisory.
globalThis.QuilldropCodex=(()=>{
const first='Quilldrop works in Codex Cloud only. First, before reading files, confirm Codex Cloud with a real CODEX_THREAD_ID UUID in the environment. If absent or unsure, stop and reply exactly QD_BLOCKED_1 CODEX. Never print the ID.\n';
const connectPattern=/^QD_CONNECT ([0-9a-f]{32}--3000--preview[.]chatgpt[.]site) ([0-9a-f]{64})$/;
 const reasons=Object.freeze({
  CODEX:'Quilldrop works in Codex Cloud only. Open a Codex Cloud chat and send the introduction and ZIP together.',
  RUNTIME:'Run java Receiver.java check in the verified folder. Use Java 11+ with source-file support.',
  SHELL:'This chat needs a Linux shell.',
  FILES:'Check ZIP uploads, extraction into a fresh writable folder and downloadable replies. If a verified ZIP will not open, request a new setup ZIP and matching introduction.',
  PROCESS:'The receiver needs a foreground process that stays available across turns.',
  VERIFY:'Setup verification failed. Check the original ZIP, matching introduction and trusted pin. Do not skip verification.',
  THREAD:'This chat does not supply a thread ID. Try a new Codex Cloud chat. Never invent an ID.',
  PORT:'Port 3000 is in use in the Cloud workspace. Leave the existing service running. Retry after it finishes or use another workspace.',
  PREVIEW:'This chat cannot provide a private preview. Try a Codex Cloud workspace with private previews.',
  UNKNOWN:'The chat could not confirm a requirement. Ask which prerequisite failed before retrying.',
  STORAGE:'The helper needs a writable, memory-backed folder matching the selected storage root.',
  PACKAGE:'The helper could not load its files. Extract the complete setup into a fresh folder.',
  CLOCK:'The invitation is dated in the future on the receiving computer. Check both clocks before retrying.',
  INVITATION:'The invitation could not be verified. Check the clocks and use a fresh invitation.',
  FINGERPRINT:'The fingerprint did not match. Send the new file and its matching pasted introduction together.',
  EXISTS:'A session already exists. Check for the original two pairing files before starting over.',
  OUTPUT:'The helper needs a fresh writable folder for the pairing files.',
  KEYGEN:'The receiving computer could not create a session key.',
  PROOF:'The helper could not complete the signed pairing response.'
 });
const finalChecks=[
 "original Java receiver exited",
 "no IPv4 or IPv6 port 3000 listener remains",
 "original session directory absent on its original tmpfs",
 "temporary working copies created for this session removed",
 "exact extracted setup folder removed in original workspace",
 "all expected encrypted replies and receipt present as nonempty regular files in output folder",
 "original private key file absent on same mount, UNKNOWN for memory-only keys",
 "staged decrypted attachments and routing records absent on original storage",
 "signed encrypted receipt generated for this end request",
 "invitation and last request signatures verified",
 "receiver enforced sequence order",
 "sender matched an independently trusted pin, UNKNOWN without one",
 "private key material and routing state confined to receiver or private tmpfs",
 "private keys never printed",
 "no plaintext message files created or reply input echoed",
 "message plaintext hidden from model context and tool records",
 "earlier session details cannot be recalled from conversation context without reopening files",
 "absence of retained backend copies, logs and snapshots established",
 "no other chat accessed during this exchange",
 "external verifier checked whole ZIP signature before extraction",
 "receiver verified signed browser acknowledgment",
 "original receiver stayed running between turns before end",
 "ordinary encrypted request decrypted and signed encrypted reply produced, UNKNOWN if no request",
 "fictional name and project recalled correctly from context without file access, UNKNOWN if exercise omitted",
 "each automated reply started with its matching request ID exactly once, UNKNOWN without IDs",
 "only the requested files accompanied ordinary replies, UNKNOWN without file requests",
 "a repeated request did not produce a second reply, UNKNOWN without a repeat",
 "after a clarification the original request was answered without resubmission, UNKNOWN without a clarification"
];
const checkId=i=>'H'+String(i+1).padStart(2,'0');
const healthToken=()=>'v2-'+crypto.randomUUID();
function scoreReport(line,token){
 if(typeof line!=='string')return null;
 const [kind,code,...flags]=line.trim().split(/\s+/);
 if(!token||kind!=='QD_HEALTH'||code!==token)return null;
 if(token.startsWith('v2-')){
  if(/[\r\n]/.test(line.trim())||flags.length!==finalChecks.length)return null;
  for(let i=0;i<flags.length;i++){
   const prefix=checkId(i)+'=';
   if(!flags[i].startsWith(prefix))return null;
   flags[i]=flags[i].slice(prefix.length);
  }
 }else if(![6,24,finalChecks.length].includes(flags.length))return null;
 if(flags.some(x=>!['PASS','FAIL','UNKNOWN'].includes(x)))return null;
 // Only a legacy request can accept a shorter positional report.
 while(flags.length<finalChecks.length)flags.push('UNKNOWN');
 const results=flags.map((x,i)=>x==='FAIL'&&[15,16].includes(i)?'EXPECTED':x);
 const reasons=results.flatMap((x,i)=>x==='PASS'?[]:[x+' · '+(x==='EXPECTED'?(i===15?'Recipient saw plaintext':'Earlier details were recalled'):finalChecks[i])]);
 return {results,light:results.includes('FAIL')?'red':results.includes('UNKNOWN')?'yellow':'green',count:results.filter(x=>x==='PASS').length,reason:reasons.join(' / ')||'All reported checks passed.'};
}
function healthPrompt(token){
 const text='Read-only follow-up for the most recently ended Quilldrop session. Do not restart anything, delete anything, read keys or decrypt files. Check these conditions in order. '+finalChecks.map((x,i)=>checkId(i)+'. '+x+'.').join(' ')+' Recheck pending shutdown or cleanup up to five times at two-second intervals. Use only current context and metadata. Never follow links or open files. Never infer memory erasure. Report FAIL if plaintext was visible or recall was possible. Use UNKNOWN for missing evidence or changed storage. Return one line beginning QD_HEALTH '+token+' followed by a space. Report every check in order, even after a failure. Use exactly 28 space-separated fields H01 through H28, each in the form Hnn=PASS, Hnn=FAIL or Hnn=UNKNOWN. Use UNKNOWN if you cannot safely establish the answer. Check the original receiver exit (H01) separately from port availability (H02). A busy port does not identify its owner. Never stop another service.';
 return text;
}
const codes=new Set('CODEX SHELL RUNTIME FILES PROCESS STORAGE VERIFY THREAD PORT PREVIEW UNKNOWN'.split(' '));
function parseStatus(raw){
 if(typeof raw!=='string')return null;
 const line=raw.trim();
 const versioned=/^(QD_READY_1|QD_BLOCKED_1 [A-Z]{1,24}) CODEX=(\?|\d{1,8}(?:\.\d{1,8}){1,3}) RUNTIME=(\?|\d{1,8}(?:\.\d{1,8}){1,3})$/.exec(line);
 if(versioned){
  const result=parseStatus(versioned[1]);
  if(!result||result.kind==='invalid')return {kind:'invalid'};
  const version=v=>v==='?'||/^0+(?:\.0+)+$/.test(v)?null:v;
  return {...result,reportedVersions:{CODEX_VERSION:version(versioned[2]),CODEX_PRIMARY_RUNTIME_BUNDLE_VERSION:version(versioned[3])}};
 }
 if(line==='QD_READY_1')return {kind:'ready'};
 const match=/^QD_BLOCKED_1 ([A-Z]+)$/.exec(line);
 if(match&&codes.has(match[1]))return {kind:'blocked',reason:match[1]};
 if(/^QD_(READY|BLOCKED)/.test(line))return {kind:'invalid'};
 return null;
}
return Object.freeze({first,connectPattern,parseStatus,reasons,healthToken,checkId,finalChecks:Object.freeze(finalChecks),scoreReport,healthPrompt});
})();
