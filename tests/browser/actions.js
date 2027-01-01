// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
test('Actions policy validates signed workload identity and rejects substitution',async t=>{
 const c={id:crypto.randomUUID(),method:'01-java21',sender:'A'.repeat(64),receiver:'B'.repeat(64)};
 const {trustProvider,issue}=await harness();
 const external=await issue(c);
 const run=changes=>trustProvider.verify({...c,external,...changes});
 assert.ok((await run({})).verified);
 for(const diff of [{external:null},{external:external.slice(0,-8)+'AAAAAAAA'},{receiver:c.sender},
  {sender:c.receiver},{id:crypto.randomUUID()},{method:'unsupported-method'}])await assert.rejects(run(diff));
 for(const diff of [{iss:'elsewhere'},{exp:1},{nbf:4000000000},{repository_id:'111'},{sha:'c'.repeat(40)},
  {workflow_ref:'other'},{workflow_sha:'a'.repeat(40)},{ref:'refs/heads/pr'},{event_name:'pull_request'},
  {job_workflow_ref:'other'},{runner_environment:'self-hosted'}])await assert.rejects(run({external:await issue(c,diff)}));
});
test('Unreachable public key service cannot approve a new key',async t=>{
 const {trustProvider,issue}=await harness(true);

 const c={id:'1',method:'test',sender:'A',receiver:'B'};
 await assert.rejects(trustProvider.verify({...c,external:await issue(c)}),/rejected/);
});
