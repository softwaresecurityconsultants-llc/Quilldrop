// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// Offline instruction review only. Never send the synthetic invitation to a receiver.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const root = path.resolve(__dirname, '../..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
require(path.join(root, 'protocol/ai/api/codex/contract.js'));
require(path.join(root, 'web/engine/packages.js'));

async function run(mode, expected) {
  if (mode === 'grade') {
    const line = fs.readFileSync(0, 'utf8').replace(/\r?\n$/, '');
    const status = QuilldropCodex.parseStatus(line);
    const recognized = status?.kind === 'ready' || status?.kind === 'blocked' ||
      QuilldropCodex.connectPattern.test(line);
    if (!recognized || line !== expected) throw Error('FAIL — unexpected reply');
    return 'PASS';
  }
  if (!['check', 'intro', 'signed', 'readme'].includes(mode))
    throw Error('Use check, intro, signed, readme or grade EXPECTED');
  const method = '01-java21';
  const dir = 'protocol/receivers/' + method + '/';
  const files = {
    'Receiver.java': fs.readFileSync(path.join(root, 'receiver-java/original/Receiver.java')),
    'Protocol.txt': fs.readFileSync(path.join(root, dir, 'Protocol.txt'))
  };
  const kit = createQuilldropPackages({
    assets: { [method]: { defaults: read(dir + 'Prompts.txt'), files } },
    signSetup: async () => ({ public: session.mac, signature: 'B'.repeat(96) })
  });
  const session = {
    method, id: 'session', fingerprint: '1'.repeat(64), tag: 'Quilldrop-' + '1'.repeat(16),
    chatLabel: 'QD-1111-1111', storageRoot: JSON.parse(read(dir + 'profile.json')).storageRoot,
    mac: mode === 'signed' ? 'A'.repeat(87) + '=' : null,
    status: () => ({ phase: 'pairing' }), invitation: '{}'
  };
  if (mode === 'check') return kit.promptFor(session, 'compatibility');
  if (mode === 'readme') return (await kit.promptFor(session, 'setup')).instructions;
  return (await kit.setup(session)).introduction;
}
run(process.argv[2], process.argv[3]).then(console.log).catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});
