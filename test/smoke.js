'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');

const PORT = 32123;
const BASE = `http://127.0.0.1:${PORT}`;

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

async function request(pathname, options) {
  const response = await fetch(BASE + pathname, options);
  const text = await response.text();
  let json = null;
  try { json = JSON.parse(text); } catch (_) { /* HTML responses are fine. */ }
  return { response, text, json };
}

async function waitForServer(child, output) {
  for (let attempt = 0; attempt < 60; attempt++) {
    if (child.exitCode !== null) {
      throw new Error(`Server exited early with code ${child.exitCode}\n${output()}`);
    }
    try {
      const { response } = await request('/');
      if (response.ok) return;
    } catch (_) { /* Server is still starting. */ }
    await sleep(250);
  }
  throw new Error(`Server did not start in time\n${output()}`);
}

async function main() {
  const root = path.resolve(__dirname, '..');
  const workdir = fs.mkdtempSync(path.join(os.tmpdir(), 'lan-hub-smoke-'));
  fs.copyFileSync(path.join(root, 'server.js'), path.join(workdir, 'server.js'));
  fs.copyFileSync(path.join(root, 'router.py'), path.join(workdir, 'router.py'));
  fs.mkdirSync(path.join(workdir, 'public'));
  fs.copyFileSync(path.join(root, 'public', 'index.html'), path.join(workdir, 'public', 'index.html'));

  let logs = '';
  const child = spawn(process.execPath, ['server.js'], {
    cwd: workdir,
    env: { ...process.env, HOST: '127.0.0.1', PORT: String(PORT) },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  child.stdout.on('data', chunk => { logs += chunk; });
  child.stderr.on('data', chunk => { logs += chunk; });

  try {
    await waitForServer(child, () => logs);

    const home = await request('/');
    assert.equal(home.response.status, 200);
    assert.match(home.text, /LAN Hub/);
    assert.equal(home.response.headers.get('cache-control'), 'no-store');

    for (const endpoint of [
      '/api/network',
      '/api/devices',
      '/api/settings-public',
      '/api/rooms?clientId=alice',
      '/manifest.json'
    ]) {
      const result = await request(endpoint);
      assert.equal(result.response.status, 200, `${endpoint} should return 200`);
    }

    const dmRoom = 'dm:alice:bob';
    const sent = await request('/api/messages', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        clientId: 'alice',
        name: 'Alice',
        room: dmRoom,
        text: 'private hello'
      })
    });
    assert.equal(sent.response.status, 200);
    assert.equal(sent.json.ok, true);

    const bob = await request(`/api/messages?room=${encodeURIComponent(dmRoom)}&clientId=bob`);
    assert.equal(bob.response.status, 200);
    assert.equal(bob.json.messages.length, 1);
    assert.equal(bob.json.messages[0].text, 'private hello');

    const outsider = await request(`/api/messages?room=${encodeURIComponent(dmRoom)}&clientId=charlie`);
    assert.equal(outsider.response.status, 403, 'a third person must not read a DM');

    console.log('LAN Hub smoke test passed.');
  } finally {
    child.kill('SIGTERM');
    await Promise.race([
      new Promise(resolve => child.once('exit', resolve)),
      sleep(2000).then(() => child.kill('SIGKILL'))
    ]);
    fs.rmSync(workdir, { recursive: true, force: true });
  }
}

main().catch(error => {
  console.error(error);
  process.exit(1);
});
