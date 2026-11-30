const test = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const Module = require('node:module')

// Exercise the compiled transport with real child processes and a temporary engine.
test('reject malformed output and cancel a running engine request', async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'periperi-bridge-'))
  t.after(() => fs.rmSync(root, {recursive: true, force: true}))
  const app = path.join(root, 'backend', 'app')
  fs.mkdirSync(app, {recursive: true})
  const bridge = path.join(app, 'vscode_bridge.py')
  const file = require.resolve('../out/extension.js')
  const mod = new Module(file)
  mod.filename = file
  const config = {engineRoot: root, pythonPath: process.env.PERIPERI_PYTHON || 'python'}
  mod.require = id => id === 'vscode' ? {
    languages: {createDiagnosticCollection() {}},
    workspace: {getConfiguration: () => ({get: (key, fallback) => config[key] ?? fallback})},
  } : require(id)
  mod._compile(fs.readFileSync(file, 'utf8') + '\nexports.request = runEngineRequest;', file)
  fs.writeFileSync(bridge, "def main():\n    print('{}')\n")
  await assert.rejects(mod.exports.request({mode: 'text'}), /no findings array/)
  fs.writeFileSync(bridge, "import time\ndef main():\n    time.sleep(30)\n")
  let timer
  const token = {onCancellationRequested(fn) {
    timer = setTimeout(fn, 100)
    return {dispose() {clearTimeout(timer)}}
  }}
  await assert.rejects(mod.exports.request({mode: 'text'}, undefined, token), /cancelled/)
})
