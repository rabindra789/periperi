const vscode = require('vscode')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const pause = ms => new Promise(resolve => setTimeout(resolve, ms))
async function smoke() {
  const extension = vscode.extensions.getExtension('thesixbugs.periperi')
  assert.equal(extension.packageJSON.version, process.env.PERIPERI_TEST_VERSION)
  await extension.activate()
  const command = vscode.commands.executeCommand
  const root = vscode.workspace.workspaceFolders[0].uri
  const sample = vscode.Uri.joinPath(root, 'sample.py')
  await vscode.window.showTextDocument(await vscode.workspace.openTextDocument(sample))
  await command('periperi.sidebar.focus')
  await command('ecdat.scanCurrentFile')
  const hasMD5 = () => vscode.languages.getDiagnostics(sample).some(d => d.message.includes('MD5'))
  assert.ok(hasMD5(), 'current file diagnostic missing')
  await command('ecdat.clearDiagnostics')
  await command('ecdat.scanWorkspace')
  assert.ok(hasMD5(), 'workspace diagnostic missing')
  await command('ecdat.scanArtifact', sample)
  await command('ecdat.showReport')
  const reportOpen = () => vscode.window.tabGroups.all.some(group => group.tabs.some(tab => tab.label === 'Periperi Report'))
  for (let i = 0; i < 40 && !reportOpen(); i++) await pause(100)
  assert.ok(reportOpen(), 'Report tab did not open')
  const target = path.join(root.fsPath, 'periperi-cbom.json')
  const exporting = command('ecdat.exportCbom')
  for (let i = 0; i < 20 && !fs.existsSync(target); ++i) {
    await pause(250)
    await command('workbench.action.acceptSelectedQuickOpenItem')
  }
  assert.ok(fs.existsSync(target), 'export did not write CBOM')
  await exporting
  const report = JSON.parse(fs.readFileSync(target))
  assert.equal(report.input_type, 'binary-or-cryptographic-artifact')
  assert.equal(report.scan_complete, true)
  assert.ok(report.findings.some(f => f.name === 'MD5' && f.risk === 'high'))
  fs.writeFileSync(process.env.PERIPERI_SMOKE_RESULT, 'passed')
}

exports.run = async () => {
  try { await smoke() } catch (error) {
    fs.writeFileSync(process.env.PERIPERI_SMOKE_RESULT, String(error.stack || error))
    throw error
  }
}
