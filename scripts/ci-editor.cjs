const { downloadAndUnzipVSCode, resolveCliPathFromVSCodeExecutablePath } = require('../.cache/vscode-test/node_modules/@vscode/test-electron')
const fs = require('node:fs')
downloadAndUnzipVSCode().then(binary => {
  fs.appendFileSync(process.env.GITHUB_ENV, 'CODE_BINARY=' + binary + '\n' + 'CODE_CLI=' + resolveCliPathFromVSCodeExecutablePath(binary) + '\n')
}).catch(error => { console.error(error); process.exitCode = 1 })

