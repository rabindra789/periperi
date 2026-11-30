import { readFileSync } from 'node:fs'
import { spawnSync } from 'node:child_process'
const { version } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url)))
const result = spawnSync(process.execPath, ['node_modules/@vscode/vsce/vsce', 'package', '--out', `periperi-${version}.vsix`], { stdio: 'inherit' })
if (result.error) throw result.error
process.exit(result.status ?? 1)
