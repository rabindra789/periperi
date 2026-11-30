"""Install the VSIX into a fresh VS Code profile and run the real extension commands."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
version = json.loads((root / 'package.json').read_text())['version']
cli = os.environ.get('CODE_CLI') or shutil.which('code')
if not cli:
    sys.exit('Set CODE_CLI to the VS Code CLI')
with tempfile.TemporaryDirectory(prefix='periperi-smoke-', ignore_cleanup_errors=True) as work:
    work = Path(work)
    project = work / 'workspace'
    project.mkdir()
    (project / 'sample.py').write_text('hashlib.md5(password)')
    profile = work / 'profile'
    (profile / 'User').mkdir(parents=True)
    (profile / 'User/settings.json').write_text(json.dumps({
        'ecdat.pythonPath': sys.executable, 'files.simpleDialog.enable': True,
        'ecdat.scanOnSave': False, 'security.workspace.trust.enabled': False,
        'update.mode': 'none', 'telemetry.telemetryLevel': 'off',
    }))
    base = [cli, '--user-data-dir', str(profile), '--extensions-dir', str(work / 'extensions')]
    subprocess.run(base + ['--install-extension', str(root / f'periperi-{version}.vsix')], check=True, timeout=120)
    result = work / 'result'
    env = {**os.environ, 'PERIPERI_TEST_VERSION': version, 'PERIPERI_SMOKE_RESULT': str(result)}
    binary = os.environ.get('CODE_BINARY')
    if not binary and sys.platform == 'win32':
        binary = str(Path(cli).resolve().parents[1] / 'Code.exe')
    if binary and sys.platform == 'darwin' and not Path(binary).exists():
        executables = [f for f in Path(binary).parent.iterdir() if f.is_file() and os.access(f, os.X_OK)]
        if len(executables) != 1:
            sys.exit(f'Cannot select VS Code app executable from {executables}')
        binary = str(executables[0])
    host = [binary or cli, *base[1:]]
    host_run = subprocess.run(host + ['--no-sandbox', '--disable-gpu', '--disable-workspace-trust',
        '--extensionDevelopmentPath=' + str(root / 'test/host'),
        '--extensionTestsPath=' + str(root / 'test/host/run.cjs'), str(project)], env=env, timeout=120)
    if host_run.returncode:
        if result.exists():
            sys.exit(result.read_text())
        for log in profile.rglob('exthost.log'):
            print(log.read_text(encoding='utf-8', errors='replace')[-4000:])
        sys.exit(f'VS Code host failed ({host_run.returncode})')
    if not result.exists() or result.read_text() != 'passed':
        sys.exit('VS Code host returned without a passing smoke result')
    print('Installed VSIX passed the VS Code command smoke test.')

