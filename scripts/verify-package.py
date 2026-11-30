"""Verify the actual VSIX contents and run its extracted engine, without repo imports."""
import hashlib
import json
import platform
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
manifest = json.loads((root / 'package.json').read_text())
artifact = root / f"periperi-{manifest['version']}.vsix"
with zipfile.ZipFile(artifact) as bundle, tempfile.TemporaryDirectory(prefix='periperi-package-') as staging:
    names = set(bundle.namelist())
    required = {'extension/package.json', 'extension/out/extension.js', 'extension/images/periperi.svg',
                'extension/engine/backend/app/evidence.py', 'extension/engine/backend/app/vscode_bridge.py'}
    assert required <= names, f'Missing package files: {required - names}'
    forbidden = ('extension/.cache/', 'extension/engine/tests/', 'extension/scripts/', 'extension/.github/', 'extension/test/')
    assert not any(name.startswith(forbidden) or name.endswith(('.vsix', '.map', '/output.txt')) for name in names), 'Development artifact leaked into VSIX'
    assert json.loads(bundle.read('extension/package.json'))['version'] == manifest['version']
    for source in (root / 'engine/backend').rglob('*.py'):
        member = 'extension/' + source.relative_to(root).as_posix()
        assert member in names and bundle.read(member).decode('utf-8').splitlines() == source.read_text(encoding='utf-8').splitlines(), f'Stale backend: {member}'
    assert bundle.read('extension/out/extension.js').decode('utf-8').splitlines() == (root / 'out/extension.js').read_text(encoding='utf-8').splitlines()
    # Extract only the engine, selecting the host platform's libraries.
    machine = 'arm64' if platform.machine().lower() in ('arm64', 'aarch64') else 'x64'
    system = {'Windows': 'win32', 'Darwin': 'darwin', 'Linux': 'linux'}[platform.system()]
    runtime = f'{system}-{machine}'
    if system == 'linux' and platform.libc_ver()[0] == 'musl':
        runtime += '-musl'
    for member in names:
        if member.startswith('extension/engine/backend/') or member.startswith(f'extension/engine/runtime/{runtime}/'):
            bundle.extract(member, staging)
    engine = Path(staging) / 'extension/engine'
    boot = 'import sys; sys.path[:0]=' + repr([str(engine), str(engine / 'runtime' / runtime)]) + '; from backend.app.vscode_bridge import main; raise SystemExit(main())'
    def request(value):
        proc = subprocess.run([sys.executable, '-I', '-S', '-c', boot], input=json.dumps(value), text=True, capture_output=True, timeout=60, cwd=staging)
        assert proc.returncode == 0, proc.stdout + proc.stderr
        return json.loads(proc.stdout)
    assert request({'mode': 'version'})['engine_version'] == manifest['version']
    result = request({'mode': 'text', 'path': 'sample.py', 'text': 'hashlib.md5(password)'})
    assert result['scan_complete'] is True
    assert any(f['name'] == 'MD5' and f['risk'] == 'high' for f in result['findings'])
    project = Path(staging) / 'project'
    project.mkdir()
    (project / 'sample.py').write_text('hashlib.sha1(password)')
    result = request({'mode': 'workspace', 'path': str(project)})
    assert result['scan_complete'] is True and result['files_scanned'] == 1
    assert any(f['name'] == 'SHA-1' and f['risk'] == 'high' for f in result['findings'])
print(json.dumps({'passed': True, 'artifact': artifact.name, 'sha256': hashlib.sha256(artifact.read_bytes()).hexdigest(),
                  'platform': runtime, 'python': platform.python_version()}, indent=2))
