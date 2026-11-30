"""Release contracts, including tests that the verifiers fail closed."""
import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import run_regression as regression
from evaluate_corpus import CORPUS, evaluate, ratio, score_case

sys.path.insert(0, str(regression.ENGINE))
regression._import_cryptography()
from backend.app import container_tools, evidence, scanner
from backend.app.detector import detect_file


class ReleaseTests(unittest.TestCase):
    def test_mixed_keys_validate_independently(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            regression._generate_key_material(root)
            valid = (root / 'generated_private.pem').read_text()
            invalid = regression.LONE_HEADER + '\ninvalid\n-----END RSA PRIVATE KEY-----\n'
            for text in (valid + invalid, invalid + valid, valid + valid):
                result = regression._run({'mode': 'text', 'path': 'src/keys.py', 'text': text})
                keys = [f for f in result['findings'] if f['name'] == 'Private key detected']
                self.assertEqual(len(keys), 2)
                self.assertEqual(sum(f['risk'] == 'critical' for f in keys), 2 if text == valid + valid else 1)
                self.assertNotIn(valid.splitlines()[1], json.dumps(result))
                bundle = root / 'bundle.pem'
                bundle.write_text(text)
                artifact = regression._run({'mode': 'artifact', 'path': str(bundle)})
                keys = [f for f in artifact['findings'] if f['name'] == 'Private key detected']
                self.assertEqual(len(keys), 2)
                self.assertEqual(sum(f['risk'] == 'critical' for f in keys), 2 if text == valid + valid else 1)

    def test_scans_own_engine_and_rule_filenames(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in ('package.json', 'engine/backend/app/detector.py', 'engine/backend/app/evidence.py', 'engine/backend/app/scanner.py'):
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text('{"name": "periperi"}' if name == 'package.json' else 'hashlib.md5(password)')
            result = scanner.scan_project(root, scanner.ScanOptions())
            self.assertTrue(any(f['file'] == 'engine/backend/app/detector.py' and f['risk'] == 'high' for f in result['findings']))
            self.assertEqual(evidence.classify_file('engine/backend/app/detector.py'), evidence.ROLE_FIRST_PARTY)

    def test_config_comments_are_inventory(self):
        findings = detect_file(Path('settings.yaml'), 'settings.yaml', '# MD5 was removed', 'pii', 'standard_application', 15)
        self.assertTrue(findings)
        self.assertTrue(all(f['risk'] == 'info' for f in findings))

    def test_exact_limit_ignores_excluded_and_unsupported_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'a.py').write_text('hashlib.md5(password)')
            (root / 'z.unknown').write_text('ignored')
            (root / 'node_modules').mkdir()
            (root / 'node_modules' / 'bad.py').write_text('hashlib.md5(password)')
            result = scanner.scan_project(root, scanner.ScanOptions(max_files=1))
            self.assertEqual(result['files_scanned'], 1)
            self.assertTrue(result['scan_complete'])
            (root / 'b.py').write_text('hashlib.sha1(password)')
            with self.assertRaises(scanner.ScanError):
                scanner.scan_project(root, scanner.ScanOptions(max_files=1))

    def test_size_and_read_errors_are_incomplete(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / 'a.py'
            target.write_text('x' * 20)
            with patch.object(scanner, 'MAX_FILE_SIZE', 10):
                result = scanner.scan_project(root, scanner.ScanOptions())
            self.assertFalse(result['scan_complete'])
            self.assertIn('Size limit', result['warnings'][0])
            with patch.object(Path, 'read_bytes', side_effect=PermissionError('denied')):
                result = scanner.scan_project(root, scanner.ScanOptions())
            self.assertFalse(result['scan_complete'])
            self.assertIn('Unreadable', result['warnings'][0])

    def test_dependency_truncation_is_incomplete(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'package.json').write_text('{"dependencies":{"openssl":"1","other":"2"}}')
            with patch.object(scanner, 'MAX_TOTAL_DEPENDENCIES', 1):
                result = scanner.scan_project(root, scanner.ScanOptions())
            self.assertFalse(result['scan_complete'])
            self.assertTrue(result['dependency_limit_reached'])

    def test_missing_optional_tools(self):
        with patch.object(container_tools, '_executable', return_value=None):
            findings, status = container_tools.scan_container_with_tools(Path('image.tar'), scanner.ScanOptions())
        self.assertEqual(findings, [])
        self.assertTrue(all(s['scan'] == 'unavailable' for s in status.values()))

    def test_container_failures_and_offline_arguments(self):
        for completed in (subprocess.CompletedProcess([], 1, '', 'missing database'), subprocess.CompletedProcess([], 0, 'invalid JSON', '')):
            with patch.object(container_tools, '_executable', side_effect=lambda name: name), patch.object(container_tools, '_version', return_value='test'), patch.object(container_tools.subprocess, 'run', return_value=completed) as run:
                findings, status = container_tools.scan_container_with_tools(Path('image.tar'), scanner.ScanOptions())
                self.assertEqual(findings, [])
                self.assertTrue(all(s['scan'] == 'failed' for s in status.values()))
                trivy = run.call_args_list[-1]
                self.assertIn('--offline-scan', trivy.args[0])
                self.assertIn('--skip-db-update', trivy.args[0])
                self.assertIn('--disable-telemetry', trivy.args[0])
                self.assertEqual(trivy.kwargs['env']['SYFT_CHECK_FOR_APP_UPDATE'], 'false')
        with patch.object(container_tools, '_executable', return_value='tool'), patch.object(container_tools, '_version', return_value='test'), patch.object(container_tools.subprocess, 'run', side_effect=subprocess.TimeoutExpired('tool', 1)):
            _, status = container_tools.scan_container_with_tools(Path('image.tar'), scanner.ScanOptions())
            self.assertTrue(all(s['scan'] == 'failed' for s in status.values()))

    def test_bridge_rejects_malformed_input(self):
        proc = subprocess.run([sys.executable, '-c', regression._boot()], input='{', text=True, capture_output=True, timeout=20)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn('error', json.loads(proc.stdout))

    def test_empty_or_malformed_response_fails_verification(self):
        for response in ('', '{}', 'not JSON'):
            with patch.object(regression.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, response, '')):
                if response == '{}':
                    with patch('evaluate_corpus._run', return_value={}):
                        with self.assertRaises(RuntimeError):
                            evaluate(CORPUS)
                else:
                    with self.assertRaises((RuntimeError, ValueError)):
                        regression._run({})

    def test_skipped_fixture_fails_evaluation(self):
        response = {'findings': [], 'scan_complete': True, 'files_scanned': len(CORPUS) - 1}
        with patch('evaluate_corpus._run', return_value=response):
            with self.assertRaisesRegex(RuntimeError, 'Fixture count'):
                evaluate(CORPUS)

    def test_missing_generated_findings_fails_regression(self):
        real_run = regression._run
        def without_keys(request):
            result = real_run(request)
            result['findings'] = [f for f in result['findings'] if f['name'] not in {'Private key detected', 'X.509 certificate'}]
            return result
        with patch.object(regression, '_run', side_effect=without_keys), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(regression.main(), 1)

    def test_missing_required_dependency_fails(self):
        with patch.object(regression, '_import_cryptography', side_effect=ImportError('missing')), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(regression.main(), 1)
        with patch('evaluate_corpus._import_cryptography', side_effect=ImportError('missing')):
            with self.assertRaises(ImportError):
                evaluate(CORPUS)

    def test_metrics_do_not_hide_partial_matches_or_empty_denominators(self):
        self.assertIsNone(ratio(0, 0))
        result = score_case({'expected_finding': 'MD5', 'expected_risk': 'high'}, [{'name': 'MD5', 'risk': 'info'}, {'name': 'unexpected'}])
        self.assertEqual((result['tp'], result['fp'], result['fn']), (1, 1, 0))
        self.assertFalse(result['calibration']['risk'])
        self.assertEqual(score_case({'expected_finding': 'MD5'}, [])['fn'], 1)


if __name__ == '__main__':
    unittest.main()
