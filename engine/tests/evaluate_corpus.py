"""Executable synthetic corpus. JSON output; nonzero means verification failed.

Detection is scored per labelled finding name per fixture. Calibration is scored
only for detected findings with a label for that field. Every fixture is run;
there are no silently excluded cases. These are not real-world accuracy claims.
"""
from __future__ import annotations
import json
import sys
import tempfile
from pathlib import Path
from run_regression import _run, _import_cryptography, _generate_key_material


def score_case(case, findings):
    expected = {case["expected_finding"]} if case["expected_finding"] else set()
    expected.update(case.get("additional_findings", []))
    observed = {f["name"] for f in findings}
    matched = next((f for f in findings if f["name"] == case["expected_finding"]), None)
    calibration = {}
    for label, field in (("risk", "risk"), ("context", "usage_context"), ("evidence_type", "evidence_type")):
        value = case.get("expected_" + label)
        if matched is not None and value is not None:
            calibration[label] = matched.get(field) == value
    return {"tp": len(expected & observed), "fp": len(observed - expected),
            "fn": len(expected - observed), "unexpected": sorted(observed - expected),
            "missing": sorted(expected - observed), "calibration": calibration,
            "observed": [{k: f.get(k) for k in ("name", "risk", "usage_context", "evidence_type")} for f in findings]}


def ratio(numerator, denominator):
    return numerator / denominator if denominator else None


def evaluate(corpus):
    _import_cryptography()  # Required: failure must not become a skip/pass.
    with tempfile.TemporaryDirectory(prefix="periperi-evaluation-") as staging:
        project = Path(staging)
        for case in corpus.values():
            target = project / case["fixture_path"]
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(case["text"], encoding="utf-8")
        _generate_key_material(project / "keys")
        response = _run({"mode": "workspace", "path": str(project), "max_files": 500})
        if "error" in response or not isinstance(response.get("findings"), list):
            raise RuntimeError("Engine returned an invalid response")
        if response.get("scan_complete") is not True:
            raise RuntimeError("Evaluation scan incomplete: " + str(response.get("warnings")))
        if response.get("files_scanned") != len(corpus):
            raise RuntimeError("Fixture count differs from files actually scanned")
        cases = {}
        for name, case in corpus.items():
            findings = [f for f in response["findings"] if f["file"].replace("\\", "/") == case["fixture_path"]]
            cases[name] = score_case(case, findings)
        totals = {key: sum(case[key] for case in cases.values()) for key in ("tp", "fp", "fn")}
        calibration = {}
        for field in ("risk", "context", "evidence_type"):
            values = [case["calibration"][field] for case in cases.values() if field in case["calibration"]]
            calibration[field] = {"correct": sum(values), "measured": len(values), "accuracy": ratio(sum(values), len(values))}
        passed = totals["fp"] == totals["fn"] == 0 and all(all(c["calibration"].values()) for c in cases.values())
        return {"passed": passed, "synthetic_only": True, "case_count": len(cases), "excluded_cases": [],
                "detection": {**totals, "precision": ratio(totals["tp"], totals["tp"] + totals["fp"]),
                              "recall": ratio(totals["tp"], totals["tp"] + totals["fn"])},
                "calibration": calibration, "cases": cases}


CORPUS = {'wk_md5_api': {'fixture_path': 'src/md5_usage.py',
                'text': 'digest = hashlib.md5(password).hexdigest()\n',
                'expected_finding': 'MD5',
                'expected_risk': 'high',
                'expected_context': 'code',
                'expected_evidence_type': 'text_pattern',
                'description': 'Actual MD5 hash API invocation in source code',
                'category': 'weak_algorithm'},
 'wk_md5_comment': {'fixture_path': 'src/legacy_comment.py',
                    'text': '# We removed MD5 and DSA support in 2024; do not re-enable them.\n',
                    'expected_finding': 'MD5',
                    'expected_risk': 'info',
                    'expected_context': 'comment',
                    'expected_evidence_type': 'text_pattern',
                    'description': 'MD5 mentioned in comment (negated/removed)',
                    'category': 'weak_algorithm',
                    'additional_findings': ['DSA']},
 'wk_sha1_api': {'fixture_path': 'src/sha1_usage.py',
                 'text': 'signature = hashlib.sha1(payload).hexdigest()\n',
                 'expected_finding': 'SHA-1',
                 'expected_risk': 'high',
                 'expected_context': 'code',
                 'expected_evidence_type': 'text_pattern',
                 'description': 'Actual SHA-1 hash API invocation in source code',
                 'category': 'weak_algorithm'},
 'tls_1.0_config': {'fixture_path': 'config/weak_tls.py',
                    'text': 'minimum_version = "TLS 1.0"\n',
                    'expected_finding': 'TLS 1.0',
                    'expected_risk': 'high',
                    'expected_context': 'string',
                    'expected_evidence_type': 'text_pattern',
                    'description': 'Explicit TLS 1.0 configuration',
                    'category': 'tls'},
 'pk_valid_key': {'fixture_path': 'keys/generated_private.pem',
                  'text': '',
                  'expected_finding': 'Private key detected',
                  'expected_risk': 'critical',
                  'expected_context': 'unknown',
                  'expected_evidence_type': 'structured_artifact',
                  'description': 'Valid, unencrypted private key in generated file',
                  'category': 'private_key',
                  'additional_findings': ['RSA-2048']},
 'pk_unvalidated_header': {'fixture_path': 'docs/pem_header_only.md',
                           'text': '# Key handling\n'
                                   '\n'
                                   'Never commit a key that starts with the line below:\n'
                                   '\n'
                                   '```\n'
                                   '-----BEGIN RSA PRIVATE KEY-----\n'
                                   '```\n',
                           'expected_finding': 'Private key detected',
                           'expected_risk': 'info',
                           'expected_context': 'documentation',
                           'expected_evidence_type': 'text_pattern',
                           'description': 'Lone PEM header in documentation (should be info, not critical)',
                           'category': 'private_key'},
 'pk_unvalidated_string': {'fixture_path': 'src/string_header.py',
                           'text': 'PLACEHOLDER = "-----BEGIN RSA PRIVATE KEY-----\\n(MIIexamplebody)"\\ndef '
                                   'describe():\\n    return "a private key starts with a PEM header"\\n',
                           'expected_finding': 'Private key detected',
                           'expected_risk': 'medium',
                           'expected_context': 'string',
                           'expected_evidence_type': 'text_pattern',
                           'description': 'PEM header in Python string literal (unvalidated, medium risk)',
                           'category': 'private_key'},
 'pk_fake_block': {'fixture_path': 'config/fake_with_end.pem',
                   'text': '-----BEGIN RSA PRIVATE KEY-----\n'
                           'notbase64notbase64notbase64\n'
                           '-----END RSA PRIVATE KEY-----\n',
                   'expected_finding': 'Private key detected',
                   'expected_risk': 'medium',
                   'expected_context': 'unknown',
                   'expected_evidence_type': 'text_pattern',
                   'description': 'Fake PEM with garbage body (unvalidated, medium risk)',
                   'category': 'private_key'},
 'pk_public_key': {'fixture_path': 'keys/generated_public.pem',
                   'text': '',
                   'expected_finding': 'Public key detected',
                   'expected_risk': 'low',
                   'expected_context': 'unknown',
                   'expected_evidence_type': 'structured_artifact',
                   'description': 'Valid public key (should not be critical/high)',
                   'category': 'private_key',
                   'additional_findings': ['RSA-2048']},
 'md_natural_language': {'fixture_path': 'docs/prose.md',
                         'text': 'MD5 is a broken algorithm, but we still use it for checksums',
                         'expected_finding': 'MD5',
                         'expected_risk': 'info',
                         'expected_context': 'documentation',
                         'expected_evidence_type': 'text_pattern',
                         'description': 'MD5 mentioned in prose text',
                         'category': 'mention'},
 'rsa_mention_doc': {'fixture_path': 'docs/negative_context.md',
                     'text': 'The design decided not to use ECC or ECDH anywhere in the stack.\n',
                     'expected_finding': 'ECC',
                     'expected_risk': 'info',
                     'expected_context': 'documentation',
                     'expected_evidence_type': 'text_pattern',
                     'description': 'ECC mentioned in documentation with negated usage',
                     'category': 'mention',
                     'additional_findings': ['ECDH']},
 'lib_crypto_import': {'fixture_path': 'src/imports.py',
                       'text': 'from cryptography.hazmat.primitives import hashes',
                       'expected_finding': 'Python cryptography',
                       'expected_risk': 'info',
                       'expected_context': 'code',
                       'expected_evidence_type': 'text_pattern',
                       'description': 'Import of cryptography library (not a vulnerability)',
                       'category': 'library'},
 'proto_tls_cipher': {'fixture_path': 'src/cipher.py',
                      'text': 'cipher_suite = "AES-256-GCM"',
                      'expected_finding': 'AES-256-GCM',
                      'expected_risk': 'low',
                      'expected_context': 'string',
                      'expected_evidence_type': 'text_pattern',
                      'description': 'AES-256-GCM cipher suite mentioned in code',
                      'category': 'protocol'},
 'benign_plain': {'fixture_path': 'src/plain.py', 'text': 'answer = 42\n', 'expected_finding': None},
 'certificate': {'fixture_path': 'keys/generated_certificate.pem',
                 'text': '',
                 'expected_finding': 'X.509 certificate',
                 'expected_evidence_type': 'structured_artifact',
                 'additional_findings': ['RSA-2048']}}


def main():
    try:
        report = evaluate(CORPUS)
    except Exception as exc:
        print(json.dumps({"passed": False, "error": str(exc)}))
        return 1
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1

if __name__ == "__main__":
    raise SystemExit(main())
