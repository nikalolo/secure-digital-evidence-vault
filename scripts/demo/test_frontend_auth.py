"""Acceptance provenance and redaction gates; no Docker, Maven or HTTP calls."""
import contextlib
import hashlib
import io
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

import frontend_auth
from demo import DemoFailure


class AcceptanceProvenanceTests(unittest.TestCase):
    def test_dirty_backend_and_invalid_revision_fail_before_build(self):
        for values in (['invalid'], ['a' * 40, ' M src/main/Application.java']):
            with mock.patch.object(frontend_auth, 'command', side_effect=values), mock.patch.object(frontend_auth.subprocess, 'run') as run:
                with self.assertRaises(DemoFailure):
                    frontend_auth.build_backend(Path('unused.jar'), 'java')
                run.assert_not_called()

    def build(self, values, result=0):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            jar = root / 'owned.jar'
            jar.write_bytes(b'synthetic executable')
            with mock.patch.object(frontend_auth, 'ROOT', root), mock.patch.object(frontend_auth, 'command', side_effect=values), mock.patch.object(frontend_auth.subprocess, 'run', return_value=subprocess.CompletedProcess([], result)) as run:
                provenance = frontend_auth.build_backend(jar, str(root / 'jdk/bin/java'))
            self.assertIn('clean', run.call_args.args[0])
            self.assertIn('package', run.call_args.args[0])
            return provenance

    def test_clean_source_build_records_revision_and_exact_executable_digest(self):
        revision = 'a' * 40
        report = self.build([revision, '', revision, ''])
        self.assertEqual(report['sourceRevision'], revision)
        self.assertEqual(report['executableSha256'], hashlib.sha256(b'synthetic executable').hexdigest())
        self.assertTrue(report['backendInputsClean'])

    def test_build_failure_or_changed_inputs_cannot_produce_provenance(self):
        for values, result in ((['a' * 40, ''], 1), (['a' * 40, '', 'b' * 40], 0), (['a' * 40, '', 'a' * 40, '?? src/new.java'], 0)):
            with self.assertRaises(DemoFailure):
                self.build(values, result)

    def test_custody_failure_report_discards_private_process_output(self):
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stdout(io.StringIO()):
            root = Path(directory)
            result = subprocess.CompletedProcess([], 1, stdout='synthetic private key', stderr='Real browser authentication acceptance failed at custody audit rollback; synthetic private credential')
            with self.assertRaises(DemoFailure):
                frontend_auth.record_browser_result(result, root)
            self.assertEqual((root / 'browser.log').read_text(), 'FAIL: browser acceptance at custody audit rollback\n')

    def test_custody_invariant_diagnostics_accept_only_six_binary_flags(self):
        prefix = 'Custody invariant flags (events,denial,conflict,byte-audit,original-rows,ciphertext): '
        for flags in ('111100', '111100 private', '11110', '222222'):
            with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stdout(io.StringIO()) as output:
                result = subprocess.CompletedProcess([], 1, stdout='private output', stderr=prefix + flags + '\nprivate credential')
                with self.assertRaises(DemoFailure):
                    frontend_auth.record_browser_result(result, Path(directory))
                self.assertEqual(output.getvalue(), 'FAIL: custody invariant flags (events,denial,conflict,byte-audit,original-rows,ciphertext): ' + flags + '\n' if flags == '111100' else '')
                self.assertEqual((Path(directory) / 'browser.log').read_text(), 'FAIL: browser acceptance at unknown\n')

    def test_tolerated_interception_count_is_recorded_only_in_exact_form(self):
        for code, line, recorded in ((0, 'Tolerated cancelled interceptions: 3', '3'), (1, 'Tolerated cancelled interceptions: 0', '0'),
                                     (0, 'Tolerated cancelled interceptions: 3 private', None), (0, 'Tolerated cancelled interceptions: -1', None),
                                     (0, 'Tolerated cancelled interceptions: 1234567', None)):
            with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stdout(io.StringIO()):
                root = Path(directory)
                result = subprocess.CompletedProcess([], code, stdout='private output', stderr=line + '\nprivate credential')
                with self.assertRaises(DemoFailure) if code else contextlib.nullcontext():
                    frontend_auth.record_browser_result(result, root)
                summary = 'PASS: browser acceptance and owned process cleanup\n' if code == 0 else 'FAIL: browser acceptance at unknown\n'
                self.assertEqual((root / 'browser.log').read_text(), summary + (f'Tolerated cancelled interceptions: {recorded}\n' if recorded else ''))

    def test_custody_assertion_step_is_recorded_only_in_exact_form_on_failure(self):
        prefix = 'Custody assertion failed: custody authorization/'
        for code, step, recorded in ((1, 'custody-authz-07', True), (1, 'custody-authz-07 private', False), (1, 'custody-authz-7', False),
                                     (1, 'custody-other-07', False), (0, 'custody-authz-07', False)):
            with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stdout(io.StringIO()) as output:
                root = Path(directory)
                result = subprocess.CompletedProcess([], code, stdout='private output', stderr=prefix + step + '\nprivate credential')
                with self.assertRaises(DemoFailure) if code else contextlib.nullcontext():
                    frontend_auth.record_browser_result(result, root)
                line = 'FAIL: custody assertion custody-authz-07\n' if recorded else ''
                summary = 'FAIL: browser acceptance at unknown\n' if code else 'PASS: browser acceptance and owned process cleanup\n'
                self.assertEqual(output.getvalue(), line)
                self.assertEqual((root / 'browser.log').read_text(), summary + line)

    def test_custody_race_statuses_are_recorded_only_as_two_three_digit_codes_on_failure(self):
        prefix = 'Custody race statuses: '
        for code, statuses, recorded in ((1, '200,403', True), (1, '000,409', True), (1, '200,403 private', False), (1, '200,40', False),
                                         (1, '200,409,409', False), (1, '200;403', False), (0, '200,403', False)):
            with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stdout(io.StringIO()) as output:
                root = Path(directory)
                result = subprocess.CompletedProcess([], code, stdout='private output', stderr=prefix + statuses + '\nprivate credential')
                with self.assertRaises(DemoFailure) if code else contextlib.nullcontext():
                    frontend_auth.record_browser_result(result, root)
                line = f'FAIL: custody race statuses (accept,cancel): {statuses}\n' if recorded else ''
                summary = 'FAIL: browser acceptance at unknown\n' if code else 'PASS: browser acceptance and owned process cleanup\n'
                self.assertEqual(output.getvalue(), line)
                self.assertEqual((root / 'browser.log').read_text(), summary + line)

    def test_deadline_marker_is_recorded_only_in_exact_form(self):
        for line, recorded in (('Acceptance deadline exceeded', True), ('Acceptance deadline exceeded private', False),
                               ('acceptance deadline exceeded', False)):
            with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stdout(io.StringIO()):
                root = Path(directory)
                result = subprocess.CompletedProcess([], 1, stdout='private output', stderr=line + '\nReal browser authentication acceptance failed at custody history first page; synthetic private credential')
                with self.assertRaises(DemoFailure):
                    frontend_auth.record_browser_result(result, root)
                self.assertEqual((root / 'browser.log').read_text(), 'FAIL: browser acceptance at custody history first page\n'
                                 + ('FAIL: acceptance deadline exceeded\n' if recorded else ''))

    def test_stage_elapsed_lines_accept_only_known_stages_and_bounded_seconds(self):
        stderr = '\n'.join(('Stage elapsed: HTTPS startup: 1.2 s', 'Stage elapsed: custody authorization: 33.0 s',
                            'Stage elapsed: synthetic-private-password: 1.0 s', 'Stage elapsed: custody originals: 1.25 s',
                            'Stage elapsed: custody originals: 12345.0 s', 'Stage elapsed: refresh: 2.0 s private',
                            'Stage elapsed: local sign-out: -1.0 s', 'private credential'))
        for code in (0, 1):
            with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stdout(io.StringIO()):
                root = Path(directory)
                result = subprocess.CompletedProcess([], code, stdout='private output', stderr=stderr)
                with self.assertRaises(DemoFailure) if code else contextlib.nullcontext():
                    frontend_auth.record_browser_result(result, root)
                summary = 'FAIL: browser acceptance at unknown\n' if code else 'PASS: browser acceptance and owned process cleanup\n'
                self.assertEqual((root / 'browser.log').read_text(), summary
                                 + 'Stage elapsed: HTTPS startup: 1.2 s\nStage elapsed: custody authorization: 33.0 s\n')

    def test_verification_failure_report_discards_private_process_output(self):
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stdout(io.StringIO()):
            root = Path(directory)
            result = subprocess.CompletedProcess([], 1, stdout='synthetic private key', stderr='Real browser authentication acceptance failed at evidence verification fault observations; synthetic private credential')
            with self.assertRaises(DemoFailure):
                frontend_auth.record_browser_result(result, root)
            self.assertEqual((root / 'browser.log').read_text(), 'FAIL: browser acceptance at evidence verification fault observations\n')


if __name__ == '__main__':
    unittest.main()
