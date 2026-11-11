"""Code-only ACL diagnostic regressions: no ACL, Docker or HTTP operations."""

import contextlib
import io
import json
import secrets
import subprocess
import unittest
from unittest import mock

import demo


class AclDiagnosticTests(unittest.TestCase):
    def diagnostic(self, stage="acl-application", **extra):
        return json.dumps({"stage": stage, "exception": "UnauthorizedAccessException",
                           "hresult": -2147024891, "nativeError": None, **extra}).encode()

    def windows_call(self, result=None, error=None):
        path = mock.Mock()
        path.absolute.return_value = path
        with mock.patch.object(demo.os, "name", "nt"), mock.patch.object(
                demo.subprocess, "run", return_value=result, side_effect=error) as run:
            if result is not None and result.returncode == 0 and error is None:
                demo.private_directory(path)
                message = None
            else:
                with self.assertRaises(demo.DemoFailure) as raised:
                    demo.private_directory(path)
                message = str(raised.exception)
        return message, run

    def test_reports_each_stage_and_hresult(self):
        for stage in ("path-resolution", "acl-construction", "acl-application"):
            with self.subTest(stage=stage):
                message = demo.acl_failure_diagnostic(self.diagnostic(stage))
                self.assertIn(stage, message)
                self.assertIn("UnauthorizedAccessException", message)
                self.assertIn("HRESULT=0x80070005", message)

    def test_reports_native_error_and_privilege_failure_without_message(self):
        message = demo.acl_failure_diagnostic(self.diagnostic(
            exception="Win32Exception", nativeError=1314))
        self.assertIn("Win32=1314", message)
        message = demo.acl_failure_diagnostic(self.diagnostic(exception="PrivilegeNotHeldException"))
        self.assertIn("PrivilegeNotHeldException", message)

    def test_discards_raw_secret_bearing_fields(self):
        values = [secrets.token_urlsafe(32) for _ in range(4)]
        message = demo.acl_failure_diagnostic(self.diagnostic(
            message=values[0], path=values[1], token=values[2], evidence=values[3]))
        for value in values:
            self.assertNotIn(value, message)
        self.assertIn("acl-application", message)

    def test_unknown_exception_type_is_not_echoed(self):
        value = secrets.token_urlsafe(32)
        message = demo.acl_failure_diagnostic(self.diagnostic(exception=value))
        self.assertNotIn(value, message)
        self.assertIn("OtherException", message)

    def test_malformed_or_unstructured_output_is_not_echoed(self):
        value = secrets.token_urlsafe(32)
        for stderr in (value.encode(), b"\xff", b"[]", b"null", b"{}",
                       json.dumps({"stage": value}).encode(),
                       self.diagnostic(stage=value), self.diagnostic(hresult=value),
                       self.diagnostic(hresult=True), self.diagnostic(hresult=2**40)):
            with self.subTest(stderr_type=type(stderr).__name__):
                message = demo.acl_failure_diagnostic(stderr)
                self.assertEqual(message, "Private directory ACL setup failed (PowerShell diagnostic unavailable)")
                self.assertNotIn(value, message)

    def test_invalid_native_codes_are_not_echoed(self):
        value = secrets.token_urlsafe(32)
        for native in (value, True, -1, 65536):
            message = demo.acl_failure_diagnostic(self.diagnostic(nativeError=native))
            self.assertNotIn(value, message)
            self.assertNotIn("Win32=", message)

    def test_nonzero_exit_fails_closed_with_sanitized_diagnostic(self):
        value = secrets.token_urlsafe(32)
        message, run = self.windows_call(subprocess.CompletedProcess(
            [], 1, stdout=value.encode(), stderr=self.diagnostic(message=value)))
        self.assertIn("acl-application", message)
        self.assertNotIn(value, message)
        run.assert_called_once()

    def test_unstructured_failure_fails_closed_without_retry(self):
        value = secrets.token_urlsafe(32)
        message, run = self.windows_call(subprocess.CompletedProcess([], 1, b"", value.encode()))
        self.assertIn("diagnostic unavailable", message)
        self.assertNotIn(value, message)
        run.assert_called_once()

    def test_launch_error_does_not_echo_exception(self):
        value = secrets.token_urlsafe(32)
        message, run = self.windows_call(error=OSError(value))
        self.assertIn("PowerShell launch", message)
        self.assertNotIn(value, message)
        run.assert_called_once()

    def test_timeout_reports_unknown_acl_state_without_echoing_output(self):
        value = secrets.token_urlsafe(32)
        message, run = self.windows_call(error=subprocess.TimeoutExpired(
            [value], 30, output=value.encode(), stderr=value.encode()))
        self.assertIn("ACL state unknown", message)
        self.assertNotIn(value, message)
        run.assert_called_once()

    def test_path_failure_stops_before_powershell(self):
        path = mock.Mock()
        path.absolute.side_effect = OSError(secrets.token_urlsafe(32))
        with mock.patch.object(demo.subprocess, "run") as run:
            with self.assertRaisesRegex(demo.DemoFailure, "path-resolution/creation"):
                demo.private_directory(path)
        run.assert_not_called()

    def test_directory_creation_failure_stops_before_powershell(self):
        path = mock.Mock()
        path.absolute.return_value = path
        path.mkdir.side_effect = PermissionError(secrets.token_urlsafe(32))
        with mock.patch.object(demo.subprocess, "run") as run:
            with self.assertRaisesRegex(demo.DemoFailure, "path-resolution/creation"):
                demo.private_directory(path)
        run.assert_not_called()

    def test_success_uses_strict_dacl_without_owner_mutation(self):
        _, run = self.windows_call(subprocess.CompletedProcess([], 0, b"", b""))
        script = run.call_args.args[0][-1]
        self.assertNotIn("SetOwner", script)
        self.assertNotIn("SetGroup", script)
        self.assertNotIn("Set-Acl", script)
        self.assertNotIn("SetAudit", script)
        self.assertNotIn("SetSecurityDescriptorBinaryForm", script)
        self.assertNotIn("-Recurse", script)
        self.assertIn("SetAccessRuleProtection($true,$false)", script)
        self.assertIn("[System.IO.DirectoryInfo]::new($env:VAULT_DEMO_PRIVATE_DIRECTORY).SetAccessControl($acl)", script)
        self.assertIn("'FullControl','ContainerInherit,ObjectInherit','None','Allow'", script)

    def test_main_reports_diagnostic_with_failure_exit(self):
        value = secrets.token_urlsafe(32)
        message = demo.acl_failure_diagnostic(self.diagnostic(message=value))
        stderr = io.StringIO()
        with mock.patch("sys.argv", ["demo.py"]), mock.patch.object(
                demo, "run", side_effect=demo.DemoFailure(message)), contextlib.redirect_stderr(stderr):
            self.assertEqual(demo.main(), 1)
        self.assertIn("acl-application", stderr.getvalue())
        self.assertNotIn(value, stderr.getvalue())


class ClientContractTests(unittest.TestCase):
    def response(self, status):
        response = mock.MagicMock()
        response.__enter__.return_value = response
        response.code = status
        response.headers = {}
        response.read.return_value = b"{}"
        return response

    def test_each_mutation_fetches_and_uses_current_csrf_token(self):
        client = demo.Client("http://127.0.0.1:65535")
        tokens = [secrets.token_urlsafe(32) for _ in range(2)]
        with (mock.patch.object(client, "json", side_effect=[
                {"headerName": "X-CSRF-TOKEN", "token": token} for token in tokens]) as csrf,
                mock.patch.object(client.opener, "open", return_value=self.response(201)) as send):
            for _ in tokens:
                client.call("POST", "/api/cases", 201, b"{}")
        self.assertEqual(csrf.call_count, 2)
        for request, token in zip(send.call_args_list, tokens):
            headers = {key.lower(): value for key, value in request.args[0].header_items()}
            self.assertEqual(headers["x-csrf-token"], token)

    def test_unexpected_denial_fails_without_retry(self):
        client = demo.Client("http://127.0.0.1:65535")
        with mock.patch.object(client.opener, "open", return_value=self.response(403)) as send:
            with self.assertRaisesRegex(demo.DemoFailure, "expected 201, received 403"):
                client.call("POST", "/api/cases", 201, b"{}", csrf=False)
        send.assert_called_once()


class JavaPreflightTests(unittest.TestCase):
    def test_rejects_old_or_unrecognized_java_before_resource_setup(self):
        for version in ('openjdk version "17.0.13"', 'java version "1.8.0_421"', ''):
            with mock.patch.object(demo.subprocess, "run", return_value=subprocess.CompletedProcess(
                    [], 0, "", version)):
                with self.assertRaisesRegex(demo.DemoFailure, "Java 21"):
                    demo.check_java("java")

    def test_accepts_java_21_and_newer(self):
        for version in ('openjdk version "21.0.13"', 'java version "25"'):
            with mock.patch.object(demo.subprocess, "run", return_value=subprocess.CompletedProcess(
                    [], 0, "", version)):
                demo.check_java("java")

    def test_tool_failure_is_sanitized(self):
        value = secrets.token_urlsafe(32)
        with mock.patch.object(demo.subprocess, "run", side_effect=OSError(value)):
            with self.assertRaises(demo.DemoFailure) as raised:
                demo.check_java("java")
        self.assertNotIn(value, str(raised.exception))


class CleanupTests(unittest.TestCase):
    run_id = "a" * 32
    name = "vault-demo-" + run_id
    identity = "b" * 64

    def test_confirmed_absence_without_container_id(self):
        with mock.patch.object(demo, "command", return_value="") as command:
            demo.cleanup_container(self.name, self.run_id)
        command.assert_called_once()
        self.assertIn("--all", command.call_args.args[0])
        self.assertIn(f"name=^{self.name}$", command.call_args.args[0])

    def test_running_container_found_without_run_output_and_stopped_by_id(self):
        with mock.patch.object(demo, "command", side_effect=[
                self.identity, self.run_id, self.identity, ""]) as command:
            demo.cleanup_container(self.name, self.run_id)
        self.assertEqual(command.call_args_list[2].args[0],
                         ["docker", "stop", "--time", "10", self.identity])
        self.assertEqual(command.call_count, 4)

    def test_daemon_enumeration_and_inspection_failures_do_not_stop_resources(self):
        for answers in ([demo.DemoFailure("tool failed")],
                        [self.identity, demo.DemoFailure("tool failed")]):
            with self.subTest(answers=len(answers)), mock.patch.object(
                    demo, "command", side_effect=answers) as command:
                with self.assertRaises(demo.DemoFailure):
                    demo.cleanup_container(self.name, self.run_id)
                self.assertFalse(any("stop" in call.args[0] for call in command.call_args_list))

    def test_wrong_label_never_stops_unrelated_container(self):
        with mock.patch.object(demo, "command", side_effect=[self.identity, "unrelated"]) as command:
            with self.assertRaisesRegex(demo.DemoFailure, "ownership label"):
                demo.cleanup_container(self.name, self.run_id)
        self.assertEqual(command.call_count, 2)

    def test_stop_failure_and_remaining_container_fail_closed(self):
        for answers in ([self.identity, self.run_id, demo.DemoFailure("stop failed")],
                        [self.identity, self.run_id, self.identity, self.identity]):
            with self.subTest(answers=len(answers)), mock.patch.object(demo, "command", side_effect=answers):
                with self.assertRaises(demo.DemoFailure):
                    demo.cleanup_container(self.name, self.run_id)

    def test_invalid_identity_cannot_select_resources(self):
        with mock.patch.object(demo, "command") as command:
            with self.assertRaises(demo.DemoFailure):
                demo.cleanup_container("other-container", self.run_id)
        command.assert_not_called()

    def test_java_shutdown_exceptions_still_attempt_docker_cleanup(self):
        for operation in ("terminate", "kill", "wait"):
            process = mock.Mock()
            process.poll.return_value = None
            if operation == "terminate":
                process.terminate.side_effect = OSError("private value")
            else:
                process.wait.side_effect = subprocess.TimeoutExpired("private value", 10)
                if operation == "kill":
                    process.kill.side_effect = OSError("private value")
            with self.subTest(operation=operation), mock.patch.object(demo, "cleanup_container") as cleanup:
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(demo.DemoFailure):
                    demo.cleanup_resources(process, self.name, self.run_id)
                cleanup.assert_called_once_with(self.name, self.run_id)

    def test_terminate_timeout_then_successful_kill(self):
        process = mock.Mock()
        process.poll.return_value = None
        process.wait.side_effect = [subprocess.TimeoutExpired("java", 30), 0]
        with mock.patch.object(demo, "cleanup_container") as cleanup:
            demo.cleanup_resources(process, self.name, self.run_id)
        process.kill.assert_called_once()
        cleanup.assert_called_once()

    def test_original_failure_preserved_and_sensitive_diagnostics_excluded(self):
        secret = secrets.token_urlsafe(32)
        original = demo.DemoFailure("Original lifecycle failure")
        stderr = io.StringIO()
        process = mock.Mock()
        process.poll.return_value = None
        process.terminate.side_effect = OSError(secret)
        with mock.patch.object(demo, "cleanup_container", side_effect=RuntimeError(secret)), contextlib.redirect_stderr(stderr):
            with self.assertRaises(demo.DemoFailure) as raised:
                try:
                    raise original
                finally:
                    demo.cleanup_resources(process, self.name, self.run_id, demo.sys.exception())
        self.assertIs(raised.exception, original)
        self.assertNotIn(secret, stderr.getvalue())
        self.assertIn(self.name, stderr.getvalue())
        self.assertIn("Java shutdown", stderr.getvalue())
        self.assertIn("Docker cleanup", stderr.getvalue())

    def test_cleanup_failure_after_success_is_nonzero_and_sanitized(self):
        secret = secrets.token_urlsafe(32)
        stderr = io.StringIO()
        with mock.patch.object(demo, "cleanup_container", side_effect=OSError(secret)), contextlib.redirect_stderr(stderr):
            with self.assertRaises(demo.DemoFailure) as raised:
                demo.cleanup_resources(None, self.name, self.run_id)
        self.assertNotIn(secret, str(raised.exception) + stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
