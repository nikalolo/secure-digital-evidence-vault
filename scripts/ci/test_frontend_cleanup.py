"""Process ownership, timeout and failure regressions; synthetic child processes only."""
import os
import json
from email.message import Message
from pathlib import Path
import select
import signal
import subprocess
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'demo'))
try:
    import process_cleanup as cleanup
    import frontend_auth
    from demo import DemoFailure
finally:
    sys.path.pop(0)


class RunnerTests(unittest.TestCase):
    def setUp(self):
        self.scope = mock.Mock()
        self.process = mock.Mock(returncode=0)
        self.process.communicate.return_value = ('safe-output', 'safe-error')
        self.launcher = mock.patch.object(cleanup.subprocess, 'Popen', return_value=self.process).start()
        mock.patch.object(cleanup, 'WindowsJob', return_value=self.scope).start()
        mock.patch.object(cleanup.os, 'name', 'nt').start()
        self.addCleanup(mock.patch.stopall)

    def run_browser(self):
        return cleanup.run_browser(['synthetic-runner'], cwd='synthetic-directory', env={}, input_text='synthetic-input', timeout=1)

    def test_success_contains_before_releasing_input_and_verifies_cleanup(self):
        events = []
        self.scope.attach.side_effect = lambda _: events.append('attach')
        self.process.communicate.side_effect = lambda *args, **kwargs: (events.append('input') or ('', ''))
        result = self.run_browser()
        self.assertEqual(events, ['attach', 'input'])
        self.assertEqual(result.returncode, 0)
        self.scope.terminate.assert_called_once_with()
        self.scope.close.assert_called_once_with()
        self.process.wait.assert_called_once_with(timeout=10)

    def test_preload_and_driver_debug_environment_is_not_inherited(self):
        cleanup.run_browser(['synthetic-runner'], cwd='.',
            env={'NODE_OPTIONS': 'private-preload-marker', 'node_v8_coverage': 'private-output-marker',
                 'DEBUG': 'private-debug-marker', 'PWDEBUG': '1', 'PATH': 'synthetic-path'}, input_text='synthetic')
        self.assertEqual(self.launcher.call_args.kwargs['env'], {'PATH': 'synthetic-path'})

    def test_timeout_always_terminates_scope_and_discards_raw_diagnostics(self):
        self.process.communicate.side_effect = subprocess.TimeoutExpired('private-marker', 1, output='private-marker', stderr='private-marker')
        self.process.returncode = None
        with self.assertRaisesRegex(DemoFailure, '^Browser runner timed out$'):
            self.run_browser()
        self.scope.terminate.assert_called_once_with()
        self.process.kill.assert_called_once_with()
        self.scope.close.assert_called_once_with()

    def test_termination_and_verification_failures_override_a_passing_result(self):
        for operation in ('terminate', 'close'):
            with self.subTest(operation=operation):
                self.scope.reset_mock(side_effect=True)
                getattr(self.scope, operation).side_effect = OSError('private-marker')
                with self.assertRaisesRegex(DemoFailure, '^Browser process cleanup could not be confirmed$'):
                    self.run_browser()
                self.scope.close.assert_called_once_with()

    def test_cleanup_failure_is_reported_even_after_timeout(self):
        self.process.communicate.side_effect = subprocess.TimeoutExpired('private-marker', 1)
        self.scope.terminate.side_effect = OSError('private-marker')
        with self.assertRaisesRegex(DemoFailure, '^Browser process cleanup could not be confirmed$'):
            self.run_browser()
        self.scope.close.assert_called_once_with()

    def test_failed_attachment_never_releases_credentials_or_starts_children(self):
        self.scope.attach.side_effect = DemoFailure('Cannot contain browser runner in owned process job')
        self.process.returncode = None
        with self.assertRaises(DemoFailure):
            self.run_browser()
        self.process.communicate.assert_not_called()
        self.process.kill.assert_called_once_with()
        self.scope.terminate.assert_called_once_with()

    def test_launch_and_pipe_errors_still_cleanup_without_raw_output(self):
        for target in (self.launcher, self.process.communicate):
            with self.subTest(target='launch' if target is self.launcher else 'pipe'):
                target.side_effect = OSError('private-marker')
                with self.assertRaisesRegex(DemoFailure, '^Browser runner launch or communication failed$'):
                    self.run_browser()
                target.side_effect = None

    def test_nonzero_runner_result_is_preserved_after_verified_cleanup(self):
        self.process.returncode = 1
        self.assertEqual(self.run_browser().returncode, 1)
        self.scope.terminate.assert_called_once_with()

    def test_browser_logs_discard_driver_output_and_keep_only_fixed_stage(self):
        runtime = mock.MagicMock()
        for code in (0, 1):
            result = subprocess.CompletedProcess([], code, stdout='private-password-marker',
                stderr='private-token-marker\nReal browser authentication acceptance failed at refresh; no raw diagnostics emitted.')
            if code:
                with self.assertRaisesRegex(DemoFailure, '^Real browser authentication failed at refresh$'):
                    frontend_auth.record_browser_result(result, runtime)
            else:
                frontend_auth.record_browser_result(result, runtime)
            written = runtime.__truediv__.return_value.write_text.call_args.args[0]
            self.assertNotIn('private-', written)
            self.assertEqual(written, 'FAIL: browser acceptance at refresh\n' if code else 'PASS: browser acceptance and owned process cleanup\n')


class CaseFixtureTests(unittest.TestCase):
    def fixture(self, cookie='JSESSIONID=synthetic-session; Secure; HttpOnly; SameSite=Strict', token=None):
        case = {'id': '00000000-0000-0000-0000-000000000001', 'title': 'Synthetic case',
                'description': 'Synthetic description', 'responsibleInvestigator': '00000000-0000-0000-0000-000000000002',
                'createdBy': '00000000-0000-0000-0000-000000000002', 'createdAt': '2026-11-13T09:00:00Z'}
        headers = Message()
        headers['Set-Cookie'] = cookie
        client = mock.Mock()
        token = token if token is not None else {'headerName': 'X-CSRF-TOKEN', 'token': 'synthetic-token'}
        client.call.side_effect = [(json.dumps(token).encode(), headers), (json.dumps(case).encode(), Message())]
        return client, case

    def test_case_fixture_pairs_fresh_csrf_and_secure_cookie_without_disabling_server_controls(self):
        client, case = self.fixture()
        self.assertEqual(frontend_auth.seed_case(client), case)
        self.assertEqual(client.call.call_args_list[0], mock.call('GET', '/api/auth/csrf'))
        args, kwargs = client.call.call_args_list[1]
        self.assertEqual(args[:3], ('POST', '/api/cases', 201))
        self.assertEqual(args[4], {'Content-Type': 'application/json', 'Cookie': 'JSESSIONID=synthetic-session',
                                  'X-CSRF-TOKEN': 'synthetic-token'})
        self.assertEqual(kwargs, {'csrf': False})  # Explicit fresh token already supplied above.

    def test_case_fixture_rejects_incomplete_cookie_and_csrf_contract_before_post(self):
        for cookie in ('', 'JSESSIONID=synthetic; HttpOnly; SameSite=Strict',
                       'JSESSIONID=synthetic; Secure; SameSite=Strict', 'JSESSIONID=synthetic; Secure; HttpOnly; SameSite=Lax'):
            client, _ = self.fixture(cookie=cookie)
            with self.assertRaises(DemoFailure):
                frontend_auth.seed_case(client)
            self.assertEqual(client.call.call_count, 1)
        for token in ({}, {'headerName': 'Authorization', 'token': 'synthetic-token'}, {'headerName': 'X-CSRF-TOKEN', 'token': ''}):
            client, _ = self.fixture(token=token)
            with self.assertRaises(DemoFailure):
                frontend_auth.seed_case(client)
            self.assertEqual(client.call.call_count, 1)

    def test_case_acceptance_failure_stage_never_retains_raw_driver_diagnostics(self):
        runtime = mock.MagicMock()
        result = subprocess.CompletedProcess([], 1, stdout='private-response-marker',
            stderr='private-auth-marker\nReal browser authentication acceptance failed at case native authentication challenge; no raw diagnostics emitted.')
        with self.assertRaisesRegex(DemoFailure, '^Real browser authentication failed at case native authentication challenge$'):
            frontend_auth.record_browser_result(result, runtime)
        self.assertEqual(runtime.__truediv__.return_value.write_text.call_args.args[0],
                         'FAIL: browser acceptance at case native authentication challenge\n')


class WindowsJobTests(unittest.TestCase):
    def setUp(self):
        self.api = mock.Mock()
        self.api.CreateJobObjectW.return_value = 123
        mock.patch.object(cleanup.ctypes, 'WinDLL', return_value=self.api, create=True).start()
        self.addCleanup(mock.patch.stopall)

    def test_job_has_kill_on_close_and_attaches_only_the_owned_handle(self):
        job = cleanup.WindowsJob()
        limits = self.api.SetInformationJobObject.call_args.args[2]._obj
        self.assertEqual(limits.basic.flags, 0x2000)
        process = mock.Mock(_handle=456)
        job.attach(process)
        self.api.AssignProcessToJobObject.assert_called_once_with(123, 456)
        job.close()

    def test_termination_waits_for_zero_active_processes(self):
        job = cleanup.WindowsJob()
        active = iter((2, 0))
        def query(_handle, _kind, buffer, _size, _length):
            buffer._obj.active = next(active)
            return 1
        self.api.QueryInformationJobObject.side_effect = query
        with mock.patch.object(cleanup.time, 'sleep'):
            job.terminate()
        self.api.TerminateJobObject.assert_called_once_with(123, 1)
        self.assertEqual(self.api.QueryInformationJobObject.call_count, 2)

    def test_job_operation_failures_are_not_treated_as_success(self):
        for operation in ('AssignProcessToJobObject', 'TerminateJobObject', 'QueryInformationJobObject', 'CloseHandle'):
            job = cleanup.WindowsJob()
            getattr(self.api, operation).return_value = 0
            with self.assertRaises(DemoFailure):
                if operation == 'AssignProcessToJobObject': job.attach(mock.Mock(_handle=456))
                elif operation == 'CloseHandle': job.close()
                else: job.terminate()
            getattr(self.api, operation).return_value = 1

    def test_active_job_timeout_fails_confirmation(self):
        job = cleanup.WindowsJob()
        with mock.patch.object(job, 'empty', return_value=False), mock.patch.object(cleanup.time, 'monotonic', side_effect=(0, 11)):
            with self.assertRaisesRegex(DemoFailure, 'remains active'):
                job.terminate()


class LinuxChildrenTests(unittest.TestCase):
    def setUp(self):
        self.api = mock.Mock()
        self.api.prctl.return_value = 0
        self.parent = os.getpid()
        self.real_processes = cleanup.linux_processes
        self.snapshot = mock.patch.object(cleanup, 'linux_processes', return_value={}).start()
        mock.patch.object(cleanup.ctypes, 'CDLL', return_value=self.api).start()
        self.pidfd = mock.patch.object(cleanup.os, 'pidfd_open', return_value=99, create=True).start()
        self.send = mock.patch.object(cleanup.signal, 'pidfd_send_signal', create=True).start()
        mock.patch.object(cleanup.signal, 'SIGKILL', 9, create=True).start()
        mock.patch.object(cleanup.os, 'WNOHANG', 1, create=True).start()
        for name, value in (('P_ALL', 0), ('P_PIDFD', 3), ('WEXITED', 4), ('WNOWAIT', 0x1000000)):
            mock.patch.object(cleanup.os, name, value, create=True).start()
        self.waitid = mock.patch.object(cleanup.os, 'waitid', side_effect=ChildProcessError, create=True).start()
        mock.patch.object(cleanup.signal, 'SIGCHLD', 17, create=True).start()
        mock.patch.object(cleanup.signal, 'getsignal', return_value=signal.SIG_DFL).start()
        self.close = mock.patch.object(cleanup.os, 'close').start()
        mock.patch.object(cleanup.os, 'waitpid', create=True).start()
        self.addCleanup(mock.patch.stopall)

    def test_isolated_lineage_excludes_unrelated_trees(self):
        scope = cleanup.LinuxChildren()
        self.snapshot.return_value = {10: (999999, 'S', 1), 11: (10, 'S', 2),
                                      20: (self.parent, 'S', 3), 21: (20, 'S', 4),
                                      22: (self.parent, 'S', 5), 30: (999999, 'S', 6)}
        self.assertEqual(set(scope.owned()), {20, 22})
        scope.close()
        self.api.prctl.assert_called_with(36, 0, 0, 0, 0)

    def test_preexisting_children_or_uncertain_kernel_state_are_rejected(self):
        self.waitid.side_effect = None
        for state in (None, mock.Mock()):
            self.waitid.return_value = state
            with self.assertRaisesRegex(DemoFailure, 'without existing children'):
                cleanup.LinuxChildren()
        self.waitid.side_effect = PermissionError('private-marker')
        with self.assertRaises(PermissionError): cleanup.LinuxChildren()
        self.api.prctl.assert_not_called()

    def test_empty_proc_enumeration_never_proves_termination(self):
        scope = cleanup.LinuxChildren()
        self.waitid.side_effect = (None, None, ChildProcessError())
        with mock.patch.object(scope, 'owned', return_value={}) as owned, mock.patch.object(cleanup.time, 'sleep'):
            scope.terminate()
        self.assertEqual(owned.call_count, 2)
        self.send.assert_not_called()

    def test_fork_reparent_during_enumeration_requires_kernel_confirmation(self):
        scope = cleanup.LinuxChildren()
        missing = mock.MagicMock(name='enumerated-parent')
        missing.name = '20'
        missing.__truediv__.return_value.read_text.side_effect = FileNotFoundError()
        adopted = mock.MagicMock(name='new-adopted-child')
        adopted.name = '21'
        adopted.__truediv__.return_value.read_text.return_value = f"21 (synthetic) S {self.parent} " + '0 ' * 17 + '4'
        proc = mock.Mock()
        proc.iterdir.side_effect = ([missing], [adopted], [adopted])
        self.waitid.side_effect = (None, None, None, ChildProcessError())
        with mock.patch.object(cleanup, 'linux_processes', self.real_processes), mock.patch.object(cleanup, 'Path', return_value=proc), mock.patch.object(cleanup.time, 'sleep'):
            scope.terminate()
        self.pidfd.assert_called_once_with(21)
        self.send.assert_called_once_with(99, signal.SIGKILL)
        self.assertEqual(proc.iterdir.call_count, 3)

    def test_reaping_and_running_states_are_not_confused_with_echild(self):
        scope = cleanup.LinuxChildren()
        self.waitid.side_effect = (mock.Mock(), None, ChildProcessError())
        with mock.patch.object(scope, 'owned', return_value={}) as owned, mock.patch.object(cleanup.time, 'sleep'):
            scope.terminate()
        owned.assert_called_once_with()

    def test_kernel_wait_errors_fail_closed(self):
        scope = cleanup.LinuxChildren()
        self.waitid.side_effect = OSError('private-marker')
        with self.assertRaises(OSError): scope.terminate()

    def test_kernel_confirmation_includes_non_sigchld_clone_children(self):
        scope = cleanup.LinuxChildren()
        scope.terminate()
        self.assertEqual(self.waitid.call_count, 2)
        for call in self.waitid.call_args_list:
            self.assertTrue(call.args[2] & cleanup.LINUX_WALL)

    def test_reparented_detached_children_are_terminated_and_reaped(self):
        scope = cleanup.LinuxChildren()
        process = {20: (self.parent, 'S', 3)}
        orphan = {21: (self.parent, 'S', 4)}
        self.waitid.side_effect = (None, None, None, None, ChildProcessError())
        with mock.patch.object(scope, 'owned', side_effect=(process, process, orphan, orphan)), mock.patch.object(cleanup.time, 'sleep'):
            scope.terminate()
        self.assertEqual(self.send.call_args_list, [mock.call(99, signal.SIGKILL)] * 2)
        self.assertEqual(self.close.call_count, 2)
        self.assertEqual(cleanup.os.waitpid.call_args_list, [mock.call(20, os.WNOHANG | cleanup.LINUX_WALL), mock.call(21, os.WNOHANG | cleanup.LINUX_WALL)])

    def test_proc_candidate_not_confirmed_as_kernel_child_is_never_signalled(self):
        scope = cleanup.LinuxChildren()
        process = {20: (self.parent, 'S', 3)}
        self.waitid.side_effect = (None, ChildProcessError(), ChildProcessError())
        with mock.patch.object(scope, 'owned', return_value=process), mock.patch.object(cleanup.time, 'sleep'):
            scope.terminate()
        self.send.assert_not_called()
        self.assertEqual(self.waitid.call_args_list[-2].args[:2], (os.P_PIDFD, 99))

    def test_already_exited_pidfd_child_is_reaped_without_signalling(self):
        scope = cleanup.LinuxChildren()
        process = {20: (self.parent, 'S', 3)}
        self.waitid.side_effect = (None, mock.Mock(), ChildProcessError())
        with mock.patch.object(scope, 'owned', return_value=process), mock.patch.object(cleanup.time, 'sleep'):
            scope.terminate()
        self.send.assert_not_called()
        cleanup.os.waitpid.assert_called_once_with(20, os.WNOHANG | cleanup.LINUX_WALL)

    def test_pid_reuse_or_lost_ancestry_is_never_signalled(self):
        for current in ({}, {20: (self.parent, 'S', 999)}):
            scope = cleanup.LinuxChildren()
            self.waitid.side_effect = (None, ChildProcessError())
            with mock.patch.object(scope, 'owned', side_effect=({20: (self.parent, 'S', 3)}, current)), mock.patch.object(cleanup.time, 'sleep'):
                scope.terminate()
            self.send.assert_not_called()
            self.waitid.side_effect = ChildProcessError

    def test_linux_signal_and_confirmation_errors_fail_closed(self):
        scope = cleanup.LinuxChildren()
        self.waitid.side_effect = None
        self.waitid.return_value = None
        with mock.patch.object(scope, 'owned', return_value={20: (self.parent, 'S', 3)}):
            self.send.side_effect = PermissionError('private-marker')
            with self.assertRaises(PermissionError): scope.terminate()
            self.send.side_effect = None
            with mock.patch.object(cleanup.time, 'monotonic', side_effect=(0, 11)):
                with self.assertRaisesRegex(DemoFailure, 'remain active'): scope.terminate()


class SupervisorProtocolTests(unittest.TestCase):
    def setUp(self):
        self.result = {'returncode': 0, 'stdout': 'synthetic', 'stderr': ''}
        self.fork = mock.patch.object(cleanup.os, 'fork', return_value=321, create=True).start()
        mock.patch.object(cleanup.os, 'pipe', return_value=(11, 12)).start()
        self.close = mock.patch.object(cleanup.os, 'close').start()
        self.read = mock.patch.object(cleanup.os, 'read', side_effect=(json.dumps(self.result).encode(), b'')).start()
        self.wait = mock.patch.object(cleanup.os, 'waitpid', return_value=(321, 0)).start()
        self.kill = mock.patch.object(cleanup.os, 'kill').start()
        mock.patch.object(cleanup.os, 'WNOHANG', 1, create=True).start()
        mock.patch.object(cleanup.os, 'WIFEXITED', side_effect=lambda status: status & 127 == 0, create=True).start()
        mock.patch.object(cleanup.os, 'WEXITSTATUS', side_effect=lambda status: status >> 8, create=True).start()
        mock.patch.object(cleanup.signal, 'SIGCHLD', 17, create=True).start()
        mock.patch.object(cleanup.signal, 'SIGKILL', 9, create=True).start()
        self.handler = mock.patch.object(cleanup.signal, 'getsignal', return_value=signal.SIG_DFL).start()
        mock.patch.object(cleanup.signal, 'signal').start()
        self.threads = mock.patch.object(cleanup.threading, 'active_count', return_value=1).start()
        mock.patch.object(cleanup.select, 'select', return_value=([11], [], [])).start()
        self.addCleanup(mock.patch.stopall)

    def run_supervisor(self):
        return cleanup.linux_supervisor(['synthetic'], cwd='.', env={}, input_text='synthetic', timeout=1)

    def test_success_requires_complete_result_and_clean_supervisor_exit(self):
        result = self.run_supervisor()
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, 'synthetic')
        self.kill.assert_not_called()
        self.assertEqual(self.close.call_args_list, [mock.call(12), mock.call(11)])

    def test_failed_signalled_or_malformed_supervisor_never_passes(self):
        for status, payload in ((256, self.result), (9, self.result), (0, {}),
                                (0, {**self.result, 'returncode': True}), (0, {'error': 'private-marker'})):
            self.read.side_effect = (json.dumps(payload).encode(), b'')
            self.wait.return_value = (321, status)
            with self.assertRaises(DemoFailure) as raised: self.run_supervisor()
            self.assertNotIn('private-marker', str(raised.exception))
        self.kill.assert_not_called()  # Never signal a PID after it was reaped.

    def test_timeout_signals_only_the_unreaped_owned_supervisor(self):
        with mock.patch.object(cleanup.time, 'monotonic', side_effect=(0, 32, 33)):
            with self.assertRaisesRegex(DemoFailure, 'timed out; cleanup unconfirmed'):
                self.run_supervisor()
        self.kill.assert_called_once_with(321, signal.SIGTERM)

    def test_unconfirmed_forced_termination_fails_closed_with_bounded_wait(self):
        self.wait.return_value = (0, 0)
        with mock.patch.object(cleanup.time, 'monotonic', side_effect=(0, 32, 33, 54, 55, 61)):
            with self.assertRaisesRegex(DemoFailure, '^Linux supervisor termination unconfirmed$'):
                self.run_supervisor()
        self.assertEqual(self.kill.call_args_list, [mock.call(321, signal.SIGTERM), mock.call(321, signal.SIGKILL)])

    def test_nondefault_reaping_or_multiple_threads_fail_before_fork(self):
        self.threads.return_value = 2
        with self.assertRaises(DemoFailure): self.run_supervisor()
        self.threads.return_value = 1
        self.handler.return_value = signal.SIG_IGN
        with self.assertRaises(DemoFailure): self.run_supervisor()
        self.fork.assert_not_called()


class NativeTreeTests(unittest.TestCase):
    def exercise(self, timeout):
        if os.name != 'nt' and sys.platform != 'linux':
            self.fail('Native process cleanup regression requires Windows or supported Linux')
        unrelated = subprocess.Popen([sys.executable, '-B', '-c', 'import time; time.sleep(30)'],
                                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        root = ("import sys,subprocess,time; assert sys.stdin.buffer.read(1)==b'!'; sys.stdin.read(); "
                "child=subprocess.Popen([sys.executable,'-B','-c','import time; time.sleep(30)'],"
                "stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,"
                "start_new_session=" + str(os.name != 'nt') + "); "
                "print('synthetic-child-started',flush=True); " + ("time.sleep(30)" if timeout else ""))
        try:
            if timeout:
                with self.assertRaisesRegex(DemoFailure, '^Browser runner timed out$'):
                    cleanup.run_browser([sys.executable, '-B', '-c', root], cwd='.', env=os.environ.copy(), input_text='!synthetic', timeout=1)
            else:
                result = cleanup.run_browser([sys.executable, '-B', '-c', root], cwd='.', env=os.environ.copy(), input_text='!synthetic', timeout=5)
                self.assertEqual(result.returncode, 0)
                self.assertEqual(result.stdout.strip(), 'synthetic-child-started')
            self.assertIsNone(unrelated.poll())
        finally:
            unrelated.terminate()
            unrelated.wait(timeout=10)

    def test_native_success_removes_orphaned_children_and_preserves_unrelated_process(self):
        self.exercise(False)

    def test_native_timeout_removes_descendants_and_preserves_unrelated_process(self):
        self.exercise(True)

    if sys.platform == 'linux':
        def test_live_fork_and_adoption_during_enumeration_cannot_pass_early(self):
            original_owned = cleanup.LinuxChildren.owned
            original_close = cleanup.LinuxChildren.close
            original_terminate = cleanup.LinuxChildren.terminate
            raced = []

            def racing_owned(scope):
                if raced:
                    return original_owned(scope)
                raced.append(True)
                initial = original_owned(scope)
                direct = [(pid, data) for pid, data in initial.items() if data[0] == os.getpid()]
                assert len(direct) == 1, 'Expected only the synthetic child'
                pid, birth = direct[0]
                # Freeze the relevant enumeration before the actual fork.
                old_path = Path('/proc') / str(pid)
                descriptor = os.pidfd_open(pid)
                try:
                    assert original_owned(scope).get(pid) == birth
                    signal.pidfd_send_signal(descriptor, signal.SIGUSR1)
                    assert select.select([descriptor], [], [], 5)[0], 'Synthetic parent did not exit'
                    os.waitpid(pid, 0)
                finally:
                    os.close(descriptor)
                # Its forked child is now really alive and adopted; the old
                # parent disappeared before stat and the new PID was not listed.
                assert os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOHANG | os.WNOWAIT | cleanup.LINUX_WALL) is None
                directory = mock.Mock()
                directory.iterdir.return_value = [old_path]
                with mock.patch.object(cleanup, 'Path', return_value=directory):
                    return original_owned(scope)

            def checked_close(scope):
                try:
                    os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOHANG | os.WNOWAIT | cleanup.LINUX_WALL)
                except ChildProcessError:
                    assert raced, 'Race schedule was not exercised'
                    return original_close(scope)
                # Also clean our synthetic children if this regression fails.
                with mock.patch.object(cleanup.LinuxChildren, 'owned', original_owned):
                    original_terminate(scope)
                    original_close(scope)
                raise AssertionError('Cleanup returned before kernel-confirmed ECHILD')

            child = ("import os,signal,time\n"
                     "def fork_and_exit(*_):\n"
                     " if os.fork()==0:\n"
                     "  time.sleep(15); os._exit(0)\n"
                     " os._exit(0)\n"
                     "signal.signal(signal.SIGUSR1,fork_and_exit)\n"
                     "signal.alarm(15)\n"
                     "print('ready',flush=True)\n"
                     "while True: signal.pause()\n")
            root = ("import sys,subprocess; assert sys.stdin.buffer.read(1)==b'!'; sys.stdin.read(); "
                    f"child=subprocess.Popen([sys.executable,'-B','-c',{child!r}],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL); "
                    "assert child.stdout.readline().strip()==b'ready'; print('synthetic-fork-parent-ready',flush=True)")
            unrelated = subprocess.Popen([sys.executable, '-B', '-c', 'import time; time.sleep(30)'],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                with mock.patch.object(cleanup.LinuxChildren, 'owned', racing_owned), mock.patch.object(cleanup.LinuxChildren, 'close', checked_close):
                    result = cleanup.run_browser([sys.executable, '-B', '-c', root], cwd='.', env=os.environ.copy(), input_text='!synthetic', timeout=5)
                self.assertEqual(result.returncode, 0)
                self.assertEqual(result.stdout.strip(), 'synthetic-fork-parent-ready')
                self.assertIsNone(unrelated.poll())
            finally:
                unrelated.terminate()
                unrelated.wait(timeout=10)

        def test_live_regression_detects_old_empty_snapshot_success(self):
            corrected = cleanup.LinuxChildren.terminate
            def vulnerable(scope):
                if not scope.owned():
                    return  # The old false-success condition.
                return corrected(scope)
            with mock.patch.object(cleanup.LinuxChildren, 'terminate', vulnerable):
                with self.assertRaisesRegex(DemoFailure, '^Browser process cleanup could not be confirmed$'):
                    self.test_live_fork_and_adoption_during_enumeration_cannot_pass_early()


if __name__ == '__main__':
    unittest.main()
