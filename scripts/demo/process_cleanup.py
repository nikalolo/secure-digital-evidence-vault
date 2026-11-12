"""Contain only this harness's children; never discover processes by name or port."""
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import threading
import time

from demo import DemoFailure

# Linux waitid accepts __WALL since 4.7; pidfd requires a newer kernel anyway.
# Include clone children with a non-SIGCHLD exit signal as well as fork children.
LINUX_WALL = 0x40000000


class WindowsJob:
    def __init__(self):
        self.api = ctypes.WinDLL("kernel32", use_last_error=True)
        self.api.CreateJobObjectW.argtypes = (ctypes.c_void_p, wintypes.LPCWSTR)
        self.api.CreateJobObjectW.restype = wintypes.HANDLE
        self.api.AssignProcessToJobObject.argtypes = (wintypes.HANDLE, wintypes.HANDLE)
        self.api.SetInformationJobObject.argtypes = (wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD)
        self.api.TerminateJobObject.argtypes = (wintypes.HANDLE, wintypes.UINT)
        self.api.QueryInformationJobObject.argtypes = (wintypes.HANDLE, ctypes.c_int,
                                                       ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p)
        self.api.CloseHandle.argtypes = (wintypes.HANDLE,)
        self.handle = self.api.CreateJobObjectW(None, None)
        if not self.handle:
            raise DemoFailure("Cannot create owned process job")
        class Limits(ctypes.Structure):
            _fields_ = [("process_time", ctypes.c_int64), ("job_time", ctypes.c_int64),
                        ("flags", wintypes.DWORD), ("min_working_set", ctypes.c_size_t),
                        ("max_working_set", ctypes.c_size_t), ("active_limit", wintypes.DWORD),
                        ("affinity", ctypes.c_size_t), ("priority", wintypes.DWORD), ("scheduling", wintypes.DWORD)]
        class ExtendedLimits(ctypes.Structure):
            _fields_ = [("basic", Limits), ("io", ctypes.c_uint64 * 6),
                        ("memory", ctypes.c_size_t * 4)]
        limits = ExtendedLimits()
        limits.basic.flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not self.api.SetInformationJobObject(self.handle, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
            self.api.CloseHandle(self.handle)
            raise DemoFailure("Cannot configure owned process job")

    def attach(self, process):
        # Node is blocked on stdin until assignment succeeds. No descendants yet.
        if not self.api.AssignProcessToJobObject(self.handle, process._handle):
            raise DemoFailure("Cannot contain browser runner in owned process job")

    def empty(self):
        # JOBOBJECT_BASIC_ACCOUNTING_INFORMATION: four LARGE_INTEGERs, then DWORDs.
        class Accounting(ctypes.Structure):
            _fields_ = [(name, ctypes.c_int64) for name in ("user", "kernel", "period_user", "period_kernel")] + [
                (name, wintypes.DWORD) for name in ("faults", "total", "active", "terminated")]
        accounting = Accounting()
        if not self.api.QueryInformationJobObject(self.handle, 1, ctypes.byref(accounting), ctypes.sizeof(accounting), None):
            raise DemoFailure("Cannot verify owned process job termination")
        return accounting.active == 0

    def terminate(self):
        if not self.api.TerminateJobObject(self.handle, 1):
            raise DemoFailure("Cannot terminate owned process job")
        deadline = time.monotonic() + 10
        while not self.empty():
            if time.monotonic() >= deadline:
                raise DemoFailure("Owned process job remains active")
            time.sleep(.05)

    def close(self):
        if not self.api.CloseHandle(self.handle):
            raise DemoFailure("Cannot close owned process job")


def linux_processes():
    """Read numeric lineage only, never command lines, environments or credentials."""
    result = {}
    for directory in Path('/proc').iterdir():
        if not directory.name.isdigit():
            continue
        try:
            fields = (directory / 'stat').read_text().rsplit(')', 1)[1].split()
            result[int(directory.name)] = (int(fields[1]), fields[0], int(fields[19]))
        except (FileNotFoundError, ProcessLookupError):
            continue
    return result


class LinuxChildren:
    def __init__(self):
        if not hasattr(os, 'pidfd_open') or not hasattr(signal, 'pidfd_send_signal') or not hasattr(os, 'waitid') or not hasattr(os, 'P_PIDFD'):
            raise DemoFailure("Linux process cleanup requires pidfd and waitid support")
        # This scope may run only in a dedicated, single-threaded supervisor.
        # In particular it must never reap the caller's pre-existing Java child.
        if threading.active_count() != 1 or signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
            raise DemoFailure("Linux supervisor requires default child wait semantics")
        try:
            os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOHANG | os.WNOWAIT | LINUX_WALL)
        except ChildProcessError:
            pass
        else:
            raise DemoFailure("Linux supervisor must start without existing children")
        self.api = ctypes.CDLL(None, use_errno=True)
        previous = ctypes.c_int()
        if self.api.prctl(37, ctypes.byref(previous), 0, 0, 0) != 0:
            raise DemoFailure("Cannot inspect Linux child subreaper state")
        self.previous = previous.value
        if self.api.prctl(36, 1, 0, 0, 0) != 0:
            raise DemoFailure("Cannot enable Linux owned-child cleanup")

    def attach(self, process):
        # Only this supervisor's browser branch can be adopted here.
        pass

    def owned(self):
        # Discovery only. Kernel P_PIDFD child verification below is mandatory;
        # after stopping parents, their descendants are adopted here in turn.
        return {pid: data for pid, data in linux_processes().items() if data[0] == os.getpid()}

    def terminate(self):
        deadline = time.monotonic() + 10
        while True:
            if time.monotonic() >= deadline:
                raise DemoFailure("Owned Linux processes remain active")
            try:
                child = os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOHANG | LINUX_WALL)
            except ChildProcessError:
                # Sole success condition: the kernel says no child exists.
                # Subreaping ensures a surviving descendant always has an
                # ancestor here, or has already been adopted as a direct child.
                return
            if child is not None:
                continue  # Reap exited/adopted children, then ask the kernel again.
            owned = self.owned()
            for pid, (_, state, start) in owned.items():
                if state != 'Z':
                    try:
                        descriptor = os.pidfd_open(pid)
                        try:
                            # Recheck both ancestry and birth time after binding
                            # the handle, preventing PID-reuse signalling.
                            current = self.owned().get(pid)
                            if current and current[2] == start:
                                status = os.waitid(os.P_PIDFD, descriptor,
                                    os.WEXITED | os.WNOHANG | os.WNOWAIT | LINUX_WALL)
                                if status is None:
                                    signal.pidfd_send_signal(descriptor, signal.SIGKILL)
                        finally:
                            os.close(descriptor)
                    except (ProcessLookupError, ChildProcessError):
                        pass
                try:
                    os.waitpid(pid, os.WNOHANG | LINUX_WALL)
                except ChildProcessError:
                    pass  # Still parented by another owned process; rescan.
            time.sleep(.05)

    def close(self):
        if self.api.prctl(36, self.previous, 0, 0, 0) != 0:
            raise DemoFailure("Cannot restore Linux child subreaper state")


def _run_browser(args, *, cwd, env, input_text, timeout=120):
    """Private stdin pipe, fixed errors, and verified cleanup on every exit path."""
    scope = WindowsJob() if os.name == 'nt' else LinuxChildren() if sys.platform == 'linux' else None
    if scope is None:
        raise DemoFailure("Verified browser process cleanup is unsupported on this platform")
    process = None
    cleanup_failed = False
    try:
        # A preload could spawn children before the stdin ownership gate.
        safe_env = {key: value for key, value in env.items() if key.upper() not in
                    {'NODE_OPTIONS', 'NODE_V8_COVERAGE', 'DEBUG', 'PWDEBUG'}}
        process = subprocess.Popen(args, cwd=cwd, env=safe_env, stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        scope.attach(process)
        try:
            stdout, stderr = process.communicate(input_text, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise DemoFailure("Browser runner timed out") from None
        return subprocess.CompletedProcess(args, process.returncode, stdout, stderr)
    except OSError:
        raise DemoFailure("Browser runner launch or communication failed") from None
    finally:
        try:
            scope.terminate()
        except Exception:
            cleanup_failed = True
        finally:
            try:
                if process is not None:
                    # Handles stay attached to our child; never kill by lookup.
                    if process.returncode is None:
                        process.kill()
                    process.wait(timeout=10)
            except Exception:
                cleanup_failed = True
            finally:
                try:
                    scope.close()
                except Exception:
                    cleanup_failed = True
        # A failed termination may leave pipe-reader threads blocked. Do not let
        # closing their buffers hide the cleanup error behind an unbounded wait.
        if process is not None and not cleanup_failed:
            for stream in (process.stdin, process.stdout, process.stderr):
                if stream is not None:
                    stream.close()
        if cleanup_failed:
            raise DemoFailure("Browser process cleanup could not be confirmed") from None


def linux_supervisor(args, *, cwd, env, input_text, timeout):
    """A private forked supervisor makes ECHILD an unambiguous ownership proof."""
    if threading.active_count() != 1 or signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
        raise DemoFailure("Linux browser supervision requires a single thread and default child wait semantics")
    # Enforce native SIG_DFL flags too (in particular, no SA_NOCLDWAIT). The
    # supervisor PID remains reserved until our exact waitpid reaps it.
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    reader, writer = os.pipe()  # Non-inheritable across the browser's exec.
    try:
        pid = os.fork()
    except BaseException:
        os.close(reader)
        os.close(writer)
        raise
    if pid == 0:
        os.close(reader)
        exit_code = 1
        try:
            # Reset inherited handlers; no auto-reaping or concurrent waiters.
            signal.signal(signal.SIGCHLD, signal.SIG_DFL)
            def interrupted(_number, _frame):
                signal.signal(signal.SIGTERM, signal.SIG_IGN)
                raise DemoFailure("Linux browser supervisor interrupted")
            signal.signal(signal.SIGTERM, interrupted)
            result = _run_browser(args, cwd=cwd, env=env, input_text=input_text, timeout=timeout)
            payload = {'returncode': result.returncode, 'stdout': result.stdout, 'stderr': result.stderr}
            exit_code = 0
        except DemoFailure as error:
            message = str(error)
            code = 'timeout' if message == 'Browser runner timed out' else 'cleanup' if message == 'Browser process cleanup could not be confirmed' else 'failed'
            payload = {'error': code}
        except BaseException:
            payload = {'error': 'Linux browser run or process cleanup failed'}
        try:
            encoded = json.dumps(payload).encode('utf-8')
            while encoded:
                encoded = encoded[os.write(writer, encoded):]
        finally:
            os.close(writer)
            os._exit(exit_code)  # Do not run inherited caller exit handlers.

    os.close(writer)
    reaped = False
    try:
        # The inner runner owns its timeout and cleanup grace. This outer bound
        # never turns an unresponsive or forcibly killed supervisor into PASS.
        deadline = time.monotonic() + timeout + 30
        chunks = []
        size = 0
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise DemoFailure("Linux browser supervisor timed out; cleanup unconfirmed")
            if not select.select([reader], [], [], min(remaining, 1))[0]:
                continue
            chunk = os.read(reader, 65536)
            if not chunk:
                break
            size += len(chunk)
            if size > 1024 * 1024:
                raise DemoFailure("Linux browser supervisor output exceeded limit")
            chunks.append(chunk)
        while True:
            child, status = os.waitpid(pid, os.WNOHANG)
            if child == pid:
                reaped = True
                break
            if time.monotonic() >= deadline:
                raise DemoFailure("Linux browser supervisor exit unconfirmed")
            time.sleep(.01)
        if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
            try:
                failure = json.loads(b''.join(chunks))
            except (ValueError, TypeError):
                failure = None
            messages = {'timeout': 'Browser runner timed out', 'cleanup': 'Browser process cleanup could not be confirmed'}
            code = failure.get('error') if isinstance(failure, dict) and isinstance(failure.get('error'), str) else None
            raise DemoFailure(messages.get(code, 'Linux browser run or process cleanup failed'))
        try:
            payload = json.loads(b''.join(chunks))
            if set(payload) != {'returncode', 'stdout', 'stderr'} or type(payload['returncode']) is not int or not all(
                    isinstance(payload[key], str) for key in ('stdout', 'stderr')):
                raise ValueError()
        except (ValueError, TypeError):
            raise DemoFailure("Linux browser supervisor result invalid") from None
        return subprocess.CompletedProcess(args, payload['returncode'], payload['stdout'], payload['stderr'])
    finally:
        os.close(reader)
        if not reaped:
            # PID stays reserved by this unreaped direct child. Signal only it;
            # it owns descendant cleanup. Never signal a discovered PID/group.
            os.kill(pid, signal.SIGTERM)
            deadline = time.monotonic() + 20
            while True:
                child, _status = os.waitpid(pid, os.WNOHANG)
                if child == pid:
                    break
                if time.monotonic() >= deadline:
                    os.kill(pid, signal.SIGKILL)
                    forced_deadline = time.monotonic() + 5
                    while os.waitpid(pid, os.WNOHANG)[0] != pid:
                        if time.monotonic() >= forced_deadline:
                            raise DemoFailure("Linux supervisor termination unconfirmed")
                        time.sleep(.05)
                    break
                time.sleep(.05)


def run_browser(args, *, cwd, env, input_text, timeout=120):
    if os.name != 'nt' and sys.platform == 'linux':
        return linux_supervisor(args, cwd=cwd, env=env, input_text=input_text, timeout=timeout)
    return _run_browser(args, cwd=cwd, env=env, input_text=input_text, timeout=timeout)
