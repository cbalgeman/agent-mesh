"""Bounded, shell-free subprocess transport for managed runtime processes."""

from __future__ import annotations

import os
import pty
import selectors
import select
import signal
import subprocess
import termios
import time
from dataclasses import dataclass
from pathlib import Path
from typing import IO, cast


@dataclass(frozen=True)
class BoundedProcessResult:
    returncode: int | None
    stdout: bytes
    stderr: bytes
    status: str


class BoundedSpawnError(OSError):
    """Spawn failed with no live process left behind."""


class BoundedSpawnOutcomeUnknown(RuntimeError):
    """Spawn raised after process creation and termination was not confirmed."""


class BoundedPtyProcess:
    """A spawned PTY process whose stdin has not yet received any bytes."""

    def __init__(
        self,
        process: subprocess.Popen[bytes],
        master_fd: int,
        *,
        deadline: float,
        output_limit: int,
    ) -> None:
        self._process = process
        self._master_fd = master_fd
        self._deadline = deadline
        self._output_limit = output_limit
        self._output = bytearray()
        self._status = "completed"
        self._closed = False
        self._finished = False
        if process.stdin is None:
            raise OSError("subprocess pipe setup failed")
        os.set_blocking(process.stdin.fileno(), False)
        os.set_blocking(master_fd, False)

    def _remaining(self) -> float:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            self._status = "timeout"
            if not self.abort():
                raise BoundedSpawnOutcomeUnknown("bounded process termination unconfirmed")
            raise TimeoutError("governed launch timeout")
        return remaining

    def _drain(self) -> None:
        while True:
            readable, _, _ = select.select([self._master_fd], [], [], 0)
            if not readable:
                return
            try:
                chunk = os.read(self._master_fd, 65536)
            except (BlockingIOError, OSError):
                return
            if not chunk:
                return
            if len(self._output) + len(chunk) > self._output_limit:
                self._status = "output_too_large"
                self._output.clear()
                self.abort()
                raise OSError("governed launch output limit exceeded")
            self._output.extend(chunk)

    def write(self, data: bytes) -> int:
        if type(data) is not bytes or not data:
            return 0
        if self._closed or self._finished or self._process.poll() is not None:
            raise BrokenPipeError("governed child is not accepting input")
        stdin = self._process.stdin
        if stdin is None:
            raise BrokenPipeError("governed child stdin unavailable")
        while True:
            remaining = self._remaining()
            readable, writable, _ = select.select(
                [self._master_fd], [stdin.fileno()], [], min(0.05, remaining)
            )
            if readable:
                self._drain()
            if writable:
                try:
                    return os.write(stdin.fileno(), data[:65536])
                except OSError as exc:
                    raise BrokenPipeError("governed child write failed") from exc
            if self._process.poll() is not None:
                raise BrokenPipeError("governed child exited before input completed")

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        stdin = self._process.stdin
        if stdin is not None and not stdin.closed:
            stdin.close()

    def finish(self) -> BoundedProcessResult:
        if self._finished:
            raise RuntimeError("governed process result already consumed")
        self.close()
        termination_confirmed = True
        try:
            while self._process.poll() is None:
                remaining = self._remaining()
                readable, _, _ = select.select(
                    [self._master_fd], [], [], min(0.05, remaining)
                )
                if readable:
                    self._drain()
            self._drain()
        except TimeoutError:
            pass
        finally:
            self._finished = True
            if self._process.poll() is None:
                termination_confirmed = self.abort()
            self._close_resources()
        if not termination_confirmed:
            raise BoundedSpawnOutcomeUnknown("bounded process termination unconfirmed")
        return BoundedProcessResult(
            None if self._status == "timeout" else self._process.returncode,
            bytes(self._output) if self._status != "output_too_large" else b"",
            b"",
            self._status,
        )

    def abort(self) -> bool:
        _terminate_process_group(self._process)
        try:
            self._process.wait(timeout=1)
        except (subprocess.TimeoutExpired, OSError):
            self._close_resources()
            return False
        confirmed = self._process.poll() is not None
        self._close_resources()
        return confirmed

    def _close_resources(self) -> None:
        self.close()
        if self._master_fd >= 0:
            try:
                os.close(self._master_fd)
            except OSError:
                pass
            self._master_fd = -1


def spawn_bounded_pty(
    argv: tuple[str, ...],
    *,
    cwd: Path,
    environment: dict[str, str],
    timeout_seconds: float,
    output_limit: int,
) -> BoundedPtyProcess:
    """Spawn exactly one process without writing stdin; the caller owns completion."""

    try:
        master_fd, slave_fd = pty.openpty()
    except OSError as exc:
        raise BoundedSpawnError("bounded PTY was not created") from exc
    try:
        attrs = termios.tcgetattr(slave_fd)
        attrs[3] &= ~termios.ECHO
        termios.tcsetattr(slave_fd, termios.TCSANOW, attrs)
    except Exception as exc:
        os.close(master_fd)
        os.close(slave_fd)
        raise BoundedSpawnError("bounded PTY setup failed") from exc
    try:
        process = subprocess.Popen(
            argv,
            cwd=cwd,
            env=environment,
            stdin=subprocess.PIPE,
            stdout=slave_fd,
            stderr=slave_fd,
            shell=False,
            close_fds=True,
            start_new_session=True,
        )
    except OSError as exc:
        os.close(master_fd)
        raise BoundedSpawnError("bounded process was not created") from exc
    except Exception as exc:
        os.close(master_fd)
        raise BoundedSpawnOutcomeUnknown("bounded spawn outcome unknown") from exc
    finally:
        os.close(slave_fd)
    try:
        return BoundedPtyProcess(
            process,
            master_fd,
            deadline=time.monotonic() + timeout_seconds,
            output_limit=output_limit,
        )
    except Exception:
        _terminate_process_group(process)
        try:
            process.wait(timeout=1)
        except (subprocess.TimeoutExpired, OSError) as exc:
            os.close(master_fd)
            raise BoundedSpawnOutcomeUnknown("bounded spawn cleanup unconfirmed") from exc
        os.close(master_fd)
        raise BoundedSpawnError("bounded process setup failed")


def run_bounded_process(
    argv: list[str],
    *,
    cwd: Path,
    environment: dict[str, str],
    stdin: bytes,
    timeout_seconds: float,
    stdout_limit: int,
    stderr_limit: int,
) -> BoundedProcessResult:
    """Run one process while actively bounding both output streams and its process group."""

    try:
        process = subprocess.Popen(
            argv,
            cwd=cwd,
            env=environment,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            close_fds=True,
            start_new_session=True,
        )
    except OSError:
        return BoundedProcessResult(None, b"", b"", "launch_error")

    stdin_stream = process.stdin
    stdout_stream = process.stdout
    stderr_stream = process.stderr
    selector: selectors.BaseSelector | None = None
    output = {"stdout": bytearray(), "stderr": bytearray()}
    limits = {"stdout": stdout_limit, "stderr": stderr_limit}
    stdin_offset = 0
    status = "completed"
    deadline = time.monotonic() + timeout_seconds
    termination_deadline: float | None = None
    try:
        if stdin_stream is None or stdout_stream is None or stderr_stream is None:
            raise OSError("subprocess pipe setup failed")
        selector = selectors.DefaultSelector()
        streams = {
            "stdin": stdin_stream,
            "stdout": stdout_stream,
            "stderr": stderr_stream,
        }
        for stream in streams.values():
            os.set_blocking(stream.fileno(), False)
        selector.register(stdout_stream, selectors.EVENT_READ, "stdout")
        selector.register(stderr_stream, selectors.EVENT_READ, "stderr")
        if stdin:
            selector.register(stdin_stream, selectors.EVENT_WRITE, "stdin")
        else:
            stdin_stream.close()

        while True:
            now = time.monotonic()
            if status == "completed" and now >= deadline:
                status = "timeout"
                _terminate_process_group(process)
                _close_registered(selector, stdin_stream)
                termination_deadline = now + 1.0
            if termination_deadline is not None and now >= termination_deadline:
                break

            wait_until = termination_deadline if termination_deadline is not None else deadline
            events = selector.select(max(0.0, min(0.05, wait_until - now)))
            for key, _mask in events:
                stream = cast(IO[bytes], key.fileobj)
                stream_name = key.data
                if stream_name == "stdin":
                    try:
                        written = os.write(
                            stdin_stream.fileno(), stdin[stdin_offset : stdin_offset + 65536]
                        )
                    except (BrokenPipeError, OSError):
                        _close_registered(selector, stdin_stream)
                    else:
                        stdin_offset += written
                        if stdin_offset >= len(stdin):
                            _close_registered(selector, stdin_stream)
                    continue

                try:
                    chunk = os.read(stream.fileno(), 65536)
                except BlockingIOError:
                    continue
                except OSError:
                    chunk = b""
                if not chunk:
                    _close_registered(selector, stream)
                    continue
                target = output[stream_name]
                if status == "completed" and len(target) + len(chunk) > limits[stream_name]:
                    status = "output_too_large"
                    output["stdout"].clear()
                    output["stderr"].clear()
                    _terminate_process_group(process)
                    _close_registered(selector, stdin_stream)
                    termination_deadline = time.monotonic() + 1.0
                elif status == "completed":
                    target.extend(chunk)

            read_streams_open = any(
                key.data in {"stdout", "stderr"} for key in selector.get_map().values()
            )
            stdin_open = any(key.data == "stdin" for key in selector.get_map().values())
            if process.poll() is not None and not read_streams_open:
                if stdin_open:
                    _close_registered(selector, stdin_stream)
                break
    except Exception:
        status = "launch_error"
        output["stdout"].clear()
        output["stderr"].clear()
        _terminate_process_group(process)
    finally:
        if selector is not None:
            try:
                registered = list(selector.get_map().values())
            except Exception:
                registered = []
            for key in registered:
                _close_registered(selector, cast(IO[bytes], key.fileobj))
            try:
                selector.close()
            except Exception:
                pass
        for cleanup_stream in (stdin_stream, stdout_stream, stderr_stream):
            if cleanup_stream is not None and not cleanup_stream.closed:
                try:
                    cleanup_stream.close()
                except Exception:
                    pass
        # This transport owns the session created above for exactly one bounded
        # invocation. The group can still contain descendants after its leader
        # exits, including when that leader killed an immediate provider child.
        _terminate_process_group(process)
        try:
            process.wait(timeout=1)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=1)

    if status != "completed":
        return BoundedProcessResult(
            None if status in {"timeout", "launch_error"} else process.returncode,
            bytes(output["stdout"]) if status == "timeout" else b"",
            bytes(output["stderr"]) if status == "timeout" else b"",
            status,
        )
    return BoundedProcessResult(
        process.returncode,
        bytes(output["stdout"]),
        bytes(output["stderr"]),
        status,
    )


def _close_registered(selector: selectors.BaseSelector, stream: IO[bytes]) -> None:
    if stream.closed:
        return
    try:
        selector.unregister(stream)
    except Exception:
        pass
    try:
        stream.close()
    except Exception:
        pass


def _terminate_process_group(process: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except OSError:
        try:
            process.kill()
        except OSError:
            pass
