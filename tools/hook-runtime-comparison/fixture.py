"""Development-only, synthetic CPython baseline."""
import os
import sys


def assert_denied(operation):
    import errno

    try:
        operation()
    except OSError as error:
        assert error.errno in (errno.EPERM, errno.EACCES), error
    else:
        raise AssertionError("synthetic containment probe unexpectedly succeeded")


def exercise_denials():
    import socket

    assert_denied(lambda: open("irmind-containment-canary", "rb"))
    assert_denied(lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM))
    assert_denied(socket.socketpair)

    def attempt_child():
        pid = os.fork()
        if pid == 0:
            os._exit(0)
        os.waitpid(pid, 0)

    assert_denied(attempt_child)


if sys.platform == "linux":
    import ctypes
    if len(sys.argv) == 3:
        import errno
        import socket

    barrier = ctypes.CDLL(sys.argv[1])
    assert barrier.enter_benchmark_containment() == 0
    if len(sys.argv) == 3:
        exercise_denials()
elif sys.platform == "win32":
    import msvcrt

    for fd in (0, 1):
        msvcrt.setmode(fd, os.O_BINARY)

decision = bytes((os.read(0, 1) == b"\x07",))
os.write(1, decision)
os.read(0, 1)
