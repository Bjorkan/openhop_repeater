"""Read the Linux kernel time-synchronization status without changing the clock."""
import ctypes
import sys
import time


def clock_synchronized():
    if not sys.platform.startswith("linux") or time.time() < 1704067200:
        return False
    try:
        # modes=0: read-only adjtimex. Aligned, zeroed storage covers the
        # Linux timex structure on both 32- and 64-bit architectures.
        buffer = (ctypes.c_long * 128)()
        query = ctypes.CDLL(None, use_errno=True).adjtimex
        query.argtypes = [ctypes.c_void_p]
        query.restype = ctypes.c_int
        state = query(ctypes.byref(buffer))
        # TIME_ERROR (5) includes STA_UNSYNC. Leap-second states are valid.
        return 0 <= state < 5
    except (OSError, AttributeError):
        return False
