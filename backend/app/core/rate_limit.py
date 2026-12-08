from collections import defaultdict, deque
import threading
import time

from app.core.exceptions import RateLimitError


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter."""

    def __init__(self, max_attempts: int, window_seconds: int) -> None:
        self._max_attempts = max_attempts
        self._window_seconds = window_seconds
        self._attempts: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check_and_record(self, key: str) -> None:
        """Record an attempt for `key` and raise RateLimitError if limit exceeded."""
        now = time.monotonic()
        cutoff = now - self._window_seconds

        with self._lock:
            bucket = self._attempts[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self._max_attempts:
                raise RateLimitError("Too many login attempts. Please wait and try again.")

            bucket.append(now)

    def reset(self, key: str) -> None:
        """Clear recorded attempts for `key` (e.g., on successful login or test cleanup)."""
        with self._lock:
            self._attempts.pop(key, None)

    def clear_all(self) -> None:
        """Clear all rate-limiter buckets (used in test isolation)."""
        with self._lock:
            self._attempts.clear()
