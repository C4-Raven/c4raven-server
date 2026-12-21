"""
Recent host resource history for the Dashboard's "Resource usage" charts.

The charts used to be filled only by the browser polling /api/status, so they had a hole for
every minute the tab was hidden or the page closed. This keeps the last hour on the server
instead: a background thread in the web app samples CPU, memory, disk and network every
INTERVAL_SECONDS into an in-memory ring buffer, and /api/status/history hands it out.

The web app (raven) is a single gevent process, so a module-level buffer is shared by every
request; no DB table or shared memory is needed. The history starts again when raven restarts,
and recording_since says so.

CPU is worked out from psutil.cpu_times() deltas rather than psutil.cpu_percent(): the latter
measures "since the last call" with a baseline the /api/status handler also moves.
"""

import collections
import threading
import time

import psutil

from raven.extensions import logger

INTERVAL_SECONDS = 10
WINDOW_SECONDS = 60 * 60
MAX_SAMPLES = WINDOW_SECONDS // INTERVAL_SECONDS


def _busy_and_total(times) -> tuple[float, float]:
    # guest time is already counted in user on Linux
    total = sum(times) - getattr(times, "guest", 0.0) - getattr(times, "guest_nice", 0.0)
    # idle and iowait are the time the CPU had nothing to run
    idle = getattr(times, "idle", 0.0) + getattr(times, "iowait", 0.0)
    return total - idle, total


class ResourceHistory:
    """The ring buffer plus the arithmetic of one sampling step (rates need the previous one)."""

    def __init__(self, max_samples: int = MAX_SAMPLES, clock=time.time):
        self.samples = collections.deque(maxlen=max_samples)
        self.clock = clock
        self.lock = threading.Lock()
        # The first stored sample: the history has had no hole since (it lives as long as raven)
        self.recording_since: float | None = None
        self._prev_cpu = None
        self._prev_net = None  # (bytes_recv, bytes_sent, at)

    def sample(self, cpu_times=None, memory=None, disk=None, net=None) -> dict:
        """Takes one sample (arguments are for tests; None reads psutil) and stores it."""
        now = self.clock()
        cpu_times = cpu_times if cpu_times is not None else psutil.cpu_times()
        memory = memory if memory is not None else psutil.virtual_memory()
        disk = disk if disk is not None else psutil.disk_usage("/")
        net = net if net is not None else psutil.net_io_counters()

        busy, total = _busy_and_total(cpu_times)
        cpu = None
        if self._prev_cpu is not None:
            d_busy = busy - self._prev_cpu[0]
            d_total = total - self._prev_cpu[1]
            if d_total > 0:
                cpu = round(min(100.0, max(0.0, 100.0 * d_busy / d_total)), 1)
        self._prev_cpu = (busy, total)

        net_recv = net_sent = None
        if self._prev_net is not None:
            seconds = now - self._prev_net[2]
            # A counter going down (interface reset) or a long stall gives no honest rate
            if 0 < seconds <= INTERVAL_SECONDS * 3:
                d_recv = net.bytes_recv - self._prev_net[0]
                d_sent = net.bytes_sent - self._prev_net[1]
                if d_recv >= 0 and d_sent >= 0:
                    net_recv = round(d_recv / seconds, 1)
                    net_sent = round(d_sent / seconds, 1)
        self._prev_net = (net.bytes_recv, net.bytes_sent, now)

        point = {
            "time": now,
            "cpu": cpu,
            "memory": memory.percent,
            "disk": disk.percent,
            "net_recv": net_recv,
            "net_sent": net_sent,
        }
        with self.lock:
            # The first sample has no CPU baseline yet: keep it only for the baseline
            if cpu is not None:
                self.samples.append(point)
                if self.recording_since is None:
                    self.recording_since = now
        return point

    def snapshot(self) -> dict:
        with self.lock:
            samples = list(self.samples)
            since = self.recording_since
        return {
            "server_now": self.clock(),
            "interval": INTERVAL_SECONDS,
            "window": WINDOW_SECONDS,
            "recording_since": since,
            "samples": samples,
        }


class ResourceSampler(threading.Thread):
    """Calls history.sample() every interval until stopped. A greenlet under gevent."""

    def __init__(self, history: ResourceHistory, interval: float = INTERVAL_SECONDS):
        super().__init__(name="resource-history", daemon=True)
        self.history = history
        self.interval = interval
        self.stopped = threading.Event()

    def run(self):
        while not self.stopped.is_set():
            try:
                self.history.sample()
            except Exception as e:
                logger.warning(f"Failed to sample resource usage: {e}")
            self.stopped.wait(self.interval)

    def stop(self):
        self.stopped.set()


history = ResourceHistory()
_sampler: ResourceSampler | None = None
_start_lock = threading.Lock()


def start_sampler() -> ResourceSampler:
    """Starts the background sampler once per process (later calls return the running one)."""
    global _sampler
    with _start_lock:
        if _sampler is None or not _sampler.is_alive():
            _sampler = ResourceSampler(history)
            _sampler.start()
        return _sampler
