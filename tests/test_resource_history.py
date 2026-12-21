"""Tests for the Dashboard's server-side resource history (raven/resource_history.py) and
/api/status/history."""

from collections import namedtuple

from raven import resource_history
from raven.resource_history import INTERVAL_SECONDS, ResourceHistory, ResourceSampler

Cpu = namedtuple("Cpu", "user system idle iowait")
Pct = namedtuple("Pct", "percent")
Net = namedtuple("Net", "bytes_recv bytes_sent")


class Clock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now


def step(h, clock, seconds, cpu, net, memory=40.0, disk=55.0):
    clock.now += seconds
    return h.sample(cpu_times=cpu, memory=Pct(memory), disk=Pct(disk), net=net)


def test_first_sample_is_only_a_baseline():
    clock = Clock()
    h = ResourceHistory(clock=clock)
    step(h, clock, 0, Cpu(10, 10, 80, 0), Net(0, 0))
    assert h.snapshot()["samples"] == []
    assert h.snapshot()["recording_since"] is None


def test_cpu_and_network_come_from_deltas():
    clock = Clock()
    h = ResourceHistory(clock=clock)
    step(h, clock, 0, Cpu(10, 10, 80, 0), Net(1000, 500))
    # 100 jiffies later: 20 busy, 70 idle, 10 iowait -> 20 %
    point = step(h, clock, 10, Cpu(20, 20, 150, 10), Net(11_000, 2500), memory=41.5, disk=56.0)
    assert point == {
        "time": 1010.0,
        "cpu": 20.0,
        "memory": 41.5,
        "disk": 56.0,
        "net_recv": 1000.0,
        "net_sent": 200.0,
    }
    snap = h.snapshot()
    assert snap["samples"] == [point]
    assert snap["recording_since"] == 1010.0
    assert snap["server_now"] == 1010.0
    assert snap["interval"] == INTERVAL_SECONDS


def test_counter_reset_and_long_stall_give_no_network_rate():
    clock = Clock()
    h = ResourceHistory(clock=clock)
    step(h, clock, 0, Cpu(0, 0, 100, 0), Net(5000, 5000))
    reset = step(h, clock, 10, Cpu(5, 5, 190, 0), Net(100, 100))
    assert reset["net_recv"] is None and reset["net_sent"] is None
    stalled = step(h, clock, INTERVAL_SECONDS * 10, Cpu(10, 10, 280, 0), Net(200, 200))
    assert stalled["net_recv"] is None
    after = step(h, clock, 10, Cpu(15, 15, 370, 0), Net(1200, 700))
    assert after["net_recv"] == 100.0 and after["net_sent"] == 50.0


def test_buffer_keeps_only_the_newest_samples():
    clock = Clock()
    h = ResourceHistory(max_samples=3, clock=clock)
    for i in range(6):
        step(h, clock, 10, Cpu(i, i, 100 * i, 0), Net(i, i))
    times = [p["time"] for p in h.snapshot()["samples"]]
    assert times == [1040.0, 1050.0, 1060.0]
    # Still recording since the first sample, even though it has left the buffer
    assert h.snapshot()["recording_since"] == 1020.0


def test_default_buffer_holds_one_hour():
    assert ResourceHistory().samples.maxlen * INTERVAL_SECONDS == 3600


def test_sampler_thread_samples_until_stopped():
    h = ResourceHistory()
    sampler = ResourceSampler(h, interval=0.01)
    sampler.start()
    try:
        for _ in range(200):
            if h.snapshot()["samples"]:
                break
            sampler.stopped.wait(0.01)
    finally:
        sampler.stop()
        sampler.join(2)
    assert not sampler.is_alive()
    sample = h.snapshot()["samples"][0]
    assert 0 <= sample["cpu"] <= 100
    assert 0 <= sample["memory"] <= 100


def test_sampler_survives_a_failed_sample(monkeypatch):
    h = ResourceHistory()
    calls = []

    def boom(**_):
        calls.append(1)
        raise RuntimeError("psutil went away")

    monkeypatch.setattr(h, "sample", boom)
    sampler = ResourceSampler(h, interval=0.01)
    sampler.start()
    for _ in range(200):
        if len(calls) >= 2:
            break
        sampler.stopped.wait(0.01)
    sampler.stop()
    sampler.join(2)
    assert len(calls) >= 2


def test_status_history_needs_login(client):
    r = client.get("/api/status/history", headers={"Accept": "application/json"})
    assert r.status_code in (401, 403)


def test_status_history_returns_the_buffer(auth, monkeypatch):
    clock = Clock()
    h = ResourceHistory(clock=clock)
    step(h, clock, 0, Cpu(0, 0, 100, 0), Net(0, 0))
    step(h, clock, 10, Cpu(10, 0, 190, 0), Net(100, 50))
    monkeypatch.setattr(resource_history, "history", h)
    r = auth.get("/api/status/history")
    assert r.status_code == 200
    body = r.json
    assert body["server_now"] == 1010.0
    assert body["recording_since"] == 1010.0
    assert body["samples"] == [
        {
            "time": 1010.0,
            "cpu": 10.0,
            "memory": 40.0,
            "disk": 55.0,
            "net_recv": 10.0,
            "net_sent": 5.0,
        }
    ]
