"""A missing href is deferred like a timeout.

Under a negotiated fragment length, a read of a resource the appliance does
not serve takes the full timeout before ``get()`` returns 4.04 (#155). If the
scheduler retried it on every tier, each tier would wait that long again.
"""

from __future__ import annotations

from smartthings_local.ocf.poll_scheduler import PollScheduler, PollTier
from smartthings_local.ocf.state_cache import StateCache


class _Descriptor:
    def on_observation(self, state, href, rep):
        return None


class _Session:
    def __init__(self, code):
        self.code = code
        self.reads = []

    def pace(self):
        return None

    def get(self, path, timeout=None):
        self.reads.append("/" + "/".join(path))
        return self.code, b""


def _scheduler(session):
    tier = PollTier("t", interval_s=10.0, paths=(("hass", "state", "vs", "0"),))
    return PollScheduler(session, StateCache(_Descriptor()), [tier]), tier


def test_a_4_04_defers_the_href():
    session = _Session(0x84)
    scheduler, tier = _scheduler(session)

    scheduler._do_tier(tier)
    scheduler._do_tier(tier)

    assert session.reads == ["/hass/state/vs/0"]


def test_another_error_code_is_retried_next_tier():
    session = _Session(0x80)
    scheduler, tier = _scheduler(session)

    scheduler._do_tier(tier)
    scheduler._do_tier(tier)

    assert session.reads == ["/hass/state/vs/0", "/hass/state/vs/0"]
