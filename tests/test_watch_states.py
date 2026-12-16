"""watch_states (SDK 0.32.0): each appliance whose shown state an event changes; nothing that would
spend Home Connect's daily API calls on remaining time or progress."""

import asyncio
import json
from types import SimpleNamespace

from device_families.homeconnect import protocol as proto

WASHER = "SIEMENS-WM14T6H0-68A40E000001"
DRYER = "BOSCH-WTX87M40-68A40E000002"


class _Client:
    _access_token = "token"

    def get_appliances(self):
        return [SimpleNamespace(ha_id=WASHER, name="Washer"), SimpleNamespace(ha_id=DRYER, name="")]


def sse(event, ha_id, *keys):
    lines = [f"event: {event}"]
    if keys:
        lines.append("data: " + json.dumps({"haId": ha_id, "items": [{"key": k, "value": "x"} for k in keys]}))
    return lines + [f"id: {ha_id}", ""]


def _watch(monkeypatch, streams, want):
    monkeypatch.setattr(proto, "_WATCH_RETRY_SECONDS", 0)
    monkeypatch.setattr(proto, "_get_refresh_token", lambda: "refresh")
    monkeypatch.setattr(proto, "_get_client_id", lambda: "client")
    monkeypatch.setattr(proto, "_build_client", lambda: _Client())
    p = proto.HomeConnectProtocol()
    plays = iter(streams)

    async def lines(client):
        for line in next(plays):
            yield line

    monkeypatch.setattr(p, "_event_lines", lines)

    async def run():
        got = []
        gen = p.watch_states()
        async for entity_id in gen:
            got.append(entity_id)
            if len(got) == want:
                await gen.aclose()
        return got

    return asyncio.run(asyncio.wait_for(run(), 5))


def test_only_what_get_state_shows_counts(monkeypatch):
    got = _watch(monkeypatch, [[
        *sse("KEEP-ALIVE", ""),
        *sse("NOTIFY", WASHER, "BSH.Common.Option.RemainingProgramTime", "BSH.Common.Option.ProgramProgress"),
        *sse("EVENT", WASHER, "BSH.Common.Event.ProgramFinished"),
        *sse("STATUS", WASHER, "BSH.Common.Status.OperationState"),
        *sse("NOTIFY", DRYER, "BSH.Common.Root.ActiveProgram"),
        *sse("DISCONNECTED", WASHER),
        *sse("STATUS", "UNKNOWN-HAID", "BSH.Common.Status.DoorState"),
    ]], want=3)
    assert got == ["washer", proto._slugify(DRYER), "washer"]


def test_a_drop_renews_the_client_and_reconnects(monkeypatch):
    def broken():
        yield from sse("STATUS", WASHER, "BSH.Common.Status.DoorState")
        raise ConnectionError("401")

    invalidated = []
    monkeypatch.setattr(proto, "_invalidate_client", lambda: invalidated.append(1))
    got = _watch(monkeypatch, [broken(), sse("CONNECTED", WASHER)], want=2)
    assert got == ["washer", "washer"]
    assert invalidated == [1]
