"""Loopback ICE interoperability peer. Requires aioice 0.10.2."""
import asyncio
import json
import sys

import aioice


class LoopbackConnection(aioice.Connection):
    async def get_component_candidates(self, component, addresses, timeout=5):
        return await super().get_component_candidates(component, ["127.0.0.1"], timeout)


async def run():
    remote = json.loads(sys.stdin.readline())
    conn = LoopbackConnection(ice_controlling=remote["controlling"], use_ipv6=False)
    try:
        await conn.gather_candidates()
        print(json.dumps({
            "ufrag": conn.local_username,
            "password": conn.local_password,
            "candidates": ["a=candidate:" + c.to_sdp() for c in conn.local_candidates],
        }), flush=True)
        conn.remote_username = remote["ufrag"]
        conn.remote_password = remote["password"]
        for candidate in remote["candidates"]:
            await conn.add_remote_candidate(aioice.Candidate.from_sdp(candidate.removeprefix("a=candidate:")))
        await conn.add_remote_candidate(None)
        await conn.connect()
        assert await conn.recv() == b"ping"
        await conn.send(b"pong")
    finally:
        await conn.close()


asyncio.run(asyncio.wait_for(run(), timeout=50))
