"""Capture or replay raw IR/RF timings on an ESPHome ir_rf_proxy device.

  capture <host> <seconds> <out.jsonl>   print + save every receive event
  send <host> <in.jsonl> <index> [repeat] transmit one captured RF event

Reads the raw timings the device already streams to API clients; HA has no RF
receiver entity to show them. Needs `aioesphomeapi`. A capture may need
sign-inverting before replay (`Defects.md`).
"""
import asyncio
import json
import sys

from aioesphomeapi import APIClient
from aioesphomeapi.model import InfraredInfo, RadioFrequencyInfo

RF_FREQ_HZ = 433_920_000


async def connect(host):
    cli = APIClient(host, 6053, None)
    await cli.connect(login=True)
    entities, _ = await cli.list_entities_services()
    proxies = {e.key: e for e in entities if isinstance(e, (InfraredInfo, RadioFrequencyInfo))}
    return cli, proxies


async def capture(host, seconds, out):
    cli, proxies = await connect(host)
    for k, e in proxies.items():
        print(f"entity key={k} {type(e).__name__} {e.name!r}")
    n = 0
    with open(out, "a", encoding="utf-8") as f:
        noise = 0

        def on_event(ev):
            nonlocal n, noise
            timings = list(ev.timings)
            # The RF receiver emits short blips from ambient 433 MHz noise.
            if len(timings) < 16:
                noise += 1
                return
            name = proxies[ev.key].name if ev.key in proxies else f"key {ev.key}"
            n += 1
            print(f"#{n} {name}: {len(timings)} timings, first 16: {timings[:16]}", flush=True)
            f.write(json.dumps({"key": ev.key, "entity": name, "timings": timings}) + "\n")
            f.flush()

        cli.subscribe_infrared_rf_receive(on_event)
        print(f"listening {seconds}s ...", flush=True)
        await asyncio.sleep(seconds)
    print(f"done: {n} events, {noise} noise blips ignored")
    await cli.disconnect()


async def send(host, src, index, repeat):
    cli, proxies = await connect(host)
    tx = next(k for k, e in proxies.items() if isinstance(e, RadioFrequencyInfo) and "Transmitter" in e.name)
    events = [json.loads(line) for line in open(src, encoding="utf-8")]
    timings = events[index]["timings"]
    cli.radio_frequency_transmit_raw_timings(tx, RF_FREQ_HZ, timings, repeat_count=repeat)
    await asyncio.sleep(3)
    print(f"sent event {index} ({len(timings)} timings) x{repeat} via key {tx}")
    await cli.disconnect()


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "capture":
        asyncio.run(capture(sys.argv[2], int(sys.argv[3]), sys.argv[4]))
    else:
        asyncio.run(send(sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5]) if len(sys.argv) > 5 else 5))
