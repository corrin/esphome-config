# ESPHome

Firmware config for the ESPHome devices at the house that run more than stock
firmware. One YAML per device; its `# host:` line is the address to flash.

## Build and flash

From PowerShell in this folder:

```powershell
.\esphome.ps1 butchers_block_blaster            # compile + flash over Wi-Fi
.\esphome.ps1 butchers_block_blaster -Update    # same, upgrading ESPHome first
.\esphome.ps1 butchers_block_blaster logs
```

ESPHome lives in a WSL venv (`~/esphome-venv`); the first run creates it. A
device built on a vendor package (`packages: github://…`) picks up the vendor's
latest config on every build.

After flashing a stock-based device, disable its `update.*_firmware` entity in
HA: the vendor's OTA update replaces this config with stock.

## Learning a remote

`rf_capture.py` records the raw IR/RF timings a blaster's learn button cannot
decode, and replays one to test it:

```powershell
wsl -- ~/esphome-venv/bin/python -I rf_capture.py capture <host> 60 out.jsonl
wsl -- ~/esphome-venv/bin/python -I rf_capture.py send <host> out.jsonl <index>
```

The Athom blaster's receiver reports RF with mark and space swapped: before
pasting a capture into `transmit_raw`, negate every timing, drop the leading
space and end on a space.
