"""Local console for the dedicated Sense board. Use the ESPHome venv.

PINs come from the house secrets file or a hidden console prompt. They are
never placed in command arguments, Home Assistant events or progress output.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import getpass
import json
import logging
from pathlib import Path
import re
import sys

import aioesphomeapi as api


ROOT = Path(__file__).resolve().parent
# The house's one secrets file; the same relative path works from WSL's /mnt/c.
SECRETS = ROOT.parents[1] / "Documents" / "Home Assistant" / "secrets.local.json"


def secret(name: str) -> str:
    return json.loads(SECRETS.read_text(encoding="utf-8"))["esphome"][name]
NODE = "athom-rf-ir-remote-e1f6ac"
MAC = "f8b3b7e1f6ac"
HOST = NODE + ".corrin.cmeconnect.com"


def pairing_code(path):
    value = json.loads(path.read_text(encoding="utf-8-sig"))["schlage_front_door"]
    code = str(value["programming_code"])
    if not re.fullmatch(r"[0-9]{6}", code):
        raise ValueError("Programming code must have six digits")
    return code


def load_access(path):
    records = json.loads(path.read_text(encoding="utf-8-sig"))["schlage_front_door"]["access_codes"]
    names, pins = set(), set()
    for item in records:
        name, pin = item["name"], item["code"]
        if (not name.strip() or len(name.encode()) > 32 or not name.isprintable()
                or name != name.strip() or name.casefold() in names):
            raise ValueError("Invalid or duplicate label")
        if not isinstance(pin, str) or not re.fullmatch(r"[0-9]{4}", pin) or pin in pins:
            raise ValueError("Invalid or duplicate PIN")
        if not isinstance(item["enabled"], bool):
            raise ValueError("Missing enabled flag")
        names.add(name.casefold())
        pins.add(pin)
    if not 1 <= len(records) <= 30 or not any(r["enabled"] for r in records):
        raise ValueError("Expected 1 to 30 records with at least one active entry")
    return records


def defaults(path):
    record = json.loads(path.read_text(encoding="utf-8-sig"))["schlage_front_door"]
    codes = list(record["default_user_codes"].values())
    if len(codes) != 2 or len(set(codes)) != 2 or not all(re.fullmatch("[0-9]{4}", c) for c in codes):
        raise ValueError("Default code backup incomplete")
    if set(codes).intersection(item["code"] for item in record["access_codes"]):
        raise ValueError("Backup includes a default PIN")
    return codes


def client():
    key = secret("sense_api_key")
    if len(base64.b64decode(key, validate=True)) != 32:
        raise ValueError("Expected a 32-byte API key")
    return api.APIClient(HOST, 6053, noise_psk=key, expected_name=NODE, expected_mac=MAC,
                         timezone="Pacific/Auckland", client_info="Sense local administration")


class Board:
    def __init__(self, connection):
        self.connection = connection
        self.states = {}
        self.names = {}
        self.services = {}
        self.changed = asyncio.Event()

    async def connect(self):
        await self.connection.connect(login=True, log_errors=False)
        info, entities, services = await self.connection.device_info_and_list_entities()
        if info.name != NODE or info.mac_address.lower().replace(":", "") != MAC:
            raise RuntimeError("Unexpected device identity")
        self.names = {e.key: e.name for e in entities if isinstance(e, api.TextSensorInfo)}
        self.services = {s.name: s for s in services}
        self.connection.subscribe_states(self.on_state)

    def on_state(self, event):
        if isinstance(event, api.TextSensorState) and event.key in self.names:
            self.states[self.names[event.key]] = event.state
            self.changed.set()

    async def wait(self, name, predicate, timeout):
        async with asyncio.timeout(timeout):
            while True:
                self.changed.clear()
                current = self.states.get(name, "")
                if predicate(current):
                    return current
                await self.changed.wait()

    async def send(self, name, data):
        service = self.services.get(name)
        if service is None or {arg.name for arg in service.args} != set(data):
            raise RuntimeError("Firmware action schema mismatch")
        await self.connection.execute_service(service, data)


async def recover(board, records, restore):
    # The first restored code must be usable even if a later entry conflicts.
    ordered = sorted(records, key=lambda item: not item["enabled"])
    for index, item in enumerate(ordered, 1):
        result = await board.change("add" if restore else "verify", item["name"],
                                    item["code"], disabled=not item["enabled"])
        if result != "verified":
            raise RuntimeError(f"Record {index} not verified")
        print(f"Verified {index}/{len(ordered)}")


async def run(args):
    if args.command == "check-backup":
        pairing_code(args.file)
        defaults(args.file)
        entries = load_access(args.file)
        print(f"Validated {len(entries)} records, {sum(e['enabled'] for e in entries)} enabled")
        return
    if args.command in {"verify-backup", "restore-backup"}:
        from custom_components.sense_access.controller import Controller
        entries = load_access(args.file)
        original = defaults(args.file)
        async with Controller(dict(api_key=secret("sense_api_key"),
                                   admin_token=secret("sense_admin_token"))) as target:
            await recover(target, entries, args.command == "restore-backup")
            # The absent check rejects a match on either label or PIN.
            for pin in original:
                if await target.request("absent", "Factory code check", pin, False) != "verified":
                    print("Factory code absence unverified")
                    raise RuntimeError("Check default entries")
            print("Both default PINs absent from the returned list")
        return
    connection = client()
    board = Board(connection)
    try:
        await board.connect()
        if args.command in {"preflight", "pair"}:
            status = "Sense Protocol Status"
            await board.wait(status, bool, 8)
            board.states.pop(status, None)
            token = secret("sense_admin_token")
            await board.send("check_sense_readiness", {"admin_token": token})
            ready = await board.wait(status, lambda s: s in {
                "unpaired_ready", "unpaired_storage_unavailable", "unpaired_waiting_for_time"}, 8)
            print(status, ready)
            if ready != "unpaired_ready":
                raise RuntimeError("Controller unavailable")
            if args.command == "preflight":
                return
        if args.command in {"pair", "access"}:
            status = "Sense Protocol Status"
            initial = await board.wait(status, bool, 8)
            if args.command == "pair":
                if initial != "unpaired_ready":
                    raise RuntimeError("Pairing unavailable")
                action = "provision_sense_owner"
                data = {"programming_code": pairing_code(args.file)}
                board.states.pop("Sense Lock State", None)
                success = {"owner_authenticated"}
            else:
                if args.file:
                    record, = [item for item in load_access(args.file) if item["name"] == args.name]
                    digits = record["code"]
                    blocked = not record["enabled"] and args.operation == "add"
                else:
                    digits = getpass.getpass("Four-digit PIN ")
                    if args.operation == "add" and digits != getpass.getpass("Repeat PIN "):
                        raise ValueError("PIN mismatch")
                    blocked = False
                if not re.fullmatch(r"[0-9]{4}", digits) or not args.name.strip():
                    raise ValueError("Invalid access entry")
                action = "change_sense_access"
                data = dict(operation=args.operation, name=args.name, digits=digits,
                            start_blocked=blocked or args.disabled)
                success = {"access_change_acknowledged", "access_already_set"}
            data["admin_token"] = secret("sense_admin_token")
            board.states.pop(status, None)
            await board.send(action, data)
            result = await board.wait(status, lambda s: s in success or (
                args.command == "pair" and board.states.get("Sense Lock State") in {"locked", "unlocked"})
                or s.startswith(("pairing_bad_", "pairing_invalid_", "unknown_bolt_state", "owner_authenticated_position_unknown")) or s.endswith(
                ("_refused", "_failed", "_declined", "_expired", "_invalid", "_unknown",
                 "_145", "_by_precheck", "_timeout", "_not_available", "_fresh_ha_time",
                 "_rejected", "_history_capture_paused", "_invalid_response")), 90)
            print(status, result)
            if args.command == "pair":
                position = board.states.get("Sense Lock State")
                if result in success and position not in {"locked", "unlocked"}:
                    position = await board.wait("Sense Lock State", lambda v: v in {"locked","unlocked"}, 5)
                if position not in {"locked", "unlocked"}:
                    raise RuntimeError("Owner commissioning unverified")
                print("Authenticated bolt state", position)
                return
            if result not in success:
                raise RuntimeError("Operation not acknowledged")
            return
        if args.command == "radio-test":
            status = "Sense Protocol Status"
            await board.wait(status, bool, 8)
            board.states.pop(status, None)
            await board.send("check_sense_radio", {})
            result = await board.wait(status, lambda value: bool(value) and value not in
                                      {"handshake_test_pending", "handshake_pending"}, 30)
            print(status, result)
            if result != "handshake_test_passed_disconnected":
                raise RuntimeError("Radio test failed")
            return
        for name in ("Sense Protocol Status", "Sense Lock State", "History Queue"):
            value = await board.wait(name, bool, 8)
            print(name, value)
    finally:
        await connection.disconnect()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("check-backup").add_argument("file", type=Path)
    commands.add_parser("status")
    commands.add_parser("verify-backup").add_argument("file", type=Path)
    commands.add_parser("restore-backup").add_argument("file", type=Path)
    commands.add_parser("radio-test")
    commands.add_parser("preflight")
    pair = commands.add_parser("pair")
    pair.add_argument("file", type=Path)
    change = commands.add_parser("access")
    change.add_argument("operation", choices=("add", "enable", "disable", "revoke"))
    change.add_argument("name")
    change.add_argument("--file", type=Path)
    change.add_argument("--disabled", action="store_true")
    logging.disable(logging.CRITICAL)
    try:
        asyncio.run(run(parser.parse_args()))
    except Exception as exc:
        # Transport exceptions can include the request payload.
        sys.exit(f"Operation not verified ({type(exc).__name__})")


if __name__ == "__main__":
    main()
