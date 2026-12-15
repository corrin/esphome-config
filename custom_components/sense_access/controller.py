"""Transient encrypted requests. Only firmware status codes are returned."""
import asyncio
import re

import aioesphomeapi as api

NODE = "athom-rf-ir-remote-e1f6ac"
HOST = NODE + ".corrin.cmeconnect.com"
MAC = "f8b3b7e1f6ac"
STATUS = "Sense Protocol Status"
ACTION = "change_sense_access"


class Controller:
    def __init__(self, config):
        self.token = config["admin_token"]
        self.api = api.APIClient(HOST, 6053, noise_psk=config["api_key"],
                                 expected_name=NODE, expected_mac=MAC)
        self.events = asyncio.Queue()
        self.status = ""

    async def __aenter__(self):
        try:
            await self.api.connect(login=True, log_errors=False)
            info, entities, services = await self.api.device_info_and_list_entities()
            if info.name != NODE or info.mac_address.replace(":", "").lower() != MAC:
                raise ValueError("Device mismatch")
            self.key, = [e.key for e in entities if e.name == STATUS]
            self.action, = [s for s in services if s.name == ACTION]
            if {a.name for a in self.action.args} != {"admin_token", "operation", "name", "digits", "start_blocked"}:
                raise ValueError("Action mismatch")
            self.api.subscribe_states(self._state)
            await asyncio.wait_for(self.events.get(), 8)
            return self
        except BaseException:
            await self.api.disconnect()
            raise

    async def __aexit__(self, *_):
        await self.api.disconnect()

    def _state(self, event):
        if isinstance(event, api.TextSensorState) and event.key == self.key and event.state:
            self.status = event.state
            self.events.put_nowait(self.status)

    async def request(self, operation, name, digits, blocked):
        if self.status.startswith(("unpaired", "pairing_reset_required", "handshake_test")):
            return "unpaired"
        if (not name.strip() or name != name.strip() or not name.isprintable()
                or len(name.encode()) > 32 or not re.fullmatch("[0-9]{4}", digits)):
            return "invalid"
        while not self.events.empty():
            self.events.get_nowait()
        await self.api.execute_service(self.action, dict(
            admin_token=self.token, operation=operation, name=name,
            digits=digits, start_blocked=blocked))
        async with asyncio.timeout(65):
            while True:
                status = await self.events.get()
                if status == "access_verified":
                    return "verified"
                if status in ("access_change_acknowledged", "access_already_set"):
                    return "accepted"
                if status in ("access_request_refused", "access_not_available"):
                    return "busy"
                if status in ("access_change_refused_by_precheck", "access_change_declined"):
                    return "refused"
                if status.endswith(("_unknown", "_failed", "_expired", "_invalid", "_timeout",
                                    "_declined", "_incomplete", "_145", "disconnected")):
                    return "uncertain"

    async def change(self, operation, name, digits, disabled=False):
        if operation not in {"add", "disable", "enable", "revoke", "verify"}:
            return "invalid"
        blocked = operation == "disable" or (operation in ("add", "verify") and disabled)
        result = await self.request(operation, name, digits, blocked)
        if result != "accepted" or operation == "verify":
            return result
        # A write acknowledgement alone does not confirm the stored state.
        check = "absent" if operation == "revoke" else "verify"
        result = await self.request(check, name, digits, blocked)
        return "verified" if result == "verified" else "uncertain"
