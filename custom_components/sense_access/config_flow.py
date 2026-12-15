"""Admin-only configuration forms. Access PINs never enter entry data or options."""
import asyncio
import re

import voluptuous as vol
from homeassistant import config_entries
from homeassistant.core import callback
from homeassistant.helpers import selector

from . import DOMAIN
from .controller import Controller, MAC

SECRET = selector.TextSelector(selector.TextSelectorConfig(type=selector.TextSelectorType.PASSWORD))
SETUP = vol.Schema({vol.Required("api_key"): SECRET, vol.Required("admin_token"): SECRET})
OPERATIONS = {"verify":"Check", "add":"Add", "disable":"Disable", "enable":"Enable", "revoke":"Revoke"}
FORM = vol.Schema({
    vol.Required("operation", default="verify"): selector.SelectSelector(
        selector.SelectSelectorConfig(options=[{"value":v, "label":label} for v,label in OPERATIONS.items()])),
    vol.Required("name"): str,
    vol.Required("digits"): SECRET,
    vol.Required("disabled", default=False): bool,
})


class SenseFlow(config_entries.ConfigFlow, domain=DOMAIN):
    VERSION = 1

    async def async_step_user(self, user_input=None):
        await self.async_set_unique_id(MAC)
        self._abort_if_unique_id_configured()
        errors = {}
        if user_input is not None:
            try:
                if not re.fullmatch("[0-9a-f]{64}", user_input["admin_token"]):
                    raise ValueError
                async with asyncio.timeout(15), Controller(user_input):
                    return self.async_create_entry(title="Front door access", data=user_input)
            except Exception:
                errors["base"] = "cannot_connect"
        return self.async_show_form(step_id="user", data_schema=SETUP, errors=errors)

    @staticmethod
    @callback
    def async_get_options_flow(config_entry):
        return AccessFlow()


class AccessFlow(config_entries.OptionsFlow):
    async def async_step_init(self, user_input=None):
        errors = {}
        if user_input is not None:
            entry = self.config_entry
            guard = entry.runtime_data
            result = "busy"
            if not guard.locked():
                try:
                    async with guard, Controller(entry.data) as controller:
                        result = await controller.change(**user_input)
                except Exception:
                    result = "uncertain"
            if result == "verified":
                return self.async_abort(reason="verified")
            errors["base"] = result if result in {"invalid","busy","refused","unpaired"} else "uncertain"
        return self.async_show_form(step_id="init", data_schema=FORM, errors=errors)
