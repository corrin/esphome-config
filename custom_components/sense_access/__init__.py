"""Local access code administration for the dedicated front door controller."""
import asyncio

DOMAIN = "sense_access"


async def async_setup_entry(hass, entry):
    entry.runtime_data = asyncio.Lock()
    return True


async def async_unload_entry(hass, entry):
    return not entry.runtime_data.locked()
