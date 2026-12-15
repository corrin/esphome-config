import esphome.codegen as cg
import esphome.config_validation as cv
import esphome.final_validate as fv
from esphome.components import ble_client, text_sensor, time
from esphome.const import CONF_ID
DEPENDENCIES = ['ble_client', 'api', 'time']
AUTO_LOAD = ['text_sensor']
ns = cg.esphome_ns.namespace('schlage_sense')
Sense = ns.class_('Sense', cg.Component, ble_client.BLEClientNode)
CONFIG_SCHEMA = cv.Schema({cv.GenerateID(): cv.declare_id(Sense), cv.Required('admin_token'): cv.All(cv.string_strict, cv.Length(min=64, max=64)), cv.Required('ha_time_id'): cv.use_id(time.RealTimeClock), cv.Required('status'): text_sensor.text_sensor_schema(), cv.Required('lock_state'): text_sensor.text_sensor_schema(), cv.Required('event_head'): text_sensor.text_sensor_schema(), cv.Required('queue_status'): text_sensor.text_sensor_schema()}).extend(ble_client.BLE_CLIENT_SCHEMA).extend(cv.COMPONENT_SCHEMA)
def _secure_config(config):
    full = fv.full_config.get()
    if not full.get('api', {}).get('encryption', {}).get('key'):
        raise cv.Invalid('schlage_sense requires api.encryption.key; plaintext provisioning is forbidden')
    if not any(o.get('platform') == 'esphome' and o.get('password') for o in full.get('ota', [])):
        raise cv.Invalid('schlage_sense requires an ESPHome OTA password')
    if not full.get('wifi', {}).get('ap', {}).get('password'):
        raise cv.Invalid('schlage_sense requires a protected recovery AP')
    if full.get('logger', {}).get('level', 'DEBUG') not in ('NONE', 'ERROR', 'WARN', 'INFO'):
        raise cv.Invalid('schlage_sense requires INFO or lower logging to protect sensitive API arguments')
    if any(level not in ('NONE', 'ERROR', 'WARN', 'INFO') for level in full.get('logger', {}).get('logs', {}).values()):
        raise cv.Invalid('schlage_sense forbids debug/verbose logger overrides')
    clocks = full.get('time', [])
    if not any(clock.get('id') == config['ha_time_id'] and clock.get('platform') == 'homeassistant' for clock in clocks):
        raise cv.Invalid('schlage_sense time must come from Home Assistant')
    return config

FINAL_VALIDATE_SCHEMA = _secure_config

async def to_code(config):
    var = cg.new_Pvariable(config[CONF_ID])
    await cg.register_component(var, config)
    clock = await cg.get_variable(config['ha_time_id'])
    cg.add(var.set_ha_time(clock))
    cg.add(var.set_admin_token(config['admin_token']))
    await ble_client.register_ble_node(var, config)
    for key in ('status', 'lock_state', 'event_head', 'queue_status'):
        sensor = await text_sensor.new_text_sensor(config[key])
        cg.add(getattr(var, 'set_' + key)(sensor))
