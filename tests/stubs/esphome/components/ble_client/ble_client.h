#pragma once
#include "esphome/core/component.h"
using esp_gatt_if_t = int;
enum esp_gattc_cb_event_t { ESP_GATTC_SEARCH_CMPL_EVT, ESP_GATTC_REG_FOR_NOTIFY_EVT, ESP_GATTC_WRITE_DESCR_EVT, ESP_GATTC_WRITE_CHAR_EVT, ESP_GATTC_NOTIFY_EVT, ESP_GATTC_DISCONNECT_EVT };
struct esp_ble_gattc_cb_param_t {
 struct { int status = 0; } search_cmpl;
 struct { int status = 0; uint16_t handle = 0; } reg_for_notify, write;
 struct { uint16_t handle = 0; uint8_t *value = nullptr; uint16_t value_len = 0; } notify;
};
constexpr int ESP_OK = 0, ESP_GATT_OK = 0, ESP_GATT_WRITE_TYPE_RSP = 0, ESP_GATT_AUTH_REQ_NONE = 0;
inline int test_write_error = 0;
inline std::vector<std::vector<uint8_t>> test_char_writes, test_descriptor_writes;
inline int esp_ble_gattc_write_char(int, int, int, size_t n, uint8_t *p, int, int) {
 test_char_writes.emplace_back(p, p+n); return test_write_error;
}
inline int esp_ble_gattc_write_char_descr(int, int, int, size_t n, uint8_t *p, int, int) {
 test_descriptor_writes.emplace_back(p, p+n); return test_write_error;
}
namespace esphome::esp32_ble_tracker {
enum class ClientState { IDLE, ESTABLISHED };
struct ESPBTUUID {
 std::string value;
 static ESPBTUUID from_raw(const char *v) { return {v}; }
 static ESPBTUUID from_uint16(int) { return {"cccd"}; }
};
}
namespace esphome::ble_client {
struct Descriptor { uint16_t handle = 12; };
struct Characteristic {
 uint16_t handle; Descriptor desc;
 Descriptor *get_descriptor(esp32_ble_tracker::ESPBTUUID) { return &desc; }
};
struct BLEClient {
 bool disconnected = false, auto_connect = false; int registrations = 0;
 void set_auto_connect(bool v) { auto_connect = v; }
 Characteristic rx{10,{}}, tx{11,{}};
 void disconnect() { disconnected = true; }
 int get_gattc_if() { return 1; } int get_conn_id() { return 2; }
 int register_for_notify(int) { registrations++; return 0; }
 Characteristic *get_characteristic(esp32_ble_tracker::ESPBTUUID, esp32_ble_tracker::ESPBTUUID c) {
  return c.value.starts_with("ff53") ? &rx : &tx;
 }
};
class BLEClientNode {
 public:
 virtual void loop() {}
 virtual void gattc_event_handler(esp_gattc_cb_event_t, esp_gatt_if_t, esp_ble_gattc_cb_param_t *) {}
 BLEClient *parent() { return parent_; }
 void set_ble_client_parent(BLEClient *p) { parent_ = p; }
 esp32_ble_tracker::ClientState node_state{esp32_ble_tracker::ClientState::IDLE};
 BLEClient *parent_{};
};
}
