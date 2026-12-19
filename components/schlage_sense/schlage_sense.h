#pragma once
#include "esphome/core/log.h"
#include "esphome/core/component.h"
#include "esphome/core/hal.h"
#include "esphome/components/ble_client/ble_client.h"
#include "esphome/components/text_sensor/text_sensor.h"
#include "protocol.h"
#include "owner_store.h"
#include "owner_pair_session.h"
#include "esphome/components/time/real_time_clock.h"
#include "history_store.h"
#include "history_delivery.h"
#include <memory>
namespace esphome::schlage_sense {
class Sense : public Component, public ble_client::BLEClientNode {
 public:
  void set_status(text_sensor::TextSensor *s) { status_=s; }
  void set_lock_state(text_sensor::TextSensor *s) { lock_state_=s; }
  void set_event_head(text_sensor::TextSensor *s) { event_head_=s; }
  void set_queue_status(text_sensor::TextSensor *s) { queue_status_=s; }
  void set_ha_time(time::RealTimeClock *clock) { ha_time_=clock; }
  void note_ha_time() { ha_time_synced_=true; ha_time_at_=millis(); }
  void set_bolt(bool locked);
  void arm_owner_pairing();
  void arm_owner_operation();
  void set_admin_token(const char *token) { admin_token_=token; }
  bool authorize_admin(const char *token, size_t size) {
    if (!admin_token_ || !token || size != 64 || !secure_provisioning_()) return false;
    volatile unsigned diff = 0;
    for (size_t i=0; i<size; ++i) diff = diff | (token[i] ^ admin_token_[i]);
    if (diff != 0) return false;
    return true;
  }
 private:
  const char *admin_token_{nullptr};
 public:
  void request_access_change(char *operation,size_t operation_size,char *name,size_t name_size,char *digits,size_t digits_size,bool blocked);
  // The synchronous API lambda passes its mutable receive-buffer view here.
  // The buffer is wiped on every return path, including refused requests.
  void request_owner_pairing(char *code,size_t length);
  void acknowledge_event(const std::string &event_uid);
  void setup() override;
  void loop() override;
  void check_readiness();
  void request_handshake_test();
  void suspend_for_ota() { fail_("ota_paused",true); }
  void gattc_event_handler(esp_gattc_cb_event_t event, esp_gatt_if_t gattc_if, esp_ble_gattc_cb_param_t *p) override;
 protected:
  // Status strings never carry codes, tokens or packet bytes.
  void report_(const char *s) { if(status_->state!=s) ESP_LOGI("schlage_sense", "status %s", s); status_->publish_state(s); }
  void fail_(const char *s,bool hard=false);
  bool write_(const uint8_t *data,size_t size);
  void send_message_(Bytes data);
  void send_next_();
  void process_reply_();
  void receive_(const uint8_t *data,size_t size);
  void session_result_();
  void pairing_result_();
  void plan_access_();
  AccessOperation access_;
  bool access_armed_{false},access_sent_{false};
  uint32_t access_arm_deadline_{0},access_deadline_{0};
  bool secure_provisioning_() const;
  uint32_t pairing_epoch_() const;
  static int pairing_rng_(void *,unsigned char *output,size_t size);
  time::RealTimeClock *ha_time_{nullptr};
  bool ha_time_synced_{false},pair_armed_{false},pairing_active_{false};
  uint32_t ha_time_at_{0},pair_deadline_{0};
  OwnerPairSession pairing_;
  void schedule_reads_(uint32_t now);
  void finish_read_(uint32_t now);
  text_sensor::TextSensor *status_{nullptr},*lock_state_{nullptr};
  text_sensor::TextSensor *event_head_{nullptr},*queue_status_{nullptr};
  HistoryStore history_store_;
  using EventDelivery=HistoryDelivery<HistoryStore,text_sensor::TextSensor,128>;
  std::unique_ptr<EventDelivery> delivery_;
  bool history_inflight_{false},capture_blocked_{false},history_active_{false},codes_active_{false};
  uint32_t history_at_{0},read_at_{0},codes_at_{0};
  unsigned history_reads_{0},code_reads_{0},repeat_reads_{0};
  HistoryRecord last_record_{};
  OwnerCredentials owner_; OwnerStore store_; Session session_;
  uint16_t rx_{0},tx_{0},cccd_{0};
  enum Phase { IDLE, SEARCHING, SUBSCRIBING, INDICATING, CONFIRM, MESSAGES, READY, STOPPED } phase_{IDLE};
  bool result_hold_{false};
  uint32_t result_at_{0};
  bool bolt_pending_{false};
  uint32_t deadline_{0},connect_deadline_{0},retry_at_{0},poll_at_{0};
  unsigned retry_count_{0};
  bool test_{false},blocked_{false},write_pending_{false};
  Bytes incoming_,outgoing_; size_t outgoing_pos_{0};
  bool assembling_{false},message_complete_{false}; uint8_t receive_counter_{0},send_counter_{1};
};
}
