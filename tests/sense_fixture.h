#pragma once
#include "../components/schlage_sense/schlage_sense.h"
#include "sense_fixtures.h"
#include "esphome/components/api/api_server.h"
#include "esp_random.h"
#include "esphome/core/hal.h"
#include <cassert>
using namespace esphome;
using namespace esphome::schlage_sense;
struct InspectSense: Sense {
 bool pending() { return write_pending_; }
 void defer_identities() { codes_at_=millis()+21600000; }
 bool history_request_pending() { return session_.stage==Session::HISTORY_READ||session_.stage==Session::HISTORY_CHECK; }
 bool access_pending() { return access_.active(); }
 bool access_sent() { return access_sent_; }
 bool holds_programming_code() { return pairing_.holds_code(); }
 bool capture_paused() { return capture_blocked_; }
 void seed_history(size_t count) { for(size_t i=0;i<count;i++) assert(delivery_->append({1700000000,4,{},{}})); }
};
struct Fixture {
 InspectSense sense; ble_client::BLEClient client; text_sensor::TextSensor status, lock, head, queue_status; time::RealTimeClock clock;
 uint8_t server_counter=1;
 Fixture(bool paired=false,bool reset=true) {
  api::mock_api.noise.enabled=true; test_pair_random=false;
  test_millis=0; test_write_error=0; test_char_writes.clear(); test_descriptor_writes.clear(); if(reset) nvs_clear_test();
  if(paired) { OwnerCredentials c; c.cat=fixtures::cat; c.sat=fixtures::sat; OwnerStore s; assert(s.save(c)); assert(!s.save(c)); }
  sense.set_ha_time(&clock); sense.set_ble_client_parent(&client); sense.set_status(&status); sense.set_lock_state(&lock); sense.set_event_head(&head); sense.set_queue_status(&queue_status); sense.setup();
 }
 void event(esp_gattc_cb_event_t e,uint16_t handle=0,int error=0) {
  esp_ble_gattc_cb_param_t p{}; p.search_cmpl.status=error;
  p.write.handle=p.reg_for_notify.handle=handle; p.write.status=p.reg_for_notify.status=error;
  sense.gattc_event_handler(e,1,&p);
 }
 void packet(Bytes v) {
  esp_ble_gattc_cb_param_t p{}; p.notify.handle=11; p.notify.value=v.data(); p.notify.value_len=v.size(); sense.gattc_event_handler(ESP_GATTC_NOTIFY_EVT,1,&p);
 }
 void message(const Bytes &v) {
  for(size_t pos=0;pos<v.size();) {
   size_t n=std::min(size_t(19),v.size()-pos);
   Bytes packet_data{uint8_t((server_counter<<4)|(pos==0?8:0)|(pos+n==v.size()?4:0))}; server_counter=(server_counter+1)&7;
   packet_data.insert(packet_data.end(),v.begin()+pos,v.begin()+pos+n); packet(packet_data); pos+=n;
  }
 }
 void drain() { unsigned guard=0; while(sense.pending()) { assert(++guard<150); event(ESP_GATTC_WRITE_CHAR_EVT,10); } }
 void subscribe() {
  event(ESP_GATTC_SEARCH_CMPL_EVT); assert(client.registrations>0); assert(test_char_writes.empty());
  event(ESP_GATTC_REG_FOR_NOTIFY_EVT,11); event(ESP_GATTC_WRITE_DESCR_EVT,12);
  assert(test_descriptor_writes.back()==Bytes({2,0})); assert(test_char_writes.empty());
  event(ESP_GATTC_WRITE_DESCR_EVT,12); assert(sense.pending());
 }
 void authenticate(bool early_confirm=false) {
  test_millis=1001; sense.loop(); assert(client.auto_connect); subscribe();
  if(!early_confirm) drain();
  packet(fixtures::confirm); drain(); assert(status.state=="sat_challenge_pending");
  message(Bytes(16,0)); drain(); assert(status.state=="owner_auth_pending");
  message(fixtures::auth_response); drain(); assert(status.state=="state_pending");
  message(fixtures::state_locked); assert(status.state=="owner_authenticated"||status.state=="owner_authenticated_history_capture_paused"); assert(lock.state=="locked");
 }
};
