#include "sense_fixture.h"
int main() {
 { Fixture f; assert(f.status.state=="unpaired_idle");
   test_millis=3600000; for(int i=0;i<100;i++) f.sense.loop(); assert(!f.client.auto_connect); assert(test_char_writes.empty()); }
 { Fixture f; f.sense.request_handshake_test(); assert(f.client.auto_connect); f.sense.loop();
   f.subscribe(); f.drain(); f.packet({0x81,0,1,0,20}); assert(f.client.disconnected); assert(!f.client.auto_connect);
   assert(f.status.state=="handshake_test_passed_disconnected"); assert(f.lock.state=="unknown");
   f.event(ESP_GATTC_DISCONNECT_EVT); test_millis=1000000; f.sense.loop(); assert(!f.client.auto_connect); }
 { Fixture f; f.sense.request_handshake_test(); test_millis=15001; f.sense.loop(); assert(f.client.disconnected); assert(!f.client.auto_connect); }
 { Fixture f; f.sense.request_handshake_test(); test_millis=15001; f.sense.loop();
   f.event(ESP_GATTC_SEARCH_CMPL_EVT); assert(f.client.registrations==0); assert(test_char_writes.empty()); assert(!f.client.auto_connect); }
 { Fixture f(true); f.authenticate(); f.sense.suspend_for_ota(); assert(f.status.state=="ota_paused"); assert(f.lock.state=="unknown");
   assert(f.client.disconnected); f.event(ESP_GATTC_DISCONNECT_EVT); test_millis=1000000; f.sense.loop(); assert(!f.client.auto_connect); }
 { Fixture f(true); f.authenticate(); f.event(ESP_GATTC_DISCONNECT_EVT); assert(f.lock.state=="unknown");
   test_millis=6002; f.sense.loop(); assert(f.client.auto_connect); }
 { Fixture f(true); f.authenticate(true); test_millis=31002; f.sense.loop(); assert(f.lock.state=="locked"); f.drain();
   f.message(fixtures::state_poll_response); assert(f.lock.state=="unlocked");
   assert(std::count(f.lock.updates.begin(),f.lock.updates.end(),"unknown")==1); }
 { Fixture f(true); test_millis=1001; f.sense.loop(); f.subscribe(); f.drain(); f.packet(fixtures::confirm);
   // SAT response precedes the final packet acknowledgement.
   while(test_char_writes.back()[0]%16!=4 && (test_char_writes.back()[0]&4)==0) f.event(ESP_GATTC_WRITE_CHAR_EVT,10);
   f.message(Bytes(16,0)); f.drain(); assert(f.status.state=="owner_auth_pending");
   f.message(fixtures::error145); assert(nvs_halt); assert(f.status.state=="pairing_reset_required_145"); assert(f.client.disconnected);
   f.event(ESP_GATTC_DISCONNECT_EVT); test_millis=1000000; f.sense.loop(); assert(!f.client.auto_connect); }
 { Fixture f(true); test_millis=1001; f.sense.loop(); f.subscribe(); f.drain(); f.packet(fixtures::confirm); f.drain();
   f.message(Bytes(16,0)); f.drain(); Bytes bad=fixtures::auth_response; bad.back()^=1; f.message(bad);
   assert(f.status.state=="authentication_failed"); assert(f.lock.state=="unknown");
   f.event(ESP_GATTC_DISCONNECT_EVT); test_millis=1000000; f.sense.loop(); assert(!f.client.auto_connect); }
 { Fixture f; nvs_exists=true; nvs_tokens_exists=true; nvs_tokens={1,2}; InspectSense other;
   other.set_ble_client_parent(&f.client); other.set_status(&f.status); other.set_lock_state(&f.lock); other.set_event_head(&f.head); other.set_queue_status(&f.queue_status); other.setup(); assert(f.status.state=="owner_storage_invalid"); }
 { Fixture f(true); OwnerStore store; assert(store.halt145()); InspectSense reboot;
   reboot.set_ble_client_parent(&f.client); reboot.set_status(&f.status); reboot.set_lock_state(&f.lock); reboot.set_event_head(&f.head); reboot.set_queue_status(&f.queue_status); reboot.setup();
   assert(f.status.state=="pairing_reset_required_145"); reboot.request_handshake_test(); test_millis=1000000; reboot.loop(); assert(!f.client.auto_connect); }
 { Fixture f(true); f.authenticate();
   f.sense.defer_identities(); test_millis=6000; f.sense.loop(); f.drain(); assert(f.status.state=="owner_read_pending");
   f.message(fixtures::history_check_response);
   const Bytes *events[]={&fixtures::six_event_0,&fixtures::six_event_1,&fixtures::six_event_2,&fixtures::six_event_3,&fixtures::six_event_4,&fixtures::six_event_5};
   for(const auto *record:events) { test_millis+=1001; f.sense.loop(); f.drain(); f.message(*record); assert(f.lock.state=="locked"); }
   auto first=f.head.state; assert(first.find("\"event_uid\":\"1\"")!=std::string::npos); assert(f.queue_status.state=="pending");
   f.sense.acknowledge_event("2"); assert(f.head.state==first); f.sense.acknowledge_event("01"); assert(f.head.state==first);
   Fixture reboot(false,false); assert(reboot.head.state==first); assert(!reboot.sense.capture_paused());
   for(unsigned i=1;i<=6;i++) { auto head=reboot.head.state; assert(head.find("\"event_uid\":\""+std::to_string(i)+"\"")!=std::string::npos); reboot.sense.acknowledge_event(std::to_string(i)); }
   assert(reboot.head.state=="idle"); assert(reboot.queue_status.state=="idle");
 }
 { Fixture f(true); f.sense.seed_history(128); assert(f.queue_status.state=="full"); f.authenticate();
   auto writes=test_char_writes.size(); f.sense.defer_identities(); test_millis=6000; f.sense.loop(); assert(test_char_writes.size()==writes);
   for(unsigned i=1;i<=4;i++) { f.sense.acknowledge_event(std::to_string(i)); } f.sense.loop(); assert(test_char_writes.size()==writes);
   f.sense.acknowledge_event("5"); f.sense.loop(); assert(test_char_writes.size()>writes);
 }
 { Fixture f(true); f.authenticate(); f.sense.defer_identities(); test_millis=6000; f.sense.loop(); f.drain(); f.message(fixtures::history_check_response);
   test_millis=7001; f.sense.loop(); f.drain(); f.event(ESP_GATTC_DISCONNECT_EVT); assert(f.sense.capture_paused());
   Fixture reboot(false,false); assert(reboot.sense.capture_paused()); reboot.authenticate();
   auto writes=test_char_writes.size(); reboot.sense.defer_identities(); test_millis=6000; reboot.sense.loop(); assert(test_char_writes.size()==writes);
 }
 { Fixture f(true); f.authenticate(); f.sense.defer_identities(); test_millis=6000; f.sense.loop(); f.drain(); f.message(fixtures::history_check_response);
   test_millis=7001; f.sense.loop(); f.drain(); nvs_history_fail=true; f.message(fixtures::history_first);
   assert(f.sense.capture_paused()); assert(f.queue_status.state=="storage_error"); assert(f.lock.state=="locked");
   nvs_history_fail=false; Fixture reboot(false,false); assert(reboot.sense.capture_paused());
 }
 { Fixture f(true); f.authenticate(); f.sense.defer_identities(); test_millis=6000; f.sense.loop(); f.drain(); f.message(fixtures::history_check_response);
   test_millis=7001; f.sense.loop(); f.drain(); f.message(fixtures::history_first);
   test_millis=8002; f.sense.loop(); f.drain(); f.message(fixtures::history_identical);
   auto first=f.head.state; f.sense.acknowledge_event("1"); assert(f.head.state!=first);
   assert(f.head.state.find("\"lock_timestamp\":1700000000")!=std::string::npos);
   auto writes=test_char_writes.size(); test_millis=9003; f.sense.loop(); assert(test_char_writes.size()==writes);
 }
 { Fixture f(true); f.authenticate(); test_millis=11000; f.sense.loop(); f.drain();
   f.message(fixtures::codes_check_response); test_millis=12001; f.sense.loop(); f.drain(); f.message(fixtures::codes_identity);
   assert(f.lock.state=="locked"); assert(f.head.state.find("demo")==std::string::npos);
 }

 { Fixture f(true); f.authenticate(); f.sense.defer_identities(); test_millis=6000; f.sense.loop(); f.drain(); f.message(fixtures::history_empty_response);
   auto writes=test_char_writes.size(); test_millis=7001; f.sense.loop(); assert(test_char_writes.size()==writes); assert(f.head.state=="idle"); }
 { Fixture f(true); f.authenticate(); f.sense.defer_identities(); test_millis=6000; f.sense.loop(); f.drain(); f.message(fixtures::history_check_response);
   const Bytes *events[]={&fixtures::bounded_event_0,&fixtures::bounded_event_1,&fixtures::bounded_event_2,&fixtures::bounded_event_3,&fixtures::bounded_event_4,&fixtures::bounded_event_5,&fixtures::bounded_event_6,&fixtures::bounded_event_7};
   for(const auto *record:events) { test_millis+=1001; f.sense.loop(); assert(f.sense.history_request_pending()); f.drain(); f.message(*record); }
   test_millis+=1001; f.sense.loop(); assert(!f.sense.history_request_pending()); }

}
