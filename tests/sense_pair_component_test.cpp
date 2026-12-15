#include "sense_fixture.h"
#include "sense_pair_fixtures.h"
Bytes start_response() {
 Bytes response{0xa2,2,1,17,0xa2,0,7,1}; bstr(response,pair_fixtures::peer); return response;
}
Bytes token_response(bool corrupt=false,bool invalid_tokens=false) {
 Bytes plain{0xa2,0}; bstr(plain,invalid_tokens?Bytes{0}:fixtures::cat); plain.push_back(1); bstr(plain,fixtures::sat);
 Bytes cipher; assert(eax(pair_fixtures::test_key,Bytes{1},plain,cipher,false)); if(corrupt) cipher.back()^=1;
 Bytes response{0xa2,2,3,17,0xa1,0}; bstr(response,cipher); wipe(plain); return response;
}
void request(Fixture &f,bool physical=true) {
 f.sense.note_ha_time(); if(physical) f.sense.arm_owner_pairing();
 char code[]="123456"; f.sense.request_owner_pairing(code,6);
 for(char c:code) assert(c==0);
}
void start(Fixture &f,bool early=false) {
 request(f); assert(f.client.auto_connect); assert(f.sense.holds_programming_code()); f.subscribe();
 if(!early) { f.drain(); } f.packet({0x81,0,1,0,20}); f.drain();
 assert(f.status.state=="owner_pairing_start");
}
void confirm(Fixture &f) {
 test_pair_random=true; f.message(start_response()); test_pair_random=false;
 assert(f.status.state=="owner_pairing_confirm"); assert(!f.sense.holds_programming_code()); f.drain();
}
Bytes encrypted(unsigned counter,const Bytes &packet,bool decrypt=false) {
 Bytes key(fixtures::keys.begin(),fixtures::keys.begin()+16),nonce(fixtures::keys.begin()+16,fixtures::keys.end()),out;
 nonce.insert(nonce.end(),{3,0,0,uint8_t(counter)});
 assert(eax(key,nonce,packet,out,decrypt)); return out;
}
Bytes outgoing(size_t first,unsigned counter) {
 Bytes wire,key(fixtures::keys.begin(),fixtures::keys.begin()+16),nonce(fixtures::keys.begin()+16,fixtures::keys.end()),out;
 for(size_t i=first;i<test_char_writes.size();++i) wire.insert(wire.end(),test_char_writes[i].begin()+1,test_char_writes[i].end());
 nonce.insert(nonce.end(),{1,0,0,uint8_t(counter)});
 assert(eax(key,nonce,wire,out,true)); return out;
}
int main() {
 for(int failure:{0,1,2}) {
   Fixture f(true); nvs_claim=OwnerStore::PENDING; test_millis=1001; f.sense.loop();
   f.subscribe(); f.drain(); f.packet(fixtures::confirm); f.drain();
   f.message(Bytes(16,0)); f.drain(); f.message(fixtures::auth_response); f.drain();
   if(failure==0) f.message(encrypted(2,{0xa2,2,4,17,0xa0}));
   if(failure==1) f.message(encrypted(2,{0xa2,2,4,3,0xa1,4,7}));
   if(failure==2) f.event(ESP_GATTC_DISCONNECT_EVT);
   assert(f.lock.state=="unknown"&&nvs_claim==OwnerStore::IN_FLIGHT);
   auto count=test_char_writes.size(); test_millis=60000; f.sense.loop();
   assert(!f.client.auto_connect&&test_char_writes.size()==count);
 }
 { Fixture f(true); nvs_claim=OwnerStore::IN_FLIGHT; Fixture reboot(false,false);
   assert(reboot.status.state=="owner_claim_outcome_unknown"); test_millis=20000; reboot.sense.loop();
   assert(!reboot.client.auto_connect&&test_char_writes.empty()); }

 { Fixture f; f.sense.check_readiness(); assert(f.status.state=="unpaired_waiting_for_time");
   f.sense.note_ha_time(); f.sense.check_readiness(); assert(f.status.state=="unpaired_ready");
   test_millis=300001; f.sense.check_readiness(); assert(f.status.state=="unpaired_waiting_for_time");
   assert(!f.client.auto_connect && test_char_writes.empty());
   request(f,false); assert(!f.client.auto_connect); }

 { Fixture f; request(f,false); assert(!f.client.auto_connect); assert(!f.sense.holds_programming_code()); }
 { Fixture f; f.sense.arm_owner_pairing(); char code[]="123456"; f.sense.request_owner_pairing(code,6);
   assert(f.status.state=="owner_pairing_requires_fresh_ha_time"); assert(!f.client.auto_connect); assert(code[0]==0); }
 { Fixture f; f.sense.note_ha_time(); test_millis=300001; f.sense.arm_owner_pairing(); char code[]="123456"; f.sense.request_owner_pairing(code,6);
   assert(!f.client.auto_connect); assert(code[0]==0); }
 { Fixture f; api::mock_api.noise.enabled=false; request(f); assert(!f.client.auto_connect); }
 { Fixture f(true); request(f); assert(!f.client.auto_connect); assert(!f.sense.holds_programming_code()); }
 { Fixture f; f.sense.note_ha_time(); f.sense.arm_owner_pairing(); test_millis=30001;
   char code[]="123456"; f.sense.request_owner_pairing(code,6); assert(!f.client.auto_connect); assert(code[0]==0); }
 { Fixture f; request(f); test_millis=30001; f.sense.loop(); assert(!f.client.auto_connect); assert(!f.sense.holds_programming_code()); assert(!nvs_tokens_exists); }
 { Fixture f; start(f,true); char duplicate[]="654321"; f.sense.request_owner_pairing(duplicate,6); assert(duplicate[0]==0);
   confirm(f); f.message(token_response()); assert(nvs_tokens_exists); assert(f.client.disconnected); assert(!f.client.auto_connect);
   assert(f.status.state=="owner_pairing_stored_reconnect_pending"); assert(f.lock.state=="unknown");
   OwnerCredentials saved; OwnerStore store; assert(store.load(saved)); assert(saved.cat==fixtures::cat&&saved.sat==fixtures::sat);
   f.event(ESP_GATTC_DISCONNECT_EVT); f.server_counter=1; test_char_writes.clear(); test_descriptor_writes.clear();
   test_millis=5001; f.sense.loop(); assert(f.client.auto_connect); f.subscribe(); f.drain(); f.packet(fixtures::confirm); f.drain();
   f.message(Bytes(16,0)); f.drain(); auto marker=test_char_writes.size();
   assert(nvs_claim==OwnerStore::PENDING);
   f.message(fixtures::auth_response); f.drain();
   assert(f.status.state=="owner_claim_pending"&&nvs_claim==OwnerStore::IN_FLIGHT);
   assert(outgoing(marker,2)==Bytes({0xa2,1,0x18,24,2,4}));
   marker=test_char_writes.size();
   f.message(encrypted(2,{0xa2,2,4,17,0xa1,0,0x43,1,2,3})); f.drain();
   assert(outgoing(marker,3)==Bytes({0xa3,1,0x18,25,2,5,16,0xa1,0,0x43,1,2,3}));
   assert(f.lock.state=="unknown"&&nvs_claim==OwnerStore::IN_FLIGHT);
   f.message(encrypted(3,{0xa2,2,5,17,0xa0})); f.drain();
   assert(nvs_claim==OwnerStore::COMPLETE&&f.status.state=="state_pending");
   f.message(encrypted(4,encrypted(2,fixtures::state_locked,true))); assert(f.lock.state=="locked");
   { Fixture reboot(false,false); reboot.authenticate(); assert(reboot.lock.state=="locked"); }
   f.sense.arm_owner_pairing(); assert(f.status.state=="owner_pairing_not_available"); }
 { Fixture f; start(f); f.message({0xa2,2,1,3,0xa1,4,0x18,145}); assert(nvs_halt); assert(!nvs_tokens_exists);
   assert(!f.sense.holds_programming_code()); f.event(ESP_GATTC_DISCONNECT_EVT); test_millis=60000; f.sense.loop(); assert(!f.client.auto_connect); }
 { Fixture f; start(f); f.message({0xa2,2,1,3,0xa1,4,7}); assert(!nvs_tokens_exists); assert(!f.sense.holds_programming_code());
   f.event(ESP_GATTC_DISCONNECT_EVT); test_millis=60000; f.sense.loop(); assert(!f.client.auto_connect); request(f); assert(!f.client.auto_connect); }
 { Fixture f; start(f); confirm(f); f.message(token_response(true)); assert(!nvs_tokens_exists); assert(!f.client.auto_connect); }
 { Fixture f; start(f); confirm(f); f.message(token_response(false,true)); assert(!nvs_tokens_exists); assert(!f.client.auto_connect); }
 { Fixture f; start(f); f.event(ESP_GATTC_DISCONNECT_EVT); assert(!f.sense.holds_programming_code()); assert(!nvs_tokens_exists);
   test_millis=60000; f.sense.loop(); assert(!f.client.auto_connect); }
 { Fixture f; start(f); f.clock.epoch=0; f.message(start_response()); assert(!f.sense.holds_programming_code()); assert(!nvs_tokens_exists); }
 { Fixture f; start(f); confirm(f); nvs_error=true; f.message(token_response()); nvs_error=false;
   assert(f.status.state=="owner_pairing_storage_failed"); assert(!f.client.auto_connect); assert(!nvs_tokens_exists); }
 { Fixture f; start(f); Bytes invalid{0xa2,2,1,17,0xa2,0,7,1}; bstr(invalid,Bytes(56,0)); f.message(invalid);
   assert(!f.sense.holds_programming_code()); assert(!nvs_tokens_exists); assert(!f.client.auto_connect); }
 { Fixture f; start(f); confirm(f); f.message({0xa2,2,3,3,0xa1,4,7}); assert(!nvs_tokens_exists); assert(!f.client.auto_connect);
   f.event(ESP_GATTC_DISCONNECT_EVT); test_millis=60000; f.sense.loop(); assert(!f.client.auto_connect); }
 { Fixture f; start(f); confirm(f); OwnerCredentials existing; existing.cat=fixtures::cat; existing.sat=fixtures::sat; OwnerStore store; assert(store.save(existing));
   auto original=nvs_tokens; f.message(token_response()); assert(nvs_tokens==original); assert(f.status.state=="owner_pairing_storage_failed"); }

 { Fixture f; const std::string admin(64,'a'); f.sense.set_admin_token(admin.c_str());
   assert(f.sense.authorize_admin(admin.c_str(),admin.size())); request(f,false); assert(!f.client.auto_connect);
   assert(!f.sense.authorize_admin(std::string(64,'b').c_str(),64)); }

}
