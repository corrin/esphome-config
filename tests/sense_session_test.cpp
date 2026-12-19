#include "../components/schlage_sense/session.h"
#include "sense_fixtures.h"
#include <cassert>
#include <string>
using namespace esphome::schlage_sense;
Bytes hex(const std::string &s) { Bytes b; for(size_t i=0;i<s.size();i+=2) b.push_back(std::stoul(s.substr(i,2),nullptr,16)); return b; }
void auth(Session &s,OwnerCredentials &c) {
 assert(s.begin(c,fixtures::client)); assert(s.out.size()==20 && s.out[7]==2);
 assert(s.confirm(fixtures::confirm)); assert(s.out==fixtures::sat_prime);
 assert(s.message(Bytes(16,0))); assert(s.stage==Session::AUTH); assert(s.out==fixtures::auth);
 assert(s.message(fixtures::auth_response)); assert(s.stage==Session::STATE); assert(s.out==fixtures::state_request);
}
int main() {
 { Session s; assert(!s.set_bolt(false)); assert(!s.set_bolt(true));
   assert(Session::bolt_request(true)==hex("a30108020710a30001010002a200010150626c65326d7174742d7363686c616765"));
   assert(Session::bolt_request(false)==hex("a30108020710a30001010002a200000150626c65326d7174742d7363686c616765")); }
 // EAX paper vector 2, also retained in the MIT Go library's crypto_test.go.
 Bytes out,plain;
 assert(eax(hex("91945d3f4dcbee0bf45ef52255f095a4"),hex("becaf043b0a23d843194ba972c66debd"),hex("f7fb"),out,false,hex("fa3bfd4806eb53fa")));
 assert(out==hex("19dd5c4c9331049d0bdab0277408"));
 assert(eax(hex("91945d3f4dcbee0bf45ef52255f095a4"),hex("becaf043b0a23d843194ba972c66debd"),out,plain,true,hex("fa3bfd4806eb53fa")));
 assert(plain==hex("f7fb"));
 OwnerCredentials c; c.cat=fixtures::cat; c.sat=fixtures::sat;
 assert(c.valid());
 { Session s; auth(s,c); assert(!s.set_bolt(false)); assert(s.message(fixtures::state_locked));
   assert(s.set_bolt(false)); assert(!s.set_bolt(true));
   assert(!s.message(fixtures::history_check_response)); assert(s.hard_stop); }
 { Session s; auth(s,c); assert(s.message(fixtures::state_locked)); assert(std::string(s.lock)=="locked");
   assert(s.get_state()); assert(s.out==fixtures::state_poll_request); assert(s.message(fixtures::state_poll_response)); assert(std::string(s.lock)=="unlocked");
   s.reset(); assert(std::string(s.lock)=="unknown"); auth(s,c); assert(s.message(fixtures::state_unlocked)); }
 { Session s; auth(s,c); assert(!s.message(fixtures::state_motor_jammed)); assert(std::string(s.lock)=="unknown"); }
 { Session s; auth(s,c); assert(!s.message(fixtures::missing_state)); assert(std::string(s.lock)=="unknown"); }
 { Session s; auth(s,c); Bytes bad=fixtures::state_locked; bad.back()^=1; assert(!s.message(bad)); assert(s.hard_stop); assert(std::string(s.lock)=="unknown"); }
 { Session s; assert(s.begin(c,fixtures::client)); assert(s.confirm(fixtures::confirm)); assert(s.message(Bytes(16,0))); assert(!s.message(fixtures::error145)); assert(s.hard_stop); assert(std::string(s.error)=="pairing_reset_required_145"); }
 { Session s; assert(s.begin(c,fixtures::client)); Bytes b=fixtures::confirm; b.pop_back(); assert(!s.confirm(b)); }
 { Session s; assert(s.begin(c,fixtures::client)); assert(s.confirm(fixtures::confirm)); assert(!s.message(Bytes(15,0))); }
 { OwnerCredentials empty; Session s; assert(!s.begin(empty,fixtures::client)); }
 // Authenticate fails on every one-byte ciphertext/tag alteration.
 for(size_t i=0;i<fixtures::auth_response.size();i++) {
   Session s; assert(s.begin(c,fixtures::client)); assert(s.confirm(fixtures::confirm)); assert(s.message(Bytes(16,0)));
   Bytes b=fixtures::auth_response; b[i]^=1; assert(!s.message(b)); assert(s.hard_stop);
 }
 for(size_t n=0;n<fixtures::sat.size();n++) { Macaroon m; assert(!macaroon(Bytes(fixtures::sat.begin(),fixtures::sat.begin()+n),m)); }
 { Value v; assert(!decode(hex("a200010002"),v)); }
 { Session s; auth(s,c); assert(s.message(fixtures::state_locked));
   assert(s.get_history()); assert(s.out==fixtures::history_check_request);
   assert(s.message(fixtures::history_check_response)); assert(s.available);
   assert(s.read_history()); assert(s.out==fixtures::history_read_request);
   assert(s.message(fixtures::history_first)); assert(s.history_events.size()==1); assert(s.more);
   assert(s.history_events[0].timestamp==1700000000); assert(s.history_events[0].type==4);
   assert(std::string(s.lock)=="locked");
   assert(s.read_history()); assert(s.message(fixtures::history_second)); assert(s.history_events[0].timestamp==1700000000); assert(s.history_events[0].type==3);
   assert(s.read_history()); assert(s.message(fixtures::history_last)); assert(!s.more); }
 { Session s; auth(s,c); assert(s.message(fixtures::state_locked)); assert(s.get_history()); assert(s.message(fixtures::history_check_response));
   assert(s.read_history()); assert(s.message(fixtures::history_batch)); assert(s.history_events.size()==2);
   assert(records_equal(s.history_events[0],s.history_events[1])); }
 { Session s; auth(s,c); assert(s.message(fixtures::state_locked)); assert(s.get_history()); assert(s.message(fixtures::history_empty_response)); assert(!s.available); }
 { Session s; auth(s,c); assert(s.message(fixtures::state_locked)); assert(s.get_history()); assert(s.message(fixtures::history_check_response));
   assert(s.read_history()); assert(!s.message(fixtures::history_invalid)); assert(std::string(s.lock)=="unknown"); }
 { Session s; auth(s,c); assert(s.message(fixtures::state_locked)); assert(s.get_history()); assert(s.message(fixtures::history_check_response));
   assert(s.read_history()); assert(s.message(fixtures::history_declined)); assert(s.read_error==7); assert(s.stage==Session::READY); assert(std::string(s.lock)=="locked"); }
 { Session s; auth(s,c); assert(s.message(fixtures::state_locked)); assert(s.list_access_codes()); assert(s.out==fixtures::codes_check_request);
   assert(s.message(fixtures::codes_check_response)); assert(s.available); assert(s.read_access_code()); assert(s.out==fixtures::codes_read_request);
   assert(s.message(fixtures::codes_identity)); assert(!s.more); assert(s.access_codes.size()==1); assert(s.access_codes[0].blocked);
   assert(s.access_codes[0].uuid[15]==15); assert(std::string(s.lock)=="locked"); }
 { Session s; assert(!s.get_history()); assert(!s.read_history()); assert(!s.list_access_codes()); assert(!s.read_access_code()); }

}
