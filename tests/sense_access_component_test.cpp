#include "sense_fixture.h"
Bytes server_reply(unsigned count,const Bytes &plain) {
 Bytes key(fixtures::keys.begin(),fixtures::keys.begin()+16),nonce(fixtures::keys.begin()+16,fixtures::keys.end()),out;
 nonce.insert(nonce.end(),{3,0,0,uint8_t(count)}); assert(eax(key,nonce,plain,out,false)); return out;
}
Bytes code_reply(unsigned count,bool first,bool blocked,bool more,bool scheduled=false) {
 Bytes plain{0xa2,2,4,17,0xa1,17,uint8_t(scheduled?0xa7:0xa6),0}; bstr(plain,Bytes(16,first?1:2));
 plain.push_back(1); std::string label=first?"Test":"Example"; typed(plain,3,label.size()); plain.insert(plain.end(),label.begin(),label.end());
 plain.push_back(2); typed(plain,0,first?12:2345); plain.insert(plain.end(),{5,uint8_t(blocked),10,uint8_t(more),11,0});
 // Key 11 is intentionally omitted from normal entries; unknown fields refuse updates.
 plain.erase(plain.end()-2,plain.end()); plain[6]=scheduled?0xa6:0xa5;
 if(scheduled) plain.insert(plain.end(),{3,1});
 return server_reply(count,plain);
}
void request_access(Fixture &f,const char *operation,bool arm=true,const char *name="Test",const char *digits="0012",bool blocked=false) {
 if(arm) f.sense.arm_owner_operation();
 std::string op=operation,label=name,pin=digits;
 f.sense.request_access_change(op.data(),op.size(),label.data(),label.size(),pin.data(),pin.size(),blocked);
 for(char c:op) { assert(c==0); }
 for(char c:label) { assert(c==0); }
 for(char c:pin) { assert(c==0); }
}
void precheck(Fixture &f,bool first_blocked=false,bool one=false,bool scheduled=false) {
 f.drain(); f.message(fixtures::codes_check_response);
 test_millis+=1001; f.sense.loop(); f.drain(); f.message(code_reply(4,true,first_blocked,!one,scheduled));
 if(!one) { test_millis+=1001; f.sense.loop(); f.drain(); }
}
Bytes written_plain(size_t first,unsigned counter) {
 Bytes wire; for(size_t i=first;i<test_char_writes.size();i++) wire.insert(wire.end(),test_char_writes[i].begin()+1,test_char_writes[i].end());
 Bytes key(fixtures::keys.begin(),fixtures::keys.begin()+16),nonce(fixtures::keys.begin()+16,fixtures::keys.end()),plain;
 nonce.insert(nonce.end(),{1,0,0,uint8_t(counter)}); assert(eax(key,nonce,wire,plain,true)); return plain;
}
int main() {
 { AccessOperation op; assert(op.begin(AccessChange::DISABLE,"Test",4,"0012",4,false));
   Value result; Bytes data{0xa1,17,0xa6,0}; bstr(data,Bytes(16,1));
   data.insert(data.end(),{1,0x64,'T','e','s','t',2,12,5,0,6,0,7,0x1a,255,255,255,255});
   assert(decode(data,result)&&op.capture(result));
   data[20]=2;
   Value another; data[26]='b'; data[28]=13;
   assert(decode(data,another)&&op.capture(another));
   Bytes out; assert(op.plan({},out)==AccessResult::READY); }

 { Fixture f(true); f.authenticate(); auto count=test_char_writes.size(); request_access(f,"disable",false); assert(test_char_writes.size()==count); assert(!f.sense.access_pending()); }
 { Fixture f; request_access(f,"add"); assert(test_char_writes.empty()); assert(!f.sense.access_pending()); }
 for(auto operation:{"verify","absent"}) {
   Fixture f(true); f.authenticate();
   bool exists=std::string(operation)=="verify";
   request_access(f,operation,true,exists?"Test":"Removed",exists?"0012":"9876",true);
   precheck(f,true); size_t marker=test_char_writes.size();
   f.message(code_reply(5,false,false,false)); f.drain();
   assert(test_char_writes.size()==marker && f.status.state=="access_verified");
 }
 { Fixture f(true); f.authenticate(); request_access(f,"verify",true,"Test","0012",true);
   precheck(f,false); size_t marker=test_char_writes.size();
   f.message(code_reply(5,false,false,false)); f.drain();
   assert(test_char_writes.size()==marker && f.status.state=="access_change_refused_by_precheck"); }
 for(auto operation:{"disable","enable","revoke","add"}) {
   Fixture f(true); f.authenticate();
   request_access(f,operation,true,std::string(operation)=="add"?"New":"Test",std::string(operation)=="add"?"3456":"0012",std::string(operation)=="add");
   assert(f.sense.access_pending()); assert(!f.sense.access_sent());
   precheck(f,std::string(operation)=="enable"); size_t marker=test_char_writes.size();
   f.message(code_reply(5,false,false,false)); f.drain(); assert(f.sense.access_sent());
   Bytes plain=written_plain(marker,6); Value request; assert(decode(plain,request)); wipe(plain);
   auto *args=request.get(16); assert(uint_is(args->get(0),4));
   uint32_t action=std::string(operation)=="add"?0:std::string(operation)=="revoke"?1:4;
   assert(uint_is(args->get(1),action));
   if(action==0) assert(uint_is(args->get(2)->get(5),1));
   if(action==4) { assert(args->get(2)->get(0)->bytes==Bytes(16,1)); assert(uint_is(args->get(2)->get(5),std::string(operation)=="disable"?1:0)); }
   f.message(server_reply(6,Bytes{0xa2,2,uint8_t(action==1?2:3),17,0xa0}));
   assert(f.status.state=="access_change_acknowledged"); assert(!f.sense.access_pending()); assert(!f.sense.access_sent()); assert(f.lock.state=="locked");
 }
 { Fixture f(true); f.authenticate(); request_access(f,"disable"); precheck(f,false,true); assert(!f.sense.access_pending()); assert(!f.sense.access_sent()); assert(f.status.state=="access_change_refused_by_precheck"); }
 { Fixture f(true); f.authenticate(); request_access(f,"enable"); precheck(f,true,false,true); f.message(code_reply(5,false,false,false)); assert(!f.sense.access_sent()); assert(!f.sense.access_pending()); }
 { Fixture f(true); f.authenticate(); request_access(f,"disable"); precheck(f); f.message(code_reply(5,false,false,false)); f.drain(); assert(f.sense.access_sent());
   f.event(ESP_GATTC_DISCONNECT_EVT); assert(f.status.state=="access_change_outcome_unknown"); assert(!f.sense.access_pending()); }
 { Fixture f(true); f.authenticate(); request_access(f,"disable"); precheck(f); f.message(code_reply(5,false,false,false)); f.drain();
   f.message(server_reply(6,Bytes{0xa2,2,3,3,0xa1,4,7})); assert(f.status.state=="access_change_declined"); assert(!f.sense.access_pending()); }
 { Fixture f(true); f.authenticate(); request_access(f,"disable"); test_millis+=60001; f.sense.loop(); assert(!f.sense.access_pending()); assert(!f.sense.access_sent()); }
 { Fixture f(true); f.authenticate(); request_access(f,"disable"); precheck(f); auto count=test_char_writes.size();
   test_millis=70000; f.message(code_reply(5,false,false,false)); assert(!f.sense.access_sent()); assert(!f.sense.access_pending()); assert(test_char_writes.size()==count); }
 { Fixture f(true); f.authenticate(); auto count=test_char_writes.size(); request_access(f,"disable",true,"Test","bad!"); assert(!f.sense.access_pending()); assert(test_char_writes.size()==count); }

}
