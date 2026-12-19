#pragma once
// Normal stored-owner Authenticate/GetState flow from MIT schlage-uweave session.go.
#include "crypto.h"
#include "history_protocol.h"
#include "access_operation.h"
namespace esphome::schlage_sense {
struct OwnerCredentials {
  Bytes cat,sat;
  ~OwnerCredentials() { clear(); }
  void clear() { wipe(cat); wipe(sat); }
  bool valid() const { Macaroon a,b; return macaroon(cat,a)&&macaroon(sat,b); }
};
class Session {
 public:
  enum Stage { OFF, CONFIRM, SAT, AUTH, CLAIM, CLAIM_CONFIRM, STATE, HISTORY_CHECK, HISTORY_READ, CODES_CHECK, CODES_READ, ACCESS_WRITE, BOLT_WRITE, READY, FAILED };
  void reset() { management_=nullptr; history_events.clear(); access_codes.clear(); code_candidates_.clear(); completed=OFF; read_error=0; more=false; available=false; cipher_.reset(); wipe(client_); wipe(server_); wipe(tag_); wipe(out); stage=OFF; lock="unknown"; error="disconnected"; hard_stop=false; }
  bool begin(const OwnerCredentials &owner,const Bytes &random,bool claim=false) {
    claim_=claim;
    reset(); owner_=&owner;
    if(!owner.valid()||random.size()!=12) return fail("invalid_owner_credentials",true);
    client_=random; out={0x80,0,1,0,1,0,20,2}; out.insert(out.end(),client_.begin(),client_.end());
    stage=CONFIRM; error="handshake_pending"; return true;
  }
  bool confirm(const Bytes &b) {
    if(stage!=CONFIRM||b.size()!=17||b[0]!=0x81||b[1]!=0||b[2]!=1||b[3]!=0||b[4]!=20) return fail("invalid_connection_confirm",false);
    server_.assign(b.begin()+5,b.end());
    if(!extend_sat(owner_->sat,client_,server_,out,tag_)) return fail("invalid_sat",true);
    stage=SAT; error="sat_challenge_pending"; return true;
  }
  bool message(const Bytes &b) {
    wipe(out); completed=OFF; read_error=0;
    if(stage==SAT) {
      if(b.size()!=16) return fail("invalid_sat_response",true);
      // As in the Go client, this response is a length gate. Only the encrypted
      // CAT RPC response establishes authentication and permits a state read.
      Bytes material{2}; material.insert(material.end(),client_.begin(),client_.end());
      material.insert(material.end(),server_.begin(),server_.end()); material.insert(material.end(),tag_.begin(),tag_.end());
      bool ok=cipher_.derive(material); wipe(material); wipe(client_); wipe(server_); wipe(tag_);
      if(!ok) return fail("key_derivation_failed",true);
      Bytes auth{0xa3,1,5,2,3,16,0xa2,0,1,2}; bstr(auth,owner_->cat);
      ok=cipher_.crypt(auth,out,false); wipe(auth);
      if(!ok) return fail("encryption_failed",true);
      stage=AUTH; error="owner_auth_pending"; return true;
    }
    if(stage!=AUTH&&stage!=CLAIM&&stage!=CLAIM_CONFIRM&&stage!=STATE&&stage!=HISTORY_CHECK&&stage!=HISTORY_READ&&stage!=CODES_CHECK&&stage!=CODES_READ&&stage!=ACCESS_WRITE&&stage!=BOLT_WRITE) return fail("unexpected_message",true);
    Bytes plain;
    if(!cipher_.crypt(b,plain,true)) return fail("authentication_failed",true);
    uint32_t id=stage==BOLT_WRITE?7:stage==CLAIM?4:stage==CLAIM_CONFIRM?5:stage==HISTORY_CHECK?2:stage==CODES_READ?4:stage==ACCESS_WRITE?write_id_:3;
    Value result; int code=rpc_result(plain,id,result); wipe(plain);
    if(code!=0) {
      if(stage==CLAIM||stage==CLAIM_CONFIRM)
        return fail(code==145?"pairing_reset_required_145":code>0?"owner_claim_declined":"owner_claim_invalid",true);
      if(code>0&&code!=145&&stage!=AUTH&&stage!=STATE) {
        completed=stage; read_error=code; stage=READY; error=completed==BOLT_WRITE?"bolt_declined":completed==ACCESS_WRITE?"access_change_declined":"owner_read_declined"; return true;
      }
      return fail(code==145?"pairing_reset_required_145":code>0?"owner_rpc_declined":"invalid_rpc_response",true);
    }
    if(stage==AUTH) {
      stage=READY;
      if(!claim_) return get_state();
      if(!request_({0xa2,1,0x18,24,2,4},CLAIM)) return false;
      error="owner_claim_pending"; return true;
    }
    if(stage==CLAIM) {
      const auto *cat=result.get(0);
      if(!cat||cat->type!=2||cat->bytes.empty()||cat->bytes.size()>512)
        return fail("owner_claim_invalid",true);
      Bytes confirm{0xa3,1,0x18,25,2,5,16,0xa1,0};
      bstr(confirm,cat->bytes); stage=READY;
      bool sent=request_(confirm,CLAIM_CONFIRM); wipe(confirm);
      if(sent) error="owner_claim_confirm_pending";
      return sent;
    }
    if(stage==CLAIM_CONFIRM) {
      claim_=false; stage=READY; completed=CLAIM_CONFIRM;
      error="owner_claim_confirmed"; return true;
    }
    completed=stage;
    if(stage==STATE) {
      lock=bolt_state(result);
      if(std::string(lock)=="unknown") {
        // Status 3 means unknown position within a valid authenticated reply.
        if(uint_is(bolt_property(result),3)) {
          stage=READY; error="owner_authenticated_position_unknown"; return true;
        }
        return fail("unknown_bolt_state",false);
      }
    } else if(stage==HISTORY_CHECK||stage==CODES_CHECK) {
      auto *v=result.get(17);
      if(!v||v->type!=0) return fail("invalid_availability_response",true);
      available=v->number!=0;
      if(stage==CODES_CHECK&&!available) access_codes.clear();
    } else if(stage==HISTORY_READ) {
      if(!history_batch(result,history_events,more)) return fail("invalid_history_response",false);
    } else if(stage==BOLT_WRITE) {
      stage=READY; error="bolt_acknowledged"; return true;
    } else if(stage==ACCESS_WRITE) {
      stage=READY; error="access_change_acknowledged"; return true;
    } else {
      if(management_&&management_->active()&&!management_->capture(result)) return fail("access_precheck_invalid_or_incomplete",false);
      AccessIdentity identity;
      if(!access_identity(result,identity,more)) return fail("invalid_identity_response",false);
      if(code_candidates_.size()>=30) return fail("access_code_read_limit",false);
      code_candidates_.push_back(identity);
      if(!more) { access_codes=std::move(code_candidates_); }
    }
    stage=READY; error="owner_authenticated"; return true;
  }
  bool begin_access(AccessOperation *operation) {
    if(stage!=READY||!operation||!operation->active()) return false;
    management_=operation; return list_access_codes();
  }
  void end_access() { management_=nullptr; }
  bool write_access(Bytes &request,AccessChange change) {
    if(stage!=READY||!management_||!management_->active()) { wipe(request); return false; }
    write_id_=change==AccessChange::REVOKE?2:3;
    bool ok=request_(request,ACCESS_WRITE); wipe(request); return ok;
  }
  bool get_history() { history_events.clear(); return request_({0xa3,1,8,2,2,16,0xa3,0,3,1,0,2,0xa1,0,0},HISTORY_CHECK); }
  bool read_history() { history_events.clear(); return request_({0xa3,1,8,2,3,16,0xa2,0,3,1,1},HISTORY_READ); }
  bool list_access_codes() { code_candidates_.clear(); return request_({0xa3,1,8,2,3,16,0xa3,0,4,1,6,2,0xa1,0,0},CODES_CHECK); }
  bool read_access_code() { return request_({0xa3,1,8,2,4,16,0xa2,0,4,1,5},CODES_READ); }
  // SaveData on trait 1, property 0, with the reference client's 16-byte actor ID.
  static Bytes bolt_request(bool locked) {
    Bytes request{0xa3,1,8,2,7,16,0xa3,0,1,1,0,2,0xa2,0,uint8_t(locked),1};
    constexpr char actor[]="ble2mqtt-schlage";
    bstr(request,Bytes(actor,actor+16));
    return request;
  }
  bool set_bolt(bool locked) {
    if(std::string(lock)=="unknown" || stage!=READY || management_ || claim_ || completed==OFF) return false;
    if(!request_(bolt_request(locked),BOLT_WRITE)) return false;
    error="bolt_pending";
    return true;
  }
  bool get_state() {
    if(stage!=READY) return false;
    if(!request_({0xa2,1,6,2,3},STATE)) return false;
    error="state_pending"; return true;
  }
  bool fail(const char *why,bool hard) { reset(); stage=FAILED; error=why; hard_stop=hard; return false; }
  int read_error{0};
  Stage completed{OFF}; bool more{false},available{false};
  std::vector<HistoryRecord> history_events;
  std::vector<AccessIdentity> access_codes;
  Stage stage{OFF}; Bytes out; const char *lock{"unknown"},*error{"disconnected"}; bool hard_stop{false};
 private:
  bool request_(const Bytes &request,Stage next) {
    if(stage!=READY) return false;
    if(!cipher_.crypt(request,out,false)) return fail("encryption_failed",true);
    stage=next; completed=OFF; read_error=0; error=next==STATE?"state_pending":"owner_read_pending"; return true;
  }
  bool claim_{false};
  AccessOperation *management_{nullptr}; uint32_t write_id_{3};
  std::vector<AccessIdentity> code_candidates_;
  const OwnerCredentials *owner_{nullptr}; Cipher cipher_; Bytes client_,server_,tag_;
};
}
