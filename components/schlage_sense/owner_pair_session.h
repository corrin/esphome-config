#pragma once
#include "owner_pairing.h"
#include "protocol.h"
namespace esphome::schlage_sense {
inline void wipe_string(std::string &s) {
  if(!s.empty()) mbedtls_platform_zeroize(s.data(),s.size());
  s.clear();
}
// One authorized, non-retrying Pair operation. Transport scheduling is external.
class OwnerPairSession {
 public:
  enum Stage { OFF, TRANSPORT, START, CONFIRM, SUCCESS, FAILED };
  ~OwnerPairSession() { clear(); }
  void clear() { pair_.clear(); wipe_string(code_); wipe(out); candidate.clear(); stage=OFF; }
  bool begin(const char *code,size_t length) {
    clear();
    if(length!=6) return fail("pairing_invalid_request");
    for(size_t i=0;i<length;i++) if(code[i]<'0'||code[i]>'9') return fail("pairing_invalid_request");
    code_.assign(code,length); out.assign(std::begin(CONNECTION_REQUEST),std::end(CONNECTION_REQUEST));
    stage=TRANSPORT; error="owner_pairing_transport"; return true;
  }
  bool confirm_transport(const Bytes &response) {
    wipe(out);
    if(stage!=TRANSPORT||!valid_confirm(response.data(),response.size())) return fail("pairing_invalid_transport");
    out={0xa3,1,2,2,1,16,0xa2,0,1,1,0}; stage=START; error="owner_pairing_start"; return true;
  }
  bool message(const Bytes &response,uint32_t epoch,OwnerPairing::Rng rng) {
    wipe(out);
    if(stage!=START&&stage!=CONFIRM) return fail("pairing_unexpected_response");
    Value result; int status=rpc_result(response,stage==START?1:3,result);
    if(status!=0) return fail(status==145?"pairing_reset_required_145":status>0?"owner_pairing_rejected":"pairing_invalid_response");
    if(stage==START) {
      const auto *id=result.get(0); const auto *server=result.get(1);
      start_id_type=id?id->type:-1; start_point_type=server?server->type:-1; start_point_len=server?server->bytes.size():0;
      bool ok=pair_.confirm(result,code_,epoch,rng,out);
      wipe_string(code_);
      if(!ok) return fail(pair_.why);
      stage=CONFIRM; error="owner_pairing_confirm"; return true;
    }
    if(!pair_.finish(result,candidate)) return fail("pairing_token_authentication_failed");
    stage=SUCCESS; error="owner_pairing_tokens_valid"; return true;
  }
  bool fail(const char *why) { clear(); stage=FAILED; error=why; return false; }
  bool holds_code() const { return !code_.empty(); }
  // Shape of the pairing-start reply, for diagnostics; never its contents.
  int start_id_type{-1}, start_point_type{-1}; size_t start_point_len{0};
  Stage stage{OFF}; const char *error{"pairing_idle"}; Bytes out; OwnerCredentials candidate;
 private: OwnerPairing pair_; std::string code_;
};
}
