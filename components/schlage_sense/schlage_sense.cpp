#include "schlage_sense.h"
#include "esphome/core/hal.h"
#include <esp_random.h>
#include "esphome/components/api/api_server.h"
namespace esphome::schlage_sense {
void Sense::setup() {
  parent()->set_auto_connect(false);
  lock_state_->publish_state("unknown");
  if(history_store_.open("sense_hist_v1")) {
    delivery_=std::make_unique<EventDelivery>(history_store_,*event_head_,*queue_status_);
    if(!delivery_->start()) capture_blocked_=true;
    uint8_t inflight=0;
    Load loaded=history_store_.read("inflight",inflight);
    if(loaded==Load::ERROR||inflight!=0) capture_blocked_=true;
  } else { queue_status_->publish_state("storage_error"); capture_blocked_=true; }
  history_at_=millis()+5000; codes_at_=millis()+1000;
  bool halted=false;
  if(!store_.halted(halted)) { blocked_=true; report_("owner_storage_invalid"); return; }
  if(halted) { blocked_=true; report_("pairing_reset_required_145"); return; }
  if(!store_.load(owner_)) { blocked_=true; report_("owner_storage_invalid"); return; }
  if(owner_.valid()&&store_.claim_status()>=OwnerStore::IN_FLIGHT) {
    blocked_=true; report_("owner_claim_outcome_unknown"); return;
  }
  report_(owner_.valid()?"owner_credentials_loaded":"unpaired_idle");
  retry_at_=millis()+1000;
}
void Sense::fail_(const char *s,bool hard) {
  if(session_.stage==Session::CLAIM||session_.stage==Session::CLAIM_CONFIRM) {
    hard=true; s="owner_claim_outcome_unknown";
  }
  bolt_pending_=false;
  bool was_pairing=pairing_active_;
  if(access_.active()) {
    if(access_sent_&&std::string(s)!="pairing_reset_required_145") s="access_change_outcome_unknown";
    access_.clear(); session_.end_access(); access_sent_=false;
  }
  access_armed_=false;
  if(was_pairing) { hard=true; pairing_active_=false; pair_armed_=false; pairing_.clear(); }
  phase_=STOPPED; blocked_|=hard;
  lock_state_->publish_state("unknown");
  if(history_inflight_) capture_blocked_=true;
  history_active_=codes_active_=false;
  if(std::string(s)=="pairing_reset_required_145"&&!store_.halt145()) s="halt145_storage_failed";
  report_(s);
  session_.reset(); wipe(incoming_); wipe(outgoing_); assembling_=false; message_complete_=false; write_pending_=false;
  parent()->set_auto_connect(false); parent()->disconnect();
  bool was_test=test_; test_=false;
  if(!was_pairing&&!was_test&&!blocked_&&owner_.valid()) {
    uint32_t delay=std::min(300000u,5000u << std::min(retry_count_,6u));
    retry_count_++; retry_at_=millis()+delay;
  }
}
bool Sense::secure_provisioning_() const {
#if defined(USE_API_NOISE) && defined(USE_API_NOISE_PSK_FROM_YAML) && !defined(USE_API_PLAINTEXT)
  return api::global_api_server&&api::global_api_server->get_noise_ctx().has_psk();
#else
  return false;
#endif
}
uint32_t Sense::pairing_epoch_() const {
  if(!ha_time_||!ha_time_synced_||uint32_t(millis()-ha_time_at_)>300000) return 0;
  auto now=ha_time_->utcnow();
  int64_t epoch=now.timestamp;
  return now.is_valid()&&epoch>=1609459200&&epoch<=int64_t(UINT32_MAX)?uint32_t(epoch):0;
}
int Sense::pairing_rng_(void *,unsigned char *output,size_t size) { esp_fill_random(output,size); return 0; }
void Sense::check_readiness() {
  if(blocked_||phase_!=IDLE||owner_.valid()||pair_armed_||!secure_provisioning_()) return;
  if(!store_.empty()||!delivery_||!delivery_->ready()||capture_blocked_) {
    report_("unpaired_storage_unavailable"); return;
  }
  report_(pairing_epoch_()?"unpaired_ready":"unpaired_waiting_for_time");
}
void Sense::arm_owner_pairing() {
  if(blocked_||phase_!=IDLE||owner_.valid()||!store_.empty()||!secure_provisioning_()) { report_("owner_pairing_not_available"); return; }
  pair_armed_=true; pair_deadline_=millis()+30000; report_("owner_pairing_armed");
}
void Sense::request_owner_pairing(char *code,size_t length) {
  struct Scrub { char *data; size_t size; ~Scrub() { if(data&&size) mbedtls_platform_zeroize(data,size); } } scrub{code,length};
  bool armed=pair_armed_; pair_armed_=false;
  if(!armed||blocked_||phase_!=IDLE||owner_.valid()||!store_.empty()||!secure_provisioning_()||int32_t(millis()-pair_deadline_)>=0) {
    if(!pairing_active_) report_("owner_pairing_request_refused");
    return;
  }
  if(!pairing_epoch_()) { report_("owner_pairing_requires_fresh_ha_time"); return; }
  if(!pairing_.begin(code,length)) { report_(pairing_.error); return; }
  pairing_active_=true; phase_=SEARCHING; deadline_=pair_deadline_;
  report_("owner_pairing_connecting"); parent()->set_auto_connect(true);
}
void Sense::pairing_result_() {
  if(int32_t(millis()-pair_deadline_)>=0) { fail_("owner_pairing_window_expired"); return; }
  if(pairing_.stage==OwnerPairSession::FAILED) { fail_(pairing_.error); return; }
  if(pairing_.stage==OwnerPairSession::SUCCESS) {
    if(!store_.empty()||!store_.save(pairing_.candidate,true)||store_.claim_status()!=OwnerStore::PENDING) { fail_("owner_pairing_storage_failed"); return; }
    owner_.cat=std::move(pairing_.candidate.cat); owner_.sat=std::move(pairing_.candidate.sat);
    pairing_.clear(); pairing_active_=false;
    fail_("owner_pairing_stored_reconnect_pending");
    return;
  }
  phase_=MESSAGES; report_(pairing_.error);
  if(!pairing_.out.empty()) { Bytes next=std::move(pairing_.out); send_message_(std::move(next)); }
}
void Sense::arm_owner_operation() {
  if(!owner_.valid()) { arm_owner_pairing(); return; }
  if(blocked_||phase_!=READY||bolt_pending_||!secure_provisioning_()) { report_("access_not_available"); return; }
  access_armed_=true; access_arm_deadline_=millis()+30000; report_("access_armed");
}
void Sense::request_access_change(char *operation,size_t operation_size,char *name,size_t name_size,char *digits,size_t digits_size,bool blocked) {
  struct Scrub { char *data; size_t size; ~Scrub() { if(data&&size) mbedtls_platform_zeroize(data,size); } } a{operation,operation_size},b{name,name_size},c{digits,digits_size};
  bool armed=access_armed_; access_armed_=false;
  if(!armed||blocked_||phase_!=READY||access_.active()||!owner_.valid()||!secure_provisioning_()||int32_t(millis()-access_arm_deadline_)>=0) {
    if(!access_.active()) report_("access_request_refused");
    return;
  }
  if(operation_size>7) { report_("access_request_invalid"); return; }
  std::string verb(operation,operation_size);
  AccessChange change;
  if(verb=="add") change=AccessChange::ADD;
  else if(verb=="verify") change=AccessChange::VERIFY;
  else if(verb=="absent") change=AccessChange::ABSENT;
  else if(verb=="enable") change=AccessChange::ENABLE;
  else if(verb=="disable") change=AccessChange::DISABLE;
  else if(verb=="revoke") change=AccessChange::REVOKE;
  else { report_("access_request_invalid"); return; }
  if(!access_.begin(change,name,name_size,digits,digits_size,blocked)) { report_("access_request_invalid"); return; }
  access_sent_=false; access_deadline_=millis()+60000; history_active_=false; codes_active_=false;
  if(!session_.begin_access(&access_)) { access_.clear(); report_("access_request_refused"); return; }
  session_result_();
}
void Sense::plan_access_() {
  if(int32_t(millis()-access_deadline_)>=0) { access_.clear(); session_.end_access(); session_.error="access_request_expired"; return; }
  Bytes uuid(16); esp_fill_random(uuid.data(),uuid.size()); Bytes request;
  AccessResult result=access_.plan(uuid,request); wipe(uuid);
  if(result!=AccessResult::READY) {
    access_.clear(); session_.end_access(); wipe(request);
    session_.error=result==AccessResult::VERIFIED?"access_verified":
                   result==AccessResult::ALREADY_SET?"access_already_set":"access_change_refused_by_precheck";
    return;
  }
  if(!session_.write_access(request,access_.change())) { access_.clear(); session_.end_access(); session_.error="access_request_failed"; return; }
  access_sent_=true;
}
void Sense::request_handshake_test() {
  if(blocked_||owner_.valid()||phase_!=IDLE) return;
  test_=true; phase_=SEARCHING;
  connect_deadline_=millis()+15000; deadline_=connect_deadline_; report_("handshake_test_pending");
  parent()->set_auto_connect(true);
}
bool Sense::write_(const uint8_t *data,size_t size) {
  write_pending_=true;
  auto err=esp_ble_gattc_write_char(parent()->get_gattc_if(),parent()->get_conn_id(),rx_,size,
    const_cast<uint8_t *>(data),ESP_GATT_WRITE_TYPE_RSP,ESP_GATT_AUTH_REQ_NONE);
  if(err!=ESP_OK) { fail_("write_failed"); return false; }
  deadline_=millis()+10000; return true;
}
void Sense::send_message_(Bytes data) {
  if(write_pending_||!outgoing_.empty()||data.empty()||data.size()>2048) { wipe(data); fail_("send_order_error",true); return; }
  outgoing_=std::move(data); outgoing_pos_=0; send_next_();
}
void Sense::send_next_() {
  if(write_pending_||outgoing_.empty()) return;
  size_t n=std::min(size_t(19),outgoing_.size()-outgoing_pos_);
  uint8_t packet[20]; packet[0]=(send_counter_<<4)|(outgoing_pos_==0?8:0)|(outgoing_pos_+n==outgoing_.size()?4:0);
  send_counter_=(send_counter_+1)&7;
  std::copy_n(outgoing_.data()+outgoing_pos_,n,packet+1); outgoing_pos_+=n;
  write_(packet,n+1);
  mbedtls_platform_zeroize(packet,sizeof(packet));
}
void Sense::session_result_() {
  if(session_.stage==Session::CLAIM&&!store_.set_claim(OwnerStore::IN_FLIGHT)) {
    fail_("owner_claim_storage_failed",true); return;
  }
  if(session_.stage==Session::READY&&session_.completed==Session::CLAIM_CONFIRM) {
    if(!store_.set_claim(OwnerStore::COMPLETE)) { fail_("owner_claim_storage_failed",true); return; }
    session_.get_state();
  }
  if(session_.stage==Session::FAILED) { fail_(session_.error,session_.hard_stop); return; }
  if(session_.stage==Session::READY) {
    phase_=READY; retry_count_=0;
    if(session_.completed==Session::STATE) {
      bolt_pending_=false;
      poll_at_=millis()+30000;
      lock_state_->publish_state(session_.lock);
    }
    bool managing=access_.active();
    if(session_.completed==Session::BOLT_WRITE) {
      // A command response does not establish the physical position.
      poll_at_=millis()+2500;
    } else finish_read_(millis());
    if(managing&&!access_.active()) { result_hold_=true; result_at_=millis(); }
    if(session_.stage==Session::FAILED) { fail_(session_.error,session_.hard_stop); return; }
    if(session_.stage!=Session::READY) phase_=MESSAGES;
    report_(capture_blocked_&&std::string(session_.error)=="owner_authenticated"?"owner_authenticated_history_capture_paused":session_.error);
  } else { phase_=MESSAGES; report_(session_.error); }
  if(!session_.out.empty()) {
    Bytes next=std::move(session_.out);
    send_message_(std::move(next));
  }
}
void Sense::receive_(const uint8_t *v,size_t n) {
  if(message_complete_) { fail_("unexpected_extra_message",true); return; }
  if(phase_!=MESSAGES) { fail_("unexpected_packet",true); return; }
  if(n<1||n>20||(v[0]&0x83)) { fail_("invalid_packet"); return; }
  uint8_t counter=(v[0]>>4)&7;
  if(v[0]&8) {
    if(assembling_) { fail_("overlapping_message"); return; }
    assembling_=true; wipe(incoming_);
  }
  if(!assembling_||counter!=receive_counter_||incoming_.size()+n-1>2048) { fail_("invalid_packet_sequence"); return; }
  receive_counter_=(counter+1)&7;
  incoming_.insert(incoming_.end(),v+1,v+n);
  if(v[0]&4) {
    assembling_=false; message_complete_=true;
    // The final indication can precede the final WRITE_CHAR acknowledgement.
    // Defer RPC advancement until the queued write is acknowledged.
    if(write_pending_) return;
    process_reply_();
  }
}
void Sense::process_reply_() {
  message_complete_=false;
  if(pairing_active_) {
    bool starting=pairing_.stage==OwnerPairSession::START;
    pairing_.message(incoming_,pairing_epoch_(),pairing_rng_); wipe(incoming_);
    if(starting) ESP_LOGI("schlage_sense","pairing start reply: session id major %d, point major %d, point %u bytes",
                          pairing_.start_id_type,pairing_.start_point_type,unsigned(pairing_.start_point_len));
    pairing_result_();
  }
  else { session_.message(incoming_); wipe(incoming_); session_result_(); }
}
void Sense::set_bolt(bool locked) {
  if(phase_!=READY || blocked_ || !secure_provisioning_() || !owner_.valid() ||
     access_.active() || access_armed_ || bolt_pending_ || write_pending_) {
    report_("bolt_not_available");
    return;
  }
  if(!session_.set_bolt(locked)) {
    if(session_.stage==Session::FAILED) session_result_();
    else report_("bolt_not_available");
    return;
  }
  bolt_pending_=true;
  lock_state_->publish_state("unknown");
  session_result_();
}
void Sense::loop() {
  uint32_t now=millis();
  if(access_armed_&&int32_t(now-access_arm_deadline_)>=0) { access_armed_=false; report_("access_window_expired"); }
  if(access_.active()&&int32_t(now-access_deadline_)>=0) { fail_("access_request_expired"); return; }
  if(pair_armed_&&int32_t(now-pair_deadline_)>=0) { pair_armed_=false; report_("owner_pairing_window_expired"); }
  if(pairing_active_&&int32_t(now-pair_deadline_)>=0) { fail_("owner_pairing_window_expired"); return; }
  if((phase_==SEARCHING||phase_==SUBSCRIBING||phase_==INDICATING||phase_==CONFIRM||phase_==MESSAGES)&&
      ((test_&&int32_t(now-connect_deadline_)>=0)||int32_t(now-deadline_)>=0)) { fail_("protocol_timeout"); return; }
  if((phase_==IDLE||phase_==STOPPED)&&!blocked_&&owner_.valid()&&int32_t(now-retry_at_)>=0) {
    phase_=SEARCHING; deadline_=now+20000; report_("owner_connecting"); parent()->set_auto_connect(true);
  }
  if(phase_==READY) {
    // A background read can overwrite the operation result before API delivery.
    if(access_.active()) { schedule_reads_(now); return; }
    if(result_hold_ && uint32_t(now-result_at_)<1000) return;
    result_hold_=false;
    if(int32_t(now-poll_at_)>=0) { session_.get_state(); session_result_(); }
    else if(!bolt_pending_) schedule_reads_(now);
  }
}
void Sense::acknowledge_event(const std::string &event_uid) {
  if(delivery_) delivery_->acknowledge(event_uid);
}
void Sense::finish_read_(uint32_t now) {
  if(access_.active()) {
    if(session_.read_error) { access_.clear(); session_.end_access(); access_sent_=false; codes_active_=false; return; }
    if(session_.completed==Session::ACCESS_WRITE) { access_.clear(); session_.end_access(); access_sent_=false; codes_active_=false; codes_at_=now+1000; return; }
    if((session_.completed==Session::CODES_CHECK&&!session_.available)||(session_.completed==Session::CODES_READ&&!session_.more)) { codes_active_=false; plan_access_(); return; }
  }
  if(session_.read_error) {
    if(session_.completed==Session::HISTORY_READ) capture_blocked_=true;
    history_active_=codes_active_=false;
    history_at_=now+300000; codes_at_=now+21600000;
    return;
  }
  switch(session_.completed) {
    case Session::HISTORY_CHECK:
      history_active_=session_.available; history_reads_=0; read_at_=now+1000;
      if(!history_active_) history_at_=now+30000;
      break;
    case Session::HISTORY_READ: {
      bool persisted=delivery_&&delivery_->ready(); bool repeated=false;
      for(auto &record:session_.history_events) {
        if(record.type==1||record.type==2) {
          for(const auto &entry:session_.access_codes)
            if(entry.uuid==record.actor) { record.label=entry.label; break; }
        }
        repeated|=last_record_.timestamp&&records_equal(record,last_record_);
        if(persisted) persisted=delivery_->append(record);
        last_record_=record;
      }
      if(persisted) persisted=history_store_.write("inflight",uint8_t(0));
      if(!persisted) { capture_blocked_=true; history_active_=false; break; }
      history_inflight_=false;
      ++history_reads_;
      repeat_reads_=repeated?std::min(repeat_reads_+1,5u):0;
      if(!session_.more||history_reads_>=8||repeated||session_.history_events.empty()) {
        history_active_=false;
        history_at_=now+std::min(900000u,30000u<<repeat_reads_);
      } else read_at_=now+1000;
      session_.history_events.clear();
      break;
    }
    case Session::CODES_CHECK:
      codes_active_=session_.available; code_reads_=0; read_at_=now+1000;
      codes_at_=now+21600000;
      break;
    case Session::CODES_READ:
      codes_active_=session_.more&&++code_reads_<30; read_at_=now+1000;
      if(access_.active()&&!codes_active_) { access_.clear(); session_.end_access(); session_.error="access_precheck_incomplete"; }
      break;
    default: break;
  }
}
void Sense::schedule_reads_(uint32_t now) {
  if(access_.active()) {
    if(codes_active_&&int32_t(now-read_at_)>=0) { session_.read_access_code(); session_result_(); }
    return;
  }
  if(history_active_) {
    if(capture_blocked_||!delivery_||delivery_->available()<HISTORY_MAX_BATCH) {
      history_active_=false; history_at_=now+30000;
    } else if(int32_t(now-read_at_)>=0) {
      // Persist before issuing a possibly draining read. An uncertain read never
      // retries automatically, including after a reboot or partial batch commit.
      if(!history_store_.write("inflight",uint8_t(1))) { capture_blocked_=true; report_("history_capture_marker_failed"); return; }
      history_inflight_=true;
      session_.read_history(); session_result_(); return;
    } else return;
  }
  if(codes_active_) {
    if(int32_t(now-read_at_)>=0) { session_.read_access_code(); session_result_(); }
    return;
  }
  if(int32_t(now-codes_at_)>=0) { codes_at_=now+21600000; session_.list_access_codes(); session_result_(); return; }
  if(!capture_blocked_&&delivery_&&delivery_->available()>=HISTORY_MAX_BATCH&&int32_t(now-history_at_)>=0) {
    history_at_=now+30000;
    session_.get_history(); session_result_(); return;
  }

}
void Sense::gattc_event_handler(esp_gattc_cb_event_t event,esp_gatt_if_t,esp_ble_gattc_cb_param_t *p) {
  using esp32_ble_tracker::ESPBTUUID;
  switch(event) {
    case ESP_GATTC_SEARCH_CMPL_EVT: {
      parent()->set_auto_connect(false);
      if(phase_!=SEARCHING) { fail_("stale_discovery"); break; }
      if(blocked_||(!test_&&!pairing_active_&&!owner_.valid())) { fail_("unpaired_idle"); break; }
      if(p->search_cmpl.status!=ESP_GATT_OK) { fail_("discovery_failed"); break; }
      auto service=ESPBTUUID::from_raw("883f45ec-14cb-46aa-9864-9a4e782b33d0");
      auto *rx=parent()->get_characteristic(service,ESPBTUUID::from_raw("ff530c78-cd50-4bb9-bbd4-0712f32b3796"));
      auto *tx=parent()->get_characteristic(service,ESPBTUUID::from_raw("26002998-e001-4812-8c08-5cd2afda0830"));
      if(!rx||!tx) { fail_("missing_characteristics"); break; }
      auto *cccd=tx->get_descriptor(ESPBTUUID::from_uint16(0x2902));
      if(!cccd) { fail_("missing_cccd"); break; }
      rx_=rx->handle; tx_=tx->handle; cccd_=cccd->handle; phase_=SUBSCRIBING; deadline_=millis()+10000;
      report_("subscribing_indications");
      if(parent()->register_for_notify(tx_)!=ESP_OK) fail_("subscribe_failed");
      break;
    }
    case ESP_GATTC_REG_FOR_NOTIFY_EVT:
      if(phase_==SUBSCRIBING&&p->reg_for_notify.handle==tx_&&p->reg_for_notify.status!=ESP_GATT_OK) fail_("subscribe_failed");
      break;
    case ESP_GATTC_WRITE_DESCR_EVT:
      if(phase_==SUBSCRIBING&&p->write.handle==cccd_) {
        if(p->write.status!=ESP_GATT_OK) { fail_("cccd_failed"); break; }
        phase_=INDICATING; uint8_t indicate[]={2,0};
        if(esp_ble_gattc_write_char_descr(parent()->get_gattc_if(),parent()->get_conn_id(),cccd_,2,indicate,ESP_GATT_WRITE_TYPE_RSP,ESP_GATT_AUTH_REQ_NONE)!=ESP_OK) fail_("cccd_failed");
      } else if(phase_==INDICATING&&p->write.handle==cccd_) {
        if(p->write.status!=ESP_GATT_OK) { fail_("cccd_failed"); break; }
        node_state=esp32_ble_tracker::ClientState::ESTABLISHED; phase_=CONFIRM; report_("handshake_pending");
        send_counter_=1; receive_counter_=1;
        if(test_) write_(CONNECTION_REQUEST,sizeof(CONNECTION_REQUEST));
        else if(pairing_active_) { write_(pairing_.out.data(),pairing_.out.size()); wipe(pairing_.out); }
        else {
          Bytes random(12); esp_fill_random(random.data(),random.size());
          auto claim=store_.claim_status();
          if(claim>=OwnerStore::IN_FLIGHT) { wipe(random); fail_("owner_claim_outcome_unknown",true); break; }
          bool ok=session_.begin(owner_,random,claim==OwnerStore::PENDING); wipe(random);
          if(!ok) { fail_(session_.error,true); break; }
          write_(session_.out.data(),session_.out.size()); wipe(session_.out);
        }
      }
      break;
    case ESP_GATTC_WRITE_CHAR_EVT:
      if(p->write.handle!=rx_||!write_pending_) break;
      write_pending_=false;
      if(p->write.status!=ESP_GATT_OK) { fail_("write_rejected"); break; }
      if(!outgoing_.empty()) {
        if(outgoing_pos_==outgoing_.size()) wipe(outgoing_); else send_next_();
      }
      if(!write_pending_&&pairing_active_&&phase_==MESSAGES&&!pairing_.out.empty()) pairing_result_();
      if(!write_pending_&&!pairing_active_&&phase_==MESSAGES&&session_.stage==Session::SAT&&!session_.out.empty()) session_result_();
      if(!write_pending_&&message_complete_) process_reply_();
      break;
    case ESP_GATTC_NOTIFY_EVT:
      if(p->notify.handle!=tx_) break;
      if(phase_==CONFIRM) {
        if(test_) {
          if(!valid_confirm(p->notify.value,p->notify.value_len)) fail_("invalid_connection_confirm");
          else fail_("handshake_test_passed_disconnected");
        } else if(pairing_active_) {
          Bytes confirm(p->notify.value,p->notify.value+p->notify.value_len);
          if(!pairing_.confirm_transport(confirm)) { fail_(pairing_.error); break; }
          if(write_pending_) { phase_=MESSAGES; report_(pairing_.error); } else pairing_result_();
        } else {
          Bytes confirm(p->notify.value,p->notify.value+p->notify.value_len);
          if(!session_.confirm(confirm)) { fail_(session_.error,session_.hard_stop); break; }
          // ConnectionConfirm may arrive before the request's write response.
          if(write_pending_) { phase_=MESSAGES; report_(session_.error); }
          else session_result_();
        }
      } else receive_(p->notify.value,p->notify.value_len);
      break;
    case ESP_GATTC_DISCONNECT_EVT:
      if(phase_!=STOPPED) fail_("disconnected");
      phase_=IDLE; rx_=tx_=cccd_=0;
      node_state=esp32_ble_tracker::ClientState::IDLE;
      break;
    default: break;
  }
}
}
