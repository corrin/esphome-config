#pragma once
// Read-only projections of MIT schlage-uweave privet.go / session.go.
#include "wire.h"
#include "history_queue.h"
namespace esphome::schlage_sense {
inline constexpr size_t HISTORY_MAX_BATCH=5;
inline bool valid_uuid(const Value *value,std::array<uint8_t,16> &out) {
  out.fill(0);
  if(!value||value->type!=2||value->bytes.size()!=16) return false;
  std::copy(value->bytes.begin(),value->bytes.end(),out.begin());
  return std::any_of(out.begin(),out.end(),[](uint8_t b){return b!=0;});
}
inline bool history_record(const Value &value,HistoryRecord &record) {
  record={};
  auto *time=value.get(1); auto *details=value.get(3);
  auto *type=details?details->get(0):nullptr;
  if(!time||time->type!=0||!time->number||!type||type->type!=0) return false;
  record.timestamp=time->number; record.type=type->number;
  valid_uuid(value.get(0),record.actor);
  valid_uuid(details->get(1),record.related);
  return true;
}
inline bool history_batch(const Value &result,std::vector<HistoryRecord> &records,bool &more) {
  records.clear(); more=false;
  auto *data=result.get(17); if(!data||data->type!=5) return false;
  auto *available=data->get(4);
  if(available) { if(available->type!=0) return false; more=available->number!=0; }
  bool batch=false;
  for(uint32_t key=10;key<=14;key++) if(data->get(key)) batch=true;
  if(batch) {
    for(uint32_t key=10;key<=14;key++) {
      auto *entry=data->get(key); if(!entry) continue;
      HistoryRecord r{}; if(!history_record(*entry,r)) return false; records.push_back(r);
    }
  } else if(data->get(1)||data->get(3)) {
    HistoryRecord r{}; if(!history_record(*data,r)) return false; records.push_back(r);
  }
  return !records.empty()||!more;
}
struct AccessIdentity { std::array<uint8_t,16> uuid{}; bool blocked{false}; std::array<char,33> label{}; };
inline bool access_identity(const Value &result,AccessIdentity &identity,bool &more) {
  auto *data=result.get(17); if(!data||data->type!=5||!valid_uuid(data->get(0),identity.uuid)) return false;
  auto *blocked=data->get(5); auto *available=data->get(10);
  if((blocked&&blocked->type!=0)||(available&&available->type!=0)) return false;
  identity.blocked=blocked&&blocked->number!=0; more=available&&available->number!=0;
  auto *name=data->get(1);
  identity.label.fill(0);
  if(name&&name->type==3&&name->bytes.size()<=32) {
    unsigned digits=0;
    for(auto ch:name->bytes) {
      digits=ch>='0'&&ch<='9'?digits+1:0;
      if(ch<32||ch==127||digits>=4) return true;
    }
    std::copy(name->bytes.begin(),name->bytes.end(),identity.label.begin());
  }
  return true;
}
inline bool records_equal(const HistoryRecord &a,const HistoryRecord &b) {
  return a.timestamp==b.timestamp&&a.type==b.type&&a.actor==b.actor&&a.related==b.related;
}
}
