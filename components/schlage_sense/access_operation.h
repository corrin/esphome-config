#pragma once
#include "access_management.h"
namespace esphome::schlage_sense {
// Sensitive precheck data exists only for one explicitly requested operation.
class AccessOperation {
 public:
  ~AccessOperation() { clear(); }
  bool begin(AccessChange change,const char *name,size_t name_size,const char *digits,size_t digits_size,bool blocked) {
    clear();
    if(!name||!digits||name_size==0||name_size>32||digits_size!=4) return false;
    name_.assign(name,name_size); digits_.assign(digits,digits_size); change_=change; blocked_=blocked;
    Bytes unused; auto result=plan_change({},AccessChange::ADD,name_,digits_,blocked_,Bytes(16,1),unused); wipe(unused);
    if(result!=AccessResult::READY) { clear(); return false; }
    active_=true; return true;
  }
  bool capture(const Value &result) {
    const Value *data=result.get(17); if(!active_||!data||data->type!=5||entries_.size()>=30) return false;
    auto *uuid=data->get(0),*label=data->get(1),*pin=data->get(2),*blocked=data->get(5);
    if(!uuid||uuid->type!=2||!valid_uuid(uuid->bytes)||!label||label->type!=3||label->bytes.size()>32||
       !pin||pin->type!=0||pin->number>9999||!blocked||blocked->type!=0||blocked->number>1) return false;
    AccessEntry entry{uuid->bytes,std::string(label->bytes.begin(),label->bytes.end()),pin->number,blocked->number!=0,false};
    for(const auto &existing:entries_)
      if(existing.uuid==entry.uuid||existing.pin==entry.pin||existing.label==entry.label) return false;
    for(const auto &field:data->map) {
      if(field.first==0||field.first==1||field.first==2||field.first==5||field.first==10) continue;
      // The lock can include explicit "no start" and "no end" dates.
      if(field.first==6&&uint_is(&field.second,0)) continue;
      if(field.first==7&&uint_is(&field.second,UINT32_MAX)) continue;
      entry.scheduled=true;
    }
    entries_.push_back(entry); return true;
  }
  AccessResult plan(const Bytes &uuid,Bytes &request) {
    auto result=active_?plan_change(entries_,change_,name_,digits_,blocked_,uuid,request):AccessResult::INVALID;
    clear_sensitive_(); return result;
  }
  void clear() { clear_sensitive_(); active_=false; }
  bool active() const { return active_; }
  AccessChange change() const { return change_; }
 private:
  void clear_sensitive_() { wipe_text(name_); wipe_text(digits_); entries_.clear(); }
  std::vector<AccessEntry> entries_; std::string name_,digits_;
  AccessChange change_{AccessChange::ADD}; bool blocked_{false},active_{false};
};
}
