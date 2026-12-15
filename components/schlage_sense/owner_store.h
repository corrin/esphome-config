#pragma once
#include "session.h"
#include <nvs.h>
namespace esphome::schlage_sense {
// Dedicated local NVS namespace. No API, YAML or logging surface accepts tokens.
// The writer accepts tokens only from the authenticated local Pair result.
class OwnerStore {
 public:
  static constexpr uint64_t LOCK_ADDRESS=0xEDA23531B388ULL;
  bool empty() {
    nvs_handle_t h; auto status=nvs_open("sense_owner",NVS_READONLY,&h);
    if(status==ESP_ERR_NVS_NOT_FOUND) return true;
    if(status!=ESP_OK) return false;
    size_t size=0; uint64_t address=0; uint8_t halt=0;
    bool empty=nvs_get_blob(h,"tokens",nullptr,&size)==ESP_ERR_NVS_NOT_FOUND&&
      nvs_get_u64(h,"lock",&address)==ESP_ERR_NVS_NOT_FOUND&&nvs_get_u8(h,"halt145",&halt)==ESP_ERR_NVS_NOT_FOUND;
    nvs_close(h); return empty;
  }
  enum Claim : uint8_t { COMPLETE=0, PENDING=1, IN_FLIGHT=2, INVALID=3 };
  Claim claim_status() {
    nvs_handle_t h;
    if(nvs_open("sense_owner",NVS_READONLY,&h)!=ESP_OK) return INVALID;
    uint8_t v=0; auto status=nvs_get_u8(h,"claim",&v); nvs_close(h);
    if(status==ESP_ERR_NVS_NOT_FOUND) return COMPLETE;
    return status==ESP_OK&&v<=IN_FLIGHT?Claim(v):INVALID;
  }
  bool set_claim(Claim value) {
    nvs_handle_t h;
    if(nvs_open("sense_owner",NVS_READWRITE,&h)!=ESP_OK) return false;
    bool ok=nvs_set_u8(h,"claim",value)==ESP_OK&&nvs_commit(h)==ESP_OK;
    nvs_close(h); return ok&&claim_status()==value;
  }
  bool halted(bool &halted) {
    halted=false; nvs_handle_t h;
    auto status=nvs_open("sense_owner",NVS_READONLY,&h);
    if(status==ESP_ERR_NVS_NOT_FOUND) return true;
    if(status!=ESP_OK) return false;
    uint8_t value=0; status=nvs_get_u8(h,"halt145",&value); nvs_close(h);
    if(status==ESP_ERR_NVS_NOT_FOUND) return true;
    if(status!=ESP_OK||value!=1) return false;
    halted=true; return true;
  }
  bool halt145() {
    nvs_handle_t h; if(nvs_open("sense_owner",NVS_READWRITE,&h)!=ESP_OK) return false;
    bool ok=nvs_set_u8(h,"halt145",1)==ESP_OK&&nvs_commit(h)==ESP_OK; nvs_close(h); return ok;
  }
  bool load(OwnerCredentials &owner) {
    owner.clear(); nvs_handle_t h;
    auto status=nvs_open("sense_owner",NVS_READONLY,&h);
    if(status==ESP_ERR_NVS_NOT_FOUND) return true;
    if(status!=ESP_OK) return false;
    uint64_t address=0; size_t size=0;
    bool ok=nvs_get_u64(h,"lock",&address)==ESP_OK&&address==LOCK_ADDRESS&&
      nvs_get_blob(h,"tokens",nullptr,&size)==ESP_OK&&size>=4&&size<=1028;
    Bytes record;
    if(ok) { record.resize(size); ok=nvs_get_blob(h,"tokens",record.data(),&size)==ESP_OK; }
    if(ok) {
      size_t cat_len=(size_t(record[0])<<8)|record[1],sat_len=(size_t(record[2])<<8)|record[3];
      ok=cat_len>0&&cat_len<=512&&sat_len>0&&sat_len<=512&&cat_len+sat_len+4==size;
      if(ok) { owner.cat.assign(record.begin()+4,record.begin()+4+cat_len); owner.sat.assign(record.begin()+4+cat_len,record.end()); ok=owner.valid(); }
    }
    wipe(record); nvs_close(h); if(!ok) owner.clear(); return ok;
  }
  // Call only with CAT/SAT returned by this owner's legitimate local Pair flow.
  // Provisioning is refused if either key exists, including corrupt records.
  bool save(const OwnerCredentials &owner,bool commissioning=false) {
    if(!owner.valid()) return false;
    nvs_handle_t h; if(nvs_open("sense_owner",NVS_READWRITE,&h)!=ESP_OK) return false;
    size_t size=0; uint64_t addr=0;
    if(nvs_get_blob(h,"tokens",nullptr,&size)!=ESP_ERR_NVS_NOT_FOUND||nvs_get_u64(h,"lock",&addr)!=ESP_ERR_NVS_NOT_FOUND) { nvs_close(h); return false; }
    Bytes record{uint8_t(owner.cat.size()>>8),uint8_t(owner.cat.size()),uint8_t(owner.sat.size()>>8),uint8_t(owner.sat.size())};
    record.insert(record.end(),owner.cat.begin(),owner.cat.end()); record.insert(record.end(),owner.sat.begin(),owner.sat.end());
    bool ok=(!commissioning||nvs_set_u8(h,"claim",1)==ESP_OK)&&nvs_set_u64(h,"lock",LOCK_ADDRESS)==ESP_OK&&nvs_set_blob(h,"tokens",record.data(),record.size())==ESP_OK&&nvs_commit(h)==ESP_OK;
    wipe(record); nvs_close(h);
    OwnerCredentials verify;
    return ok&&load(verify)&&verify.cat==owner.cat&&verify.sat==owner.sat;
  }
};
}
