#pragma once
#include <cstdint>
#include <vector>
#include <cstring>
#include <map>
#include <string>
using nvs_handle_t = int;
constexpr int NVS_READONLY=0,NVS_READWRITE=1,ESP_ERR_NVS_NOT_FOUND=1;
inline bool nvs_exists=false,nvs_lock_exists=false,nvs_tokens_exists=false,nvs_error=false;
inline uint64_t nvs_address=0;
inline bool nvs_halt=false;
inline uint8_t nvs_claim=0;
inline int nvs_get_u8(nvs_handle_t,const char *key,uint8_t *v) { if(std::string(key)=="claim") { *v=nvs_claim; return 0; } if(!nvs_halt) return 1; *v=1; return 0; }
inline int nvs_set_u8(nvs_handle_t,const char *key,uint8_t value) { if(std::string(key)=="claim") { nvs_claim=value; return 0; } nvs_halt=true; return 0; }
inline std::vector<uint8_t> nvs_tokens;
inline std::map<std::string,std::vector<uint8_t>> nvs_history;
inline bool nvs_history_exists=false,nvs_history_fail=false;
inline int nvs_open(const char *name,int mode,nvs_handle_t *h) {
 if(nvs_error) return 2;
 if(std::string(name)=="sense_owner") { if(!nvs_exists&&mode==NVS_READONLY) return 1; nvs_exists=true; *h=1; }
 else { nvs_history_exists=true; *h=2; }
 return 0;
}
inline void nvs_close(nvs_handle_t) {}
inline int nvs_get_u64(nvs_handle_t,const char *,uint64_t *v) { if(!nvs_lock_exists) return 1; *v=nvs_address; return 0; }
inline int nvs_get_blob(nvs_handle_t h,const char *key,void *v,size_t *n) {
 const std::vector<uint8_t> *data=nullptr;
 if(h==1) { if(!nvs_tokens_exists) return 1; data=&nvs_tokens; }
 else { auto it=nvs_history.find(key); if(it==nvs_history.end()) return 1; data=&it->second; }
 if(v) { if(*n<data->size()) return 2; std::memcpy(v,data->data(),data->size()); }
 *n=data->size(); return 0;
}
inline int nvs_set_u64(nvs_handle_t,const char *,uint64_t v) { nvs_lock_exists=true; nvs_address=v; return 0; }
inline int nvs_set_blob(nvs_handle_t h,const char *key,const void *v,size_t n) {
 auto p=static_cast<const uint8_t *>(v);
 if(h==1) { nvs_tokens_exists=true; nvs_tokens.assign(p,p+n); }
 else { if(nvs_history_fail) return 2; nvs_history[key]=std::vector<uint8_t>(p,p+n); }
 return 0;
}
inline int nvs_commit(nvs_handle_t h) { return h==2&&nvs_history_fail?2:0; }
inline void nvs_clear_test() { nvs_claim=0; nvs_exists=nvs_lock_exists=nvs_tokens_exists=nvs_error=nvs_halt=false; nvs_address=0; nvs_tokens.clear(); nvs_history.clear(); nvs_history_exists=nvs_history_fail=false; }
