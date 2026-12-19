#pragma once
// Adapted from MIT schlage-uweave privet.go and macaroon.go; see LICENSE.
#include <cstdint>
#include <vector>
#include <utility>
#include <string>
#include <algorithm>
namespace esphome::schlage_sense {
using Bytes = std::vector<uint8_t>;
inline void wipe(Bytes &v) { volatile uint8_t *p = v.data(); for (size_t i=0;i<v.size();i++) p[i]=0; v.clear(); }
inline void wipe_text(std::string &v) { volatile char *p=v.data(); for(size_t i=0;i<v.size();i++) p[i]=0; v.clear(); }
inline void typed(Bytes &out, uint8_t major, uint32_t v) {
  if (v < 24) out.push_back((major<<5)|v);
  else if (v <= 255) { out.push_back((major<<5)|24); out.push_back(v); }
  else if (v <= 65535) { out.push_back((major<<5)|25); out.push_back(v>>8); out.push_back(v); }
  else { out.push_back((major<<5)|26); for (int i=24;i>=0;i-=8) out.push_back(v>>i); }
}
inline void bstr(Bytes &out, const Bytes &v) { typed(out,2,v.size()); out.insert(out.end(),v.begin(),v.end()); }
struct Value {
  Value()=default;
  Value(const Value &)=default; Value &operator=(const Value &)=default;
  Value(Value &&)=default; Value &operator=(Value &&)=default;
  ~Value() { wipe(bytes); volatile uint32_t *p=&number; *p=0; }
  uint8_t type{255}; uint32_t number{0}; Bytes bytes;
  std::vector<std::pair<uint32_t,Value>> map;
  const Value *get(uint32_t key) const { if (type != 5) return nullptr; for (const auto &x:map) if (x.first==key) return &x.second; return nullptr; }
};
// Definite CBOR only; bounds apply across the entire message, including unknown fields.
class Reader {
 public:
  Reader(const Bytes &v): v_(v) {}
  bool head(uint8_t &t, uint32_t &n) {
    if (pos==v_.size()) return false;
    uint8_t b=v_[pos++]; t=b>>5; n=b&31;
    if(n<24) return true;
    unsigned k=n==24?1:n==25?2:n==26?4:0;
    if(!k || k>v_.size()-pos) return false;
    n=0; while(k--) n=(n<<8)|v_[pos++]; return true;
  }
  bool bytes(Bytes &out) {
    uint8_t t; uint32_t n;
    if(!head(t,n)||t!=2||n>v_.size()-pos) return false;
    out.assign(v_.begin()+pos,v_.begin()+pos+n); pos+=n; return true;
  }
  bool read(Value &out, unsigned depth=0) {
    if(depth>8 || ++nodes>256 || !head(out.type,out.number)) return false;
    auto n=out.number;
    if(out.type<=1) return true;
    if(out.type==7) return n==20 || n==21 || n==22;
    if(out.type==2 || out.type==3) {
      if(n>v_.size()-pos) return false;
      out.bytes.assign(v_.begin()+pos,v_.begin()+pos+n); pos+=n; return true;
    }
    if(out.type==4) {
      if(n>64) return false;
      while(n--) { Value ignored; if(!read(ignored,depth+1)) return false; }
      return true;
    }
    if(out.type!=5 || n>64) return false;
    while(n--) {
      uint8_t t; uint32_t k;
      if(!head(t,k)||t!=0||out.get(k)) return false;
      Value item; if(!read(item,depth+1)) return false;
      out.map.emplace_back(k,std::move(item));
    }
    return true;
  }
  size_t pos{0};
 private: const Bytes &v_; unsigned nodes{0};
};
inline bool decode(const Bytes &b, Value &v) { if(b.size()>2048) return false; Reader r(b); return r.read(v) && r.pos==b.size(); }
inline bool uint_is(const Value *v,uint32_t n) { return v && v->type==0 && v->number==n; }
inline int rpc_result(const Bytes &b, uint32_t id, Value &result) {
  Value root; if(!decode(b,root)||root.type!=5||!uint_is(root.get(2),id)) return -1;
  auto *e=root.get(3); auto *r=root.get(17);
  if(e) { auto *code=e->get(4); if(r||!code||code->type!=0||code->number==0||code->number>65535) return -1; return code->number; }
  if(!r||r->type!=5) return -1;
  result=*r; return 0;
}
struct Macaroon { std::vector<Bytes> caveats; Bytes tag; ~Macaroon() { wipe(tag); for(auto &c:caveats) wipe(c); } };
inline bool macaroon(const Bytes &b, Macaroon &m) {
  if(b.empty()||b.size()>512) return false;
  Reader outer(b); Bytes body;
  if(!outer.bytes(body)||outer.pos!=b.size()) return false;
  Reader r(body); uint8_t t; uint32_t count;
  if(!r.head(t,count)||t!=4||count>16) return false;
  m.caveats.clear();
  while(count--) { Bytes cav; if(!r.bytes(cav)) return false; m.caveats.push_back(std::move(cav)); }
  return r.bytes(m.tag)&&m.tag.size()==16&&r.pos==body.size();
}
inline Bytes serialize(const Macaroon &m) {
  Bytes body; typed(body,4,m.caveats.size()); for(const auto &c:m.caveats) bstr(body,c); bstr(body,m.tag);
  Bytes out; bstr(out,body); wipe(body); return out;
}
inline const Value *bolt_property(const Value &result) {
  const Value *p=&result;
  for(auto key:{1,0,0,1,0}) { p=p->get(key); if(!p) return nullptr; }
  return p;
}
inline const char *bolt_state(const Value &result) {
  const auto *p=bolt_property(result);
  if(!p||p->type!=0) return "unknown";
  switch(p->number) { case 1:case 2:case 6:return "locked"; case 0:case 5:return "unlocked"; default:return "unknown"; }
}
}
