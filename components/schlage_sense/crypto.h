#pragma once
// uWeave EAX composition and nonce rules from MIT schlage-uweave crypto.go.
// AES, CTR, CMAC, HMAC, HKDF and zeroization are provided by Mbed TLS.
#include "wire.h"
#include <array>
#include <cstring>
#include <mbedtls/aes.h>
#include <mbedtls/cmac.h>
#include <mbedtls/hkdf.h>
#include <mbedtls/md.h>
#include <mbedtls/platform_util.h>
namespace esphome::schlage_sense {
inline bool hmac(const Bytes &key,const Bytes &data,Bytes &out) {
  out.resize(32);
  return mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),key.data(),key.size(),data.data(),data.size(),out.data())==0;
}
inline bool omac(const Bytes &key,uint8_t domain,const Bytes &data,std::array<uint8_t,16> &tag) {
  if(key.size()!=16) return false;
  Bytes input(16,0); input.back()=domain; input.insert(input.end(),data.begin(),data.end());
  bool ok=mbedtls_cipher_cmac(mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_128_ECB),key.data(),128,input.data(),input.size(),tag.data())==0;
  wipe(input); return ok;
}
inline bool ctr(const Bytes &key,std::array<uint8_t,16> iv,const Bytes &in,Bytes &out) {
  if(key.size()!=16) return false;
  mbedtls_aes_context ctx; mbedtls_aes_init(&ctx);
  uint8_t stream[16]{}; size_t offset=0; out.resize(in.size());
  bool ok=mbedtls_aes_setkey_enc(&ctx,key.data(),128)==0 &&
    mbedtls_aes_crypt_ctr(&ctx,in.size(),&offset,iv.data(),stream,in.data(),out.data())==0;
  mbedtls_aes_free(&ctx); mbedtls_platform_zeroize(stream,sizeof(stream)); return ok;
}
inline bool eax(const Bytes &key,const Bytes &nonce,const Bytes &input,Bytes &out,bool decrypt,const Bytes &aad={}) {
  wipe(out);
  if(key.size()!=16||input.size()>2048||(decrypt&&input.size()<12)) return false;
  std::array<uint8_t,16> nt{},ht{},ct{};
  if(!omac(key,0,nonce,nt)||!omac(key,1,aad,ht)) return false;
  Bytes data;
  if(decrypt) data.assign(input.begin(),input.end()-12);
  else if(!ctr(key,nt,input,data)) return false;
  if(!omac(key,2,data,ct)) { wipe(data); return false; }
  for(unsigned i=0;i<16;i++) ct[i]^=nt[i]^ht[i];
  if(decrypt) {
    unsigned diff=0; for(unsigned i=0;i<12;i++) diff |= ct[i]^input[input.size()-12+i];
    if(diff) { wipe(data); return false; }
    bool ok=ctr(key,nt,data,out); wipe(data); return ok;
  }
  out=std::move(data); out.insert(out.end(),ct.begin(),ct.begin()+12); return true;
}
class Cipher {
 public:
  ~Cipher() { reset(); }
  void reset() { wipe(key_); wipe(base_); send_=recv_=1; }
  bool derive(const Bytes &material) {
    reset();
    if(material.size()!=41) return false;
    static const uint8_t salt[]={0,0x8a,0x39,0x36,0x22,4,0x1f,0x5f,0x0f,0xc7,0x5d,0x97,0xda,0xee,0x6e,0x81,0xcb,0xbb,0x2b,0xc7,0x4f,0x9c,0xcc,0x91,0xe7,0x5e,0x77,0xa5,0x6b,0x4a,0x4b,5};
    uint8_t out[32]; const uint8_t info[]="session key";
    if(mbedtls_hkdf(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),salt,sizeof(salt),material.data(),material.size(),info,11,out,32)!=0) return false;
    key_.assign(out,out+16); base_.assign(out+16,out+32); mbedtls_platform_zeroize(out,32); return true;
  }
  bool crypt(const Bytes &input,Bytes &out,bool decrypt) {
    uint32_t &counter=decrypt?recv_:send_;
    if(key_.size()!=16||counter>0xffffff) return false;
    Bytes nonce=base_; nonce.push_back(decrypt?3:1);
    nonce.push_back(counter>>16); nonce.push_back(counter>>8); nonce.push_back(counter);
    bool ok=eax(key_,nonce,input,out,decrypt); wipe(nonce);
    if(ok) counter++; else reset();
    return ok;
  }
 private: Bytes key_,base_; uint32_t send_{1},recv_{1};
};
inline bool extend_sat(const Bytes &token,const Bytes &client,const Bytes &server,Bytes &out,Bytes &original_tag) {
  Macaroon m;
  if(client.size()!=12||server.size()!=12||!macaroon(token,m)) return false;
  original_tag=m.tag;
  Bytes context{1}; context.insert(context.end(),client.begin(),client.end()); context.insert(context.end(),server.begin(),server.end());
  Bytes signed_data; typed(signed_data,2,28); signed_data.push_back(20); bstr(signed_data,context);
  Bytes digest;
  bool ok=hmac(m.tag,signed_data,digest);
  if(ok) { wipe(m.tag); m.tag.assign(digest.begin(),digest.begin()+16); m.caveats.push_back({20}); out=serialize(m); }
  wipe(context); wipe(signed_data); wipe(digest); wipe(m.tag); for(auto &c:m.caveats) wipe(c);
  return ok;
}
}
