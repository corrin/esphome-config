#pragma once
// Owner pairing uses the uWeave client format in schlage-uweave spake.go
// and session.go. The fixed public points belong to the protocol (MIT, see LICENSE).
#include "session.h"
#include <mbedtls/ecp.h>
#include <mbedtls/sha256.h>

namespace esphome::schlage_sense {

class OwnerPairing {
 public:
  using Rng = int (*)(void *, unsigned char *, size_t);
  OwnerPairing() = default;
  OwnerPairing(const OwnerPairing &) = delete;
  OwnerPairing &operator=(const OwnerPairing &) = delete;
  ~OwnerPairing() { clear(); }

  void clear() { wipe(key_); }

  // The caller supplies one fresh pairing-start response and the owner's
  // programming code. A refusal never advances to the confirmation phase.
  bool confirm(const Value &result, const std::string &code, uint32_t epoch, Rng rng, Bytes &request) {
    clear();
    wipe(request);
    const auto *id = result.get(0);
    const auto *server = result.get(1);
    // The session ID is echoed back with its own CBOR major type: the lock
    // may issue a negative integer.
    if (!id || id->type > 1) { why = "pairing_bad_session_id"; return false; }
    if (!server || server->type != 2 || server->bytes.size() != 56) { why = "pairing_bad_server_point"; return false; }
    if (epoch < 1609459200U) { why = "pairing_bad_time"; return false; }
    if (!rng || code.size() != 6 ||
        code.find_first_not_of("0123456789") != std::string::npos) { why = "pairing_invalid_request"; return false; }
    Bytes commitment;
    if (!exchange_(code, server->bytes, rng, commitment)) { clear(); why = "pairing_spake_failed"; return false; }
    Bytes clock{0xa1, 0}, encrypted;
    typed(clock, 0, epoch);
    if (!eax(key_, Bytes{0}, clock, encrypted, false)) { clear(); why = "pairing_timestamp_failed"; return false; }
    request = {0xa3,1,3,2,3,16,0xa3,0};
    typed(request, id->type, id->number);
    request.push_back(1);
    bstr(request, commitment);
    request.push_back(2);
    bstr(request, encrypted);
    return true;
  }

  const char *why{"pairing_idle"};

  bool finish(const Value &result, OwnerCredentials &owner) {
    const auto *tokens = result.get(0);
    Bytes plain;
    bool ok = key_.size() == 16 && owner.cat.empty() && owner.sat.empty() &&
              tokens && tokens->type == 2 && eax(key_, Bytes{1}, tokens->bytes, plain, true);
    clear();
    if (!ok) return false;
    Value decoded;
    ok = decode(plain, decoded);
    wipe(plain);
    if (ok && decoded.get(0) && decoded.get(1) &&
        decoded.get(0)->type == 2 && decoded.get(1)->type == 2) {
      owner.cat = decoded.get(0)->bytes;
      owner.sat = decoded.get(1)->bytes;
      ok = owner.valid();
    } else ok = false;
    for (auto &entry : decoded.map) wipe(entry.second.bytes);
    if (!ok) owner.clear();
    return ok;
  }

 private:
  Bytes key_;

  static bool point_(mbedtls_ecp_group &g, mbedtls_ecp_point &p, const uint8_t *data) {
    uint8_t raw[57] = {4};
    std::memcpy(raw + 1, data, 56);
    return !mbedtls_ecp_point_read_binary(&g, &p, raw, sizeof(raw)) &&
           !mbedtls_ecp_check_pubkey(&g, &p);
  }

  bool exchange_(const std::string &code, const Bytes &server, Rng rng, Bytes &commitment) {
    static constexpr uint8_t m[] = {0x4D,0x48,0xC8,0xEA,0x8D,0x23,0x39,0x2E,0x07,0xE8,0x51,0xFA,0x6A,0xA8,0x20,0x48,0x09,0x4E,0x05,0x13,0x72,0x49,0x9C,0x6F,0xBA,0x62,0xA7,0x4B,0x6C,0x18,0x5C,0xAB,0xD5,0x2E,0x2E,0x8A,0x9E,0x2D,0x21,0xB0,0xEC,0x4E,0xE1,0x41,0x21,0x1F,0xE2,0x9D,0x64,0xEA,0x4D,0x04,0x46,0x3A,0xE8,0x33};
    static constexpr uint8_t n[] = {0x0B,0x1C,0xFC,0x6A,0x40,0x7C,0xDC,0xB1,0x5D,0xC1,0x70,0x4C,0xD1,0x3E,0xDA,0xAB,0x8F,0xDE,0xFF,0x8C,0xFB,0xFB,0x50,0xD2,0xC8,0x1D,0xE2,0xC2,0x3E,0x14,0xF6,0x29,0x96,0x08,0x09,0x07,0xB5,0x6D,0xD2,0x82,0x07,0x1A,0xA7,0xA1,0x21,0xC3,0x99,0x34,0xBC,0x30,0xDA,0x5B,0xCB,0xC6,0xA3,0xCC};
    mbedtls_ecp_group g;
    mbedtls_ecp_group_init(&g);
    mbedtls_ecp_point peer, mask_m, mask_n, ephemeral, blinded, unmasked, shared, client;
    auto points = {&peer,&mask_m,&mask_n,&ephemeral,&blinded,&unmasked,&shared,&client};
    for (auto *p : points) mbedtls_ecp_point_init(p);
    mbedtls_mpi x,w,one,minus_one;
    auto scalars = {&x,&w,&one,&minus_one};
    for (auto *i : scalars) mbedtls_mpi_init(i);
    uint8_t hash[32]{}, raw[57]{};
    size_t size = 0;
    // The scalar multiplications involving secrets use the randomized API.
    // muladd only combines already-multiplied points with public signs.
    bool ok = !mbedtls_ecp_group_load(&g, MBEDTLS_ECP_DP_SECP224R1) &&
              point_(g,peer,server.data()) && point_(g,mask_m,m) && point_(g,mask_n,n) &&
              !mbedtls_sha256(reinterpret_cast<const unsigned char *>(code.data()),code.size(),hash,0) &&
              !mbedtls_mpi_read_binary(&w,hash,28) &&
              !mbedtls_mpi_lset(&one,1) && !mbedtls_mpi_lset(&minus_one,-1) &&
              !mbedtls_ecp_gen_keypair(&g,&x,&ephemeral,rng,nullptr) &&
              !mbedtls_ecp_mul(&g,&blinded,&w,&mask_m,rng,nullptr) &&
              !mbedtls_ecp_muladd(&g,&client,&one,&ephemeral,&one,&blinded) &&
              !mbedtls_ecp_point_write_binary(&g,&client,MBEDTLS_ECP_PF_UNCOMPRESSED,&size,raw,sizeof(raw)) &&
              size == sizeof(raw);
    if (ok) {
      commitment.assign(raw+1,raw+57);
      ok = !mbedtls_ecp_mul(&g,&blinded,&w,&mask_n,rng,nullptr) &&
           !mbedtls_ecp_muladd(&g,&unmasked,&one,&peer,&minus_one,&blinded) &&
           !mbedtls_ecp_check_pubkey(&g,&unmasked) &&
           !mbedtls_ecp_mul(&g,&shared,&x,&unmasked,rng,nullptr) &&
           !mbedtls_ecp_point_write_binary(&g,&shared,MBEDTLS_ECP_PF_UNCOMPRESSED,&size,raw,sizeof(raw)) &&
           size == sizeof(raw);
    }
    if (ok) key_.assign(raw+1,raw+17);
    mbedtls_platform_zeroize(raw,sizeof(raw));
    mbedtls_platform_zeroize(hash,sizeof(hash));
    for (auto *i : scalars) mbedtls_mpi_free(i);
    for (auto *p : points) mbedtls_ecp_point_free(p);
    mbedtls_ecp_group_free(&g);
    return ok;
  }
};
}  // namespace esphome::schlage_sense
