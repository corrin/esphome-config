#pragma once
// Adapted from schlage-uweave packet.go; see LICENSE.
#include <cstddef>
#include <cstdint>
namespace esphome::schlage_sense {
constexpr uint8_t CONNECTION_REQUEST[] = {0x80, 0, 1, 0, 1, 0, 20, 0};
constexpr uint8_t PAIRING_START[] = {0x1c, 0xa3, 1, 2, 2, 1, 0x10, 0xa2, 0, 1, 1, 0};
inline bool valid_confirm(const uint8_t *p, size_t n) {
  return n == 5 && p[0] == 0x81 && p[1] == 0 && p[2] == 1 && p[3] == 0 && p[4] == 20;
}
}
namespace esphome::schlage_sense {
// Bounded definite-length CBOR reader. Unsupported encodings fail closed.
class Cbor {
 public:
  Cbor(const uint8_t *p, size_t n) : p(p), n(n) {}
  bool head(uint8_t &type, uint32_t &v) {
    if (pos >= n) return false;
    uint8_t b = p[pos++]; type = b >> 5; v = b & 31;
    if (v < 24) return true;
    unsigned bytes = v == 24 ? 1 : v == 25 ? 2 : v == 26 ? 4 : 0;
    if (!bytes || bytes > n - pos) return false;
    v = 0;
    while (bytes--) v = (v << 8) | p[pos++];
    return true;
  }
  bool skip(unsigned depth = 0) {
    uint8_t t; uint32_t v;
    if (depth > 8 || !head(t, v)) return false;
    if (t <= 1 || t == 7) return true;
    if (t == 2 || t == 3) { if (v > n - pos) return false; pos += v; return true; }
    if (t != 4 && t != 5) return false;
    if (v > 256) return false;
    uint32_t count = t == 5 ? v * 2 : v;
    while (count--) if (!skip(depth + 1)) return false;
    return true;
  }
  bool uint_value(uint32_t &v) { uint8_t t; return head(t, v) && t == 0; }
  const uint8_t *p; size_t n, pos{0};
};
// -1 means malformed or unrecognized; 0 means a result, positive values are errors.
inline int pairing_result(const uint8_t *p, size_t n) {
  Cbor c(p, n); uint8_t t; uint32_t count;
  if (!c.head(t, count) || t != 5 || count > 16) return -1;
  int error = -1; bool id = false, result = false, seen_error = false;
  uint32_t seen = 0;
  while (count--) {
    uint32_t key;
    if (!c.uint_value(key) || key > 31 || (seen & (1u << key))) return -1;
    seen |= 1u << key;
    if (key == 2) { uint32_t v; if (!c.uint_value(v) || v != 1) return -1; id = true; }
    else if (key == 3) {
      seen_error = true;
      uint32_t fields;
      if (!c.head(t, fields) || t != 5 || fields > 16) return -1;
      bool code_seen = false;
      while (fields--) {
        uint32_t k; if (!c.uint_value(k)) return -1;
        if (k == 4) { uint32_t v; if (code_seen || !c.uint_value(v) || v == 0 || v > 65535) return -1; error = v; code_seen = true; }
        else if (!c.skip()) return -1;
      }
      if (!code_seen) return -1;
    } else if (key == 17) { result = true; if (!c.skip()) return -1; }
    else if (!c.skip()) return -1;
  }
  if (!id || c.pos != n || (seen_error && result)) return -1;
  return seen_error ? error : result ? 0 : -1;
}
}
