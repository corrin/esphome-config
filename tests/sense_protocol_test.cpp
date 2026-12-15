#include "../components/schlage_sense/protocol.h"
#include <cassert>
#include <cstring>
using namespace esphome::schlage_sense;
int main() {
  const uint8_t request[] = {0x80,0,1,0,1,0,20,0};
  assert(sizeof(request) == sizeof(CONNECTION_REQUEST));
  assert(memcmp(request, CONNECTION_REQUEST, sizeof(request)) == 0);
  uint8_t confirm[] = {0x81,0,1,0,20};
  assert(valid_confirm(confirm, sizeof(confirm)));
  for (size_t n = 0; n < 5; n++) assert(!valid_confirm(confirm, n));
  for (size_t i = 0; i < 5; i++) {
    uint8_t saved = confirm[i];
    for (unsigned v = 0; v < 256; v++) { confirm[i] = v; assert(valid_confirm(confirm, 5) == (v == saved)); }
    confirm[i] = saved;
  }
  const uint8_t refused[] = {0xa2,2,1,3,0xa1,4,0x18,145};
  assert(pairing_result(refused, sizeof(refused)) == 145);
  for (size_t n = 0; n < sizeof(refused); n++) assert(pairing_result(refused, n) == -1);
  const uint8_t result[] = {0xa2,2,1,17,0xa2,0,1,1,0x41,0};
  assert(pairing_result(result, sizeof(result)) == 0);
  const uint8_t wrong_id[] = {0xa2,2,3,3,0xa1,4,0x18,145};
  assert(pairing_result(wrong_id, sizeof(wrong_id)) == -1);
  const uint8_t duplicate[] = {0xa3,2,1,2,1,3,0xa1,4,0x18,145};
  assert(pairing_result(duplicate, sizeof(duplicate)) == -1);
  const uint8_t indefinite[] = {0xbf,2,1,0xff};
  assert(pairing_result(indefinite, sizeof(indefinite)) == -1);
  const uint8_t pairing[] = {0x1c,0xa3,1,2,2,1,16,0xa2,0,1,1,0};
  assert(sizeof(pairing) == sizeof(PAIRING_START));
  assert(memcmp(pairing, PAIRING_START, sizeof(pairing)) == 0);
}
