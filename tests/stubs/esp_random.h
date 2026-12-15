#pragma once
#include <cstddef>
#include <cstdint>
inline bool test_pair_random=false;
inline void esp_fill_random(void *p,size_t n) { auto b=static_cast<uint8_t *>(p); for(size_t i=0;i<n;i++) b[i]=test_pair_random?17:i; }
