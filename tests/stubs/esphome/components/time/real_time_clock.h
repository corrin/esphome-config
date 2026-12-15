#pragma once
#include <cstdint>
namespace esphome::time {
struct MockTime { uint32_t timestamp; bool is_valid() const { return timestamp>=1609459200; } };
struct RealTimeClock { uint32_t epoch{1700000000}; MockTime utcnow() { return {epoch}; } };
}
