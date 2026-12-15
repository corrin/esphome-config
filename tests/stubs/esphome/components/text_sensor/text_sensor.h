#pragma once
#include <string>
#include <vector>
namespace esphome::text_sensor {
struct TextSensor { std::string state; std::vector<std::string> updates; void publish_state(const char *s) { state = s; updates.emplace_back(s); } };
}
