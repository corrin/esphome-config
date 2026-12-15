#pragma once
namespace esphome::api {
struct Noise { bool enabled=true; bool has_psk() { return enabled; } };
struct APIServer { Noise noise; Noise &get_noise_ctx() { return noise; } };
inline APIServer mock_api;
inline APIServer *global_api_server=&mock_api;
}
