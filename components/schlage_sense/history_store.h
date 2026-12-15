#pragma once

#include "history_queue.h"
#include "nvs.h"

namespace esphome::schlage_sense {

// One namespace per lock and schema. Retain unacknowledged events on reboot.
class HistoryStore {
 public:
  HistoryStore() = default;
  HistoryStore(const HistoryStore &) = delete;
  HistoryStore &operator=(const HistoryStore &) = delete;
  ~HistoryStore() { if (handle_) nvs_close(handle_); }

  bool open(const char *name) {
    return !handle_ && nvs_open(name, NVS_READWRITE, &handle_) == ESP_OK;
  }

  template<typename T> Load read(const char *key, T &value) {
    size_t len = sizeof(T);
    auto result = nvs_get_blob(handle_, key, &value, &len);
    if (result == ESP_ERR_NVS_NOT_FOUND) return Load::EMPTY;
    return result == ESP_OK && len == sizeof(T) ? Load::FOUND : Load::ERROR;
  }
  template<typename T> bool write(const char *key, const T &value) {
    return nvs_set_blob(handle_, key, &value, sizeof(T)) == ESP_OK && nvs_commit(handle_) == ESP_OK;
  }

 private:
  nvs_handle_t handle_{0};
};

}  // namespace esphome::schlage_sense
