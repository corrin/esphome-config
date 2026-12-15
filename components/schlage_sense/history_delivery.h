#pragma once
#include "history_queue.h"

namespace esphome::schlage_sense {

// Publish only the oldest pending event. The recorder must confirm that exact
// sensor value before HA acknowledges its sequence number.
template<typename Store, typename Sensor, size_t Capacity = 128> class HistoryDelivery {
 public:
  HistoryDelivery(Store &store, Sensor &head, Sensor &status)
      : queue_(store), head_(head), status_(status) {}
  bool start() {
    if (!queue_.restore()) return fault_();
    return publish_();
  }
  size_t available() const { return queue_.available(); }
  bool ready() const { return queue_.ready(); }
  bool can_read() const { return queue_.can_append(); }
  bool append(const HistoryRecord &event) {
    if (!can_read() || !event.timestamp) return false;
    if (!queue_.append(event)) return fault_();
    if (queue_.size() == 1) return publish_();
    if (!can_read()) status_.publish_state("full");
    return true;
  }
  bool acknowledge(const std::string &id) {
    if (!queue_.acknowledge(id)) {
      if (!queue_.ready()) return fault_();
      return false;
    }
    return publish_();
  }

 private:
  bool fault_() {
    status_.publish_state("storage_error");
    return false;
  }
  bool publish_() {
    if (!queue_.size()) {
      status_.publish_state("idle");
      head_.publish_state("idle");
      return true;
    }
    Delivery item{};
    if (!queue_.peek(item)) return fault_();
    auto json = item.json();
    if (json.empty()) return fault_();
    status_.publish_state(can_read() ? "pending" : "full");
    head_.publish_state(json.c_str());
    return true;
  }

  HistoryQueue<Store, Capacity> queue_;
  Sensor &head_;
  Sensor &status_;
};

}  // namespace esphome::schlage_sense
