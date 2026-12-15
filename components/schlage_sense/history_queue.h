#pragma once

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>

namespace esphome::schlage_sense {

struct HistoryRecord {
  uint32_t timestamp;  // UTC seconds from the lock, never the delivery time.
  uint32_t type;
  std::array<uint8_t, 16> actor;
  std::array<uint8_t, 16> related;
  std::array<char,33> label{};
};

struct Delivery {
  uint64_t sequence;
  HistoryRecord event;

  std::string json() const {
    auto uuid = [](const auto &bytes) {
      static constexpr char HEX[] = "0123456789abcdef";
      std::string out;
      out.reserve(32);
      bool present = false;
      for (uint8_t b : bytes) {
        present |= b != 0;
        out += HEX[b >> 4];
        out += HEX[b & 15];
      }
      return present ? "\"" + out + "\"" : std::string("null");
    };
    char buf[256];
    int n = std::snprintf(buf, sizeof(buf),
        "{\"schema\":1,\"event_uid\":\"%llu\",\"lock_timestamp\":%lu,\"event_type\":%lu,"
        "\"actor_uuid\":%s,\"related_device_uuid\":%s}",
        static_cast<unsigned long long>(sequence), static_cast<unsigned long>(event.timestamp),
        static_cast<unsigned long>(event.type), uuid(event.actor).c_str(), uuid(event.related).c_str());
    if (n<=0 || static_cast<size_t>(n)>=sizeof(buf)) return {};
    std::string out(buf,n);
    std::string label;
    for (unsigned char ch:event.label) {
      if (!ch) break;
      if (ch<32 || ch==127) return out;
      if (ch=='"' || ch=='\\') label+='\\';
      label+=char(ch);
    }
    if (!label.empty() && out.size()+label.size()+11<=255) {
      out.pop_back();
      out+=",\"actor\":\""+label+"\"}";
    }
    return out;
  }
};

enum class Load { FOUND, EMPTY, ERROR };

// The store commits one key atomically. Acknowledgement is the only cursor.
// Scanning consecutive slots recovers a write interrupted before RAM advances.
template<typename Store, size_t Capacity = 128> class HistoryQueue {
 public:
  explicit HistoryQueue(Store &store) : store_(store) {}
  bool restore() {
    ready_ = false;
    uint64_t ack = 0;
    if (store_.read("ack", ack) == Load::ERROR || ack >= UINT64_MAX - Capacity) return false;
    first_ = next_ = ack + 1;
    bool gap = false;
    for (size_t i = 0; i < Capacity; ++i) {
      Delivery item{};
      char key[16];
      slot_(first_ + i, key);
      Load result = store_.read(key, item);
      if (result == Load::ERROR) return false;
      if (result == Load::EMPTY || item.sequence <= ack) {
        gap = true;
        continue;
      }
      if (gap || item.sequence != next_ || !item.event.timestamp) return false;
      ++next_;
    }
    return ready_ = true;
  }
  bool can_append() const { return ready_ && next_ - first_ < Capacity && next_ < UINT64_MAX; }
  size_t available() const { return ready_ ? Capacity - size() : 0; }
  size_t size() const { return next_ - first_; }
  bool append(const HistoryRecord &record) {
    if (!can_append() || !record.timestamp) return false;
    char key[16];
    slot_(next_, key);
    if (!store_.write(key, Delivery{next_, record})) {
      ready_ = false;
      return false;
    }
    ++next_;
    return true;
  }
  bool peek(Delivery &head) {
    if (!ready_ || first_ == next_) return false;
    char key[16];
    slot_(first_, key);
    if (store_.read(key, head) != Load::FOUND || head.sequence != first_ || !head.event.timestamp) {
      ready_ = false;
      return false;
    }
    return true;
  }
  bool acknowledge(const std::string &id) {
    if (!ready_ || first_ == next_ || id != std::to_string(first_)) return false;
    if (!store_.write("ack", first_)) {
      ready_ = false;
      return false;
    }
    ++first_;
    return true;
  }
  bool ready() const { return ready_; }

 private:
  static void slot_(uint64_t seq, char (&key)[16]) {
    std::snprintf(key, sizeof(key), "r%u", static_cast<unsigned>(seq % Capacity));
  }
  Store &store_;
  uint64_t first_{1}, next_{1};
  bool ready_{false};
};

}  // namespace esphome::schlage_sense
