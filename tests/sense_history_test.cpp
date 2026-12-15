#include "../components/schlage_sense/history_queue.h"
#include "../components/schlage_sense/history_delivery.h"
#include <cassert>
#include <map>
#include <vector>
#include <iostream>
using namespace esphome::schlage_sense;

struct Store {
  std::map<std::string, std::vector<unsigned char>> entries;
  bool fail_after_write = false;
  template<typename T> Load read(const char *key, T &value) {
    auto it = entries.find(key);
    if (it == entries.end()) return Load::EMPTY;
    if (it->second.size() != sizeof(T)) return Load::ERROR;
    std::memcpy(&value, it->second.data(), sizeof(T));
    return Load::FOUND;
  }
  template<typename T> bool write(const char *key, const T &value) {
    auto &data = entries[key];
    data.resize(sizeof(T));
    std::memcpy(data.data(), &value, sizeof(T));
    return !fail_after_write;
  }
};

struct Sensor {
  std::vector<std::string> updates;
  void publish_state(const char *s) { updates.emplace_back(s); }
};

void test_delivery() {
  Store nvs;
  Sensor sensor, status;
  using Channel = HistoryDelivery<Store, Sensor, 2>;
  Channel channel(nvs, sensor, status);
  assert(channel.start() && sensor.updates.back() == "idle");
  assert(channel.append({1, 4, {}, {}}));
  std::string first = sensor.updates.back();
  assert(channel.append({1, 3, {}, {}}));
  assert(sensor.updates.size() == 2 && !channel.can_read());
  assert(!channel.acknowledge("2") && !channel.acknowledge("01"));
  Channel reboot(nvs, sensor, status);
  assert(reboot.start() && sensor.updates.back() == first);
  assert(reboot.acknowledge("1") && sensor.updates.back() != first);
  assert(!reboot.acknowledge("1") && reboot.can_read());
  assert(reboot.acknowledge("2") && sensor.updates.back() == "idle");
}

int main() {
  test_delivery();
  Store disk;
  using Queue = HistoryQueue<Store, 6>;
  Queue q(disk);
  assert(q.restore());
  const unsigned offsets[] = {0,2,5,6,29,32};
  const unsigned types[] = {4,3,4,3,7,6};
  uint32_t start = 1797145304;
  for (int i = 0; i < 6; i++) {
    assert(q.append({start + offsets[i], types[i], {}, {}}));
  }
  assert(!q.can_append() && !q.append({start,4,{},{}}));
  for (unsigned i = 0; i < 6; i++) {
    Queue reboot(disk);
    Delivery d{};
    assert(reboot.restore() && reboot.size() == 6-i && reboot.peek(d));
    assert(d.sequence == i+1 && d.event.timestamp == start+offsets[i] && d.event.type == types[i]);
    assert(!reboot.acknowledge(std::to_string(i+2)));
    assert(!reboot.acknowledge(std::to_string(i)));
    std::cout << d.json() << '\n';
    assert(reboot.acknowledge(std::to_string(i+1)));
    assert(!reboot.acknowledge(std::to_string(i+1)));
  }
  assert(q.restore() && q.size() == 0);
  HistoryRecord event{start+40, 4, {}, {}};
  disk.fail_after_write = true;
  assert(!q.append(event) && !q.ready());
  disk.fail_after_write = false;
  assert(q.restore() && q.size() == 1 && q.append(event));
  Delivery d{};
  assert(q.peek(d) && d.sequence == 7);
  disk.fail_after_write = true;
  assert(!q.acknowledge("7") && !q.ready());
  disk.fail_after_write = false;
  assert(q.restore() && q.size() == 1 && q.peek(d) && d.sequence == 8);
  assert(q.append(event));
  disk.entries.erase("r2");
  assert(!q.restore());
  Delivery longest{UINT64_MAX, {UINT32_MAX,UINT32_MAX,{},{}}};
  longest.event.actor.fill(255);
  longest.event.related.fill(255);
  auto named=longest;
  std::memcpy(named.event.label.data(),"A\"B",3);
  assert(named.json().find("\"actor\":\"A\\\"B\"")!=std::string::npos);
  assert(longest.json().size() > 0 && longest.json().size() <= 255);
}
