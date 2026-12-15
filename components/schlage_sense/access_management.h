#pragma once
#include "wire.h"
#include <array>

namespace esphome::schlage_sense {

// Adapted from schlage-uweave privet.go, session.go and PROTOCOL.md (MIT).
// Edits require the complete current entry, including its UUID. No fallback
// deletes a code when the lock refuses an update.
enum class AccessChange { ADD, ENABLE, DISABLE, REVOKE, VERIFY, ABSENT };
struct AccessEntry {
  ~AccessEntry() { wipe(uuid); wipe_text(label); volatile uint32_t *p=&pin; *p=0; }
  Bytes uuid;
  std::string label;
  uint32_t pin;
  bool blocked;
  bool scheduled;
};

enum class AccessResult {
  READY, ALREADY_SET, VERIFIED, INVALID, CONFLICT, NOT_FOUND, LAST_ACTIVE, UNSUPPORTED_SCHEDULE
};

inline bool valid_uuid(const Bytes &id) {
  return id.size() == 16 && std::any_of(id.begin(), id.end(), [](uint8_t b) { return b != 0; });
}

inline AccessResult plan_change(const std::vector<AccessEntry> &current, AccessChange change,
                                const std::string &name, const std::string &digits,
                                bool start_blocked, const Bytes &new_uuid, Bytes &out) {
  wipe(out);
  if (name.empty() || name.size() > 32 || digits.size() != 4 ||
      name.find_first_of("\r\n\t") != std::string::npos || name.find('\0') != std::string::npos)
    return AccessResult::INVALID;

  uint32_t pin = 0;
  for (char c : digits) {
    if (c < '0' || c > '9') return AccessResult::INVALID;
    pin = pin * 10 + (c - '0');
  }
  const AccessEntry *found = nullptr;
  size_t active = 0;
  for (const auto &entry : current) {
    if (!entry.blocked) ++active;
    if (entry.pin != pin && entry.label != name) continue;
    if (found || entry.pin != pin || entry.label != name) return AccessResult::CONFLICT;
    found = &entry;
  }
  if (change == AccessChange::VERIFY)
    return found && found->blocked == start_blocked ? AccessResult::VERIFIED : AccessResult::CONFLICT;
  if (change == AccessChange::ABSENT)
    return found ? AccessResult::CONFLICT : AccessResult::VERIFIED;
  bool add = change == AccessChange::ADD;
  bool block = add ? start_blocked : change == AccessChange::DISABLE;
  if (add && found)
    return found->blocked == block ? AccessResult::ALREADY_SET : AccessResult::CONFLICT;
  if (!add && !found) return AccessResult::NOT_FOUND;
  if (found && !found->blocked && active == 1 && (block || change == AccessChange::REVOKE))
    return AccessResult::LAST_ACTIVE;

  out.reserve(96);
  if (change == AccessChange::REVOKE) {
    out = {0xa3, 1, 8, 2, 2, 16, 0xa3, 0, 4, 1, 1, 2, 0xa1, 2};
    typed(out, 0, pin);
    return AccessResult::READY;
  }
  if (found && found->blocked == block) return AccessResult::ALREADY_SET;
  if (found && found->scheduled) return AccessResult::UNSUPPORTED_SCHEDULE;
  const Bytes &id = add ? new_uuid : found->uuid;
  if (!valid_uuid(id)) return AccessResult::INVALID;
  if (add) for (const auto &entry : current) if (entry.uuid == id) return AccessResult::CONFLICT;
  out = {0xa3, 1, 8, 2, 3, 16, 0xa3, 0, 4, 1, static_cast<uint8_t>(add ? 0 : 4), 2, 0xa4, 0};
  bstr(out, id);
  out.push_back(1);
  typed(out, 3, name.size());
  out.insert(out.end(), name.begin(), name.end());
  out.push_back(2);
  typed(out, 0, pin);
  out.push_back(5);
  out.push_back(block ? 1 : 0);
  return AccessResult::READY;
}
}  // namespace esphome::schlage_sense
