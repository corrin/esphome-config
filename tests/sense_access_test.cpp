#include "../components/schlage_sense/access_management.h"
#include <cassert>
using namespace esphome::schlage_sense;

int main() {
  Bytes id(16,1), other(16,2), message;
  std::vector<AccessEntry> list{{id, "Test", 12, false, false}};
  auto plan = [&](AccessChange change, bool blocked = false) {
    return plan_change(list,change,"Test","0012",blocked,other,message);
  };
  assert(plan(AccessChange::ADD)==AccessResult::ALREADY_SET);
  assert(plan(AccessChange::DISABLE)==AccessResult::LAST_ACTIVE && message.empty());
  assert(plan(AccessChange::REVOKE)==AccessResult::LAST_ACTIVE);
  list.push_back({other,"Example",2345,false,false});
  assert(plan(AccessChange::DISABLE)==AccessResult::READY);
  Value update;
  assert(decode(message,update));
  const auto *args=update.get(16);
  assert(uint_is(args->get(1),4));
  assert(args->get(2)->get(0)->bytes==id && uint_is(args->get(2)->get(5),1));
  list[0].blocked=true;
  assert(plan(AccessChange::DISABLE)==AccessResult::ALREADY_SET && message.empty());
  assert(plan(AccessChange::ENABLE)==AccessResult::READY);
  Value enable;
  assert(decode(message,enable) && uint_is(enable.get(16)->get(2)->get(5),0));
  list[0].scheduled=true;
  assert(plan(AccessChange::ENABLE)==AccessResult::UNSUPPORTED_SCHEDULE && message.empty());
  assert(plan(AccessChange::REVOKE)==AccessResult::READY);
  Value revoke;
  assert(decode(message,revoke) && uint_is(revoke.get(16)->get(1),1));
  assert(uint_is(revoke.get(16)->get(2)->get(2),12));
  list[0].label="Renamed";
  assert(plan(AccessChange::REVOKE)==AccessResult::CONFLICT && message.empty());
  list.clear();
  assert(plan(AccessChange::ADD,true)==AccessResult::READY);
  Value add;
  assert(decode(message,add));
  assert(uint_is(add.get(16)->get(1),0) && uint_is(add.get(16)->get(2)->get(5),1));
  assert(plan(AccessChange::ENABLE)==AccessResult::NOT_FOUND && message.empty());
}
