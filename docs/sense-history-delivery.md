# Board history delivery

The board's authenticated GetHistory feeds the user-supplied 128-slot persistent
queue in local NVS namespace `sense_hist_v1`. Capture, storage and head publication
run on the ESP32 without a PC or HA connection. ESPHome text sensor `Pending Lock
Event` holds the oldest record unchanged until that exact head is acknowledged.
No polling, timeout, BLE reconnect or API disconnect advances the queue.

The JSON keys match `Delivery::json()` and the existing blueprint exactly:

```json
{"schema":1,"event_uid":"42","lock_timestamp":1700000000,"event_type":7,"actor_uuid":null,"related_device_uuid":null}
```

IDs are decimal strings allocated from the persisted queue sequence, not source
event enums or timestamps. Valid actor/device UUIDs are lowercase hex strings;
missing, malformed and zero UUIDs become null. Original lock timestamps are kept
in seconds, including repeated timestamps and identical consecutive records.
Keypad events can include an optional actor label from the current UUID list.
PIN fields, programming codes and tokens are excluded.

`History Queue` reports `idle`, `pending`, `full` or `storage_error`. An empty
head is the literal text `idle`. Corrupt storage leaves capture stopped rather
than resetting/erasing records. Full storage stops all further history checks
and reads. Reads request one record but reserve five free slots for the largest
supported response batch; with only 1–4 free slots capture waits for more ACKs.

Native ESPHome API user action **`ack_sense_event`** takes **`event_uid: string`**.
For this device HA normally exposes
`esphome.athom_rf_ir_remote_e1f6ac_ack_sense_event`; verify the discovered action
name when configuring the blueprint. Only the exact head's decimal string
matches: `01`, whitespace, a later ID, a duplicate old ACK and an empty string
have no effect. Commit the ACK before publishing the next persisted head.
The existing blueprint/HA files were not edited by this firmware work.

The NVS queue restores unacknowledged entries and their IDs after reboot,
including a slot committed before RAM advanced. ACK is the only durable cursor;
records are never overwritten before ACK. Storage error leaves the current head
available for diagnosis and disables further capture. Factory erase resets
sequence identity; IDs are unique within this retained queue's lifetime, not
across erased installations. The schema is the supplied binary NVS v1 layout.

## Source reads and uncertainty

Normal Go wire requests are used only after verified owner authentication:

- History check `{1:8,2:2,16:{0:3,1:0,2:{0:0}}}`.
- History read `{1:8,2:3,16:{0:3,1:1}}`.
- Identity check `{1:8,2:3,16:{0:4,1:6,2:{0:0}}}`.
- Identity read `{1:8,2:4,16:{0:4,1:5}}`.

History has a maximum of eight read RPCs per burst, at least one second apart,
then at least 30 seconds before another check. Identical consecutive records
are each committed with distinct IDs; they stop the burst and increase cooldown
from 60 seconds up to 15 minutes. This bounds a non-advancing source without
collapsing legitimate same-second events. State polls have priority. Identity
reads are capped at 30 per scan. Keypad labels require an exact UUID match.

Before each history read, commit `inflight=1` in the same history namespace.
Only after all decoded events are committed is `inflight=0` committed. Lost
replies, disconnects, malformed responses, queue-write failures or interrupted
commits leave an uncertain marker. Startup restores delivery of existing records
but pauses **further capture**, reporting
`owner_authenticated_history_capture_paused` after authentication. State polling
and ACKs continue. There is no automatic replay/read or public clear-marker
action; resolution requires review of the original source and persisted records.
Ordinary metadata/check declines back off without erasing state; error 145 still
persists a complete session stop.

The lock's read/drain/cursor semantics are not verified. If it consumes an entry
before the reply reaches the ESP32, a crash can lose that source entry despite
the marker; there is no distributed transaction with the lock. If reads replay
records, the same source event can receive multiple delivery IDs. No timestamp
or content hash can distinguish that from legitimate identical events. The
implementation therefore promises durable delivery **after queue commit**,
not gap-free or exactly-once capture from the lock. Queue capacity and the lock's
own retained-log capacity also bound outage recovery.

## Verification and deployment boundary

Offline tests cover encrypted check/read requests and replies, flat and batched
history, six events in 32 seconds including a one-second pair, same-second
identical actions, wrong/exact ACK, 128-slot full backpressure, queue reboot,
disconnect during read, failed NVS append, persistent uncertainty, empty history,
malformed timestamps, identity projection, auth errors and successful state polls
without intermediate `unknown`. Tests use synthetic data only.

Real BLE timing, source cursor/drain semantics, flash failure/power-cut behavior,
NVS retention across stock firmware migration and HA API reconnection remain
unverified. API transport security and owner pairing/provisioning remain separate
deployment work. No live action, pairing, credential access or flashing occurred.
