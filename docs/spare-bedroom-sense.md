# Spare Bedroom Athom

The deployed ESPHome Bluetooth proxy lets Home Assistant own the Schlage
Sense pairing. Keep the ESPHome API and OTA secrets in the local secrets
file. The board stores its Wi-Fi settings in flash. Use an OTA application
image to preserve them.

`spare_bedroom_sense.yaml` builds a standalone controller that competes
with Home Assistant for the lock connection. Use the following configuration
for the proxy.

```yaml
# host: athom-rf-ir-remote-e1f6ac.corrin.cmeconnect.com
esphome:
  name: athom-rf-ir-remote-e1f6ac
  friendly_name: Spare Bedroom Sense
  min_version: 2026.11.1
esp32:
  board: esp32dev
  flash_size: 8MB
  flash_mode: dio
  framework:
    type: esp-idf
logger:
  baud_rate: 0
  level: INFO
api:
  batch_delay: 0ms
  encryption:
    key: !secret sense_api_key
  reboot_timeout: 0s
ota:
  - platform: esphome
    password: !secret sense_ota_password
wifi:
  domain: .corrin.cmeconnect.com
  ap:
    password: !secret sense_ap_password
  reboot_timeout: 0s
captive_portal:
esp32_ble_tracker:
bluetooth_proxy:
  active: true
```

## Standalone controller reference

Target: Athom RF IR Remote ESP32 esp32dev, 8 MB DIO;
athom-rf-ir-remote-e1f6ac.corrin.cmeconnect.com. Lock: BE479CEN619,
SENSE31B388, public ED:A2:35:31:B3:88. Butchers Block is outside this config.

## Implementation boundary

The ESP32 runs the normal stored-owner Authenticate → GetState path, adapted
under the retained MIT license from local schlage-uweave session.go,
macaroon.go, crypto.go, packet.go and privet.go. The source checkout was read
at bc0f676 with its uncommitted owner-client, state and identity changes;
it was not modified. The firmware does not require a PC or HA to run its session.

1. Load only the dedicated local `sense_owner` NVS namespace. The lock address
   must match ED:A2:35:31:B3:88. Both CAT and SAT must be bounded, structurally
   valid macaroons before any owner connection is attempted.
2. Discover RX/TX and CCCD, register indications, explicitly acknowledge CCCD=2.
3. Send uWeave v1 ConnectionRequest with packet size 20, TOKEN_SHA256 and a
   fresh 12-byte ESP RNG challenge. Require version 1 / packet 20 / 12-byte server
   random in ConnectionConfirm.
4. Append the authentication-challenge caveat to the SAT; sign it with the
   normal contextual HMAC-SHA256 rule and send SAT′. As in the Go library,
   the 16-byte server reply is a length gate, not a verified authentication MAC.
5. Derive EAX AES key/nonce base with HKDF-SHA256 and the library's fixed salt
   and `session key` context. Send the normal encrypted CAT AuthRequest.
   **Only a valid EAX-authenticated successful CAT response permits GetState.**
6. Send encrypted StateRequest; validate response type/request ID and the exact
   nested bolt property. Publish `locked` for 1,2,6 and `unlocked` for 0,5.
   Missing, malformed, unknown or motor-jammed bolt values publish `unknown`.
   Successful refreshes retain the last known state while a poll is pending.
   Battery, door state and a separate jammed indicator are not exposed yet.
7. Poll state every 30 seconds. Transport failures disconnect, erase session
   material and reconnect with a fresh handshake, with backoff of 5–300 seconds.
   Auth/tag failures and rejected authentication/state RPCs stop retries until reboot;
   ordinary history/identity RPC declines back off without discarding good state;
   error 145 also persists `halt145` in NVS and blocks reconnect after reboot.
   There is no network clear-halt action. If persisting the halt fails,
   `halt145_storage_failed` is reported and retries remain blocked in RAM.

AES, CTR, CMAC, HMAC, HKDF and zeroization use cached ESP-IDF Mbed TLS. EAX
composition, truncated 12-byte tags, sender IDs 1/3 and 24-bit counters match
Go. Counters begin at one and never wrap. No decrypted state is accepted before
tag verification. Packet payloads and tokens are not logged. Session material
is cleared on failures. Input bounds: 512 bytes/token, 2,048 bytes/message,
CBOR depth 8 / node count 256. Fragment writes are acknowledged one at a time;
indications arriving before write acknowledgement are deferred safely.

## Unpaired behavior and local provisioning

`auto_connect: false` is the configuration default. With no owner record, the
component remains `unpaired_idle`, performs no lock connection or protocol
writes, and has no persistent retries. Corrupt/mismatched owner storage blocks
connections as `owner_storage_invalid`. It does not pair or compete for the
lock's connection while the iPhone is in use.

Run `sense_admin.py radio-test` for a bounded connection check.
Owner operations require the encrypted client and a separate admin token.
See `sense-owner-operations.md`.

`OwnerStore::save()` is called only after the normal P224 Pair flow returns
EAX-authenticated valid CAT/SAT. It refuses existing or partial records and
verifies storage before disconnecting and testing the normal owner reconnect.
No programming code is persisted. Pairing failures never retry automatically;
145 remains a persistent hard stop. NVS encryption and real-radio compatibility
remain deployment review items.

`spare_bedroom_sense.yaml` requires API/OTA/AP protection and the admin token, from the
`esphome` section of the house `secrets.local.json`. See `sense-owner-operations.md` for required names,
the sensitive direct-API contract, single access-code changes and test details.

## HA interface and pending history work

ESPHome native API exposes text sensors `Sense Protocol Status`,
`Sense Lock State`, `Pending Lock Event` and `History Queue`. Lock state is
`unknown` at boot, disconnect and failed state/authentication operations. A
successful poll preserves known state while refresh/history/identity reads are
pending. There is no HA lock entity implying position before authentication.

`ack_sense_event` is a native ESPHome API user action with `event_uid: string`.
It acknowledges only the exact current head. Queue restoration and ACK handling
work without an owner BLE session. Production API encryption and OTA/AP passwords are mandatory. Sensitive owner
provisioning and access changes use separate protected native API calls and an
admin token, never HA entities or plaintext API.

Authenticated history uses the Go check+read pattern and requests one event per
read, accepting either flat records or batches up to five. Five free slots are
reserved before each read. At most eight reads per burst, one second apart,
are followed by at least a 30-second cooldown; identical consecutive records
are retained separately and trigger a 60–900-second backoff, never deduplicated
by timestamp. Checks declined by the lock back off five minutes. A durable
in-flight marker pauses capture across reboot after uncertain reads. Existing
queued records remain deliverable. See `sense-history-delivery.md` for exact
JSON, storage and failure boundaries.

The controller reads up to 30 access identities. Keypad events with an exact
actor UUID match carry the current code label. This identifies the code used,
not the individual entering it. Unknown IDs remain unnamed. PIN fields are
excluded. Stored labels may differ from names at the original event time.

## OTA and code management

ESPHome OTA, safe-mode recovery, Wi-Fi fallback AP, captive portal and BLE Improv
are retained. OTA begin disconnects BLE and pauses the session until reboot;
an OTA error leaves BLE paused so OTA recovery stays available. API and Wi-Fi disconnects do not reboot the board. The local
component has no vendor firmware updater and does not import a moving package.
Stock IR/RF and Bluetooth proxy features are not included. This is installed
ESPHome 2026.11.1 / ESP-IDF 5.5.6, not stock ESPHome 2026.8.2. Stock Wi-Fi/NVS
retention and recovery require separate target validation before deployment.

Canonical code is `components/schlage_sense`, this device's YAML, tests and docs.
For this device `esphome.ps1` builds the source YAML with a Linux build path,
so local ignored secrets resolve beside the YAML without copying another
project's secrets. Build output is disposable. Review these files as one future change;
no commit or publication was made. Keep credentials and artifacts out of Git.

```powershell
.\esphome.ps1 spare_bedroom_sense compile
```

Offline retained tests:

```sh
bash tests/run_sense_tests.sh
```

The runner uses cached Mbed TLS source for a native host crypto library, plus
mocked ESPHome/ESP-IDF BLE and NVS callbacks. `sense_session_test.cpp` covers a
published EAX known-answer vector retained by the Go library, synthetic normal
owner Authenticate/GetState, reconnect reset, tampering, error 145, malformed
SATs and unknown bolt states. `sense_component_test.cpp` covers unpaired idle,
local handshake success/timeout, CCCD=2 ordering, early indications, owner
reconnect/polling, auth hard stops, corrupt NVS and persistent 145 across boot.
`generate_sense_fixtures.py` uses Python cryptography/OpenSSL as an independent
implementation to generate the retained synthetic expected bytes; it reads no
lock input or credentials. Go itself was not run; only a Windows Go binary is
present in the source checkout. Host tests use ASan and UBSan. The retained history suite also exercises the
user-supplied queue, six records over 32 seconds, identical same-second events,
exact-head ACK, full-queue blocking, reboot, uncertain reads and failed writes.
The fake NVS implementation separates owner and history namespaces.

The live radio handshake does not verify authenticated lock responses.
