# Owner operations and deployment boundary

This firmware uses the supplied MIT `owner_pairing.h` (P224 SPAKE, EAX timestamp
and authenticated token reply) and `access_management.h` (single access-code
change planner). No reset, brute force, fallback pairing or authentication bypass
is implemented. 

## Managing codes from Home Assistant

Use Settings > Devices & services > Sense Access > Configure. Enter the exact
name and four-digit PIN, including leading zeroes. Check performs a fresh read.
For Add and Check, tick Disabled for an inactive code. Disable preserves the entry,
Enable restores it and Revoke removes it. A successful change requires a second
scan that verifies the result. If the result is uncertain, check before retrying.
The form sends the PIN to the controller without storing it in HA options.

## Recovery

Use the ESPHome Python environment and pass the path to the private household
JSON file to `sense_admin.py check-backup`. After an authorized reset and successful
owner pairing, `restore-backup` adds enabled entries first, preserves disabled
entries at creation and stops on conflict or unverified results. `verify-backup`
reads each saved entry without writing. Neither operation removes unexpected
entries. Check for default codes and confirm their status before relying on the
restored list. If pairing fails, use Schlage Home to pair and restore the list
from the same backup. This fallback requires the original programming information.

## Required deployment configuration

The controller uses `spare_bedroom_sense.yaml`. The values live only in the house
secrets file (`Documents\Home Assistant\secrets.local.json`, section `esphome`);
`esphome.ps1` writes the ignored `secrets.yaml` from it before every build, and
`sense_admin.py` reads it directly. No values belong in Git. The names:

- `sense_api_key`: normal ESPHome Noise key (base64, 32 bytes).
- `sense_ota_password`: ESPHome OTA password.
- `sense_ap_password`: recovery AP password, at least eight characters.
- `sense_admin_token`: 64-character random admin token for the direct client.

The component rejects missing static API encryption, missing OTA/AP protection,
non-HA time and debug/verbose logging. Native API provisioning is compiled to
refuse plaintext or dynamically unkeyed modes. BLE pairing is still a separate
programming-code authenticated protocol; API encryption protects delivery of
that code to the board. OTA begin disconnects BLE, clears transient operations
and leaves the device paused for recovery until reboot. Queue contents persist.

For a normal build:

```powershell
.\esphome.ps1 spare_bedroom_sense compile
```

For this device the helper reads the source YAML directly and sets
`ESPHOME_BUILD_PATH` to the Linux build directory. It does not copy a secrets
file into another project's build folder. Other device handling is unchanged.

Offline builds use only generated synthetic secrets in a new isolated folder:

```sh
/home/corrin/esphome-venv/bin/python scripts/build_sense_offline.py
```

The script never opens a source secrets file. It generates random test-only API,
admin, OTA and AP values, builds a copy, and checks rejection of insecure config.
Its artifacts are **not deployment firmware**. Use real local deployment values
only in a separately authorized production build. All firmware artifacts contain
the configured transport/admin protection values and must be handled accordingly.

## Direct encrypted API

The local console supplies a separate admin token on every owner request.
The firmware verifies it over the encrypted connection and opens a single
operation window consumed in the same call. No GPIO input is required.
The radio test only checks the connection and disconnects.

Use a trusted **direct encrypted native ESPHome API client**. Never invoke these
sensitive actions via HA Developer Tools, scripts or automations: those clients
can retain service arguments in traces. The board cannot prevent a caller from
logging its own inputs. No programming code or PIN is an HA entity, status value,
configuration field or response. All service argument names below are schema
names, not secret values. No value examples are supplied.

`provision_sense_owner` arguments:

- `admin_token: string`
- `programming_code: string` (six digits, never stored in YAML or NVS)

`change_sense_access` arguments:

- `admin_token: string`
- `operation: string` (`add`, `enable`, `disable`, `revoke`)
- `name: string` (exact label, 1–32 characters)
- `digits: string` (exact four digits, preserving leading zeroes)
- `start_blocked: bool` (used only for add)

The YAML actions are synchronous and consume borrowed views of the mutable API
receive buffer. Admin tokens and sensitive arguments are explicitly zeroed on
both authorization success and failure. Pairing retains a six-byte code only
until producing its single confirmation, with a maximum lifetime of 30 seconds.
Access requests retain their input and fresh precheck entries only until planning,
refusal or expiry (maximum 60 seconds). Transient CBOR/PIN/name values are wiped.
Native protocol packets, code inputs, tokens and access-code lists are never
printed by this component. Authentication failures do not echo arguments.

`ack_sense_event(event_uid: string)` remains a nonsensitive exact-head queue ACK.
Its operation and history JSON keys are unchanged.

## Owner pairing state machine

1. Require a validated admin request, static Noise protection, no hard stop, and an empty
   dedicated OwnerStore. Existing/partial/corrupt records are not overwritten.
2. Require a valid Home Assistant epoch synchronized within five minutes. No
   fallback clock is used. Consume the window before accepting a valid request.
3. Exchange one passthrough transport handshake, then one normal pairing-start
   request. No request is retried automatically.
4. Validate the response and server P224 point; generate the randomized normal
   commitment and encrypted timestamp. Clear the programming code immediately,
   then transmit **one** confirmation. A duplicate/reordered response cannot
   generate another confirmation for that request.
5. Require a valid EAX-authenticated token response and valid bounded CAT/SAT
   macaroons. Check OwnerStore is still empty; only then save and verify tokens.
6. Disconnect, discard pairing keys and reconnect with a fresh authenticated session.
7. Claim ownership and confirm the returned claim token. Store the in-flight marker
   before sending the claim and clear it only after confirmation. An interrupted
   claim blocks automatic retries, including after a reboot.
8. Read the bolt state before starting recovery. `owner_pairing_stored_reconnect_pending`
   means storage succeeded; it does not assert authenticated lock state. Lock
   state stays unknown until the reconnect's verified state reply.

Timeout, disconnect, bad point, bad MAC, invalid tokens, storage error or rejection
clears code/key state and disables pairing retries for the boot. Error 145 also
persists a hard stop across reboot. No lock reset or replacement of the Schlage
Home pairing occurs. When the lock is already paired and returns 145, pairing
cannot complete with this path; an owner decision outside this firmware is needed.
A storage failure after the lock confirms pairing can leave the lock paired
without usable local tokens; this is reported and requires owner review, with
no automatic repeat or reset. The overall 30-second deadline is checked before transmitting a confirmation or
saving a reply, including replies arriving before the main loop runs.

## Single access-code change

Writes are absent from polling/reconnect behavior. An explicit protected API
request with a valid admin token is required for every change.

A change starts its **own fresh** ListAccessCodes check/read scan; cached identity
projections cannot authorize a write. Precheck is bounded to 30 entries, one
read per second and a 60-second operation deadline. Missing/malformed entries,
duplicate UUID/name/PIN, unsupported PIN length, incomplete pagination or expired
authorization refuses the write. Full labels/PINs exist only in the temporary
precheck buffer and are wiped before the encrypted write is sent.

The supplied planner refuses conflicting name/PIN matches, changes to the last
active code, and enable/disable of scheduled/unknown-field entries. Updates keep
the current UUID. Add generates one fresh random UUID. Revoke uses the exact PIN
only after its label/PIN entry is confirmed by the fresh scan. No operation is
converted into a delete/re-add workaround. Already-set requests send no write.

One encrypted write is sent after the precheck; its acknowledged reply is
reported as `access_change_acknowledged`, not a verified readback of the resulting
configuration. Rejection reports `access_change_declined`; a lost reply reports
`access_change_outcome_unknown`. There is no automatic resend on timeout,
disconnect, rejection, reboot or reconnect. Resolving an unknown outcome requires
an explicit new authenticated request and another fresh precheck. Background reads match keypad actor UUIDs to current labels.

## Tests and remaining limits

`bash tests/run_sense_tests.sh` runs the retained protocol, session/crypto,
BLE/NVS, history, fixed P224 owner-pair, access planner, board pairing and guarded
access-operation suites with ASan/UBSan. The fixed pairing test was supplied with
its Go cross-check. Board tests use synthetic peers/tokens and mocked BLE, API,
clock, RNG and NVS; no network or credentials are needed. Tests cover operation windows
and encryption gates, stale/missing time, input clearing, expiry, duplicate
requests, bad commitments/tokens, rejection/145, storage conflict/failure,
successful storage followed by disconnect and authenticated reconnect, all four
access operations, last-active/schedule refusal and unknown write outcomes.

Physical radio timing, real P224 cost/watchdog behavior, stock NVS migration,
power-loss behavior on hardware and actual authenticated lock responses remain
unverified. The pairing timestamp uses HA time. Timezone and DST writes are unverified. NVS
flash encryption is not enabled by this config. Four-digit access-code support
is intentional; other code lengths are refused. The fresh scan is not an atomic
lock-side compare-and-swap: concurrent app edits can race it. Sense Access verifies each change with a fresh read. More than 30 source entries are refused
for writes. History read/drain uncertainty remains as documented separately.
