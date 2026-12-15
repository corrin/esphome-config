"""Synthetic uWeave fixtures; cryptography/OpenSSL is independent of Mbed TLS.

Wire rules follow the local MIT Go library. No lock input or credentials are read.
"""
from pathlib import Path
from cryptography.hazmat.primitives import hashes, hmac, cmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
import json

def typed(t, n):
    return bytes([(t << 5) | n]) if n < 24 else bytes([(t << 5) | 24, n]) if n < 256 else bytes([(t << 5) | 25]) + n.to_bytes(2, "big")
def bs(v): return typed(2, len(v)) + v
def mac(key, v):
    h = hmac.HMAC(key, hashes.SHA256()); h.update(v); return h.finalize()
def omac(key, d, v):
    c = cmac.CMAC(algorithms.AES(key)); c.update(bytes(15) + bytes([d]) + v); return c.finalize()
def eax(key, nonce, plain, aad=b""):
    nt = omac(key, 0, nonce)
    encryptor = Cipher(algorithms.AES(key), modes.CTR(nt)).encryptor()
    ct = encryptor.update(plain) + encryptor.finalize()
    tag = bytes(a ^ b ^ c for a,b,c in zip(nt, omac(key,1,aad), omac(key,2,ct)))
    return ct + tag[:12]
client, server, tag = bytes(range(12)), bytes(range(12,24)), bytes(range(16))
sat = bs(bytes([0x81]) + bs(b"\x01") + bs(tag))
cat = bs(bytes([0x81]) + bs(b"\x02") + bs(bytes(range(16,32))))
context = b"\x01" + client + server
sat_prime_tag = mac(tag, bs(b"\x14" + bs(context)))[:16]
sat_prime = bs(bytes([0x82]) + bs(b"\x01") + bs(b"\x14") + bs(sat_prime_tag))
salt = bytes.fromhex("008a393622041f5f0fc75d97daee6e81cbbb2bc74f9ccc91e75e77a56b4a4b05")
keys = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=b"session key").derive(b"\x02" + client + server + tag)
def encrypted(sender, counter, plain): return eax(keys[:16],keys[16:] + bytes([sender]) + counter.to_bytes(3,"big"),plain)
auth = bytes.fromhex("a30105020310a2000102") + bs(cat)
state_req = bytes.fromhex("a201060203")
auth_response = bytes.fromhex("a2020311a0")
def state_response(bolt): return bytes.fromhex("a2020311a101a100a100a101a100") + bytes([bolt])
fixtures = dict(client=client, server=server, cat=cat, sat=sat, sat_prime=sat_prime, keys=keys,
    confirm=bytes.fromhex("8100010014")+server,
    auth=encrypted(1,1,auth), auth_response=encrypted(3,1,auth_response),
    state_request=encrypted(1,2,state_req), state_locked=encrypted(3,2,state_response(1)),
    state_unlocked=encrypted(3,2,state_response(0)), state_motor_jammed=encrypted(3,2,state_response(4)),
    missing_state=encrypted(3,2,auth_response), error145=encrypted(3,1,bytes.fromhex("a2020303a1041891")),
    state_poll_request=encrypted(1,3,state_req), state_poll_response=encrypted(3,3,state_response(0)))
# Synthetic history/identity records, never derived from a lock or an access code.
def uint(n): return typed(0, n) if n < 65536 else bytes([0x1a]) + n.to_bytes(4,"big")
def mapping(items): return typed(5,len(items)) + b"".join(uint(k) + v for k,v in items)
def rpc(id, result): return mapping([(2,uint(id)),(17,result)])
def event(timestamp, typ, actor=bytes(range(16)), related=bytes(range(16,32))):
    return mapping([(0,bs(actor)),(1,uint(timestamp)),(3,mapping([(0,uint(typ)),(1,bs(related))]))])
def read_event(timestamp, typ, more):
    record=event(timestamp,typ)
    # A flat history entry includes the outer moreAvailable flag.
    return bytes([0xa4]) + record[1:] + bytes([4]) + uint(more)
history_check=bytes.fromhex("a30108020210a30003010002a10000")
history_read=bytes.fromhex("a30108020310a200030101")
codes_check=bytes.fromhex("a30108020310a30004010602a10000")
codes_read=bytes.fromhex("a30108020410a200040105")
fixtures.update(
    history_check_request=encrypted(1,3,history_check),
    history_check_response=encrypted(3,3,rpc(2,mapping([(17,uint(1))]))),
    history_empty_response=encrypted(3,3,rpc(2,mapping([(17,uint(0))]))),
    history_read_request=encrypted(1,4,history_read),
    history_first=encrypted(3,4,rpc(3,mapping([(17,read_event(1700000000,4,1))]))),
    history_second=encrypted(3,5,rpc(3,mapping([(17,read_event(1700000000,3,1))]))),
    history_identical=encrypted(3,5,rpc(3,mapping([(17,read_event(1700000000,4,1))]))),
    history_last=encrypted(3,6,rpc(3,mapping([(17,read_event(1700000001,4,0))]))),
    history_batch=encrypted(3,4,rpc(3,mapping([(17,mapping([(10,event(1700000000,4)),(11,event(1700000000,4)),(4,uint(0))]))]))),
    history_invalid=encrypted(3,4,rpc(3,mapping([(17,mapping([(1,uint(0)),(3,mapping([(0,uint(4))]))]))]))),
    history_declined=encrypted(3,4,mapping([(2,uint(3)),(3,mapping([(4,uint(7))]))])),
    codes_check_request=encrypted(1,3,codes_check),
    codes_check_response=encrypted(3,3,rpc(3,mapping([(17,uint(1))]))),
    codes_read_request=encrypted(1,4,codes_read),
    # A deliberately synthetic forbidden field exercises projection and wiping.
    codes_identity=encrypted(3,4,rpc(4,mapping([(17,mapping([(0,bs(bytes(range(16)))),(1,bytes([0x64])+b"demo"),(2,uint(0)),(5,uint(1)),(10,uint(0))]))]))),
    codes_empty_response=encrypted(3,3,rpc(3,mapping([(17,uint(0))]))),
    history_poll_request=encrypted(1,5,state_req),
    history_poll_response=encrypted(3,5,state_response(1)),
    six_history_check_response=encrypted(3,3,rpc(2,mapping([(17,uint(1))]))),
)
for index,(offset,typ) in enumerate(zip([0,2,5,6,29,32],[4,3,4,3,7,6])):
    fixtures["six_event_"+str(index)]=encrypted(3,4+index,rpc(3,mapping([(17,read_event(1700000000+offset,typ,int(index!=5)))])))
for index in range(8):
    fixtures["bounded_event_"+str(index)]=encrypted(3,4+index,rpc(3,mapping([(17,read_event(1700000000+index,4,1))])))
Path(__file__).with_name("sense_fixtures.json").write_text(json.dumps({k:v.hex() for k,v in fixtures.items()},indent=2)+"\n")
header = "// Generated synthetic data by generate_sense_fixtures.py; contains no owner tokens.\n#pragma once\n#include \"../components/schlage_sense/wire.h\"\nnamespace fixtures {\n"
for k,v in fixtures.items(): header += "inline const esphome::schlage_sense::Bytes " + k + " = {" + ",".join(hex(b) for b in v) + "};\n"
Path(__file__).with_name("sense_fixtures.h").write_text(header+"}\n")
