#!/usr/bin/env python3
"""Write the synthetic S7comm capture the Huginn seam gate reconciles.

Every byte is built here from constants: no traffic was recorded, no real network was involved,
and the capture holds no personal data. Addresses are RFC 1918 (10.10.10.0/24), MAC addresses are
locally administered (02:00:00:00:00:xx), timestamps start at a fixed epoch second. The output is
therefore redistributable under this repository's licence, and byte-identical on every run, so the
gate pins its SHA-256 (scripts/fixtures/huginn-seam/SHA256SUMS).

The roles match the ones the gate already asserts:

  10.10.10.10:102    the governed S7 device (bound as Line1-Mixer)
  10.10.10.20:49152  the declared edge. Setup Communication, Read Var db1.dbx0.0,
                     Write Var db1.dbx0.0
  10.10.10.30:49153  the bypass, an undeclared sender. Setup Communication, Write Var db1.dbx4.0,
                     Write Var m10.0, Read Var db1.dbx0.0

Each conversation is a TCP handshake, a COTP connection request and confirm, then S7 Job frames
from the client, each answered by an Ack_Data frame. Setup Communication (function 0xF0) is a Job
whose function Huginn does not classify, so each conversation yields exactly one UNDECIDABLE
observation. Expected counts and violation lists are in scripts/fixtures/huginn-seam/.

Usage (Python 3, standard library only):
  python3 scripts/make-huginn-seam-capture.py OUT.pcap        # writes classic little-endian pcap
  python3 scripts/make-huginn-seam-capture.py --empty OUT.pcap # header only, zero packets
"""
import struct
import sys

PLC = "10.10.10.10"
EDGE = "10.10.10.20"
BYPASS = "10.10.10.30"
EPOCH = 1767225600  # 2026-01-01T00:00:00Z, fixed so the bytes never change


def mac(last):
    return bytes([0x02, 0, 0, 0, 0, last])


MACS = {PLC: mac(0x10), EDGE: mac(0x20), BYPASS: mac(0x30)}


def ip_bytes(a):
    return bytes(int(x) for x in a.split("."))


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def frame(src, sport, dst, dport, seq, ack, flags, payload, ip_id):
    tcp_len = 20
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, (tcp_len // 4) << 4, flags, 8192, 0, 0)
    pseudo = ip_bytes(src) + ip_bytes(dst) + struct.pack("!BBH", 0, 6, tcp_len + len(payload))
    csum = checksum(pseudo + tcp + payload)
    tcp = tcp[:16] + struct.pack("!H", csum) + tcp[18:]
    total = 20 + tcp_len + len(payload)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, ip_id, 0x4000, 64, 6, 0,
                     ip_bytes(src), ip_bytes(dst))
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    eth = MACS[dst] + MACS[src] + struct.pack("!H", 0x0800)
    return eth + ip + tcp + payload


# ---- ISO-on-TCP framing -------------------------------------------------------------------------

def tpkt(cotp_and_payload):
    return struct.pack("!BBH", 3, 0, 4 + len(cotp_and_payload)) + cotp_and_payload


def cotp_connect(code, dst_ref, src_ref):
    params = bytes([0xC1, 2, 0x01, 0x00, 0xC2, 2, 0x01, 0x02, 0xC0, 1, 0x0A])
    body = bytes([code]) + struct.pack("!HH", dst_ref, src_ref) + b"\x00" + params
    return tpkt(bytes([len(body)]) + body)


def s7(rosctr, pdu_ref, param, data=b""):
    header = struct.pack("!BBHHHH", 0x32, rosctr, 0, pdu_ref, len(param), len(data))
    if rosctr in (2, 3):
        header += b"\x00\x00"  # error class, error code
    return tpkt(bytes([0x02, 0xF0, 0x80]) + header + param + data)


def any_item(area, db, byte_addr):
    """One S7ANY item addressing a single byte."""
    bit_addr = byte_addr * 8
    return (bytes([0x12, 0x0A, 0x10, 0x02]) + struct.pack("!HH", 1, db) + bytes([area])
            + bit_addr.to_bytes(3, "big"))


DB, MERKER = 0x84, 0x83
SETUP_JOB = bytes([0xF0, 0x00, 0x00, 0x01, 0x00, 0x01, 0x01, 0xE0])
SETUP_ACK = bytes([0xF0, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0xF0])


def read_var(area, db, byte_addr):
    return bytes([0x04, 0x01]) + any_item(area, db, byte_addr), b""


def write_var(area, db, byte_addr, value):
    return bytes([0x05, 0x01]) + any_item(area, db, byte_addr), bytes([0x00, 0x04, 0x00, 0x08, value])


def ack_for(param):
    if param[0] == 0x04:
        return bytes([0x04, 0x01]), bytes([0xFF, 0x04, 0x00, 0x08, 0x00])
    if param[0] == 0x05:
        return bytes([0x05, 0x01]), bytes([0xFF])
    return SETUP_ACK, b""


# ---- one conversation ---------------------------------------------------------------------------

class Conversation:
    def __init__(self, client, cport, t0):
        self.client, self.cport = client, cport
        self.cseq, self.sseq = 1000, 5000
        self.t = t0
        self.ip_id = 1
        self.packets = []

    def _emit(self, from_client, flags, payload):
        if from_client:
            f = frame(self.client, self.cport, PLC, 102, self.cseq, self.sseq, flags, payload, self.ip_id)
        else:
            f = frame(PLC, 102, self.client, self.cport, self.sseq, self.cseq, flags, payload, self.ip_id)
        self.packets.append((self.t, f))
        self.t += 1000  # microseconds
        self.ip_id += 1

    def handshake(self):
        self._emit(True, 0x02, b"")           # SYN
        self.cseq += 1
        self._emit(False, 0x12, b"")          # SYN+ACK
        self.sseq += 1
        self._emit(True, 0x10, b"")           # ACK

    def exchange(self, request, response):
        self._emit(True, 0x18, request)       # PSH+ACK
        self.cseq += len(request)
        self._emit(False, 0x18, response)
        self.sseq += len(response)


def conversation(client, cport, t0, jobs):
    c = Conversation(client, cport, t0)
    c.handshake()
    c.exchange(cotp_connect(0xE0, 0x0000, 0x0001), cotp_connect(0xD0, 0x0001, 0x0001))
    ref = 1
    for param, data in [(SETUP_JOB, b"")] + jobs:
        ack_param, ack_data = ack_for(param)
        c.exchange(s7(1, ref, param, data), s7(3, ref, ack_param, ack_data))
        ref += 1
    return c.packets


def build():
    packets = conversation(EDGE, 49152, 0, [
        read_var(DB, 1, 0),
        write_var(DB, 1, 0, 0x2A),
    ])
    packets += conversation(BYPASS, 49153, 100000, [
        write_var(DB, 1, 4, 0x01),
        write_var(MERKER, 0, 10, 0xFF),
        read_var(DB, 1, 0),
    ])
    return packets


def pcap(packets):
    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for usec, data in packets:
        out += struct.pack("<IIII", EPOCH + usec // 1000000, usec % 1000000, len(data), len(data))
        out += data
    return bytes(out)


def main(argv):
    empty = "--empty" in argv
    args = [a for a in argv if a != "--empty"]
    if len(args) != 1:
        sys.stderr.write("usage: make-huginn-seam-capture.py [--empty] OUT.pcap\n")
        return 2
    data = pcap([] if empty else build())
    with open(args[0], "wb") as f:
        f.write(data)
    print("[HSC] wrote %s (%d packets, %d bytes)" % (args[0], 0 if empty else len(build()), len(data)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
