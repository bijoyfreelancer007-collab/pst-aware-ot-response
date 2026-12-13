#!/usr/bin/env python3
"""Convert a pcap of Modbus/TCP traffic to a CSV of Modbus messages.

Standard library only. Handles Ethernet (linktype 1) and Linux cooked capture
(linktype 113), IPv4, TCP. Each TCP payload may hold several Modbus ADUs.
TCP stream reassembly is not attempted: Modbus/TCP messages in this testbed are
far smaller than one segment. Segments whose payload does not start with a
valid MBAP header are counted and reported as 'unparsed'.

Usage: pcap2modbus.py capture.pcap out.csv
"""
import csv
import socket
import struct
import sys

FC_READS = {1, 2, 3, 4}


def packets(path):
    with open(path, "rb") as f:
        gh = f.read(24)
        magic = gh[:4]
        if magic == b"\xd4\xc3\xb2\xa1":
            endian, scale = "<", 1e-6
        elif magic == b"\xa1\xb2\xc3\xd4":
            endian, scale = ">", 1e-6
        elif magic == b"\x4d\x3c\xb2\xa1":
            endian, scale = "<", 1e-9
        elif magic == b"\xa1\xb2\x3c\x4d":
            endian, scale = ">", 1e-9
        else:
            raise SystemExit("not a classic pcap file (pcapng is not supported)")
        linktype = struct.unpack(endian + "I", gh[20:24])[0]
        while True:
            ph = f.read(16)
            if len(ph) < 16:
                return
            sec, frac, incl, _ = struct.unpack(endian + "IIII", ph)
            yield sec + frac * scale, linktype, f.read(incl)


def ip_tcp_payload(linktype, frame):
    if linktype == 1:
        if len(frame) < 14:
            return None
        etype = struct.unpack(">H", frame[12:14])[0]
        off = 14
        if etype == 0x8100:
            etype = struct.unpack(">H", frame[16:18])[0]
            off = 18
    elif linktype == 113:
        etype = struct.unpack(">H", frame[14:16])[0]
        off = 16
    else:
        return None
    if etype != 0x0800 or len(frame) < off + 20:
        return None
    ihl = (frame[off] & 0x0F) * 4
    if frame[off + 9] != 6:
        return None
    total_len = struct.unpack(">H", frame[off + 2:off + 4])[0]
    src = socket.inet_ntoa(frame[off + 12:off + 16])
    dst = socket.inet_ntoa(frame[off + 16:off + 20])
    t = off + ihl
    sport, dport = struct.unpack(">HH", frame[t:t + 4])
    flags = frame[t + 13]
    doff = (frame[t + 12] >> 4) * 4
    payload = frame[t + doff:off + total_len]
    return src, sport, dst, dport, flags, payload


def parse_adus(payload, is_request):
    out, i = [], 0
    while i + 8 <= len(payload):
        tid, pid, length, unit = struct.unpack(">HHHB", payload[i:i + 7])
        if pid != 0 or length < 2 or i + 6 + length > len(payload):
            return out, False
        pdu = payload[i + 7:i + 6 + length]
        fc = pdu[0]
        rec = {"tid": tid, "unit": unit, "fc": fc & 0x7F, "exception": 0,
               "addr": "", "count": "", "value": "", "pdu_len": len(pdu)}
        if fc & 0x80:
            rec["exception"] = pdu[1] if len(pdu) > 1 else -1
        elif is_request and len(pdu) >= 5:
            a, b = struct.unpack(">HH", pdu[1:5])
            rec["addr"] = a
            if fc in FC_READS or fc in (15, 16):
                rec["count"] = b
            if fc in (5, 6):
                rec["count"], rec["value"] = 1, b
            if fc == 16 and len(pdu) >= 6:
                n = pdu[5] // 2
                rec["value"] = "|".join(map(str, struct.unpack(f">{n}H", pdu[6:6 + 2 * n])))
        elif not is_request and fc in FC_READS and len(pdu) >= 2:
            rec["count"] = pdu[1]           # byte count in a read response
        out.append(rec)
        i += 6 + length
    return out, i == len(payload)


def main(src_path, out_path):
    n_pkts = n_msgs = n_unparsed = 0
    with open(out_path, "w", newline="") as fo:
        w = csv.writer(fo)
        w.writerow(["t", "src", "sport", "dst", "dport", "dir", "tcp_flags", "tid", "unit",
                    "fc", "exception", "addr", "count", "value", "pdu_len"])
        for ts, lt, frame in packets(src_path):
            r = ip_tcp_payload(lt, frame)
            if r is None:
                continue
            n_pkts += 1
            src, sport, dst, dport, flags, payload = r
            if dport != 502 and sport != 502:
                continue
            is_req = dport == 502
            direction = "req" if is_req else "resp"
            if not payload:
                # keep connection setup/teardown: SYN, FIN, RST carry information
                if flags & 0x07:
                    w.writerow([f"{ts:.6f}", src, sport, dst, dport, direction, flags,
                                "", "", "", "", "", "", "", 0])
                continue
            recs, clean = parse_adus(payload, is_req)
            if not clean:
                n_unparsed += 1
            for rec in recs:
                n_msgs += 1
                w.writerow([f"{ts:.6f}", src, sport, dst, dport, direction, flags,
                            rec["tid"], rec["unit"], rec["fc"], rec["exception"],
                            rec["addr"], rec["count"], rec["value"], rec["pdu_len"]])
    print(f"packets={n_pkts} modbus_messages={n_msgs} unparsed_segments={n_unparsed}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    main(sys.argv[1], sys.argv[2])
