#!/usr/bin/env python3
"""
Generate a deterministic multi-protocol .pcapng fixture for Milestone 0 Spike 1
soundness and parity verification against tshark v5.0.1.
"""

import os
import struct
import sys


def pad4(data: bytes) -> bytes:
    rem = len(data) % 4
    if rem:
        return data + b"\x00" * (4 - rem)
    return data


def pcapng_option(code: int, value: bytes) -> bytes:
    return struct.pack("<HH", code, len(value)) + pad4(value)


def pcapng_block(block_type: int, body: bytes) -> bytes:
    total_len = 12 + len(body)
    assert total_len % 4 == 0
    return struct.pack("<II", block_type, total_len) + body + struct.pack("<I", total_len)


def make_shb() -> bytes:
    # SHB: byte-order magic 0x1A2B3C4D, major=1, minor=0, section_len=-1
    body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
    body += pcapng_option(0, b"")  # opt_endofopt
    return pcapng_block(0x0A0D0D0A, body)


def make_idb(link_type: int = 1, snaplen: int = 65535) -> bytes:
    # IDB: link_type=1 (Ethernet), reserved=0, snaplen=65535
    body = struct.pack("<HHI", link_type, 0, snaplen)
    body += pcapng_option(2, b"eth0")  # if_name
    body += pcapng_option(0, b"")
    return pcapng_block(0x00000001, body)


def make_legacy_dpib(pid: int, name: str) -> bytes:
    # BLOCK_TYPE_LEGACY_DPIB = 0x80000001
    body = struct.pack("<I", pid)
    body += pcapng_option(2, name.encode("utf-8"))
    body += pcapng_option(0, b"")
    return pcapng_block(0x80000001, body)


def make_epb(
    pkt: bytes,
    ts_us: int,
    iface_id: int = 0,
    comment: str | None = None,
    proc_tid: tuple[int, int] | None = None,
    darwin_pib_id: int | None = None,
    darwin_svc_code: int | None = None,
) -> bytes:
    ts_high = (ts_us >> 32) & 0xFFFFFFFF
    ts_low = ts_us & 0xFFFFFFFF
    body = struct.pack("<IIIII", iface_id, ts_high, ts_low, len(pkt), len(pkt))
    body += pad4(pkt)
    has_opts = False
    if comment is not None:
        body += pcapng_option(1, comment.encode("utf-8"))  # opt_comment
        has_opts = True
    if proc_tid is not None:
        pid, tid = proc_tid
        body += pcapng_option(8, struct.pack("<II", pid & 0xFFFFFFFF, tid & 0xFFFFFFFF))  # OPT_PKT_PROCIDTHRDID
        has_opts = True
    if darwin_pib_id is not None:
        body += pcapng_option(32769, struct.pack("<I", darwin_pib_id))  # OPT_PKT_DARWIN_PIB_ID
        has_opts = True
    if darwin_svc_code is not None:
        body += pcapng_option(32770, struct.pack("<I", darwin_svc_code))  # OPT_PKT_DARWIN_SVC_CODE
        has_opts = True
    if has_opts:
        body += pcapng_option(0, b"")
    return pcapng_block(0x00000006, body)


def checksum16(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) + data[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def eth_hdr(dst: bytes, src: bytes, ethertype: int) -> bytes:
    return dst + src + struct.pack("!H", ethertype)


def vlan_tag(vid: int, inner_ethertype: int, pcp: int = 0, dei: int = 0) -> bytes:
    tci = ((pcp & 0x7) << 13) | ((dei & 0x1) << 12) | (vid & 0x0FFF)
    return struct.pack("!HH", tci, inner_ethertype)


def ipv4_pkt(
    src_ip: bytes,
    dst_ip: bytes,
    proto: int,
    payload: bytes,
    ttl: int = 64,
    ip_id: int = 1,
    flags_frag: int = 0x4000,
    total_len_override: int | None = None,
) -> bytes:
    total_len = total_len_override if total_len_override is not None else (20 + len(payload))
    hdr_wo_csum = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, ip_id, flags_frag, ttl, proto, 0, src_ip, dst_ip)
    csum = checksum16(hdr_wo_csum)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, ip_id, flags_frag, ttl, proto, csum, src_ip, dst_ip)
    return hdr + payload


def ipv6_pkt(src_ip: bytes, dst_ip: bytes, next_hdr: int, payload: bytes, hop_limit: int = 64) -> bytes:
    hdr = struct.pack("!IHBB16s16s", 0x60000000, len(payload), next_hdr, hop_limit, src_ip, dst_ip)
    return hdr + payload


def udp_pkt_v4(src_ip: bytes, dst_ip: bytes, sport: int, dport: int, payload: bytes) -> bytes:
    length = 8 + len(payload)
    pseudo = struct.pack("!4s4sBBH", src_ip, dst_ip, 0, 17, length)
    hdr_wo_csum = struct.pack("!HHHH", sport, dport, length, 0)
    csum = checksum16(pseudo + hdr_wo_csum + payload) or 0xFFFF
    return struct.pack("!HHHH", sport, dport, length, csum) + payload


def tcp_pkt_v4(src_ip: bytes, dst_ip: bytes, sport: int, dport: int, flags: int, payload: bytes = b"", seq: int = 1000, ack: int = 0) -> bytes:
    hdr_len = 20
    data_offset = (5 << 4)
    hdr_wo_csum = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, data_offset, flags, 65535, 0, 0)
    pseudo = struct.pack("!4s4sBBH", src_ip, dst_ip, 0, 6, hdr_len + len(payload))
    csum = checksum16(pseudo + hdr_wo_csum + payload)
    return struct.pack("!HHIIBBHHH", sport, dport, seq, ack, data_offset, flags, 65535, csum, 0) + payload


def tcp_pkt_v6(src_ip: bytes, dst_ip: bytes, sport: int, dport: int, flags: int, payload: bytes = b"", seq: int = 2000, ack: int = 0) -> bytes:
    hdr_len = 20
    data_offset = (5 << 4)
    hdr_wo_csum = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, data_offset, flags, 65535, 0, 0)
    pseudo = struct.pack("!16s16sII", src_ip, dst_ip, hdr_len + len(payload), 6)
    csum = checksum16(pseudo + hdr_wo_csum + payload)
    return struct.pack("!HHIIBBHHH", sport, dport, seq, ack, data_offset, flags, 65535, csum, 0) + payload


def icmp_dest_unreach(quoted_ip_pkt: bytes) -> bytes:
    body = struct.pack("!BBHI", 3, 1, 0, 0) + quoted_ip_pkt
    csum = checksum16(body)
    return struct.pack("!BBHI", 3, 1, csum, 0) + quoted_ip_pkt


def encode_dns_name(name: str) -> bytes:
    out = bytearray()
    for label in name.split("."):
        b = label.encode("ascii")
        out.append(len(b))
        out.extend(b)
    out.append(0)
    return bytes(out)


def make_dns_query(txid: int, qname: str, qtype: int = 1, qclass: int = 1) -> bytes:
    hdr = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    q = encode_dns_name(qname) + struct.pack("!HH", qtype, qclass)
    return hdr + q


def make_dns_response(txid: int, qname: str, ip4: bytes) -> bytes:
    hdr = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0)
    q = encode_dns_name(qname) + struct.pack("!HH", 1, 1)
    a = struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4) + ip4
    return hdr + q + a


def pack_guid_le(data1: int, data2: int, data3: int, data4: bytes) -> bytes:
    return struct.pack("<IHH", data1, data2, data3) + data4


def make_dcerpc_cn_bind_samr(call_id: int = 1) -> bytes:
    samr_uuid = pack_guid_le(0x12345778, 0x1234, 0xABCD, bytes.fromhex("ef000123456789ac"))
    ndr_uuid = pack_guid_le(0x8A885D04, 0x1CEB, 0x11C9, bytes.fromhex("9fe808002b104860"))
    ctx_item = (
        struct.pack("<HBB", 0, 1, 0)
        + samr_uuid
        + struct.pack("<HH", 1, 0)
        + ndr_uuid
        + struct.pack("<I", 2)
    )
    bind_body = struct.pack("<HHIB3x", 4280, 4280, 0, 1) + ctx_item
    frag_len = 16 + len(bind_body)
    hdr = struct.pack("<BBBB4sHHI", 5, 0, 11, 0x03, b"\x10\x00\x00\x00", frag_len, 0, call_id)
    return hdr + bind_body


def make_dcerpc_cn_rqst_samr_close(call_id: int = 2) -> bytes:
    stub = b"\x00" * 20
    rqst_hdr = struct.pack("<IHH", len(stub), 0, 1)
    frag_len = 16 + len(rqst_hdr) + len(stub)
    hdr = struct.pack("<BBBB4sHHI", 5, 0, 0, 0x03, b"\x10\x00\x00\x00", frag_len, 0, call_id)
    return hdr + rqst_hdr + stub


def make_oncrpc_nfs_null(xid: int = 0x11223344) -> bytes:
    return struct.pack("!IIIIIIIIII", xid, 0, 2, 100003, 3, 0, 0, 0, 0, 0)


def make_tls_client_hello() -> bytes:
    # Minimal valid TLSv1.2 ClientHello (handshake type 1, version 0x0303)
    cipher_suites = struct.pack("!HH", 2, 0x1301)  # 1 cipher suite: TLS_AES_128_GCM_SHA256
    comp_methods = struct.pack("!BB", 1, 0)        # 1 compression method: null
    body = (
        struct.pack("!H", 0x0303)                  # client_version TLS 1.2
        + b"\xaa" * 32                             # random
        + b"\x00"                                  # session_id len = 0
        + cipher_suites
        + comp_methods
        + struct.pack("!H", 0)                     # extensions_len = 0
    )
    hs = struct.pack("!B", 1) + len(body).to_bytes(3, "big") + body
    record = struct.pack("!BHH", 22, 0x0301, len(hs)) + hs
    return record


def generate_fixture(out_path: str) -> None:
    mac_a = bytes.fromhex("001122334455")
    mac_b = bytes.fromhex("66778899aabb")
    ip_a = bytes([10, 0, 0, 1])
    ip_b = bytes([10, 0, 0, 2])
    ip_m = bytes([224, 0, 0, 251])
    ip_in_a = bytes([192, 168, 10, 1])
    ip_in_b = bytes([192, 168, 10, 2])
    ip_vx_a = bytes([172, 16, 0, 1])
    ip_vx_b = bytes([172, 16, 0, 2])
    ip6_a = bytes.fromhex("20010db8000000000000000000000001")
    ip6_b = bytes.fromhex("20010db8000000000000000000000002")

    blocks: list[bytes] = []
    blocks.append(make_shb())
    blocks.append(make_idb())
    blocks.append(make_legacy_dpib(pid=4242, name="beacon_agent"))

    ts_base = 1700000000_000000

    def add_eth_v4(proto_pkt: bytes, **epb_kw):
        nonlocal ts_base
        ts_base += 1000
        frame = eth_hdr(mac_b, mac_a, 0x0800) + proto_pkt
        blocks.append(make_epb(frame, ts_base, **epb_kw))

    def add_eth_v6(proto_pkt: bytes, **epb_kw):
        nonlocal ts_base
        ts_base += 1000
        frame = eth_hdr(mac_b, mac_a, 0x86DD) + proto_pkt
        blocks.append(make_epb(frame, ts_base, **epb_kw))

    def add_eth_vlan_v4(vid: int, proto_pkt: bytes, **epb_kw):
        nonlocal ts_base
        ts_base += 1000
        frame = eth_hdr(mac_b, mac_a, 0x8100) + vlan_tag(vid, 0x0800) + proto_pkt
        blocks.append(make_epb(frame, ts_base, **epb_kw))

    # Frame 1: IPv4 TCP port 80 SYN (srcport=54321, flags=0x02, ttl=64)
    add_eth_v4(ipv4_pkt(ip_a, ip_b, 6, tcp_pkt_v4(ip_a, ip_b, 54321, 80, 0x02, seq=100)))

    # Frame 2: IPv4 TCP port 80 ACK (srcport=54321, flags=0x10, ttl=64)
    add_eth_v4(ipv4_pkt(ip_a, ip_b, 6, tcp_pkt_v4(ip_a, ip_b, 54321, 80, 0x10, seq=101, ack=1)))

    # Frame 3: IPv6 TCP port 80 ACK
    add_eth_v6(ipv6_pkt(ip6_a, ip6_b, 6, tcp_pkt_v6(ip6_a, ip6_b, 54322, 80, 0x10, seq=200, ack=1)))

    # Frame 4: DNS Query (UDP 53)
    dns_q = make_dns_query(0xABCD, "example.com")
    add_eth_v4(ipv4_pkt(ip_a, ip_b, 17, udp_pkt_v4(ip_a, ip_b, 41000, 53, dns_q)))

    # Frame 5: DNS Response (UDP 53)
    dns_r = make_dns_response(0xABCD, "example.com", bytes([93, 184, 216, 34]))
    add_eth_v4(ipv4_pkt(ip_b, ip_a, 17, udp_pkt_v4(ip_b, ip_a, 53, 41000, dns_r)))

    # Frame 6: mDNS Query (UDP 5353) with "printer.local" -> mdns populates dns.qry.name
    mdns_q = make_dns_query(0x0000, "printer.local")
    add_eth_v4(ipv4_pkt(ip_a, ip_m, 17, udp_pkt_v4(ip_a, ip_m, 5353, 5353, mdns_q), ttl=255))

    # Frame 7: DCERPC CN Bind for SAMR over TCP port 135
    dcerpc_bind = make_dcerpc_cn_bind_samr(call_id=1)
    add_eth_v4(ipv4_pkt(ip_a, ip_b, 6, tcp_pkt_v4(ip_a, ip_b, 49152, 135, 0x18, dcerpc_bind, seq=1, ack=1)))

    # Frame 8: DCERPC CN Request calling SAMR (opnum=1 Close) over TCP port 135
    dcerpc_rqst = make_dcerpc_cn_rqst_samr_close(call_id=2)
    add_eth_v4(ipv4_pkt(ip_a, ip_b, 6, tcp_pkt_v4(ip_a, ip_b, 49152, 135, 0x18, dcerpc_rqst, seq=1 + len(dcerpc_bind), ack=1)))

    # Frame 9: ONC-RPC / NFS Call (UDP 2049, program 100003)
    nfs_call = make_oncrpc_nfs_null()
    add_eth_v4(ipv4_pkt(ip_a, ip_b, 17, udp_pkt_v4(ip_a, ip_b, 39000, 2049, nfs_call)))

    # Frame 10: UDP packet with udp.srcport == 54321 (matches frame 1's tcp.srcport)
    add_eth_v4(ipv4_pkt(ip_a, ip_b, 17, udp_pkt_v4(ip_a, ip_b, 54321, 9999, b"HELLO")))

    # Frame 11: ICMP Destination Unreachable quoting a truncated IPv4+TCP(80) packet
    quoted_tcp = ipv4_pkt(ip_a, ip_b, 6, tcp_pkt_v4(ip_a, ip_b, 55555, 80, 0x02)[:8])
    add_eth_v4(ipv4_pkt(ip_b, ip_a, 1, icmp_dest_unreach(quoted_tcp)))

    # Frame 12: TLS ClientHello on TCP port 443 with EPB opt_comment ("suspicious beacon")
    tls_ch = make_tls_client_hello()
    add_eth_v4(
        ipv4_pkt(ip_a, ip_b, 6, tcp_pkt_v4(ip_a, ip_b, 40000, 443, 0x18, tls_ch)),
        comment="suspicious beacon",
    )

    # Frame 13: Malformed / truncated packet (DNS with truncated header inside UDP) triggering _ws.expert & _ws.malformed
    truncated_dns = struct.pack("!HHHH", 0x1234, 0x0100, 1, 0)
    add_eth_v4(ipv4_pkt(ip_a, ip_b, 17, udp_pkt_v4(ip_a, ip_b, 42000, 53, truncated_dns)))

    # Frame 14: Darwin Process Info Block reference + epb_processid_threadid + comment on UDP 443
    add_eth_v4(
        ipv4_pkt(ip_a, ip_b, 17, udp_pkt_v4(ip_a, ip_b, 44444, 443, b"\x01\x02\x03\x04")),
        comment="suspicious beacon",
        proc_tid=(4242, 7),
        darwin_pib_id=0,
        darwin_svc_code=1,
    )

    # Frame 15: 802.1Q VLAN-tagged (VID=100) IPv4 UDP packet
    add_eth_vlan_v4(100, ipv4_pkt(ip_a, ip_b, 17, udp_pkt_v4(ip_a, ip_b, 5000, 5001, b"VLAN100_DATA")))

    # Frames 16 & 17: IPv4 fragmented UDP packet (id=0x5566, 32-byte payload split across 2 fragments)
    full_udp = udp_pkt_v4(ip_a, ip_b, 7777, 7778, b"FRAGMENTED_UDP_PAYLOAD_32_BYTES!")
    assert len(full_udp) == 40
    # Frag 1: 24 bytes (offset 0, MF=1 -> 0x2000)
    add_eth_v4(ipv4_pkt(ip_a, ip_b, 17, full_udp[:24], ip_id=0x5566, flags_frag=0x2000))
    # Frag 2: 16 bytes (offset 24/8 = 3, MF=0 -> 0x0003)
    add_eth_v4(ipv4_pkt(ip_a, ip_b, 17, full_udp[24:], ip_id=0x5566, flags_frag=0x0003))

    # Frames 18 & 19: Multi-segment TCP + HTTP GET reassembly on port 80
    http_seg1 = b"GET /index.html HTTP/1.1\r\n"
    http_seg2 = b"Host: example.org\r\n\r\n"
    add_eth_v4(ipv4_pkt(ip_a, ip_b, 6, tcp_pkt_v4(ip_a, ip_b, 51000, 80, 0x18, http_seg1, seq=1000, ack=1)))
    add_eth_v4(ipv4_pkt(ip_a, ip_b, 6, tcp_pkt_v4(ip_a, ip_b, 51000, 80, 0x18, http_seg2, seq=1000 + len(http_seg1), ack=1)))

    # Frame 20: IP-in-IP tunnel (outer IPv4 proto=4 -> inner IPv4 UDP)
    inner_ip = ipv4_pkt(ip_in_a, ip_in_b, 17, udp_pkt_v4(ip_in_a, ip_in_b, 1234, 4321, b"IPINIP"))
    add_eth_v4(ipv4_pkt(ip_a, ip_b, 4, inner_ip))

    # Frame 21: VXLAN tunnel (UDP dport=4789, VNI=42 -> inner Ethernet + IPv4 + UDP)
    vxlan_hdr = struct.pack("!II", 0x08000000, 42 << 8)
    inner_eth = eth_hdr(mac_b, mac_a, 0x0800) + ipv4_pkt(ip_vx_a, ip_vx_b, 17, udp_pkt_v4(ip_vx_a, ip_vx_b, 5555, 6666, b"VXLAN_INNER"))
    add_eth_v4(ipv4_pkt(ip_a, ip_b, 17, udp_pkt_v4(ip_a, ip_b, 55550, 4789, vxlan_hdr + inner_eth)))

    out_dir = os.path.dirname(os.path.abspath(out_path))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(out_path, "wb") as f:
        for blk in blocks:
            f.write(blk)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: generate_fixture.py <output_pcapng>", file=sys.stderr)
        sys.exit(1)
    out = sys.argv[1]
    generate_fixture(out)
    print(f"Generated {out}")
