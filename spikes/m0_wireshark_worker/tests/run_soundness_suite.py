#!/usr/bin/env python3
"""
Differential Soundness & Match Parity Verification Suite for Milestone 0 Spike 1.

Verifies against compiled v5.0.1 tshark across 75+ adversarial display filters that:
  1) Zero false negatives:  TSharkMatches(F) <= Upper(F)
  2) 100% match parity:     PacketideMatches(F) == TSharkMatches(F)
"""

import ast
import os
import re
import subprocess
import sys
import tempfile

SPIKE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILD_DIR = os.path.join(SPIKE_DIR, "_ws_build")
TSHARK_BIN = os.path.join(BUILD_DIR, "run", "tshark")
WORKER_BIN = os.path.join(BUILD_DIR, "run", "packetide-worker")

# Each entry: (filter_expr, ref_frame_or_None, extra_opts, expect_nonempty_matches, expect_pruned_lt_total)
TEST_CASES = [
    # 1-15: Core protocols, PINOs, expert/malformed, comments, darwin
    ("dns", None, [], True, True),
    ("mdns", None, [], True, True),
    ('dns.qry.name == "printer.local"', None, [], True, True),
    ('dns.qry.name == "example.com"', None, [], True, True),
    ("samr", None, [], True, True),
    ("nfs", None, [], True, True),
    ("darwin", None, [], False, False),
    ("frame.darwin", None, [], True, False),
    ("frame.darwin.sc == 1", None, [], True, False),
    ("frame.darwin.process_info.pid == 4242", None, [], True, False),
    ("frame.process.pid == 4242", None, [], True, False),
    ('frame.comment contains "beacon"', None, [], True, False),
    ("_ws.expert", None, [], True, False),
    ("dns.response_missing", None, [], True, True),
    ("_ws.malformed", None, [], True, True),

    # 16-23: Field references (${...}) & --ref-frame / --selected-frame parity
    ("${tcp.srcport} == udp.srcport", 1, [], True, True),
    ("${frame.time_relative} == frame.time_relative", 3, [], True, False),
    ("${frame.time_relative} < frame.time_relative", 2, [], True, False),
    ("${frame.time_relative} < frame.time_relative", 3, [], True, False),
    ("${frame.time_delta_displayed} == frame.time_delta_displayed", 3, [], False, False),
    ("${frame.time_delta_displayed} == frame.time_delta_displayed || frame.number == 1", 3, [], True, False),
    ("${frame.time_delta} == frame.time_delta", 3, [], True, False),
    ("${frame.len} == frame.len", 4, [], True, False),

    # 24-48: Operators, negation, XOR, sets, slices, columns, functions
    ("tcp.port != 80", None, [], True, True),
    ("tcp.port !== 80", None, [], True, True),
    ("!(tcp.port == 80)", None, [], True, False),
    ("dns ^^ mdns", None, [], True, True),
    ("tcp.flags & 0x02 == 0", None, [], True, True),
    ("!(tcp.flags & 0x02)", None, [], True, False),
    ("min(ip.ttl, tcp.port) == 80", None, [], True, False),
    ("ip.src != ip.dst", None, [], True, True),
    ("tcp.port in {80, 443}", None, [], True, True),
    ("tcp.port not in {80, 443}", None, [], True, True),
    ("ip.ttl === 64", None, [], True, True),
    ('_ws.col.protocol == "DNS"', None, [], True, False),
    ("eth[0:6] == 66:77:88:99:aa:bb", None, [], True, False),
    ("ip[0:2] == 45:00", None, [], True, True),
    ("icmp && tcp", None, [], True, True),
    ("ipv6 && tcp.port == 80", None, [], True, True),
    ("tcp && !(tcp.port == 80)", None, [], True, True),
    (r'dns.qry.name matches r".*\.local$"', None, [], True, True),
    ("len(udp.payload) > 0", None, [], True, False),
    ("count(tcp.port) == 2", None, [], True, False),
    ("tcp.port == 80 || udp.port == 2049", None, [], True, False),
    ("tcp.port == 80 || nfs", None, [], True, True),
    ("dcerpc && !samr", None, [], True, True),
    ("frame.time_delta >= 0", None, [], True, False),
    ('upper(dns.qry.name) == "PRINTER.LOCAL"', None, [], True, False),

    # 49-53: Postdissectors (--enable-protocol + -o pref overrides)
    ("communityid", None, [], False, False),
    ("communityid.hash", None, ["--enable-protocol", "communityid"], True, False),
    ('communityid.hash contains "1:"', None, ["--enable-protocol", "communityid"], True, False),
    (
        'communityid.hash contains "1:"',
        None,
        ["--enable-protocol", "communityid", "-o", "communityid.do_base64:FALSE"],
        True,
        False,
    ),
    (
        'communityid.hash ~ "^1:[0-9a-f]{40}$"',
        None,
        ["--enable-protocol", "communityid", "-o", "communityid.do_base64:FALSE"],
        True,
        False,
    ),

    # 54-64: VLAN, IPv4 fragmentation/reassembly, TCP/HTTP reassembly, -o overrides
    ("vlan", None, [], True, True),
    ("vlan.id == 100", None, [], True, True),
    ("eth.type == 0x8100", None, [], True, False),
    ("eth.type == 0x8100 && vlan", None, [], True, True),
    ("ip.reassembled_in == 17", None, [], True, False),
    ("ip.flags.mf == 1", None, [], True, False),
    ("ip.frag_offset > 0", None, [], True, False),
    ("udp.port == 7777", None, [], True, True),
    ("udp.port == 7777", None, ["-o", "ip.defragment:FALSE"], True, True),
    ("http", None, [], True, True),
    ('http.request.uri == "/index.html"', None, [], True, True),
    ("tcp.reassembled.length > 0", None, [], True, True),
    ('http.request.uri == "/index.html"', None, ["-o", "tcp.desegment_tcp_streams:FALSE"], True, True),

    # 65-69: Tunneling (IP-in-IP & VXLAN) and occurrence indexing (#1, #2)
    ("ip.addr#2 == 192.168.10.1", None, [], True, False),
    ("ip.addr#1 == 10.0.0.1 && ip.addr#2 == 172.16.0.1", None, [], True, False),
    ("vxlan.vni == 42", None, [], True, True),
    ("udp.port#1 == 4789", None, [], True, True),
    ("udp.port#2 == 5555", None, [], True, True),

    # 70-82: Raw byte @ operator, all/any quantifiers, ~ regex, ssl alias, arithmetic
    ("@dns.qry.name == 07:70:72:69:6e:74:65:72:05:6c:6f:63:61:6c:00", None, [], True, True),
    ("all tcp.port > 0", None, [], True, True),
    ("any ip.addr == 10.0.0.1", None, [], True, False),
    ("all ip.ttl == 64", None, [], True, False),
    (r'dns.qry.name ~ r"^printer\."', None, [], True, True),
    ("ssl", None, [], True, True),
    ("tls", None, [], True, True),
    ("tcp.dstport + 1 == 81", None, [], True, True),
    ("tcp.dstport - 80 == 0", None, [], True, True),
    ("tcp.dstport * 2 == 160", None, [], True, True),
    ("tcp.dstport / 2 == 40", None, [], True, True),
    ("tcp.dstport % 10 == 0", None, [], True, True),
    ("tcp.flags & 0x18", None, [], True, True),
    ("frame.len + 4 > 100", None, [], True, False),
]


def run_tshark(pcap_path: str, filter_expr: str, ref_frame: int | None, extra_opts: list[str]) -> list[int]:
    cmd = [TSHARK_BIN, "-2", "-r", pcap_path]
    if ref_frame is not None:
        cmd.extend(["--selected-frame", str(ref_frame)])
    cmd.extend(extra_opts)
    cmd.extend(["-Y", filter_expr, "-T", "fields", "-e", "frame.number"])
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"tshark failed ({res.returncode}) for {filter_expr!r}:\n{res.stderr}")
    frames = []
    for line in res.stdout.splitlines():
        line = line.strip()
        if line:
            frames.append(int(line))
    return frames


def run_worker(pcap_path: str, filter_expr: str, ref_frame: int | None, extra_opts: list[str]) -> tuple[list[int], list[int]]:
    cmd = [WORKER_BIN, "--pcap", pcap_path, "--filter", filter_expr]
    if ref_frame is not None:
        cmd.extend(["--ref-frame", str(ref_frame)])
    cmd.extend(extra_opts)
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"packetide-worker failed ({res.returncode}) for {filter_expr!r}:\n{res.stderr}")
    upper_m = re.search(r"^UPPER_FRAMES:\s*(\[.*\])\s*$", res.stdout, re.MULTILINE)
    match_m = re.search(r"^MATCH_FRAMES:\s*(\[.*\])\s*$", res.stdout, re.MULTILINE)
    if not upper_m or not match_m:
        raise RuntimeError(f"Unexpected packetide-worker output for {filter_expr!r}:\n{res.stdout}\n{res.stderr}")
    upper_frames = ast.literal_eval(upper_m.group(1))
    match_frames = ast.literal_eval(match_m.group(1))
    return upper_frames, match_frames


def main() -> int:
    if not os.path.exists(TSHARK_BIN):
        print(f"ERROR: tshark not found at {TSHARK_BIN}", file=sys.stderr)
        return 1
    if not os.path.exists(WORKER_BIN):
        print(f"ERROR: packetide-worker not found at {WORKER_BIN}", file=sys.stderr)
        return 1

    gen_script = os.path.join(SPIKE_DIR, "tests", "generate_fixture.py")

    with tempfile.TemporaryDirectory(prefix="packetide_m0_") as tmpdir:
        fixture_pcap = os.path.join(tmpdir, "fixture.pcapng")
        subprocess.run([sys.executable, gen_script, fixture_pcap], check=True)

        all_tshark = run_tshark(fixture_pcap, "frame", None, [])
        total_frames = len(all_tshark)
        print(f"Fixture {fixture_pcap}: {total_frames} frames, running {len(TEST_CASES)} adversarial filters")

        failures = 0
        for idx, (fexpr, ref_frame, extra_opts, expect_nonempty, expect_pruned) in enumerate(TEST_CASES, 1):
            tshark_matches = run_tshark(fixture_pcap, fexpr, ref_frame, extra_opts)
            upper_frames, worker_matches = run_worker(fixture_pcap, fexpr, ref_frame, extra_opts)

            t_set = set(tshark_matches)
            u_set = set(upper_frames)

            fn_frames = sorted(t_set - u_set)
            parity_ok = worker_matches == tshark_matches
            sound_ok = len(fn_frames) == 0
            nonempty_ok = (not expect_nonempty) or (len(tshark_matches) > 0)
            pruned_ok = (not expect_pruned) or (len(upper_frames) < total_frames)

            status = "PASS" if (sound_ok and parity_ok and nonempty_ok and pruned_ok) else "FAIL"
            opts_tag = f" opts={extra_opts}" if extra_opts else ""
            ref_tag = f" ref={ref_frame}" if ref_frame is not None else ""
            print(
                f"[{idx:02d}/{len(TEST_CASES):02d}] {status} | filter={fexpr!r}{ref_tag}{opts_tag} "
                f"| upper={len(upper_frames)}/{total_frames} "
                f"| match={worker_matches} | tshark={tshark_matches}"
            )
            if not sound_ok:
                print(f"   FALSE NEGATIVE: TSharkMatches \\ Upper = {fn_frames}")
            if not parity_ok:
                print(f"   PARITY MISMATCH: worker={worker_matches} != tshark={tshark_matches}")
            if not nonempty_ok:
                print("   EMPTY MATCH SET (fixture did not trigger expected match)")
            if not pruned_ok:
                print(f"   NOT PRUNED: expected len(Upper) < {total_frames}, got {len(upper_frames)}")

            if status != "PASS":
                failures += 1

        print(f"\nSummary: {len(TEST_CASES) - failures}/{len(TEST_CASES)} passed, {failures} failed")
        return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
