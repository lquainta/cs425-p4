# Submission Report

- Submission generated at 12/01/2026 at 17:57:30

- Machine info: Linux runnervm3lb7s 7.0.0-1020-azure #21-Ubuntu SMP PREEMPT Tue Oct 27 22:34:38 UTC 2026 x86_64 GNU/Linux

## Note to Students

Please read this report carefully before submission.
Ensure that all sections are complete and accurate.
Look for any errors in the build or test outputs.
If you find any issues, correct them before submitting.
Post any questions on the class discussion board for help.


---

## README

# P4 - Packet Capture and Analysis

- Name: Landon Quaintance
- Email: LandonQuaintance@u.boisestate.edu
- Class: CS425-001

A pcap parser written from scratch in C. It reads a capture of Ethernet frames
and walks each frame down the stack (Ethernet, then ARP or IPv4, then TCP or
UDP), verifies the IPv4 header checksum and the TCP/UDP checksums over the
pseudo header, prints one line per frame, and then prints a per-flow summary
that matches Wireshark's Conversations window.

```bash
make all
./build/release/myapp day-in-the-life.pcap      # one line per frame, then the flows
./build/release/myapp -s day-in-the-life.pcap   # only the flows
./build/release/myapp malformed.pcap | diff - malformed.txt
```

Exit codes: 0 when the whole capture was read, 1 for a bad command line, and 2
when the file cannot be read or is not a well formed pcap file. In the exit 2
case every frame before the problem is still printed, then stderr names the
problem and the frame, for example
`myapp: truncated.pcap: frame 13: record data runs past the end of the file`,
and the summary is skipped. Running with no arguments prints the usage and
exits 0. A pcapng file is reported as pcapng.

## Design

Everything in `src/lab.h` is in one of three layers, and each layer uses only
the layers above it. Every function that looks at bytes takes a pointer and a
length and never reads past that length. Multi-byte values are always built a
byte at a time with shifts (`get_be16()`, `get_be32()`, `get_le16()`,
`get_le32()`). There are no struct casts and no `ntohs()`, so byte order is
always an explicit choice and no read is ever unaligned.

**Layer 1: the pcap reader.** `pcap_open()` takes a capture that is already in
memory (a pointer and a length, with no `FILE *`) and checks the 24 byte file
header. It first looks for the pcapng block type `0a 0d 0d 0a`, so a pcapng
file gets a message that says so. Then it checks for a short header and reads
the magic number as little endian and then as big endian. That choice sets the
byte order for every later pcap header field. It also requires major version 2
and link type 1. `pcap_next()` hands out one `pcap_record` at a time, with a
pointer into the buffer, the timestamps, and the captured and original lengths.
Before it trusts a record it checks three things: that 16 bytes are left for
the record header, that the captured length is not more than the original
length, and that the captured length fits in what is left of the file. That
last check compares against `len - pos` and never adds to the position first,
so a captured length of `0xffffffff` cannot wrap around. It also keeps the
frame number, so an error can say which frame was bad. `pcap_strerror()` turns
a status into a message.

**Layer 2: header parsers.** `eth_parse()`, `arp_parse()`, `ipv4_parse()`,
`tcp_parse()` and `udp_parse()` each take a pointer and a length, fill in a
struct, and return false when the header does not fit or is not legal, using
the checks from the assignment, in its order. They do no I/O and no allocation.
Some details:

- `ipv4_parse()` also takes a `snapped` flag (captured length less than
  original length). That is the only case where a total length longer than
  the captured bytes is allowed. It records two payload lengths:
  `payload_len` (total length minus IHL × 4, from the header) and
  `payload_caplen`, the part of it that was actually captured. That is
  `min(total length, captured) - IHL × 4`, so Ethernet padding past the total
  length never becomes payload. The payload pointer is IHL × 4 bytes in, not
  20.
- `ipv4_checksum_ok()` and `ipv4_is_fragment()` (MF set or a nonzero offset)
  are separate, so the decoder can check them in the required order.
- `tcp_parse()` gets only `payload_caplen` bytes, so a header that runs into
  the padding counts as running past the captured bytes.
  `udp_parse()` also gets the IPv4 payload length from the header, so a UDP
  length can be checked against it even in a snapped frame.
- The checksum is `checksum_add()`, a running one's complement sum over big
  endian words. A trailing odd byte becomes the high half of a word padded
  with zero, and the sum is folded as it goes so it cannot overflow.
  `checksum_finish()` folds the carries in a loop, because one fold can
  produce another carry (`0x1ffff` → `0x10000` → `0x0001`), and then
  complements. `inet_checksum()` combines the two, and
  `pseudo_header_sum()` starts a TCP/UDP sum from the source, destination,
  protocol and segment length.
- `format_mac()`, `format_ipv4()` and `format_tcp_flags()` write into a
  caller's buffer of a fixed, named size (`MAC_STR_LEN`, `IPV4_STR_LEN`,
  `TCP_FLAGS_STR_LEN`).

**Layer 3: decoding and reporting.** `decode_frame()` takes one frame's
captured bytes and its original length and fills a `frame_info` with the line
to print. If the frame got a `TCP` or `UDP` line, it also fills in the flow's
protocol, addresses and ports. Malformed checks happen in the assignment's
order and the first problem wins. `len` comes from the headers (IPv4 total
length minus both header lengths for TCP, UDP length minus 8 for UDP) and
never from the frame length. The checksum status is `partial` when fewer bytes
were captured than the segment's length, `none` for a UDP checksum of 0, and
otherwise `ok` or `bad` over the pseudo header plus exactly the segment's
bytes. The `flow_table` is a dynamic array, doubled with `realloc()`, of flows
in the order they were first seen. `flow_table_add()` matches a packet in
either direction (`A:x > B:y` or `B:y > A:x`). Side A is the sender of the
first packet, and each flow adds up packets and original lengths.
`print_frame_line()` prints the frame number and the microseconds since the
first frame as seconds with six decimals, done in integer math so there is no
floating point rounding. `report_capture()` ties it all together and writes
the report to any `FILE *`, which is how the tests point it at a `tmpfile()`.

`src/main.c` does only three things: it parses the command line with
`getopt()`, reads the file into a malloc'd buffer, and calls
`report_capture()` with `stdout` and `stderr`.

## Testing

- `make check`: 83 Unity tests. Every function declared in `src/lab.h` is
  called directly by at least one test. They include:
  - **pcap files** written by a small writer in the test file, in both byte
    orders, plus files cut off inside the file header (0, 3, 7 and 23 bytes),
    inside a record header, and inside a record's data. Also tested: pcapng,
    the nanosecond magic and zero magic, version 1, link type 105, a captured
    length larger than the original length, a captured length of
    `0xffffffff`, and an empty capture.
  - **Every malformed case from Task 1**, one byte array each: a 13 byte
    Ethernet frame, short ARP, ARP with each of hardware type, protocol type,
    and both address lengths wrong, short IPv4, version 6, IHL 4, IHL past the
    capture (with and without snaplen), total length shorter than the header,
    total length longer than the capture, bad header checksum, MF set, a
    nonzero fragment offset, protocol 47, short TCP, TCP data offset 4, a TCP
    header past the capture, short UDP, UDP length 4, and a UDP length past
    the IPv4 payload.
  - **IPv4 with options** (IHL 6) carrying UDP, so the transport header
    starts at byte 24. The parser test checks the payload pointer and the
    decode test checks that the UDP checksum verifies.
  - **Ethernet padding**: a 60 byte ARP reply, a padded TCP FIN whose `len`
    is 0 and whose checksum verifies only if the padding is ignored, a padded
    UDP datagram with a 5 byte (odd) payload, and a 10 byte TCP header that
    padding would otherwise make look like 20 bytes.
  - **Snaplen**: a TCP segment from a 1514 byte frame cut to 96 bytes
    (`len=1460 cksum=partial`), and the same bytes without the snaplen
    excuse, which are malformed IPv4.
  - **Checksum**: the RFC 1071 example, an odd number of bytes (3, 1 and 0),
    and `ffff + ffff + 0001`, a sum that carries more than once.
  - **Flows**: a flow seen in both directions, then flows that differ from
    an existing one in exactly one field (protocol, or one address or port,
    in either direction), which are always new flows. Also a table that grows
    past its first allocation, and the printed summary.
  - **Whole reports** through `tmpfile()`: `malformed.pcap` must equal
    `malformed.txt` byte for byte, the little and big endian captures must
    give identical output, `-s` output, `snaplen.pcap`, `truncated.pcap`
    (exit 2, frames 1 to 12, the error on stderr, no summary), a non-pcap
    file, an empty capture, and timestamps that go backwards.
- `make report`: 100% line and branch coverage of `src/lab.c` with gcc on Onyx
  (377 lines, 178 branches) and with clang on macOS. The only exclusions are
  the two `realloc()` failure paths for the flow table.
- `make leak` / `make leak-test`: clean under AddressSanitizer with leak
  detection on Onyx. The debug build was also run under ASan on all five
  captures (truncated and malformed included) with no errors.
- `./build/release/myapp malformed.pcap | diff - malformed.txt` prints
  nothing. Builds with zero warnings on Onyx (gcc 11.5) and macOS (clang).

## Wireshark

I compared `./build/release/myapp -s day-in-the-life.pcap` against Wireshark
4.6.10's Conversations statistics (Statistics → Conversations, TCP and UDP
tabs). I gathered them with `tshark`, Wireshark's command-line form, which
uses the same dissectors and preferences:
`tshark -r day-in-the-life.pcap -q -z conv,tcp -z conv,udp`. Checksum
validation was turned on with `-o tcp.check_checksum:TRUE -o
udp.check_checksum:TRUE`, and raw sequence numbers with
`-o tcp.relative_sequence_numbers:FALSE`.

| Flow | My packets | My bytes | Wireshark packets | Wireshark bytes |
| --- | ---: | ---: | ---: | ---: |
| UDP 0.0.0.0:68 <> 255.255.255.255:67 | 2 | 684 | 2 | 684 |
| UDP 68.85.2.1:67 <> 255.255.255.255:68 | 2 | 684 | 2 | 684 |
| UDP 68.85.2.101:51334 <> 68.87.71.226:53 | 2 | 164 | 2 | 164 |
| TCP 68.85.2.101:49152 <> 64.233.169.105:80 | 13 | 4403 | 13 | 4403 |
| UDP 68.85.2.101:41337 <> 64.233.169.105:33434 | 1 | 82 | 1 | 82 |

With **Validate the TCP checksum** and **Validate the UDP checksum** turned
on, Wireshark flags exactly one frame, frame 15 ("Checksum: 0xf96c
incorrect, should be 0xf56c"). That is the one frame my program prints with
`cksum=bad`. Every UDP checksum and every other TCP checksum is good in both.
With **Relative sequence numbers** turned off, the raw Sequence Number,
Acknowledgment Number, Window and segment length for frames 10 to 22 all match
my output. For example, frame 10 is `Seq=3127851020 Win=64240 Len=0`, and
frame 16 is `Seq=2215468694 Ack=3127851098 Win=1050 Len=656`.

In `snaplen.pcap`, Wireshark shows frame 15 as "1514 bytes on wire, 96 bytes
captured", marks it "[Packet size limited during capture: HTTP truncated]",
and leaves its checksum "Unverified" even with validation on. My program
prints the same frame as `len=1460 cksum=partial`. It takes the length from
the IPv4 and TCP headers, which are complete, and refuses to judge a checksum
over bytes it does not have. The flow totals for `snaplen.pcap` are the same
as for the full capture (4403 bytes for the TCP flow), because both Wireshark
and my program count original lengths, not captured lengths.

**Disagreements.** Once each display setting was set the same way, there were
none. The packet and byte counts, the raw sequence numbers, and the bad
checksum frame all matched on the first comparison. Three things looked like
disagreements until I traced them:

- **Sequence numbers.** Wireshark shows relative numbers by default, so frame
  10 shows `Seq=0` where I print `seq=3127851020`. Turning off relative
  sequence numbers (or reading the "Sequence Number (raw)" field) makes them
  match.
- **Window.** Wireshark's Info column shows the *calculated* window, for
  example `Win=268800` for frame 14, where I print `win=1050`. Both SYNs
  carry a window scale option (WS=128 from the laptop, WS=256 from the
  server), and 1050 × 256 = 268800. The raw "Window" field in the packet
  details is 1050, which is the value the assignment asks for.
- **The checksum on frame 15.** Wireshark does not validate checksums by
  default, so at first it shows frame 15 as a normal "HTTP/1.1 200 OK". It
  only flags the frame once validation is turned on.

The two places most likely to cause a real disagreement are both handled by
using the IPv4 total length instead of the frame length. Frame 14 is a
40 byte datagram padded to a 60 byte frame. Taking the length from the frame
would print `len=6` for it, and would also put 6 bytes of padding into the
checksum and the pseudo header length, so a good segment would show
`cksum=bad`. The unit tests `test_decode_tcp_padded_frame` and
`test_decode_malformed_tcp_short_hidden_by_padding` cover this.

**Why do the first DHCP messages come from `0.0.0.0` and go to
`255.255.255.255`?** In frames 1 (Discover) and 3 (Request) the laptop has no
IP address yet, since getting one is the whole point of DHCP. So it uses
`0.0.0.0`, which means "this host on this network". It also does not know the
DHCP server's address or even what subnet it is on, so it sends to the
limited broadcast address `255.255.255.255` (UDP port 68 to port 67), and
every host on the LAN gets it, including the DHCP server in the router. The
server's Offer and ACK (frames 2 and 4, from `68.85.2.1:67`) are also sent to
`255.255.255.255:68`, because the laptop cannot accept a unicast to an address
it has not configured yet.

**The ARP request is 42 bytes and the reply is 60. Why?** Both are 14 bytes
of Ethernet header plus 28 bytes of ARP, which is 42. Ethernet requires at
least 60 bytes before the 4 byte FCS (64 on the wire), so shorter frames are
padded. The capture was taken on the laptop. Frame 6, the request, is one the
laptop sent, and it was captured before the network card padded it, so it
shows as 42 bytes. Frame 7, the reply, came from the router and had already
been padded to 60 bytes (18 bytes of zeros) by the router's card when it
arrived. The FCS is not in the capture, so it is 60 and not 64. My program
ignores the padding, since ARP is a fixed 28 bytes.

**Which frame has a bad checksum, and what did TCP do about it?** Frame 15,
the first 1460 bytes of the HTTP response (`seq=2215467234`), has
`cksum=bad`. The laptop's TCP silently dropped it, with no ACK and no error
message. Frame 16, the next 656 bytes (`seq=2215468694`), then arrived with a
good checksum but out of order. In frame 17 the laptop sent a duplicate ACK
that still says `ack=2215467234`, the byte it is still waiting for. Wireshark
shows it carries a SACK block (SLE=1461 SRE=2117, relative) telling the
server that frame 16's bytes did arrive. About 230 ms later, in frame 18, the
server retransmitted the missing segment, with the same `seq=2215467234` and
`len=1460`, and this time `cksum=ok`. That was a single duplicate ACK, not the
three that trigger fast retransmit, so this looks like the retransmission
timer firing. In frame 19 the laptop acknowledged everything at once
(`ack=2215469350` = 2215467234 + 1460 + 656), because it had kept frame 16 in
its buffer. Then the connection closes normally (frames 20 to 22).

**What is frame 24, and what made the router send it?** Frame 24 is an ICMP
message (`proto=1`) from the gateway router `68.85.2.1` to the laptop.
Wireshark decodes it as type 11, code 0: Time-to-live exceeded in transit.
Frame 23 was a traceroute probe, a UDP datagram to `64.233.169.105` port
33434 (traceroute's first port) sent with a TTL of 1. The first router on the
path decremented the TTL to 0, so it could not forward the datagram. It
dropped it and sent back an ICMP time exceeded, which tells traceroute that
`68.85.2.1` is hop 1. My program does not decode ICMP, so it prints the
generic `IPv4 68.85.2.1 > 68.85.2.101 proto=1` line.

## Known Bugs or Issues

None known. Some limitations that come from the assignment's scope:

- Only Ethernet II, ARP, IPv4, TCP and UDP are decoded. IPv6 (frame 5 of the
  capture), ICMP and any other protocol get the generic `Ethernet type=` or
  `IPv4 ... proto=` line, and fragments are not reassembled.
- Only classic pcap with microsecond timestamps is read. Nanosecond pcap
  (magic `a1b23c4d`) is rejected as a bad magic number, and pcapng is
  rejected with a message saying it is pcapng.
- The whole file is read into memory, so a very large capture needs that much
  RAM.
- On macOS, `getopt()` stops at the first non-option argument, so `-s` must
  come before the file name. Linux's glibc (Onyx, Codespaces) accepts it in
  either position.

## Experience

I enjoyed this project. While I used AI to complete it, it was fun to use the packet analyzer it made and see it actually working by comparing it to Wireshark. I had heard about packet analyzers and Wireshark before, but never actually used one. It was really interesting to see real network traffic, like the corrupted TCP segment in frame 15 being dropped and then retransmitted in frame 18.
---


## Build Output

This section was generated by running `make all` in the project root directory.

```bash
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
mkdir -p build/debug
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address -c src/main.c -o build/debug/main.c.o
mkdir -p build/debug
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address -c src/lab.c -o build/debug/lab.c.o
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address build/debug/main.c.o build/debug/lab.c.o -o build/debug/myapp_d -fsanitize=address
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
mkdir -p build/release
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion -c src/main.c -o build/release/main.c.o
mkdir -p build/release
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion -c src/lab.c -o build/release/lab.c.o
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion build/release/main.c.o build/release/lab.c.o -o build/release/myapp 
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
mkdir -p build/tests
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c src/main.c -o build/tests/main.c.o
mkdir -p build/tests
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c src/lab.c -o build/tests/lab.c.o
mkdir -p build/tests/
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c tests/lab-test.c -o build/tests/lab-test.c.o
mkdir -p build/tests/harness/
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c tests/harness/unity.c -o build/tests/harness/unity.c.o
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage build/tests/main.c.o build/tests/lab.c.o build/tests/lab-test.c.o build/tests/harness/unity.c.o -o build/tests/myapp_t -fprofile-arcs -ftest-coverage
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
mkdir -p build/debug-test
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c src/main.c -o build/debug-test/main.c.o
mkdir -p build/debug-test
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c src/lab.c -o build/debug-test/lab.c.o
mkdir -p build/debug-test/
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c tests/lab-test.c -o build/debug-test/lab-test.c.o
mkdir -p build/debug-test/harness/
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c tests/harness/unity.c -o build/debug-test/harness/unity.c.o
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address build/debug-test/main.c.o build/debug-test/lab.c.o build/debug-test/lab-test.c.o build/debug-test/harness/unity.c.o -o build/debug-test/myapp_td -fsanitize=address
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
Builds completed. You can run the application with: ./build/release/myapp
You can run the debug build with: ./build/debug/myapp_d
You can run the test build with: ./build/tests/myapp_t
You can run the debug-test build with: ./build/debug-test/myapp_td
```

---

## Coverage Report

This section was generated by running `make report` in the project root directory.

```bash
tests/lab-test.c:1393:test_byte_order_helpers:PASS
tests/lab-test.c:1395:test_pcap_little_endian:PASS
tests/lab-test.c:1396:test_pcap_big_endian:PASS
tests/lab-test.c:1397:test_pcap_header_only_is_empty_capture:PASS
tests/lab-test.c:1398:test_pcap_cut_inside_file_header:PASS
tests/lab-test.c:1399:test_pcap_pcapng_detected:PASS
tests/lab-test.c:1400:test_pcap_bad_magic:PASS
tests/lab-test.c:1401:test_pcap_bad_version:PASS
tests/lab-test.c:1402:test_pcap_bad_linktype:PASS
tests/lab-test.c:1403:test_pcap_cut_inside_record_header:PASS
tests/lab-test.c:1404:test_pcap_cut_inside_record_data:PASS
tests/lab-test.c:1405:test_pcap_caplen_larger_than_origlen:PASS
tests/lab-test.c:1406:test_pcap_huge_caplen_does_not_overflow:PASS
tests/lab-test.c:1407:test_pcap_strerror:PASS
tests/lab-test.c:1409:test_eth_parse:PASS
tests/lab-test.c:1410:test_arp_parse:PASS
tests/lab-test.c:1411:test_arp_parse_not_ipv4_over_ethernet:PASS
tests/lab-test.c:1412:test_ipv4_parse:PASS
tests/lab-test.c:1413:test_ipv4_parse_with_options:PASS
tests/lab-test.c:1414:test_ipv4_parse_ethernet_padding:PASS
tests/lab-test.c:1415:test_ipv4_parse_snapped:PASS
tests/lab-test.c:1416:test_ipv4_parse_malformed:PASS
tests/lab-test.c:1417:test_ipv4_is_fragment:PASS
tests/lab-test.c:1418:test_tcp_parse:PASS
tests/lab-test.c:1419:test_tcp_parse_malformed:PASS
tests/lab-test.c:1420:test_udp_parse:PASS
tests/lab-test.c:1421:test_udp_parse_malformed:PASS
tests/lab-test.c:1423:test_checksum_rfc1071_example:PASS
tests/lab-test.c:1424:test_checksum_odd_length:PASS
tests/lab-test.c:1425:test_checksum_carries_more_than_once:PASS
tests/lab-test.c:1426:test_checksum_of_valid_header_is_zero:PASS
tests/lab-test.c:1427:test_pseudo_header_sum:PASS
tests/lab-test.c:1429:test_format_mac:PASS
tests/lab-test.c:1430:test_format_ipv4:PASS
tests/lab-test.c:1431:test_format_tcp_flags:PASS
tests/lab-test.c:1432:test_cksum_status_str:PASS
tests/lab-test.c:1434:test_decode_malformed_ethernet:PASS
tests/lab-test.c:1435:test_decode_other_ethertype:PASS
tests/lab-test.c:1436:test_decode_arp_request_unpadded:PASS
tests/lab-test.c:1437:test_decode_arp_reply_padded:PASS
tests/lab-test.c:1438:test_decode_arp_other_op:PASS
tests/lab-test.c:1439:test_decode_malformed_arp_short:PASS
tests/lab-test.c:1440:test_decode_malformed_arp_not_ipv4_over_ethernet:PASS
tests/lab-test.c:1441:test_decode_malformed_ipv4_short:PASS
tests/lab-test.c:1442:test_decode_malformed_ipv4_version:PASS
tests/lab-test.c:1443:test_decode_malformed_ipv4_ihl_under_5:PASS
tests/lab-test.c:1444:test_decode_malformed_ipv4_ihl_past_capture:PASS
tests/lab-test.c:1445:test_decode_malformed_ipv4_total_shorter_than_header:PASS
tests/lab-test.c:1446:test_decode_malformed_ipv4_total_longer_than_capture:PASS
tests/lab-test.c:1447:test_decode_ipv4_bad_header_checksum:PASS
tests/lab-test.c:1448:test_decode_ipv4_fragment_more_fragments:PASS
tests/lab-test.c:1449:test_decode_ipv4_fragment_offset:PASS
tests/lab-test.c:1450:test_decode_ipv4_other_protocol:PASS
tests/lab-test.c:1451:test_decode_udp:PASS
tests/lab-test.c:1452:test_decode_udp_odd_length_with_padding:PASS
tests/lab-test.c:1453:test_decode_udp_over_ipv4_options:PASS
tests/lab-test.c:1454:test_decode_udp_partial_when_snapped:PASS
tests/lab-test.c:1455:test_decode_malformed_udp_short:PASS
tests/lab-test.c:1456:test_decode_malformed_udp_length_under_8:PASS
tests/lab-test.c:1457:test_decode_malformed_udp_length_past_ipv4:PASS
tests/lab-test.c:1458:test_decode_tcp:PASS
tests/lab-test.c:1459:test_decode_tcp_with_payload_and_options:PASS
tests/lab-test.c:1460:test_decode_tcp_padded_frame:PASS
tests/lab-test.c:1461:test_decode_tcp_snapped:PASS
tests/lab-test.c:1462:test_decode_tcp_no_flags:PASS
tests/lab-test.c:1463:test_decode_malformed_tcp_short:PASS
tests/lab-test.c:1464:test_decode_malformed_tcp_short_hidden_by_padding:PASS
tests/lab-test.c:1465:test_decode_malformed_tcp_offset_under_5:PASS
tests/lab-test.c:1466:test_decode_malformed_tcp_header_past_capture:PASS
tests/lab-test.c:1468:test_flow_both_directions:PASS
tests/lab-test.c:1469:test_flow_each_field_matters:PASS
tests/lab-test.c:1470:test_flow_many:PASS
tests/lab-test.c:1471:test_flow_table_print:PASS
tests/lab-test.c:1473:test_print_frame_line:PASS
tests/lab-test.c:1474:test_report_malformed_capture_matches_expected:PASS
tests/lab-test.c:1475:test_report_day_in_the_life_both_byte_orders:PASS
tests/lab-test.c:1476:test_report_summary_only:PASS
tests/lab-test.c:1477:test_report_snaplen_capture:PASS
tests/lab-test.c:1478:test_report_truncated_capture:PASS
tests/lab-test.c:1479:test_report_bad_file_header:PASS
tests/lab-test.c:1480:test_report_built_capture:PASS
tests/lab-test.c:1481:test_report_empty_capture:PASS
tests/lab-test.c:1482:test_report_bad_record_after_good_ones:PASS

-----------------------
83 Tests 0 Failures 0 Ignored 
OK
./build/tests/myapp_t
tests/lab-test.c:1393:test_byte_order_helpers:PASS
tests/lab-test.c:1395:test_pcap_little_endian:PASS
tests/lab-test.c:1396:test_pcap_big_endian:PASS
tests/lab-test.c:1397:test_pcap_header_only_is_empty_capture:PASS
tests/lab-test.c:1398:test_pcap_cut_inside_file_header:PASS
tests/lab-test.c:1399:test_pcap_pcapng_detected:PASS
tests/lab-test.c:1400:test_pcap_bad_magic:PASS
tests/lab-test.c:1401:test_pcap_bad_version:PASS
tests/lab-test.c:1402:test_pcap_bad_linktype:PASS
tests/lab-test.c:1403:test_pcap_cut_inside_record_header:PASS
tests/lab-test.c:1404:test_pcap_cut_inside_record_data:PASS
tests/lab-test.c:1405:test_pcap_caplen_larger_than_origlen:PASS
tests/lab-test.c:1406:test_pcap_huge_caplen_does_not_overflow:PASS
tests/lab-test.c:1407:test_pcap_strerror:PASS
tests/lab-test.c:1409:test_eth_parse:PASS
tests/lab-test.c:1410:test_arp_parse:PASS
tests/lab-test.c:1411:test_arp_parse_not_ipv4_over_ethernet:PASS
tests/lab-test.c:1412:test_ipv4_parse:PASS
tests/lab-test.c:1413:test_ipv4_parse_with_options:PASS
tests/lab-test.c:1414:test_ipv4_parse_ethernet_padding:PASS
tests/lab-test.c:1415:test_ipv4_parse_snapped:PASS
tests/lab-test.c:1416:test_ipv4_parse_malformed:PASS
tests/lab-test.c:1417:test_ipv4_is_fragment:PASS
tests/lab-test.c:1418:test_tcp_parse:PASS
tests/lab-test.c:1419:test_tcp_parse_malformed:PASS
tests/lab-test.c:1420:test_udp_parse:PASS
tests/lab-test.c:1421:test_udp_parse_malformed:PASS
tests/lab-test.c:1423:test_checksum_rfc1071_example:PASS
tests/lab-test.c:1424:test_checksum_odd_length:PASS
tests/lab-test.c:1425:test_checksum_carries_more_than_once:PASS
tests/lab-test.c:1426:test_checksum_of_valid_header_is_zero:PASS
tests/lab-test.c:1427:test_pseudo_header_sum:PASS
tests/lab-test.c:1429:test_format_mac:PASS
tests/lab-test.c:1430:test_format_ipv4:PASS
tests/lab-test.c:1431:test_format_tcp_flags:PASS
tests/lab-test.c:1432:test_cksum_status_str:PASS
tests/lab-test.c:1434:test_decode_malformed_ethernet:PASS
tests/lab-test.c:1435:test_decode_other_ethertype:PASS
tests/lab-test.c:1436:test_decode_arp_request_unpadded:PASS
tests/lab-test.c:1437:test_decode_arp_reply_padded:PASS
tests/lab-test.c:1438:test_decode_arp_other_op:PASS
tests/lab-test.c:1439:test_decode_malformed_arp_short:PASS
tests/lab-test.c:1440:test_decode_malformed_arp_not_ipv4_over_ethernet:PASS
tests/lab-test.c:1441:test_decode_malformed_ipv4_short:PASS
tests/lab-test.c:1442:test_decode_malformed_ipv4_version:PASS
tests/lab-test.c:1443:test_decode_malformed_ipv4_ihl_under_5:PASS
tests/lab-test.c:1444:test_decode_malformed_ipv4_ihl_past_capture:PASS
tests/lab-test.c:1445:test_decode_malformed_ipv4_total_shorter_than_header:PASS
tests/lab-test.c:1446:test_decode_malformed_ipv4_total_longer_than_capture:PASS
tests/lab-test.c:1447:test_decode_ipv4_bad_header_checksum:PASS
tests/lab-test.c:1448:test_decode_ipv4_fragment_more_fragments:PASS
tests/lab-test.c:1449:test_decode_ipv4_fragment_offset:PASS
tests/lab-test.c:1450:test_decode_ipv4_other_protocol:PASS
tests/lab-test.c:1451:test_decode_udp:PASS
tests/lab-test.c:1452:test_decode_udp_odd_length_with_padding:PASS
tests/lab-test.c:1453:test_decode_udp_over_ipv4_options:PASS
tests/lab-test.c:1454:test_decode_udp_partial_when_snapped:PASS
tests/lab-test.c:1455:test_decode_malformed_udp_short:PASS
tests/lab-test.c:1456:test_decode_malformed_udp_length_under_8:PASS
tests/lab-test.c:1457:test_decode_malformed_udp_length_past_ipv4:PASS
tests/lab-test.c:1458:test_decode_tcp:PASS
tests/lab-test.c:1459:test_decode_tcp_with_payload_and_options:PASS
tests/lab-test.c:1460:test_decode_tcp_padded_frame:PASS
tests/lab-test.c:1461:test_decode_tcp_snapped:PASS
tests/lab-test.c:1462:test_decode_tcp_no_flags:PASS
tests/lab-test.c:1463:test_decode_malformed_tcp_short:PASS
tests/lab-test.c:1464:test_decode_malformed_tcp_short_hidden_by_padding:PASS
tests/lab-test.c:1465:test_decode_malformed_tcp_offset_under_5:PASS
tests/lab-test.c:1466:test_decode_malformed_tcp_header_past_capture:PASS
tests/lab-test.c:1468:test_flow_both_directions:PASS
tests/lab-test.c:1469:test_flow_each_field_matters:PASS
tests/lab-test.c:1470:test_flow_many:PASS
tests/lab-test.c:1471:test_flow_table_print:PASS
tests/lab-test.c:1473:test_print_frame_line:PASS
tests/lab-test.c:1474:test_report_malformed_capture_matches_expected:PASS
tests/lab-test.c:1475:test_report_day_in_the_life_both_byte_orders:PASS
tests/lab-test.c:1476:test_report_summary_only:PASS
tests/lab-test.c:1477:test_report_snaplen_capture:PASS
tests/lab-test.c:1478:test_report_truncated_capture:PASS
tests/lab-test.c:1479:test_report_bad_file_header:PASS
tests/lab-test.c:1480:test_report_built_capture:PASS
tests/lab-test.c:1481:test_report_empty_capture:PASS
tests/lab-test.c:1482:test_report_bad_record_after_good_ones:PASS

-----------------------
83 Tests 0 Failures 0 Ignored 
OK
mkdir -p ./build/report/html
mkdir -p ./build/report/txt
gcovr -r . --html --html-details --exclude-directories build/tests/harness --exclude '.*main\.c$' --exclude '.*test\.c$' -o ./build/report/html/coverage_report.html
gcovr -r . --txt                 --exclude-directories build/tests/harness --exclude '.*main\.c$' --exclude '.*test\.c$'
------------------------------------------------------------------------------
                           GCC Code Coverage Report
Directory: .
------------------------------------------------------------------------------
File                                         Lines     Exec  Cover   Missing
------------------------------------------------------------------------------
src/lab.c                                      377      377   100%
------------------------------------------------------------------------------
TOTAL                                          377      377   100%
------------------------------------------------------------------------------
```

---

## Address Sanitizer Report

This section was generated by running `make leak-test` in the project root directory.

```bash
tests/lab-test.c:1393:test_byte_order_helpers:PASS
tests/lab-test.c:1395:test_pcap_little_endian:PASS
tests/lab-test.c:1396:test_pcap_big_endian:PASS
tests/lab-test.c:1397:test_pcap_header_only_is_empty_capture:PASS
tests/lab-test.c:1398:test_pcap_cut_inside_file_header:PASS
tests/lab-test.c:1399:test_pcap_pcapng_detected:PASS
tests/lab-test.c:1400:test_pcap_bad_magic:PASS
tests/lab-test.c:1401:test_pcap_bad_version:PASS
tests/lab-test.c:1402:test_pcap_bad_linktype:PASS
tests/lab-test.c:1403:test_pcap_cut_inside_record_header:PASS
tests/lab-test.c:1404:test_pcap_cut_inside_record_data:PASS
tests/lab-test.c:1405:test_pcap_caplen_larger_than_origlen:PASS
tests/lab-test.c:1406:test_pcap_huge_caplen_does_not_overflow:PASS
tests/lab-test.c:1407:test_pcap_strerror:PASS
tests/lab-test.c:1409:test_eth_parse:PASS
tests/lab-test.c:1410:test_arp_parse:PASS
tests/lab-test.c:1411:test_arp_parse_not_ipv4_over_ethernet:PASS
tests/lab-test.c:1412:test_ipv4_parse:PASS
tests/lab-test.c:1413:test_ipv4_parse_with_options:PASS
tests/lab-test.c:1414:test_ipv4_parse_ethernet_padding:PASS
tests/lab-test.c:1415:test_ipv4_parse_snapped:PASS
tests/lab-test.c:1416:test_ipv4_parse_malformed:PASS
tests/lab-test.c:1417:test_ipv4_is_fragment:PASS
tests/lab-test.c:1418:test_tcp_parse:PASS
tests/lab-test.c:1419:test_tcp_parse_malformed:PASS
tests/lab-test.c:1420:test_udp_parse:PASS
tests/lab-test.c:1421:test_udp_parse_malformed:PASS
tests/lab-test.c:1423:test_checksum_rfc1071_example:PASS
tests/lab-test.c:1424:test_checksum_odd_length:PASS
tests/lab-test.c:1425:test_checksum_carries_more_than_once:PASS
tests/lab-test.c:1426:test_checksum_of_valid_header_is_zero:PASS
tests/lab-test.c:1427:test_pseudo_header_sum:PASS
tests/lab-test.c:1429:test_format_mac:PASS
tests/lab-test.c:1430:test_format_ipv4:PASS
tests/lab-test.c:1431:test_format_tcp_flags:PASS
tests/lab-test.c:1432:test_cksum_status_str:PASS
tests/lab-test.c:1434:test_decode_malformed_ethernet:PASS
tests/lab-test.c:1435:test_decode_other_ethertype:PASS
tests/lab-test.c:1436:test_decode_arp_request_unpadded:PASS
tests/lab-test.c:1437:test_decode_arp_reply_padded:PASS
tests/lab-test.c:1438:test_decode_arp_other_op:PASS
tests/lab-test.c:1439:test_decode_malformed_arp_short:PASS
tests/lab-test.c:1440:test_decode_malformed_arp_not_ipv4_over_ethernet:PASS
tests/lab-test.c:1441:test_decode_malformed_ipv4_short:PASS
tests/lab-test.c:1442:test_decode_malformed_ipv4_version:PASS
tests/lab-test.c:1443:test_decode_malformed_ipv4_ihl_under_5:PASS
tests/lab-test.c:1444:test_decode_malformed_ipv4_ihl_past_capture:PASS
tests/lab-test.c:1445:test_decode_malformed_ipv4_total_shorter_than_header:PASS
tests/lab-test.c:1446:test_decode_malformed_ipv4_total_longer_than_capture:PASS
tests/lab-test.c:1447:test_decode_ipv4_bad_header_checksum:PASS
tests/lab-test.c:1448:test_decode_ipv4_fragment_more_fragments:PASS
tests/lab-test.c:1449:test_decode_ipv4_fragment_offset:PASS
tests/lab-test.c:1450:test_decode_ipv4_other_protocol:PASS
tests/lab-test.c:1451:test_decode_udp:PASS
tests/lab-test.c:1452:test_decode_udp_odd_length_with_padding:PASS
tests/lab-test.c:1453:test_decode_udp_over_ipv4_options:PASS
tests/lab-test.c:1454:test_decode_udp_partial_when_snapped:PASS
tests/lab-test.c:1455:test_decode_malformed_udp_short:PASS
tests/lab-test.c:1456:test_decode_malformed_udp_length_under_8:PASS
tests/lab-test.c:1457:test_decode_malformed_udp_length_past_ipv4:PASS
tests/lab-test.c:1458:test_decode_tcp:PASS
tests/lab-test.c:1459:test_decode_tcp_with_payload_and_options:PASS
tests/lab-test.c:1460:test_decode_tcp_padded_frame:PASS
tests/lab-test.c:1461:test_decode_tcp_snapped:PASS
tests/lab-test.c:1462:test_decode_tcp_no_flags:PASS
tests/lab-test.c:1463:test_decode_malformed_tcp_short:PASS
tests/lab-test.c:1464:test_decode_malformed_tcp_short_hidden_by_padding:PASS
tests/lab-test.c:1465:test_decode_malformed_tcp_offset_under_5:PASS
tests/lab-test.c:1466:test_decode_malformed_tcp_header_past_capture:PASS
tests/lab-test.c:1468:test_flow_both_directions:PASS
tests/lab-test.c:1469:test_flow_each_field_matters:PASS
tests/lab-test.c:1470:test_flow_many:PASS
tests/lab-test.c:1471:test_flow_table_print:PASS
tests/lab-test.c:1473:test_print_frame_line:PASS
tests/lab-test.c:1474:test_report_malformed_capture_matches_expected:PASS
tests/lab-test.c:1475:test_report_day_in_the_life_both_byte_orders:PASS
tests/lab-test.c:1476:test_report_summary_only:PASS
tests/lab-test.c:1477:test_report_snaplen_capture:PASS
tests/lab-test.c:1478:test_report_truncated_capture:PASS
tests/lab-test.c:1479:test_report_bad_file_header:PASS
tests/lab-test.c:1480:test_report_built_capture:PASS
tests/lab-test.c:1481:test_report_empty_capture:PASS
tests/lab-test.c:1482:test_report_bad_record_after_good_ones:PASS

-----------------------
83 Tests 0 Failures 0 Ignored 
OK
```

---

## Src Files
### lab.c

```c

#include "lab.h"

#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

/* ======================================================================== */
/* Byte order helpers                                                       */
/* ======================================================================== */

uint16_t get_be16(const uint8_t *p)
{
  return (uint16_t)(((unsigned)p[0] << 8) | (unsigned)p[1]);
}

uint32_t get_be32(const uint8_t *p)
{
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
         ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

uint16_t get_le16(const uint8_t *p)
{
  return (uint16_t)(((unsigned)p[1] << 8) | (unsigned)p[0]);
}

uint32_t get_le32(const uint8_t *p)
{
  return ((uint32_t)p[3] << 24) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[1] << 8) | (uint32_t)p[0];
}

/* ======================================================================== */
/* Layer 1: the pcap reader                                                 */
/* ======================================================================== */

static uint16_t rd16(const pcap_reader *r, const uint8_t *p)
{
  return r->big_endian ? get_be16(p) : get_le16(p);
}

static uint32_t rd32(const pcap_reader *r, const uint8_t *p)
{
  return r->big_endian ? get_be32(p) : get_le32(p);
}

pcap_status pcap_open(pcap_reader *r, const uint8_t *buf, size_t len)
{
  memset(r, 0, sizeof(*r));
  r->buf = buf;
  r->len = len;

  /* pcapng starts with the Section Header Block type 0x0a0d0d0a, which reads
   * the same in either byte order. Spot it first so the message says so. */
  if (len >= 4 && get_be32(buf) == 0x0a0d0d0au)
  {
    return PCAP_ERR_PCAPNG;
  }
  if (len < PCAP_FILE_HEADER_LEN)
  {
    return PCAP_ERR_SHORT_HEADER;
  }

  if (get_le32(buf) == PCAP_MAGIC)
  {
    r->big_endian = false;
  }
  else if (get_be32(buf) == PCAP_MAGIC)
  {
    r->big_endian = true;
  }
  else
  {
    return PCAP_ERR_MAGIC;
  }

  r->version_major = rd16(r, buf + 4);
  r->version_minor = rd16(r, buf + 6);
  r->snaplen = rd32(r, buf + 16);
  r->linktype = rd32(r, buf + 20);
  if (r->version_major != 2)
  {
    return PCAP_ERR_VERSION;
  }
  if (r->linktype != PCAP_LINKTYPE_ETHERNET)
  {
    return PCAP_ERR_LINKTYPE;
  }
  r->pos = PCAP_FILE_HEADER_LEN;
  return PCAP_OK;
}

pcap_status pcap_next(pcap_reader *r, pcap_record *rec)
{
  size_t left = r->len - r->pos;
  if (left == 0)
  {
    return PCAP_END;
  }
  r->frame++;
  if (left < PCAP_RECORD_HEADER_LEN)
  {
    return PCAP_ERR_RECORD_HEADER;
  }

  const uint8_t *h = r->buf + r->pos;
  uint32_t caplen = rd32(r, h + 8);
  uint32_t origlen = rd32(r, h + 12);
  if (caplen > origlen)
  {
    return PCAP_ERR_CAPLEN;
  }
  left -= PCAP_RECORD_HEADER_LEN;
  if (caplen > left)
  {
    return PCAP_ERR_RECORD_DATA;
  }

  rec->ts_sec = rd32(r, h);
  rec->ts_usec = rd32(r, h + 4);
  rec->caplen = caplen;
  rec->origlen = origlen;
  rec->data = h + PCAP_RECORD_HEADER_LEN;
  r->pos += PCAP_RECORD_HEADER_LEN + (size_t)caplen;
  return PCAP_OK;
}

const char *pcap_strerror(pcap_status s)
{
  switch (s)
  {
  case PCAP_OK:
    return "ok";
  case PCAP_END:
    return "end of file";
  case PCAP_ERR_SHORT_HEADER:
    return "file is shorter than the 24 byte pcap file header";
  case PCAP_ERR_PCAPNG:
    return "file is pcapng, not pcap (save it as Wireshark/tcpdump - pcap)";
  case PCAP_ERR_MAGIC:
    return "not a pcap file (bad magic number)";
  case PCAP_ERR_VERSION:
    return "unsupported pcap major version (expected 2)";
  case PCAP_ERR_LINKTYPE:
    return "link type is not Ethernet (expected 1)";
  case PCAP_ERR_RECORD_HEADER:
    return "record header runs past the end of the file";
  case PCAP_ERR_RECORD_DATA:
    return "record data runs past the end of the file";
  case PCAP_ERR_CAPLEN:
    return "captured length is larger than the original length";
  }
  return "unknown error";
}

/* ======================================================================== */
/* Layer 2: header parsers, checksum, formatting                            */
/* ======================================================================== */

bool eth_parse(const uint8_t *p, size_t len, eth_header *out)
{
  if (len < ETH_HEADER_LEN)
  {
    return false;
  }
  memcpy(out->dst, p, 6);
  memcpy(out->src, p + 6, 6);
  out->type = get_be16(p + 12);
  out->payload = p + ETH_HEADER_LEN;
  out->payload_len = len - ETH_HEADER_LEN;
  return true;
}

bool arp_parse(const uint8_t *p, size_t len, arp_packet *out)
{
  if (len < ARP_LEN)
  {
    return false;
  }
  out->htype = get_be16(p);
  out->ptype = get_be16(p + 2);
  out->hlen = p[4];
  out->plen = p[5];
  if (out->htype != 1 || out->ptype != ETHERTYPE_IPV4 || out->hlen != 6 ||
      out->plen != 4)
  {
    return false;
  }
  out->op = get_be16(p + 6);
  memcpy(out->sha, p + 8, 6);
  out->spa = get_be32(p + 14);
  memcpy(out->tha, p + 18, 6);
  out->tpa = get_be32(p + 24);
  return true;
}

bool ipv4_parse(const uint8_t *p, size_t len, bool snapped, ipv4_header *out)
{
  if (len < IPV4_MIN_HEADER_LEN)
  {
    return false;
  }
  out->version = (uint8_t)(p[0] >> 4);
  out->ihl = (uint8_t)(p[0] & 0x0f);
  if (out->version != 4 || out->ihl < 5)
  {
    return false;
  }
  out->header_len = (size_t)out->ihl * 4;
  if (out->header_len > len)
  {
    return false;
  }
  out->total_len = get_be16(p + 2);
  if (out->total_len < out->header_len)
  {
    return false;
  }
  if (out->total_len > len && !snapped)
  {
    return false;
  }

  uint16_t frag = get_be16(p + 6);
  out->tos = p[1];
  out->id = get_be16(p + 4);
  out->dont_fragment = (frag & 0x4000u) != 0;
  out->more_fragments = (frag & 0x2000u) != 0;
  out->frag_offset = (uint16_t)(frag & 0x1fffu);
  out->ttl = p[8];
  out->protocol = p[9];
  out->checksum = get_be16(p + 10);
  out->src = get_be32(p + 12);
  out->dst = get_be32(p + 16);
  out->header = p;
  out->payload = p + out->header_len;
  out->payload_len = out->total_len - out->header_len;
  /* Bytes past the total length are Ethernet padding, not payload. */
  size_t end = out->total_len < len ? out->total_len : len;
  out->payload_caplen = end - out->header_len;
  return true;
}

bool ipv4_checksum_ok(const ipv4_header *ip)
{
  return inet_checksum(ip->header, ip->header_len) == 0;
}

bool ipv4_is_fragment(const ipv4_header *ip)
{
  return ip->more_fragments || ip->frag_offset != 0;
}

bool tcp_parse(const uint8_t *p, size_t len, tcp_header *out)
{
  if (len < TCP_MIN_HEADER_LEN)
  {
    return false;
  }
  out->data_offset = (uint8_t)(p[12] >> 4);
  out->header_len = (size_t)out->data_offset * 4;
  if (out->data_offset < 5 || out->header_len > len)
  {
    return false;
  }
  out->src_port = get_be16(p);
  out->dst_port = get_be16(p + 2);
  out->seq = get_be32(p + 4);
  out->ack = get_be32(p + 8);
  out->flags = p[13];
  out->window = get_be16(p + 14);
  out->checksum = get_be16(p + 16);
  out->urgent = get_be16(p + 18);
  return true;
}

bool udp_parse(const uint8_t *p, size_t len, size_t ip_payload_len, udp_header *out)
{
  if (len < UDP_HEADER_LEN)
  {
    return false;
  }
  out->length = get_be16(p + 4);
  if (out->length < UDP_HEADER_LEN || out->length > ip_payload_len)
  {
    return false;
  }
  out->src_port = get_be16(p);
  out->dst_port = get_be16(p + 2);
  out->checksum = get_be16(p + 6);
  return true;
}

uint32_t checksum_add(uint32_t sum, const uint8_t *p, size_t len)
{
  size_t i = 0;
  for (; i + 1 < len; i += 2)
  {
    sum += get_be16(p + i);
    /* Fold as we go so a long buffer can never overflow 32 bits. */
    sum = (sum & 0xffffu) + (sum >> 16);
  }
  if (i < len)
  {
    sum += (uint32_t)p[i] << 8;
  }
  return sum;
}

uint16_t checksum_finish(uint32_t sum)
{
  while (sum >> 16)
  {
    sum = (sum & 0xffffu) + (sum >> 16);
  }
  return (uint16_t)~sum;
}

uint16_t inet_checksum(const uint8_t *p, size_t len)
{
  return checksum_finish(checksum_add(0, p, len));
}

uint32_t pseudo_header_sum(uint32_t src, uint32_t dst, uint8_t proto, uint16_t length)
{
  uint32_t sum = (src >> 16) + (src & 0xffffu);
  sum += (dst >> 16) + (dst & 0xffffu);
  sum += proto;
  sum += length;
  return sum;
}

char *format_mac(const uint8_t mac[6], char *buf)
{
  static const char hex[] = "0123456789abcdef";
  for (int i = 0; i < 6; i++)
  {
    buf[i * 3] = hex[mac[i] >> 4];
    buf[i * 3 + 1] = hex[mac[i] & 0x0f];
    buf[i * 3 + 2] = (i < 5) ? ':' : '\0';
  }
  return buf;
}

char *format_ipv4(uint32_t addr, char *buf)
{
  snprintf(buf, IPV4_STR_LEN, "%u.%u.%u.%u", (unsigned)(addr >> 24) & 0xffu,
           (unsigned)(addr >> 16) & 0xffu, (unsigned)(addr >> 8) & 0xffu,
           (unsigned)addr & 0xffu);
  return buf;
}

char *format_tcp_flags(uint8_t flags, char *buf)
{
  static const struct
  {
    uint8_t bit;
    char letter;
  } order[] = {
      {TCP_FIN, 'F'}, {TCP_SYN, 'S'}, {TCP_RST, 'R'}, {TCP_PSH, 'P'},
      {TCP_URG, 'U'}, {TCP_ECE, 'E'}, {TCP_CWR, 'W'}, {TCP_ACK, '.'},
  };
  if (flags == 0)
  {
    strcpy(buf, "none");
    return buf;
  }
  size_t n = 0;
  for (size_t i = 0; i < sizeof(order) / sizeof(order[0]); i++)
  {
    if (flags & order[i].bit)
    {
      buf[n++] = order[i].letter;
    }
  }
  buf[n] = '\0';
  return buf;
}

/* ======================================================================== */
/* Layer 3: decoding and reporting                                          */
/* ======================================================================== */

const char *cksum_status_str(cksum_status s)
{
  switch (s)
  {
  case CKSUM_OK:
    return "ok";
  case CKSUM_BAD:
    return "bad";
  case CKSUM_NONE:
    return "none";
  case CKSUM_PARTIAL:
    break;
  }
  return "partial";
}

/* Verify a TCP or UDP checksum over the pseudo header and seg_len bytes, of
 * which only caplen were captured. */
static cksum_status transport_checksum(const ipv4_header *ip, const uint8_t *seg,
                                       size_t seg_len, size_t caplen)
{
  if (caplen < seg_len)
  {
    return CKSUM_PARTIAL;
  }
  uint32_t sum = pseudo_header_sum(ip->src, ip->dst, ip->protocol, (uint16_t)seg_len);
  sum = checksum_add(sum, seg, seg_len);
  return checksum_finish(sum) == 0 ? CKSUM_OK : CKSUM_BAD;
}

static void decode_tcp(const ipv4_header *ip, frame_info *out)
{
  tcp_header tcp;
  if (!tcp_parse(ip->payload, ip->payload_caplen, &tcp))
  {
    snprintf(out->desc, DESC_LEN, "malformed TCP");
    return;
  }
  char src[IPV4_STR_LEN], dst[IPV4_STR_LEN], flags[TCP_FLAGS_STR_LEN];
  /* The header fit in the captured bytes, which never run past the total
   * length, so this cannot go negative. */
  size_t payload = ip->payload_len - tcp.header_len;
  cksum_status ck = transport_checksum(ip, ip->payload, ip->payload_len,
                                       ip->payload_caplen);
  snprintf(out->desc, DESC_LEN,
           "TCP %s:%u > %s:%u [%s] seq=%" PRIu32 " ack=%" PRIu32
           " win=%u len=%zu cksum=%s",
           format_ipv4(ip->src, src), (unsigned)tcp.src_port,
           format_ipv4(ip->dst, dst), (unsigned)tcp.dst_port,
           format_tcp_flags(tcp.flags, flags), tcp.seq, tcp.ack,
           (unsigned)tcp.window, payload, cksum_status_str(ck));
  out->is_flow = true;
  out->proto = IPPROTO_NUM_TCP;
  out->src = ip->src;
  out->dst = ip->dst;
  out->src_port = tcp.src_port;
  out->dst_port = tcp.dst_port;
}

static void decode_udp(const ipv4_header *ip, frame_info *out)
{
  udp_header udp;
  if (!udp_parse(ip->payload, ip->payload_caplen, ip->payload_len, &udp))
  {
    snprintf(out->desc, DESC_LEN, "malformed UDP");
    return;
  }
  char src[IPV4_STR_LEN], dst[IPV4_STR_LEN];
  cksum_status ck = CKSUM_NONE;
  if (udp.checksum != 0)
  {
    ck = transport_checksum(ip, ip->payload, udp.length, ip->payload_caplen);
  }
  snprintf(out->desc, DESC_LEN, "UDP %s:%u > %s:%u len=%u cksum=%s",
           format_ipv4(ip->src, src), (unsigned)udp.src_port,
           format_ipv4(ip->dst, dst), (unsigned)udp.dst_port,
           (unsigned)(udp.length - UDP_HEADER_LEN), cksum_status_str(ck));
  out->is_flow = true;
  out->proto = IPPROTO_NUM_UDP;
  out->src = ip->src;
  out->dst = ip->dst;
  out->src_port = udp.src_port;
  out->dst_port = udp.dst_port;
}

static void decode_ipv4(const uint8_t *p, size_t len, bool snapped, frame_info *out)
{
  ipv4_header ip;
  if (!ipv4_parse(p, len, snapped, &ip))
  {
    snprintf(out->desc, DESC_LEN, "malformed IPv4");
    return;
  }
  char src[IPV4_STR_LEN], dst[IPV4_STR_LEN];
  format_ipv4(ip.src, src);
  format_ipv4(ip.dst, dst);
  if (!ipv4_checksum_ok(&ip))
  {
    snprintf(out->desc, DESC_LEN, "IPv4 %s > %s proto=%u bad-header-cksum", src,
             dst, (unsigned)ip.protocol);
    return;
  }
  if (ipv4_is_fragment(&ip))
  {
    snprintf(out->desc, DESC_LEN, "IPv4 %s > %s proto=%u fragment", src, dst,
             (unsigned)ip.protocol);
    return;
  }
  if (ip.protocol == IPPROTO_NUM_TCP)
  {
    decode_tcp(&ip, out);
  }
  else if (ip.protocol == IPPROTO_NUM_UDP)
  {
    decode_udp(&ip, out);
  }
  else
  {
    snprintf(out->desc, DESC_LEN, "IPv4 %s > %s proto=%u", src, dst,
             (unsigned)ip.protocol);
  }
}

static void decode_arp(const uint8_t *p, size_t len, frame_info *out)
{
  arp_packet arp;
  if (!arp_parse(p, len, &arp))
  {
    snprintf(out->desc, DESC_LEN, "malformed ARP");
    return;
  }
  char a[IPV4_STR_LEN], b[IPV4_STR_LEN], mac[MAC_STR_LEN];
  if (arp.op == 1)
  {
    snprintf(out->desc, DESC_LEN, "ARP request who-has %s tell %s",
             format_ipv4(arp.tpa, a), format_ipv4(arp.spa, b));
  }
  else if (arp.op == 2)
  {
    snprintf(out->desc, DESC_LEN, "ARP reply %s is-at %s",
             format_ipv4(arp.spa, a), format_mac(arp.sha, mac));
  }
  else
  {
    snprintf(out->desc, DESC_LEN, "ARP op=%u", (unsigned)arp.op);
  }
}

void decode_frame(const uint8_t *p, size_t caplen, size_t origlen, frame_info *out)
{
  memset(out, 0, sizeof(*out));
  eth_header eth;
  if (!eth_parse(p, caplen, &eth))
  {
    snprintf(out->desc, DESC_LEN, "malformed Ethernet");
    return;
  }
  if (eth.type == ETHERTYPE_ARP)
  {
    decode_arp(eth.payload, eth.payload_len, out);
  }
  else if (eth.type == ETHERTYPE_IPV4)
  {
    decode_ipv4(eth.payload, eth.payload_len, caplen < origlen, out);
  }
  else
  {
    snprintf(out->desc, DESC_LEN, "Ethernet type=0x%04x", (unsigned)eth.type);
  }
}

void flow_table_init(flow_table *t)
{
  t->flows = NULL;
  t->count = 0;
  t->capacity = 0;
}

void flow_table_free(flow_table *t)
{
  free(t->flows);
  flow_table_init(t);
}

bool flow_table_add(flow_table *t, const frame_info *info, uint32_t origlen)
{
  for (size_t i = 0; i < t->count; i++)
  {
    flow *f = &t->flows[i];
    if (f->proto != info->proto)
    {
      continue;
    }
    bool forward = f->a_addr == info->src && f->a_port == info->src_port &&
                   f->b_addr == info->dst && f->b_port == info->dst_port;
    bool reverse = f->a_addr == info->dst && f->a_port == info->dst_port &&
                   f->b_addr == info->src && f->b_port == info->src_port;
    if (forward || reverse)
    {
      f->packets++;
      f->bytes += origlen;
      return true;
    }
  }

  if (t->count == t->capacity)
  {
    size_t cap = t->capacity ? t->capacity * 2 : 8;
    flow *grown = realloc(t->flows, cap * sizeof(*grown));
    if (grown == NULL) // GCOVR_EXCL_START
    {
      return false;
    } // GCOVR_EXCL_STOP
    t->flows = grown;
    t->capacity = cap;
  }
  flow *f = &t->flows[t->count++];
  f->proto = info->proto;
  f->a_addr = info->src;
  f->a_port = info->src_port;
  f->b_addr = info->dst;
  f->b_port = info->dst_port;
  f->packets = 1;
  f->bytes = origlen;
  return true;
}

void flow_table_print(const flow_table *t, FILE *out)
{
  for (size_t i = 0; i < t->count; i++)
  {
    const flow *f = &t->flows[i];
    char a[IPV4_STR_LEN], b[IPV4_STR_LEN];
    fprintf(out, "%s %s:%u <> %s:%u packets=%" PRIu64 " bytes=%" PRIu64 "\n",
            f->proto == IPPROTO_NUM_TCP ? "TCP" : "UDP", format_ipv4(f->a_addr, a),
            (unsigned)f->a_port, format_ipv4(f->b_addr, b), (unsigned)f->b_port,
            f->packets, f->bytes);
  }
}

void print_frame_line(FILE *out, uint32_t number, int64_t usec_since_first,
                      const char *desc)
{
  const char *sign = "";
  uint64_t mag = (uint64_t)usec_since_first;
  if (usec_since_first < 0)
  {
    /* A capture is not required to be in time order. */
    sign = "-";
    mag = (uint64_t)0 - mag;
  }
  fprintf(out, "%" PRIu32 " %s%" PRIu64 ".%06" PRIu64 " %s\n", number, sign,
          mag / 1000000u, mag % 1000000u, desc);
}

int report_capture(const uint8_t *buf, size_t len, const char *name,
                   bool summary_only, FILE *out, FILE *err)
{
  pcap_reader r;
  pcap_status st = pcap_open(&r, buf, len);
  if (st != PCAP_OK)
  {
    fprintf(err, "myapp: %s: %s\n", name, pcap_strerror(st));
    return 2;
  }

  flow_table flows;
  flow_table_init(&flows);
  pcap_record rec;
  int64_t first_usec = 0;
  while ((st = pcap_next(&r, &rec)) == PCAP_OK)
  {
    int64_t usec = (int64_t)rec.ts_sec * 1000000 + (int64_t)rec.ts_usec;
    if (r.frame == 1)
    {
      first_usec = usec;
    }
    frame_info info;
    decode_frame(rec.data, rec.caplen, rec.origlen, &info);
    if (!summary_only)
    {
      print_frame_line(out, r.frame, usec - first_usec, info.desc);
    }
    if (info.is_flow)
    {
      /* flow_table_add() fails only when realloc() does. */
      if (!flow_table_add(&flows, &info, rec.origlen)) // GCOVR_EXCL_START
      {
        fprintf(err, "myapp: %s: frame %" PRIu32 ": out of memory\n", name,
                r.frame);
        flow_table_free(&flows);
        return 2;
      } // GCOVR_EXCL_STOP
    }
  }

  if (st != PCAP_END)
  {
    fflush(out);
    fprintf(err, "myapp: %s: frame %" PRIu32 ": %s\n", name, r.frame,
            pcap_strerror(st));
    flow_table_free(&flows);
    return 2;
  }

  if (!summary_only)
  {
    fputc('\n', out);
  }
  flow_table_print(&flows, out);
  flow_table_free(&flows);
  return 0;
}

```

### lab.h

```c

#ifndef LAB_H
#define LAB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/*
 * P4 - Packet Capture and Analysis
 *
 * The code is in three layers. Each layer only uses the ones above it, and
 * every function that looks at bytes takes a pointer and a length and never
 * reads past that length.
 *
 *   1. The pcap reader: walks a capture that is already in memory, one record
 *      at a time. No file I/O.
 *   2. The header parsers: Ethernet, ARP, IPv4, TCP and UDP, the Internet
 *      checksum, and address and flag formatting. No I/O and no allocation.
 *   3. Decoding and reporting: one frame down the stack to one line, the flow
 *      table, and a whole capture written to a FILE *.
 */

/* ======================================================================== */
/* Byte order helpers                                                       */
/* ======================================================================== */

/** Read a 16-bit big endian (network order) value one byte at a time. */
uint16_t get_be16(const uint8_t *p);
/** Read a 32-bit big endian (network order) value one byte at a time. */
uint32_t get_be32(const uint8_t *p);
/** Read a 16-bit little endian value one byte at a time. */
uint16_t get_le16(const uint8_t *p);
/** Read a 32-bit little endian value one byte at a time. */
uint32_t get_le32(const uint8_t *p);

/* ======================================================================== */
/* Layer 1: the pcap reader                                                 */
/* ======================================================================== */

#define PCAP_FILE_HEADER_LEN 24u
#define PCAP_RECORD_HEADER_LEN 16u
#define PCAP_MAGIC 0xa1b2c3d4u
#define PCAP_LINKTYPE_ETHERNET 1u

/** What pcap_open() and pcap_next() report. */
typedef enum
{
  PCAP_OK = 0,          /**< pcap_next(): a record was returned */
  PCAP_END,             /**< pcap_next(): no more records, the file was well formed */
  PCAP_ERR_SHORT_HEADER, /**< fewer than 24 bytes for the file header */
  PCAP_ERR_PCAPNG,      /**< the file is pcapng, not pcap */
  PCAP_ERR_MAGIC,       /**< the magic number is wrong in both byte orders */
  PCAP_ERR_VERSION,     /**< the major version is not 2 */
  PCAP_ERR_LINKTYPE,    /**< the link type is not 1 (Ethernet) */
  PCAP_ERR_RECORD_HEADER, /**< a record header runs past the end of the file */
  PCAP_ERR_RECORD_DATA, /**< a record's data runs past the end of the file */
  PCAP_ERR_CAPLEN       /**< a record captured more bytes than were on the wire */
} pcap_status;

/** A capture in memory. Fill it in with pcap_open(). */
typedef struct
{
  const uint8_t *buf;  /**< the whole file */
  size_t len;          /**< its length in bytes */
  size_t pos;          /**< offset of the next record header */
  bool big_endian;     /**< byte order of the pcap headers */
  uint16_t version_major;
  uint16_t version_minor;
  uint32_t snaplen;
  uint32_t linktype;
  uint32_t frame;      /**< number of records handed out so far */
} pcap_reader;

/** One record. data points into the reader's buffer. */
typedef struct
{
  uint32_t ts_sec;
  uint32_t ts_usec;
  uint32_t caplen;     /**< bytes at data */
  uint32_t origlen;    /**< the frame's length on the wire */
  const uint8_t *data;
} pcap_record;

/**
 * Check the file header of a capture in memory and get ready to read its
 * records. The buffer is not copied and must outlive the reader.
 * @return PCAP_OK, or the reason the header is not acceptable.
 */
pcap_status pcap_open(pcap_reader *r, const uint8_t *buf, size_t len);

/**
 * Hand out the next record.
 * @return PCAP_OK with *rec filled in, PCAP_END at a clean end of file, or a
 * PCAP_ERR_* if the record is cut off or claims more bytes than the wire had.
 * After an error r->frame is the number of the bad record.
 */
pcap_status pcap_next(pcap_reader *r, pcap_record *rec);

/** A short description of a pcap_status, for error messages. */
const char *pcap_strerror(pcap_status s);

/* ======================================================================== */
/* Layer 2: header parsers, checksum, formatting                            */
/* ======================================================================== */

#define ETH_HEADER_LEN 14u
#define ETHERTYPE_IPV4 0x0800u
#define ETHERTYPE_ARP 0x0806u
#define ARP_LEN 28u
#define IPV4_MIN_HEADER_LEN 20u
#define TCP_MIN_HEADER_LEN 20u
#define UDP_HEADER_LEN 8u
#define IPPROTO_NUM_TCP 6u
#define IPPROTO_NUM_UDP 17u

#define TCP_FIN 0x01u
#define TCP_SYN 0x02u
#define TCP_RST 0x04u
#define TCP_PSH 0x08u
#define TCP_ACK 0x10u
#define TCP_URG 0x20u
#define TCP_ECE 0x40u
#define TCP_CWR 0x80u

/** Room for "aa:bb:cc:dd:ee:ff" and the terminator. */
#define MAC_STR_LEN 18u
/** Room for "255.255.255.255" and the terminator. */
#define IPV4_STR_LEN 16u
/** Room for "FSRPUEW." and the terminator. */
#define TCP_FLAGS_STR_LEN 9u

typedef struct
{
  uint8_t dst[6];
  uint8_t src[6];
  uint16_t type;
  const uint8_t *payload;
  size_t payload_len;
} eth_header;

typedef struct
{
  uint16_t htype;
  uint16_t ptype;
  uint8_t hlen;
  uint8_t plen;
  uint16_t op;
  uint8_t sha[6];
  uint32_t spa;
  uint8_t tha[6];
  uint32_t tpa;
} arp_packet;

typedef struct
{
  uint8_t version;
  uint8_t ihl;           /**< header length in 32-bit words */
  uint8_t tos;
  uint16_t total_len;
  uint16_t id;
  bool dont_fragment;
  bool more_fragments;
  uint16_t frag_offset;  /**< in 8 byte units */
  uint8_t ttl;
  uint8_t protocol;
  uint16_t checksum;
  uint32_t src;
  uint32_t dst;
  const uint8_t *header;    /**< the whole header, options included */
  size_t header_len;        /**< ihl * 4 */
  const uint8_t *payload;   /**< the transport header, ihl * 4 bytes in */
  size_t payload_len;       /**< total_len - header_len, from the header */
  size_t payload_caplen;    /**< how much of that payload was captured */
} ipv4_header;

typedef struct
{
  uint16_t src_port;
  uint16_t dst_port;
  uint32_t seq;
  uint32_t ack;
  uint8_t data_offset;   /**< header length in 32-bit words */
  uint8_t flags;
  uint16_t window;
  uint16_t checksum;
  uint16_t urgent;
  size_t header_len;     /**< data_offset * 4 */
} tcp_header;

typedef struct
{
  uint16_t src_port;
  uint16_t dst_port;
  uint16_t length;
  uint16_t checksum;
} udp_header;

/**
 * Parse an Ethernet II header.
 * @return false if there are fewer than 14 bytes.
 */
bool eth_parse(const uint8_t *p, size_t len, eth_header *out);

/**
 * Parse an ARP packet.
 * @return false if there are fewer than 28 bytes, or it is not IPv4 over
 * Ethernet (hardware type 1, protocol type 0x0800, lengths 6 and 4).
 */
bool arp_parse(const uint8_t *p, size_t len, arp_packet *out);

/**
 * Parse an IPv4 header.
 * @param p the start of the datagram
 * @param len the bytes captured from p on (Ethernet padding included)
 * @param snapped true when the frame was cut short by the snaplen, which
 *        makes a total length longer than len legal
 * @return false if there are fewer than 20 bytes, the version is not 4, the
 * IHL is under 5 or runs past len, the total length is shorter than the
 * header, or (unless snapped) the total length is longer than len.
 */
bool ipv4_parse(const uint8_t *p, size_t len, bool snapped, ipv4_header *out);

/** True if the IPv4 header's checksum verifies. */
bool ipv4_checksum_ok(const ipv4_header *ip);

/** True if the datagram is a fragment (MF set or a nonzero offset). */
bool ipv4_is_fragment(const ipv4_header *ip);

/**
 * Parse a TCP header.
 * @param len the captured bytes of the segment
 * @return false if fewer than 20 bytes, a data offset under 5, or a header
 * that runs past len.
 */
bool tcp_parse(const uint8_t *p, size_t len, tcp_header *out);

/**
 * Parse a UDP header.
 * @param len the captured bytes of the datagram
 * @param ip_payload_len the IPv4 payload length from the IPv4 header
 * @return false if fewer than 8 bytes, a length under 8, or a length longer
 * than ip_payload_len.
 */
bool udp_parse(const uint8_t *p, size_t len, size_t ip_payload_len, udp_header *out);

/**
 * Add the bytes at p to a running one's complement sum. Words are big
 * endian, and an odd final byte is padded with a zero.
 */
uint32_t checksum_add(uint32_t sum, const uint8_t *p, size_t len);

/** Fold the carries into 16 bits, as many times as it takes, and complement. */
uint16_t checksum_finish(uint32_t sum);

/** The Internet checksum (RFC 1071) of len bytes. 0 means a header verifies. */
uint16_t inet_checksum(const uint8_t *p, size_t len);

/** The sum of the TCP/UDP pseudo header, to start checksum_add() from. */
uint32_t pseudo_header_sum(uint32_t src, uint32_t dst, uint8_t proto, uint16_t length);

/** "aa:bb:cc:dd:ee:ff" into buf (MAC_STR_LEN bytes). Returns buf. */
char *format_mac(const uint8_t mac[6], char *buf);

/** "a.b.c.d" into buf (IPV4_STR_LEN bytes). Returns buf. */
char *format_ipv4(uint32_t addr, char *buf);

/** TCP flags as "FSRPUEW" letters then "." for ACK, or "none". Returns buf. */
char *format_tcp_flags(uint8_t flags, char *buf);

/* ======================================================================== */
/* Layer 3: decoding and reporting                                          */
/* ======================================================================== */

/** Room for the longest description line. */
#define DESC_LEN 160u

typedef enum
{
  CKSUM_OK,
  CKSUM_BAD,
  CKSUM_NONE,
  CKSUM_PARTIAL
} cksum_status;

/** Text for a cksum_status: "ok", "bad", "none" or "partial". */
const char *cksum_status_str(cksum_status s);

/** What decode_frame() found in one frame. */
typedef struct
{
  char desc[DESC_LEN];   /**< the line, without frame number or time */
  bool is_flow;          /**< true when it got a TCP or UDP line */
  uint8_t proto;         /**< 6 or 17 when is_flow */
  uint32_t src;
  uint32_t dst;
  uint16_t src_port;
  uint16_t dst_port;
} frame_info;

/**
 * Walk one frame down the stack and describe it.
 * @param p the frame's captured bytes
 * @param caplen how many there are
 * @param origlen the frame's length on the wire
 */
void decode_frame(const uint8_t *p, size_t caplen, size_t origlen, frame_info *out);

/** One TCP or UDP conversation. Side A sent the first packet seen. */
typedef struct
{
  uint8_t proto;
  uint32_t a_addr;
  uint16_t a_port;
  uint32_t b_addr;
  uint16_t b_port;
  uint64_t packets;
  uint64_t bytes;
} flow;

typedef struct
{
  flow *flows;
  size_t count;
  size_t capacity;
} flow_table;

/** Start an empty table. */
void flow_table_init(flow_table *t);

/** Free the table's memory and leave it empty. */
void flow_table_free(flow_table *t);

/**
 * Count one TCP or UDP frame against its flow, creating the flow if this is
 * the first packet of it. Either direction matches.
 * @return false only if memory ran out.
 */
bool flow_table_add(flow_table *t, const frame_info *info, uint32_t origlen);

/** Write one line per flow, in the order they were first seen. */
void flow_table_print(const flow_table *t, FILE *out);

/**
 * Write the line for one frame: number, seconds since the first frame with
 * six decimals, and the description.
 */
void print_frame_line(FILE *out, uint32_t number, int64_t usec_since_first,
                      const char *desc);

/**
 * Report on a whole capture in memory.
 * @param name the file name, for error messages
 * @param summary_only print only the flow lines (-s)
 * @return 0 when the whole capture was read, 2 when it is not a well formed
 * pcap file (frames up to the problem are printed, then a message on err,
 * and no summary) or memory ran out.
 */
int report_capture(const uint8_t *buf, size_t len, const char *name,
                   bool summary_only, FILE *out, FILE *err);

#endif // LAB_H

```

### main.c

```c

#include "lab.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef TEST
#define main main_exclude
#endif

static void usage(FILE *out)
{
  fprintf(out, "Usage: myapp [-s] <capture>\n"
               "\n"
               "  -s         print only the flow summary\n"
               "  <capture>  a pcap file of Ethernet frames\n");
}

/* Read the whole file into memory. Returns false and sets errno on failure. */
static bool read_file(const char *path, uint8_t **buf, size_t *len)
{
  FILE *f = fopen(path, "rb");
  if (f == NULL)
  {
    return false;
  }
  size_t cap = 1 << 16;
  size_t n = 0;
  uint8_t *data = malloc(cap);
  if (data == NULL)
  {
    fclose(f);
    return false;
  }
  for (;;)
  {
    if (n == cap)
    {
      uint8_t *grown = realloc(data, cap * 2);
      if (grown == NULL)
      {
        free(data);
        fclose(f);
        errno = ENOMEM;
        return false;
      }
      data = grown;
      cap *= 2;
    }
    size_t got = fread(data + n, 1, cap - n, f);
    n += got;
    if (got == 0)
    {
      break;
    }
  }
  int bad = ferror(f);
  int saved = errno;
  fclose(f);
  if (bad)
  {
    free(data);
    errno = saved ? saved : EIO;
    return false;
  }
  *buf = data;
  *len = n;
  return true;
}

int main(int argc, char *argv[])
{
  if (argc == 1)
  {
    usage(stdout);
    return 0;
  }

  bool summary_only = false;
  int opt;
  while ((opt = getopt(argc, argv, "s")) != -1)
  {
    if (opt == 's')
    {
      summary_only = true;
    }
    else
    {
      usage(stderr);
      return 1;
    }
  }
  if (optind != argc - 1)
  {
    usage(stderr);
    return 1;
  }

  const char *path = argv[optind];
  uint8_t *buf = NULL;
  size_t len = 0;
  if (!read_file(path, &buf, &len))
  {
    fprintf(stderr, "myapp: %s: %s\n", path, strerror(errno));
    return 2;
  }
  int status = report_capture(buf, len, path, summary_only, stdout, stderr);
  free(buf);
  return status;
}

```

## Tests Files
### lab-test.c

```c

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "harness/unity.h"
#include "../src/lab.h"

void setUp(void) {}

void tearDown(void) {}

/* ======================================================================== */
/* Helpers                                                                  */
/* ======================================================================== */

/* Ethernet header from 00:16:3e:1a:2b:3c to 00:22:5f:4d:5e:6f. */
#define ETH(hi, lo) 0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c, hi, lo
#define ETH_IP ETH(0x08, 0x00)
#define ETH_ARP ETH(0x08, 0x06)
/* 10.0.0.1 then 10.0.0.2 */
#define ADDRS 10, 0, 0, 1, 10, 0, 0, 2
#define IP_10_0_0_1 0x0a000001u
#define IP_10_0_0_2 0x0a000002u

/* Fill in the IPv4 header checksum of an Ethernet frame (IHL from the frame). */
static void fix_ip(uint8_t *frame)
{
  uint8_t *ip = frame + 14;
  size_t hl = (size_t)(ip[0] & 0x0f) * 4;
  ip[10] = 0;
  ip[11] = 0;
  uint16_t c = inet_checksum(ip, hl);
  ip[10] = (uint8_t)(c >> 8);
  ip[11] = (uint8_t)c;
}

/* Fill in the TCP or UDP checksum of an Ethernet frame whose IPv4 header is
 * already right. seg_len is the transport segment length. */
static void fix_l4(uint8_t *frame, size_t seg_len)
{
  uint8_t *ip = frame + 14;
  size_t hl = (size_t)(ip[0] & 0x0f) * 4;
  uint8_t *seg = ip + hl;
  size_t at = ip[9] == 6 ? 16 : 6;
  seg[at] = 0;
  seg[at + 1] = 0;
  uint32_t sum = pseudo_header_sum(get_be32(ip + 12), get_be32(ip + 16), ip[9],
                                   (uint16_t)seg_len);
  uint16_t c = checksum_finish(checksum_add(sum, seg, seg_len));
  if (ip[9] == 17 && c == 0)
  {
    c = 0xffff;
  }
  seg[at] = (uint8_t)(c >> 8);
  seg[at + 1] = (uint8_t)c;
}

/* Decode a frame whose captured length is its wire length. */
static frame_info decode(const uint8_t *p, size_t len)
{
  frame_info info;
  decode_frame(p, len, len, &info);
  return info;
}

/* A little pcap writer, in either byte order. */
typedef struct
{
  uint8_t buf[4096];
  size_t len;
  bool be;
} pcap_writer;

static void put16(pcap_writer *w, uint16_t v)
{
  if (w->be)
  {
    w->buf[w->len++] = (uint8_t)(v >> 8);
    w->buf[w->len++] = (uint8_t)v;
  }
  else
  {
    w->buf[w->len++] = (uint8_t)v;
    w->buf[w->len++] = (uint8_t)(v >> 8);
  }
}

static void put32(pcap_writer *w, uint32_t v)
{
  if (w->be)
  {
    put16(w, (uint16_t)(v >> 16));
    put16(w, (uint16_t)v);
  }
  else
  {
    put16(w, (uint16_t)v);
    put16(w, (uint16_t)(v >> 16));
  }
}

static void pcap_begin(pcap_writer *w, bool be)
{
  w->len = 0;
  w->be = be;
  put32(w, PCAP_MAGIC);
  put16(w, 2);
  put16(w, 4);
  put32(w, 0);
  put32(w, 0);
  put32(w, 65535);
  put32(w, 1);
}

static void pcap_add(pcap_writer *w, uint32_t sec, uint32_t usec, const uint8_t *data,
                     uint32_t caplen, uint32_t origlen)
{
  put32(w, sec);
  put32(w, usec);
  put32(w, caplen);
  put32(w, origlen);
  memcpy(w->buf + w->len, data, caplen);
  w->len += caplen;
}

/* Run report_capture() into tmpfile()s and read back what it wrote. */
typedef struct
{
  int status;
  char *out;
  char *err;
} report_result;

static char *slurp(FILE *f)
{
  long n = ftell(f);
  TEST_ASSERT_TRUE(n >= 0);
  rewind(f);
  char *s = malloc((size_t)n + 1);
  TEST_ASSERT_NOT_NULL(s);
  size_t got = fread(s, 1, (size_t)n, f);
  s[got] = '\0';
  fclose(f);
  return s;
}

static report_result run_report(const uint8_t *buf, size_t len, bool summary_only)
{
  FILE *out = tmpfile();
  FILE *err = tmpfile();
  TEST_ASSERT_NOT_NULL(out);
  TEST_ASSERT_NOT_NULL(err);
  report_result r;
  r.status = report_capture(buf, len, "test.pcap", summary_only, out, err);
  r.out = slurp(out);
  r.err = slurp(err);
  return r;
}

static void free_result(report_result *r)
{
  free(r->out);
  free(r->err);
}

static uint8_t *load(const char *path, size_t *len)
{
  FILE *f = fopen(path, "rb");
  TEST_ASSERT_NOT_NULL_MESSAGE(f, path);
  fseek(f, 0, SEEK_END);
  long n = ftell(f);
  rewind(f);
  uint8_t *buf = malloc((size_t)n + 1);
  TEST_ASSERT_NOT_NULL(buf);
  *len = fread(buf, 1, (size_t)n, f);
  fclose(f);
  return buf;
}

/* ======================================================================== */
/* Byte order                                                               */
/* ======================================================================== */

void test_byte_order_helpers(void)
{
  const uint8_t b[] = {0x12, 0x34, 0x56, 0x78};
  TEST_ASSERT_EQUAL_HEX16(0x1234, get_be16(b));
  TEST_ASSERT_EQUAL_HEX16(0x3412, get_le16(b));
  TEST_ASSERT_EQUAL_HEX32(0x12345678, get_be32(b));
  TEST_ASSERT_EQUAL_HEX32(0x78563412, get_le32(b));
  const uint8_t hi[] = {0xff, 0xfe, 0xfd, 0xfc};
  TEST_ASSERT_EQUAL_HEX32(0xfffefdfc, get_be32(hi));
  TEST_ASSERT_EQUAL_HEX32(0xfcfdfeff, get_le32(hi));
}

/* ======================================================================== */
/* Layer 1: pcap reader                                                     */
/* ======================================================================== */

static const uint8_t TINY[] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10};

static void check_two_records(bool be)
{
  pcap_writer w;
  pcap_begin(&w, be);
  pcap_add(&w, 100, 5, TINY, 10, 10);
  pcap_add(&w, 101, 999999, TINY, 4, 1514);

  pcap_reader r;
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, w.buf, w.len));
  TEST_ASSERT_EQUAL(be, r.big_endian);
  TEST_ASSERT_EQUAL_UINT16(2, r.version_major);
  TEST_ASSERT_EQUAL_UINT16(4, r.version_minor);
  TEST_ASSERT_EQUAL_UINT32(65535, r.snaplen);
  TEST_ASSERT_EQUAL_UINT32(1, r.linktype);

  pcap_record rec;
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_next(&r, &rec));
  TEST_ASSERT_EQUAL_UINT32(1, r.frame);
  TEST_ASSERT_EQUAL_UINT32(100, rec.ts_sec);
  TEST_ASSERT_EQUAL_UINT32(5, rec.ts_usec);
  TEST_ASSERT_EQUAL_UINT32(10, rec.caplen);
  TEST_ASSERT_EQUAL_UINT32(10, rec.origlen);
  TEST_ASSERT_EQUAL_MEMORY(TINY, rec.data, 10);

  TEST_ASSERT_EQUAL(PCAP_OK, pcap_next(&r, &rec));
  TEST_ASSERT_EQUAL_UINT32(2, r.frame);
  TEST_ASSERT_EQUAL_UINT32(101, rec.ts_sec);
  TEST_ASSERT_EQUAL_UINT32(999999, rec.ts_usec);
  TEST_ASSERT_EQUAL_UINT32(4, rec.caplen);
  TEST_ASSERT_EQUAL_UINT32(1514, rec.origlen);

  TEST_ASSERT_EQUAL(PCAP_END, pcap_next(&r, &rec));
  TEST_ASSERT_EQUAL(PCAP_END, pcap_next(&r, &rec));
}

void test_pcap_little_endian(void) { check_two_records(false); }

void test_pcap_big_endian(void) { check_two_records(true); }

void test_pcap_header_only_is_empty_capture(void)
{
  pcap_writer w;
  pcap_begin(&w, false);
  pcap_reader r;
  pcap_record rec;
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, w.buf, w.len));
  TEST_ASSERT_EQUAL(PCAP_END, pcap_next(&r, &rec));
  TEST_ASSERT_EQUAL_UINT32(0, r.frame);
}

void test_pcap_cut_inside_file_header(void)
{
  pcap_writer w;
  pcap_begin(&w, false);
  pcap_reader r;
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT_HEADER, pcap_open(&r, w.buf, 0));
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT_HEADER, pcap_open(&r, w.buf, 3));
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT_HEADER, pcap_open(&r, w.buf, 7));
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT_HEADER, pcap_open(&r, w.buf, 23));
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, w.buf, 24));
}

void test_pcap_pcapng_detected(void)
{
  const uint8_t ng[] = {0x0a, 0x0d, 0x0d, 0x0a, 0x1c, 0, 0, 0, 0x4d, 0x3c, 0x2b, 0x1a,
                        1,    0,    0,    0,    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                        0x1c, 0, 0, 0};
  pcap_reader r;
  TEST_ASSERT_EQUAL(PCAP_ERR_PCAPNG, pcap_open(&r, ng, sizeof(ng)));
  /* Even when it is too short to be a pcap file header. */
  TEST_ASSERT_EQUAL(PCAP_ERR_PCAPNG, pcap_open(&r, ng, 4));
}

void test_pcap_bad_magic(void)
{
  pcap_writer w;
  pcap_begin(&w, false);
  w.buf[0] = 0x4d; /* the nanosecond magic, a1b23c4d */
  w.buf[1] = 0x3c;
  pcap_reader r;
  TEST_ASSERT_EQUAL(PCAP_ERR_MAGIC, pcap_open(&r, w.buf, w.len));
  memset(w.buf, 0, 4);
  TEST_ASSERT_EQUAL(PCAP_ERR_MAGIC, pcap_open(&r, w.buf, w.len));
}

void test_pcap_bad_version(void)
{
  pcap_writer w;
  pcap_begin(&w, true);
  w.buf[5] = 1; /* major version 1, big endian */
  pcap_reader r;
  TEST_ASSERT_EQUAL(PCAP_ERR_VERSION, pcap_open(&r, w.buf, w.len));
}

void test_pcap_bad_linktype(void)
{
  pcap_writer w;
  pcap_begin(&w, false);
  w.buf[20] = 105; /* 802.11 */
  pcap_reader r;
  TEST_ASSERT_EQUAL(PCAP_ERR_LINKTYPE, pcap_open(&r, w.buf, w.len));
}

void test_pcap_cut_inside_record_header(void)
{
  pcap_writer w;
  pcap_begin(&w, false);
  pcap_add(&w, 1, 0, TINY, 10, 10);
  pcap_add(&w, 2, 0, TINY, 10, 10);
  size_t cut = 24 + 16 + 10 + 7; /* 7 bytes into the second record header */
  pcap_reader r;
  pcap_record rec;
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, w.buf, cut));
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_next(&r, &rec));
  TEST_ASSERT_EQUAL(PCAP_ERR_RECORD_HEADER, pcap_next(&r, &rec));
  TEST_ASSERT_EQUAL_UINT32(2, r.frame);
}

void test_pcap_cut_inside_record_data(void)
{
  pcap_writer w;
  pcap_begin(&w, true);
  pcap_add(&w, 1, 0, TINY, 10, 10);
  size_t cut = 24 + 16 + 9; /* one byte short */
  pcap_reader r;
  pcap_record rec;
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, w.buf, cut));
  TEST_ASSERT_EQUAL(PCAP_ERR_RECORD_DATA, pcap_next(&r, &rec));
  TEST_ASSERT_EQUAL_UINT32(1, r.frame);
}

void test_pcap_caplen_larger_than_origlen(void)
{
  pcap_writer w;
  pcap_begin(&w, false);
  pcap_add(&w, 1, 0, TINY, 10, 9);
  pcap_reader r;
  pcap_record rec;
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, w.buf, w.len));
  TEST_ASSERT_EQUAL(PCAP_ERR_CAPLEN, pcap_next(&r, &rec));
}

void test_pcap_huge_caplen_does_not_overflow(void)
{
  pcap_writer w;
  pcap_begin(&w, false);
  put32(&w, 0);
  put32(&w, 0);
  put32(&w, 0xffffffffu);
  put32(&w, 0xffffffffu);
  pcap_reader r;
  pcap_record rec;
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, w.buf, w.len));
  TEST_ASSERT_EQUAL(PCAP_ERR_RECORD_DATA, pcap_next(&r, &rec));
}

void test_pcap_strerror(void)
{
  TEST_ASSERT_EQUAL_STRING("ok", pcap_strerror(PCAP_OK));
  TEST_ASSERT_EQUAL_STRING("end of file", pcap_strerror(PCAP_END));
  TEST_ASSERT_NOT_NULL(strstr(pcap_strerror(PCAP_ERR_SHORT_HEADER), "24 byte"));
  TEST_ASSERT_NOT_NULL(strstr(pcap_strerror(PCAP_ERR_PCAPNG), "pcapng"));
  TEST_ASSERT_NOT_NULL(strstr(pcap_strerror(PCAP_ERR_MAGIC), "magic"));
  TEST_ASSERT_NOT_NULL(strstr(pcap_strerror(PCAP_ERR_VERSION), "version"));
  TEST_ASSERT_NOT_NULL(strstr(pcap_strerror(PCAP_ERR_LINKTYPE), "link type"));
  TEST_ASSERT_NOT_NULL(strstr(pcap_strerror(PCAP_ERR_RECORD_HEADER), "record header"));
  TEST_ASSERT_NOT_NULL(strstr(pcap_strerror(PCAP_ERR_RECORD_DATA), "record data"));
  TEST_ASSERT_NOT_NULL(strstr(pcap_strerror(PCAP_ERR_CAPLEN), "captured length"));
  TEST_ASSERT_EQUAL_STRING("unknown error", pcap_strerror((pcap_status)99));
}

/* ======================================================================== */
/* Layer 2: parsers                                                         */
/* ======================================================================== */

void test_eth_parse(void)
{
  const uint8_t f[] = {ETH(0x86, 0xdd), 0xaa, 0xbb};
  eth_header e;
  TEST_ASSERT_TRUE(eth_parse(f, sizeof(f), &e));
  const uint8_t dst[] = {0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f};
  const uint8_t src[] = {0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c};
  TEST_ASSERT_EQUAL_MEMORY(dst, e.dst, 6);
  TEST_ASSERT_EQUAL_MEMORY(src, e.src, 6);
  TEST_ASSERT_EQUAL_HEX16(0x86dd, e.type);
  TEST_ASSERT_EQUAL_PTR(f + 14, e.payload);
  TEST_ASSERT_EQUAL_size_t(2, e.payload_len);
  TEST_ASSERT_TRUE(eth_parse(f, 14, &e));
  TEST_ASSERT_EQUAL_size_t(0, e.payload_len);
  TEST_ASSERT_FALSE(eth_parse(f, 13, &e));
  TEST_ASSERT_FALSE(eth_parse(f, 0, &e));
}

static const uint8_t ARP_REQUEST[] = {
    0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x01,
    0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c, 68, 85, 2, 101,
    0, 0, 0, 0, 0, 0, 68, 85, 2, 1};

void test_arp_parse(void)
{
  arp_packet a;
  TEST_ASSERT_TRUE(arp_parse(ARP_REQUEST, sizeof(ARP_REQUEST), &a));
  TEST_ASSERT_EQUAL_UINT16(1, a.htype);
  TEST_ASSERT_EQUAL_HEX16(0x0800, a.ptype);
  TEST_ASSERT_EQUAL_UINT8(6, a.hlen);
  TEST_ASSERT_EQUAL_UINT8(4, a.plen);
  TEST_ASSERT_EQUAL_UINT16(1, a.op);
  TEST_ASSERT_EQUAL_HEX32(0x44550265, a.spa);
  TEST_ASSERT_EQUAL_HEX32(0x44550201, a.tpa);
  TEST_ASSERT_EQUAL_HEX8(0x3c, a.sha[5]);
  TEST_ASSERT_EQUAL_HEX8(0x00, a.tha[0]);
  TEST_ASSERT_FALSE(arp_parse(ARP_REQUEST, 27, &a));
}

void test_arp_parse_not_ipv4_over_ethernet(void)
{
  uint8_t bad[sizeof(ARP_REQUEST)];
  arp_packet a;
  struct
  {
    size_t at;
    uint8_t value;
  } cases[] = {
      {1, 6},    /* hardware type 6 (IEEE 802) */
      {2, 0x86}, /* protocol type 0x86dd */
      {4, 8},    /* hardware length 8 */
      {5, 16},   /* protocol length 16 */
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
  {
    memcpy(bad, ARP_REQUEST, sizeof(bad));
    bad[cases[i].at] = cases[i].value;
    TEST_ASSERT_FALSE(arp_parse(bad, sizeof(bad), &a));
  }
}

/* IPv4 + UDP "hello", 33 bytes, checksum fixed at runtime. */
static void make_udp_datagram(uint8_t *d)
{
  const uint8_t base[] = {0x45, 0x00, 0x00, 0x21, 0x00, 0x07, 0x00, 0x00, 0x40, 0x11, 0, 0,
                          ADDRS, 0x13, 0x88, 0x17, 0x70, 0x00, 0x0d, 0x00, 0x00,
                          'h', 'e', 'l', 'l', 'o'};
  memcpy(d, base, sizeof(base));
  uint16_t c = inet_checksum(d, 20);
  d[10] = (uint8_t)(c >> 8);
  d[11] = (uint8_t)c;
}

void test_ipv4_parse(void)
{
  uint8_t d[33];
  make_udp_datagram(d);
  ipv4_header ip;
  TEST_ASSERT_TRUE(ipv4_parse(d, sizeof(d), false, &ip));
  TEST_ASSERT_EQUAL_UINT8(4, ip.version);
  TEST_ASSERT_EQUAL_UINT8(5, ip.ihl);
  TEST_ASSERT_EQUAL_UINT16(33, ip.total_len);
  TEST_ASSERT_EQUAL_UINT16(7, ip.id);
  TEST_ASSERT_FALSE(ip.dont_fragment);
  TEST_ASSERT_FALSE(ip.more_fragments);
  TEST_ASSERT_EQUAL_UINT16(0, ip.frag_offset);
  TEST_ASSERT_EQUAL_UINT8(64, ip.ttl);
  TEST_ASSERT_EQUAL_UINT8(17, ip.protocol);
  TEST_ASSERT_EQUAL_HEX32(IP_10_0_0_1, ip.src);
  TEST_ASSERT_EQUAL_HEX32(IP_10_0_0_2, ip.dst);
  TEST_ASSERT_EQUAL_size_t(20, ip.header_len);
  TEST_ASSERT_EQUAL_PTR(d + 20, ip.payload);
  TEST_ASSERT_EQUAL_size_t(13, ip.payload_len);
  TEST_ASSERT_EQUAL_size_t(13, ip.payload_caplen);
  TEST_ASSERT_TRUE(ipv4_checksum_ok(&ip));
  TEST_ASSERT_FALSE(ipv4_is_fragment(&ip));
}

void test_ipv4_parse_with_options(void)
{
  /* IHL 6: one 4 byte option (NOP NOP NOP EOL), so UDP starts at byte 24. */
  uint8_t d[] = {0x46, 0x00, 0x00, 0x25, 0x00, 0x07, 0x40, 0x00, 0x40, 0x11, 0, 0,
                 ADDRS, 0x01, 0x01, 0x01, 0x00,
                 0x13, 0x88, 0x17, 0x70, 0x00, 0x0d, 0x00, 0x00, 'h', 'e', 'l', 'l', 'o'};
  ipv4_header ip;
  TEST_ASSERT_TRUE(ipv4_parse(d, sizeof(d), false, &ip));
  TEST_ASSERT_EQUAL_UINT8(6, ip.ihl);
  TEST_ASSERT_EQUAL_size_t(24, ip.header_len);
  TEST_ASSERT_EQUAL_PTR(d + 24, ip.payload);
  TEST_ASSERT_EQUAL_size_t(13, ip.payload_len);
  TEST_ASSERT_TRUE(ip.dont_fragment);
  TEST_ASSERT_FALSE(ipv4_checksum_ok(&ip)); /* not filled in yet */
  uint16_t c = inet_checksum(d, 24);
  d[10] = (uint8_t)(c >> 8);
  d[11] = (uint8_t)c;
  TEST_ASSERT_TRUE(ipv4_checksum_ok(&ip));
}

void test_ipv4_parse_ethernet_padding(void)
{
  /* 33 byte datagram padded out to 46 bytes, as a 60 byte frame would be. */
  uint8_t d[46] = {0};
  make_udp_datagram(d);
  ipv4_header ip;
  TEST_ASSERT_TRUE(ipv4_parse(d, sizeof(d), false, &ip));
  TEST_ASSERT_EQUAL_size_t(13, ip.payload_len);
  TEST_ASSERT_EQUAL_size_t(13, ip.payload_caplen);
}

void test_ipv4_parse_snapped(void)
{
  uint8_t d[33];
  make_udp_datagram(d);
  ipv4_header ip;
  /* Only 24 of the 33 bytes were captured. */
  TEST_ASSERT_FALSE(ipv4_parse(d, 24, false, &ip));
  TEST_ASSERT_TRUE(ipv4_parse(d, 24, true, &ip));
  TEST_ASSERT_EQUAL_size_t(13, ip.payload_len);
  TEST_ASSERT_EQUAL_size_t(4, ip.payload_caplen);
}

void test_ipv4_parse_malformed(void)
{
  ipv4_header ip;
  /* fewer than 20 bytes */
  const uint8_t short_hdr[19] = {0x45, 0x00, 0x00, 0x13};
  TEST_ASSERT_FALSE(ipv4_parse(short_hdr, sizeof(short_hdr), true, &ip));
  /* version 6 */
  const uint8_t v6[20] = {0x65, 0x00, 0x00, 0x14};
  TEST_ASSERT_FALSE(ipv4_parse(v6, sizeof(v6), false, &ip));
  /* IHL 4 */
  const uint8_t ihl4[20] = {0x44, 0x00, 0x00, 0x14};
  TEST_ASSERT_FALSE(ipv4_parse(ihl4, sizeof(ihl4), false, &ip));
  /* IHL 15 (60 bytes) but only 20 captured, even when snapped */
  const uint8_t ihl15[20] = {0x4f, 0x00, 0x00, 0x3c};
  TEST_ASSERT_FALSE(ipv4_parse(ihl15, sizeof(ihl15), true, &ip));
  /* total length 16, shorter than the header */
  const uint8_t tl16[20] = {0x45, 0x00, 0x00, 0x10};
  TEST_ASSERT_FALSE(ipv4_parse(tl16, sizeof(tl16), false, &ip));
  /* total length 1000 with 20 captured and not snapped */
  const uint8_t tl1000[20] = {0x45, 0x00, 0x03, 0xe8};
  TEST_ASSERT_FALSE(ipv4_parse(tl1000, sizeof(tl1000), false, &ip));
  TEST_ASSERT_TRUE(ipv4_parse(tl1000, sizeof(tl1000), true, &ip));
}

void test_ipv4_is_fragment(void)
{
  ipv4_header ip;
  memset(&ip, 0, sizeof(ip));
  TEST_ASSERT_FALSE(ipv4_is_fragment(&ip));
  ip.dont_fragment = true;
  TEST_ASSERT_FALSE(ipv4_is_fragment(&ip));
  ip.more_fragments = true;
  TEST_ASSERT_TRUE(ipv4_is_fragment(&ip));
  ip.more_fragments = false;
  ip.frag_offset = 185;
  TEST_ASSERT_TRUE(ipv4_is_fragment(&ip));
}

static const uint8_t SYN_SEGMENT[] = {0x13, 0x88, 0x00, 0x50, 0x00, 0x00, 0x00, 0x01,
                                  0x00, 0x00, 0x00, 0x00, 0x50, 0x02, 0x04, 0x00,
                                  0x12, 0x34, 0x00, 0x07};

void test_tcp_parse(void)
{
  tcp_header t;
  TEST_ASSERT_TRUE(tcp_parse(SYN_SEGMENT, sizeof(SYN_SEGMENT), &t));
  TEST_ASSERT_EQUAL_UINT16(5000, t.src_port);
  TEST_ASSERT_EQUAL_UINT16(80, t.dst_port);
  TEST_ASSERT_EQUAL_UINT32(1, t.seq);
  TEST_ASSERT_EQUAL_UINT32(0, t.ack);
  TEST_ASSERT_EQUAL_UINT8(5, t.data_offset);
  TEST_ASSERT_EQUAL_size_t(20, t.header_len);
  TEST_ASSERT_EQUAL_HEX8(TCP_SYN, t.flags);
  TEST_ASSERT_EQUAL_UINT16(1024, t.window);
  TEST_ASSERT_EQUAL_HEX16(0x1234, t.checksum);
  TEST_ASSERT_EQUAL_UINT16(7, t.urgent);
}

void test_tcp_parse_malformed(void)
{
  tcp_header t;
  /* 19 bytes */
  TEST_ASSERT_FALSE(tcp_parse(SYN_SEGMENT, 19, &t));
  /* data offset 4 */
  const uint8_t off4[20] = {0x13, 0x88, 0x00, 0x50, 0, 0, 0, 1, 0, 0, 0, 0, 0x40, 0x02};
  TEST_ASSERT_FALSE(tcp_parse(off4, sizeof(off4), &t));
  /* data offset 15 (60 bytes) with 40 bytes */
  const uint8_t off15[40] = {0x13, 0x88, 0x00, 0x50, 0, 0, 0, 1, 0, 0, 0, 0, 0xf0, 0x02};
  TEST_ASSERT_FALSE(tcp_parse(off15, sizeof(off15), &t));
  /* the same header is fine once all 60 bytes are there */
  uint8_t off15_full[60] = {0x13, 0x88, 0x00, 0x50, 0, 0, 0, 1, 0, 0, 0, 0, 0xf0, 0x02};
  TEST_ASSERT_TRUE(tcp_parse(off15_full, sizeof(off15_full), &t));
  TEST_ASSERT_EQUAL_size_t(60, t.header_len);
}

void test_udp_parse(void)
{
  const uint8_t u[] = {0x13, 0x88, 0x17, 0x70, 0x00, 0x0d, 0xab, 0xcd, 'h', 'e', 'l', 'l', 'o'};
  udp_header h;
  TEST_ASSERT_TRUE(udp_parse(u, sizeof(u), sizeof(u), &h));
  TEST_ASSERT_EQUAL_UINT16(5000, h.src_port);
  TEST_ASSERT_EQUAL_UINT16(6000, h.dst_port);
  TEST_ASSERT_EQUAL_UINT16(13, h.length);
  TEST_ASSERT_EQUAL_HEX16(0xabcd, h.checksum);
  /* Snapped: only the header captured, but the IPv4 payload is 13 bytes. */
  TEST_ASSERT_TRUE(udp_parse(u, 8, 13, &h));
}

void test_udp_parse_malformed(void)
{
  udp_header h;
  /* 7 bytes */
  const uint8_t seven[7] = {0x13, 0x88, 0x17, 0x70, 0x00, 0x08, 0x00};
  TEST_ASSERT_FALSE(udp_parse(seven, sizeof(seven), 13, &h));
  /* length 4 */
  const uint8_t len4[8] = {0x13, 0x88, 0x17, 0x70, 0x00, 0x04, 0x00, 0x00};
  TEST_ASSERT_FALSE(udp_parse(len4, sizeof(len4), 8, &h));
  /* length 200 in a 13 byte IPv4 payload */
  const uint8_t len200[13] = {0x13, 0x88, 0x17, 0x70, 0x00, 0xc8, 0x00, 0x00};
  TEST_ASSERT_FALSE(udp_parse(len200, sizeof(len200), 13, &h));
}

/* ======================================================================== */
/* Layer 2: checksum                                                        */
/* ======================================================================== */

void test_checksum_rfc1071_example(void)
{
  /* RFC 1071 section 3: the sum is ddf2, so the checksum is 220d. */
  const uint8_t b[] = {0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7};
  TEST_ASSERT_EQUAL_HEX32(0xddf2, checksum_add(0, b, sizeof(b)));
  TEST_ASSERT_EQUAL_HEX16(0x220d, inet_checksum(b, sizeof(b)));
}

void test_checksum_odd_length(void)
{
  /* The last byte is the high half of a word padded with zero. */
  const uint8_t b[] = {0x12, 0x34, 0x56};
  TEST_ASSERT_EQUAL_HEX32(0x1234 + 0x5600, checksum_add(0, b, sizeof(b)));
  TEST_ASSERT_EQUAL_HEX16((uint16_t) ~(0x1234 + 0x5600), inet_checksum(b, sizeof(b)));
  const uint8_t one[] = {0xab};
  TEST_ASSERT_EQUAL_HEX16((uint16_t)~0xab00, inet_checksum(one, 1));
  TEST_ASSERT_EQUAL_HEX16(0xffff, inet_checksum(one, 0));
}

void test_checksum_carries_more_than_once(void)
{
  /* ffff + ffff + 0001 = 1ffff. Folding once gives ffff + 1 = 10000, which
   * carries again, giving 0001. */
  TEST_ASSERT_EQUAL_HEX16((uint16_t)~0x0001, checksum_finish(0x1ffffu));
  TEST_ASSERT_EQUAL_HEX16((uint16_t)~0xfffe, checksum_finish(0xfffffffeu - 0xffffu));
  const uint8_t b[] = {0xff, 0xff, 0xff, 0xff, 0x00, 0x01};
  TEST_ASSERT_EQUAL_HEX16((uint16_t)~0x0001, inet_checksum(b, sizeof(b)));
  /* Starting from a large sum still folds right. */
  TEST_ASSERT_EQUAL_HEX16((uint16_t)~0x0001, checksum_finish(checksum_add(0xffffu, b + 2, 4)));
}

void test_checksum_of_valid_header_is_zero(void)
{
  uint8_t d[33];
  make_udp_datagram(d);
  TEST_ASSERT_EQUAL_HEX16(0, inet_checksum(d, 20));
  d[8] = 1; /* change the TTL */
  TEST_ASSERT_NOT_EQUAL(0, inet_checksum(d, 20));
}

void test_pseudo_header_sum(void)
{
  uint32_t s = pseudo_header_sum(0x0a000001u, 0x0a000002u, 17, 13);
  TEST_ASSERT_EQUAL_HEX32(0x0a00 + 0x0001 + 0x0a00 + 0x0002 + 17 + 13, s);
  s = pseudo_header_sum(0xffffffffu, 0xffffffffu, 6, 0xffff);
  TEST_ASSERT_EQUAL_HEX32(4u * 0xffffu + 6u + 0xffffu, s);
}

/* ======================================================================== */
/* Layer 2: formatting                                                      */
/* ======================================================================== */

void test_format_mac(void)
{
  char buf[MAC_STR_LEN];
  const uint8_t m[] = {0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f};
  TEST_ASSERT_EQUAL_STRING("00:22:5f:4d:5e:6f", format_mac(m, buf));
  const uint8_t ff[] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
  TEST_ASSERT_EQUAL_STRING("ff:ff:ff:ff:ff:ff", format_mac(ff, buf));
  const uint8_t ab[] = {0xab, 0xcd, 0xef, 0x01, 0x23, 0x45};
  TEST_ASSERT_EQUAL_STRING("ab:cd:ef:01:23:45", format_mac(ab, buf));
}

void test_format_ipv4(void)
{
  char buf[IPV4_STR_LEN];
  TEST_ASSERT_EQUAL_STRING("0.0.0.0", format_ipv4(0, buf));
  TEST_ASSERT_EQUAL_STRING("255.255.255.255", format_ipv4(0xffffffffu, buf));
  TEST_ASSERT_EQUAL_STRING("68.85.2.101", format_ipv4(0x44550265u, buf));
  TEST_ASSERT_EQUAL_STRING("64.233.169.105", format_ipv4(0x40e9a969u, buf));
}

void test_format_tcp_flags(void)
{
  char buf[TCP_FLAGS_STR_LEN];
  TEST_ASSERT_EQUAL_STRING("none", format_tcp_flags(0, buf));
  TEST_ASSERT_EQUAL_STRING("S", format_tcp_flags(TCP_SYN, buf));
  TEST_ASSERT_EQUAL_STRING("S.", format_tcp_flags(TCP_SYN | TCP_ACK, buf));
  TEST_ASSERT_EQUAL_STRING(".", format_tcp_flags(TCP_ACK, buf));
  TEST_ASSERT_EQUAL_STRING("P.", format_tcp_flags(TCP_PSH | TCP_ACK, buf));
  TEST_ASSERT_EQUAL_STRING("F.", format_tcp_flags(TCP_FIN | TCP_ACK, buf));
  TEST_ASSERT_EQUAL_STRING("R", format_tcp_flags(TCP_RST, buf));
  TEST_ASSERT_EQUAL_STRING("UEW", format_tcp_flags(TCP_URG | TCP_ECE | TCP_CWR, buf));
  TEST_ASSERT_EQUAL_STRING("FSRPUEW.", format_tcp_flags(0xff, buf));
}

void test_cksum_status_str(void)
{
  TEST_ASSERT_EQUAL_STRING("ok", cksum_status_str(CKSUM_OK));
  TEST_ASSERT_EQUAL_STRING("bad", cksum_status_str(CKSUM_BAD));
  TEST_ASSERT_EQUAL_STRING("none", cksum_status_str(CKSUM_NONE));
  TEST_ASSERT_EQUAL_STRING("partial", cksum_status_str(CKSUM_PARTIAL));
  TEST_ASSERT_EQUAL_STRING("partial", cksum_status_str((cksum_status)42));
}

/* ======================================================================== */
/* Layer 3: decoding one frame                                              */
/* ======================================================================== */

void test_decode_malformed_ethernet(void)
{
  const uint8_t f[13] = {0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c, 0x08};
  frame_info i = decode(f, sizeof(f));
  TEST_ASSERT_EQUAL_STRING("malformed Ethernet", i.desc);
  TEST_ASSERT_FALSE(i.is_flow);
  i = decode(f, 0);
  TEST_ASSERT_EQUAL_STRING("malformed Ethernet", i.desc);
}

void test_decode_other_ethertype(void)
{
  const uint8_t ipv6[] = {ETH(0x86, 0xdd), 0x60, 0, 0, 0};
  TEST_ASSERT_EQUAL_STRING("Ethernet type=0x86dd", decode(ipv6, sizeof(ipv6)).desc);
  const uint8_t len[] = {ETH(0x00, 0x26), 0x42, 0x42, 0x03};
  TEST_ASSERT_EQUAL_STRING("Ethernet type=0x0026", decode(len, sizeof(len)).desc);
  /* An Ethernet header and nothing else is still a header. */
  TEST_ASSERT_EQUAL_STRING("Ethernet type=0x86dd", decode(ipv6, 14).desc);
}

void test_decode_arp_request_unpadded(void)
{
  /* Sent by the laptop: 42 bytes, captured before the card pads it. */
  const uint8_t f[] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c, 0x08, 0x06,
                       0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x01,
                       0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c, 68, 85, 2, 101,
                       0, 0, 0, 0, 0, 0, 68, 85, 2, 1};
  TEST_ASSERT_EQUAL_size_t(42, sizeof(f));
  frame_info i = decode(f, sizeof(f));
  TEST_ASSERT_EQUAL_STRING("ARP request who-has 68.85.2.1 tell 68.85.2.101", i.desc);
  TEST_ASSERT_FALSE(i.is_flow);
}

void test_decode_arp_reply_padded(void)
{
  /* Received by the laptop: padded to 60 bytes. */
  const uint8_t f[60] = {0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c, 0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x08, 0x06,
                         0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x02,
                         0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 68, 85, 2, 1,
                         0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c, 68, 85, 2, 101};
  TEST_ASSERT_EQUAL_STRING("ARP reply 68.85.2.1 is-at 00:22:5f:4d:5e:6f", decode(f, sizeof(f)).desc);
}

void test_decode_arp_other_op(void)
{
  const uint8_t f[] = {ETH_ARP, 0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x03,
                       0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c, 10, 0, 0, 1,
                       0, 0, 0, 0, 0, 0, 10, 0, 0, 2};
  TEST_ASSERT_EQUAL_STRING("ARP op=3", decode(f, sizeof(f)).desc);
}

void test_decode_malformed_arp_short(void)
{
  const uint8_t f[] = {ETH_ARP, 0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x01,
                       0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c, 10, 0, 0, 1,
                       0, 0, 0, 0, 0, 0, 10, 0, 0}; /* 27 bytes of ARP */
  TEST_ASSERT_EQUAL_STRING("malformed ARP", decode(f, sizeof(f)).desc);
}

void test_decode_malformed_arp_not_ipv4_over_ethernet(void)
{
  const uint8_t f[] = {ETH_ARP, 0x00, 0x01, 0x08, 0x00, 8, 4, 0x00, 0x01,
                       0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c, 10, 0, 0, 1,
                       0, 0, 0, 0, 0, 0, 10, 0, 0, 2};
  TEST_ASSERT_EQUAL_STRING("malformed ARP", decode(f, sizeof(f)).desc);
}

void test_decode_malformed_ipv4_short(void)
{
  const uint8_t f[] = {ETH_IP, 0x45, 0x00}; /* 2 bytes of IPv4 */
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", decode(f, sizeof(f)).desc);
}

void test_decode_malformed_ipv4_version(void)
{
  uint8_t f[] = {ETH_IP, 0x65, 0x00, 0x00, 0x21, 0x00, 0x07, 0x00, 0x00, 0x40, 0x11, 0, 0, ADDRS,
                 0x13, 0x88, 0x17, 0x70, 0x00, 0x0d, 0x00, 0x00, 'h', 'e', 'l', 'l', 'o'};
  fix_ip(f);
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", decode(f, sizeof(f)).desc);
}

void test_decode_malformed_ipv4_ihl_under_5(void)
{
  uint8_t f[] = {ETH_IP, 0x44, 0x00, 0x00, 0x21, 0x00, 0x07, 0x00, 0x00, 0x40, 0x11, 0, 0, ADDRS,
                 0x13, 0x88, 0x17, 0x70, 0x00, 0x0d, 0x00, 0x00, 'h', 'e', 'l', 'l', 'o'};
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", decode(f, sizeof(f)).desc);
}

void test_decode_malformed_ipv4_ihl_past_capture(void)
{
  /* IHL 15 = 60 bytes, but only 33 bytes of IPv4. */
  uint8_t f[] = {ETH_IP, 0x4f, 0x00, 0x00, 0x21, 0x00, 0x07, 0x00, 0x00, 0x40, 0x11, 0, 0, ADDRS,
                 0x13, 0x88, 0x17, 0x70, 0x00, 0x0d, 0x00, 0x00, 'h', 'e', 'l', 'l', 'o'};
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", decode(f, sizeof(f)).desc);
  /* Being cut by the snaplen does not excuse a header we do not have. */
  frame_info i;
  decode_frame(f, sizeof(f), 1514, &i);
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", i.desc);
}

void test_decode_malformed_ipv4_total_shorter_than_header(void)
{
  uint8_t f[] = {ETH_IP, 0x45, 0x00, 0x00, 0x10, 0x00, 0x07, 0x00, 0x00, 0x40, 0x11, 0, 0, ADDRS,
                 0x13, 0x88, 0x17, 0x70, 0x00, 0x0d, 0x00, 0x00, 'h', 'e', 'l', 'l', 'o'};
  fix_ip(f);
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", decode(f, sizeof(f)).desc);
}

void test_decode_malformed_ipv4_total_longer_than_capture(void)
{
  /* Total length 1000 in a 47 byte frame that was not cut by the snaplen. */
  uint8_t f[] = {ETH_IP, 0x45, 0x00, 0x03, 0xe8, 0x00, 0x07, 0x00, 0x00, 0x40, 0x11, 0, 0, ADDRS,
                 0x13, 0x88, 0x17, 0x70, 0x00, 0x0d, 0x00, 0x00, 'h', 'e', 'l', 'l', 'o'};
  fix_ip(f);
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", decode(f, sizeof(f)).desc);
}

void test_decode_ipv4_bad_header_checksum(void)
{
  uint8_t f[] = {ETH_IP, 0x45, 0x00, 0x00, 0x21, 0x00, 0x07, 0x00, 0x00, 0x40, 0x11, 0, 0, ADDRS,
                 0x13, 0x88, 0x17, 0x70, 0x00, 0x0d, 0x00, 0x00, 'h', 'e', 'l', 'l', 'o'};
  fix_ip(f);
  f[14 + 11] ^= 0x01;
  frame_info i = decode(f, sizeof(f));
  TEST_ASSERT_EQUAL_STRING("IPv4 10.0.0.1 > 10.0.0.2 proto=17 bad-header-cksum", i.desc);
  TEST_ASSERT_FALSE(i.is_flow);
}

void test_decode_ipv4_fragment_more_fragments(void)
{
  uint8_t f[] = {ETH_IP, 0x45, 0x00, 0x00, 0x21, 0x00, 0x07, 0x20, 0x00, 0x40, 0x11, 0, 0, ADDRS,
                 0x13, 0x88, 0x17, 0x70, 0x00, 0x0d, 0x00, 0x00, 'h', 'e', 'l', 'l', 'o'};
  fix_ip(f);
  TEST_ASSERT_EQUAL_STRING("IPv4 10.0.0.1 > 10.0.0.2 proto=17 fragment", decode(f, sizeof(f)).desc);
}

void test_decode_ipv4_fragment_offset(void)
{
  /* Offset 185 (1480 bytes), last fragment: no transport header here. */
  uint8_t f[] = {ETH_IP, 0x45, 0x00, 0x00, 0x21, 0x00, 0x07, 0x00, 0xb9, 0x40, 0x11, 0, 0, ADDRS,
                 'n', 'o', 't', ' ', 'u', 'd', 'p', '!', 'h', 'e', 'l', 'l', 'o'};
  fix_ip(f);
  TEST_ASSERT_EQUAL_STRING("IPv4 10.0.0.1 > 10.0.0.2 proto=17 fragment", decode(f, sizeof(f)).desc);
}

void test_decode_ipv4_other_protocol(void)
{
  /* GRE, padded to 60 bytes. */
  uint8_t f[60] = {ETH_IP, 0x45, 0x00, 0x00, 0x1c, 0x00, 0x07, 0x00, 0x00, 0x40, 0x2f, 0, 0, ADDRS};
  fix_ip(f);
  frame_info i = decode(f, sizeof(f));
  TEST_ASSERT_EQUAL_STRING("IPv4 10.0.0.1 > 10.0.0.2 proto=47", i.desc);
  TEST_ASSERT_FALSE(i.is_flow);
}

void test_decode_udp(void)
{
  uint8_t f[] = {ETH_IP, 0x45, 0x00, 0x00, 0x21, 0x00, 0x07, 0x00, 0x00, 0x40, 0x11, 0, 0, ADDRS,
                 0x13, 0x88, 0x17, 0x70, 0x00, 0x0d, 0x00, 0x00, 'h', 'e', 'l', 'l', 'o'};
  fix_ip(f);
  frame_info i = decode(f, sizeof(f));
  TEST_ASSERT_EQUAL_STRING("UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=5 cksum=none", i.desc);
  TEST_ASSERT_TRUE(i.is_flow);
  TEST_ASSERT_EQUAL_UINT8(17, i.proto);
  TEST_ASSERT_EQUAL_HEX32(IP_10_0_0_1, i.src);
  TEST_ASSERT_EQUAL_HEX32(IP_10_0_0_2, i.dst);
  TEST_ASSERT_EQUAL_UINT16(5000, i.src_port);
  TEST_ASSERT_EQUAL_UINT16(6000, i.dst_port);

  fix_l4(f, 13);
  TEST_ASSERT_EQUAL_STRING("UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=5 cksum=ok", decode(f, sizeof(f)).desc);
  f[sizeof(f) - 1] = 'O';
  TEST_ASSERT_EQUAL_STRING("UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=5 cksum=bad", decode(f, sizeof(f)).desc);
}

void test_decode_udp_odd_length_with_padding(void)
{
  /* 5 byte payload (odd), padded to 60 bytes with junk that must be ignored. */
  uint8_t f[60];
  memset(f, 0xee, sizeof(f));
  const uint8_t head[] = {ETH_IP, 0x45, 0x00, 0x00, 0x21, 0x00, 0x07, 0x00, 0x00, 0x40, 0x11, 0, 0, ADDRS,
                          0x13, 0x88, 0x17, 0x70, 0x00, 0x0d, 0x00, 0x00, 'h', 'e', 'l', 'l', 'o'};
  memcpy(f, head, sizeof(head));
  fix_ip(f);
  fix_l4(f, 13);
  TEST_ASSERT_EQUAL_STRING("UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=5 cksum=ok", decode(f, sizeof(f)).desc);
}

void test_decode_udp_over_ipv4_options(void)
{
  /* IHL 6, so the UDP header starts at byte 24 of the datagram. */
  uint8_t f[] = {ETH_IP, 0x46, 0x00, 0x00, 0x25, 0x00, 0x07, 0x00, 0x00, 0x40, 0x11, 0, 0, ADDRS,
                 0x01, 0x01, 0x01, 0x00,
                 0x13, 0x88, 0x17, 0x70, 0x00, 0x0d, 0x00, 0x00, 'h', 'e', 'l', 'l', 'o'};
  fix_ip(f);
  fix_l4(f, 13);
  TEST_ASSERT_EQUAL_STRING("UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=5 cksum=ok", decode(f, sizeof(f)).desc);
}

void test_decode_udp_partial_when_snapped(void)
{
  uint8_t f[] = {ETH_IP, 0x45, 0x00, 0x00, 0x21, 0x00, 0x07, 0x00, 0x00, 0x40, 0x11, 0, 0, ADDRS,
                 0x13, 0x88, 0x17, 0x70, 0x00, 0x0d, 0x00, 0x00, 'h', 'e', 'l', 'l', 'o'};
  fix_ip(f);
  fix_l4(f, 13);
  frame_info i;
  decode_frame(f, 44, sizeof(f), &i); /* last 3 bytes not captured */
  TEST_ASSERT_EQUAL_STRING("UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=5 cksum=partial", i.desc);
  TEST_ASSERT_TRUE(i.is_flow);
}

void test_decode_malformed_udp_short(void)
{
  /* Total length 25: only 5 bytes of UDP. */
  uint8_t f[] = {ETH_IP, 0x45, 0x00, 0x00, 0x19, 0x00, 0x07, 0x00, 0x00, 0x40, 0x11, 0, 0, ADDRS,
                 0x13, 0x88, 0x17, 0x70, 0x00};
  fix_ip(f);
  TEST_ASSERT_EQUAL_STRING("malformed UDP", decode(f, sizeof(f)).desc);
}

void test_decode_malformed_udp_length_under_8(void)
{
  uint8_t f[] = {ETH_IP, 0x45, 0x00, 0x00, 0x21, 0x00, 0x07, 0x00, 0x00, 0x40, 0x11, 0, 0, ADDRS,
                 0x13, 0x88, 0x17, 0x70, 0x00, 0x04, 0x00, 0x00, 'h', 'e', 'l', 'l', 'o'};
  fix_ip(f);
  TEST_ASSERT_EQUAL_STRING("malformed UDP", decode(f, sizeof(f)).desc);
}

void test_decode_malformed_udp_length_past_ipv4(void)
{
  uint8_t f[] = {ETH_IP, 0x45, 0x00, 0x00, 0x21, 0x00, 0x07, 0x00, 0x00, 0x40, 0x11, 0, 0, ADDRS,
                 0x13, 0x88, 0x17, 0x70, 0x00, 0xc8, 0x00, 0x00, 'h', 'e', 'l', 'l', 'o'};
  fix_ip(f);
  TEST_ASSERT_EQUAL_STRING("malformed UDP", decode(f, sizeof(f)).desc);
}

void test_decode_tcp(void)
{
  uint8_t f[] = {ETH_IP, 0x45, 0x00, 0x00, 0x28, 0x00, 0x07, 0x00, 0x00, 0x40, 0x06, 0, 0, ADDRS,
                 0x13, 0x88, 0x00, 0x50, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
                 0x50, 0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00};
  fix_ip(f);
  fix_l4(f, 20);
  frame_info i = decode(f, sizeof(f));
  TEST_ASSERT_EQUAL_STRING("TCP 10.0.0.1:5000 > 10.0.0.2:80 [S] seq=1 ack=0 win=1024 len=0 cksum=ok", i.desc);
  TEST_ASSERT_TRUE(i.is_flow);
  TEST_ASSERT_EQUAL_UINT8(6, i.proto);
  TEST_ASSERT_EQUAL_UINT16(5000, i.src_port);
  TEST_ASSERT_EQUAL_UINT16(80, i.dst_port);

  f[14 + 20 + 14] = 0x08; /* change the window: checksum no longer matches */
  TEST_ASSERT_EQUAL_STRING("TCP 10.0.0.1:5000 > 10.0.0.2:80 [S] seq=1 ack=0 win=2048 len=0 cksum=bad",
                           decode(f, sizeof(f)).desc);
}

void test_decode_tcp_with_payload_and_options(void)
{
  /* Data offset 6 (an MSS option), 3 bytes of payload, all 32-bit numbers big. */
  uint8_t f[] = {ETH_IP, 0x45, 0x00, 0x00, 0x2f, 0x00, 0x07, 0x40, 0x00, 0x40, 0x06, 0, 0, ADDRS,
                 0xc0, 0x00, 0x00, 0x50, 0xba, 0x6f, 0x3c, 0x4d, 0x84, 0x0d, 0x6b, 0xe2,
                 0x60, 0x18, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x02, 0x04, 0x05, 0xb4,
                 'a', 'b', 'c'};
  fix_ip(f);
  fix_l4(f, 27);
  TEST_ASSERT_EQUAL_STRING(
      "TCP 10.0.0.1:49152 > 10.0.0.2:80 [P.] seq=3127852109 ack=2215472098 win=65535 len=3 cksum=ok",
      decode(f, sizeof(f)).desc);
}

void test_decode_tcp_padded_frame(void)
{
  /* A 40 byte datagram padded to 60 bytes: len is 0, not 6, and the padding
   * is not part of the checksum. */
  uint8_t f[60];
  memset(f, 0x5a, sizeof(f));
  const uint8_t head[] = {ETH_IP, 0x45, 0x00, 0x00, 0x28, 0x00, 0x07, 0x00, 0x00, 0x40, 0x06, 0, 0, ADDRS,
                          0x13, 0x88, 0x00, 0x50, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02,
                          0x50, 0x11, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00};
  memcpy(f, head, sizeof(head));
  fix_ip(f);
  fix_l4(f, 20);
  TEST_ASSERT_EQUAL_STRING("TCP 10.0.0.1:5000 > 10.0.0.2:80 [F.] seq=1 ack=2 win=1024 len=0 cksum=ok",
                           decode(f, sizeof(f)).desc);
}

void test_decode_tcp_snapped(void)
{
  /* A 1500 byte datagram of which the capture kept the first 96 bytes. */
  uint8_t f[96];
  memset(f, 0x41, sizeof(f));
  const uint8_t head[] = {ETH_IP, 0x45, 0x00, 0x05, 0xdc, 0x00, 0x07, 0x40, 0x00, 0x40, 0x06, 0, 0, ADDRS,
                          0x00, 0x50, 0x13, 0x88, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x02,
                          0x50, 0x10, 0x04, 0x1a, 0x00, 0x00, 0x00, 0x00};
  memcpy(f, head, sizeof(head));
  fix_ip(f);
  frame_info i;
  decode_frame(f, sizeof(f), 1514, &i);
  TEST_ASSERT_EQUAL_STRING(
      "TCP 10.0.0.1:80 > 10.0.0.2:5000 [.] seq=9 ack=2 win=1050 len=1460 cksum=partial", i.desc);
  TEST_ASSERT_TRUE(i.is_flow);
  /* The same bytes without the snaplen excuse are malformed. */
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", decode(f, sizeof(f)).desc);
}

void test_decode_tcp_no_flags(void)
{
  uint8_t f[] = {ETH_IP, 0x45, 0x00, 0x00, 0x28, 0x00, 0x07, 0x00, 0x00, 0x40, 0x06, 0, 0, ADDRS,
                 0x13, 0x88, 0x00, 0x50, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
                 0x50, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00};
  fix_ip(f);
  fix_l4(f, 20);
  TEST_ASSERT_EQUAL_STRING("TCP 10.0.0.1:5000 > 10.0.0.2:80 [none] seq=1 ack=0 win=1024 len=0 cksum=ok",
                           decode(f, sizeof(f)).desc);
}

void test_decode_malformed_tcp_short(void)
{
  /* Total length 30: 10 bytes of TCP. */
  uint8_t f[] = {ETH_IP, 0x45, 0x00, 0x00, 0x1e, 0x00, 0x07, 0x00, 0x00, 0x40, 0x06, 0, 0, ADDRS,
                 0x13, 0x88, 0x00, 0x50, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00};
  fix_ip(f);
  TEST_ASSERT_EQUAL_STRING("malformed TCP", decode(f, sizeof(f)).desc);
}

void test_decode_malformed_tcp_short_hidden_by_padding(void)
{
  /* Same 10 bytes of TCP, but padded to 60 so the frame has 20 bytes after
   * the IPv4 header. Padding is not TCP. */
  uint8_t f[60] = {ETH_IP, 0x45, 0x00, 0x00, 0x1e, 0x00, 0x07, 0x00, 0x00, 0x40, 0x06, 0, 0, ADDRS,
                   0x13, 0x88, 0x00, 0x50, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
                   0x50, 0x02};
  fix_ip(f);
  TEST_ASSERT_EQUAL_STRING("malformed TCP", decode(f, sizeof(f)).desc);
}

void test_decode_malformed_tcp_offset_under_5(void)
{
  uint8_t f[] = {ETH_IP, 0x45, 0x00, 0x00, 0x28, 0x00, 0x07, 0x00, 0x00, 0x40, 0x06, 0, 0, ADDRS,
                 0x13, 0x88, 0x00, 0x50, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
                 0x40, 0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00};
  fix_ip(f);
  TEST_ASSERT_EQUAL_STRING("malformed TCP", decode(f, sizeof(f)).desc);
}

void test_decode_malformed_tcp_header_past_capture(void)
{
  uint8_t f[] = {ETH_IP, 0x45, 0x00, 0x00, 0x28, 0x00, 0x07, 0x00, 0x00, 0x40, 0x06, 0, 0, ADDRS,
                 0x13, 0x88, 0x00, 0x50, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
                 0xf0, 0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00};
  fix_ip(f);
  TEST_ASSERT_EQUAL_STRING("malformed TCP", decode(f, sizeof(f)).desc);
}

/* ======================================================================== */
/* Layer 3: flows                                                           */
/* ======================================================================== */

static frame_info flow_info(uint8_t proto, uint32_t src, uint16_t sport, uint32_t dst, uint16_t dport)
{
  frame_info i;
  memset(&i, 0, sizeof(i));
  i.is_flow = true;
  i.proto = proto;
  i.src = src;
  i.src_port = sport;
  i.dst = dst;
  i.dst_port = dport;
  return i;
}

void test_flow_both_directions(void)
{
  flow_table t;
  flow_table_init(&t);
  frame_info ab = flow_info(6, IP_10_0_0_1, 5000, IP_10_0_0_2, 80);
  frame_info ba = flow_info(6, IP_10_0_0_2, 80, IP_10_0_0_1, 5000);
  TEST_ASSERT_TRUE(flow_table_add(&t, &ab, 66));
  TEST_ASSERT_TRUE(flow_table_add(&t, &ba, 60));
  TEST_ASSERT_TRUE(flow_table_add(&t, &ab, 54));
  TEST_ASSERT_EQUAL_size_t(1, t.count);
  TEST_ASSERT_EQUAL_UINT64(3, t.flows[0].packets);
  TEST_ASSERT_EQUAL_UINT64(180, t.flows[0].bytes);
  /* Side A is whoever sent the first packet. */
  TEST_ASSERT_EQUAL_HEX32(IP_10_0_0_1, t.flows[0].a_addr);
  TEST_ASSERT_EQUAL_UINT16(5000, t.flows[0].a_port);
  TEST_ASSERT_EQUAL_HEX32(IP_10_0_0_2, t.flows[0].b_addr);
  TEST_ASSERT_EQUAL_UINT16(80, t.flows[0].b_port);
  flow_table_free(&t);
  TEST_ASSERT_NULL(t.flows);
  TEST_ASSERT_EQUAL_size_t(0, t.count);
}

void test_flow_each_field_matters(void)
{
  flow_table t;
  flow_table_init(&t);
  frame_info base = flow_info(17, IP_10_0_0_1, 1000, IP_10_0_0_2, 2000);
  TEST_ASSERT_TRUE(flow_table_add(&t, &base, 100));
  /* Each differs from the base flow in exactly one field, in one direction
   * or the other, so each is a new flow. */
  frame_info others[] = {
      flow_info(6, IP_10_0_0_1, 1000, IP_10_0_0_2, 2000),  /* protocol */
      flow_info(17, 0x0a000009u, 1000, IP_10_0_0_2, 2000), /* A address */
      flow_info(17, IP_10_0_0_1, 1001, IP_10_0_0_2, 2000), /* A port */
      flow_info(17, IP_10_0_0_1, 1000, 0x0a000009u, 2000), /* B address */
      flow_info(17, IP_10_0_0_1, 1000, IP_10_0_0_2, 2001), /* B port */
      flow_info(17, IP_10_0_0_2, 2000, 0x0a00000au, 1000), /* reversed, A address */
      flow_info(17, IP_10_0_0_2, 2000, IP_10_0_0_1, 1002), /* reversed, A port */
      flow_info(17, 0x0a00000au, 2000, IP_10_0_0_1, 1000), /* reversed, B address */
      flow_info(17, IP_10_0_0_2, 2002, IP_10_0_0_1, 1000), /* reversed, B port */
  };
  size_t n = sizeof(others) / sizeof(others[0]);
  for (size_t i = 0; i < n; i++)
  {
    TEST_ASSERT_TRUE(flow_table_add(&t, &others[i], 1));
  }
  TEST_ASSERT_EQUAL_size_t(1 + n, t.count); /* also grew past 8 */
  for (size_t i = 0; i < t.count; i++)
  {
    TEST_ASSERT_EQUAL_UINT64(1, t.flows[i].packets);
  }
  /* And the base flow in reverse still finds the first entry. */
  frame_info rev = flow_info(17, IP_10_0_0_2, 2000, IP_10_0_0_1, 1000);
  TEST_ASSERT_TRUE(flow_table_add(&t, &rev, 100));
  TEST_ASSERT_EQUAL_UINT64(2, t.flows[0].packets);
  TEST_ASSERT_EQUAL_UINT64(200, t.flows[0].bytes);
  flow_table_free(&t);
}

void test_flow_many(void)
{
  flow_table t;
  flow_table_init(&t);
  for (uint16_t round = 0; round < 2; round++)
  {
    for (uint16_t p = 0; p < 100; p++)
    {
      frame_info i = flow_info(6, IP_10_0_0_1, (uint16_t)(1024 + p), IP_10_0_0_2, 443);
      TEST_ASSERT_TRUE(flow_table_add(&t, &i, 100));
    }
  }
  TEST_ASSERT_EQUAL_size_t(100, t.count);
  TEST_ASSERT_TRUE(t.capacity >= 100);
  TEST_ASSERT_EQUAL_UINT16(1024 + 99, t.flows[99].a_port);
  TEST_ASSERT_EQUAL_UINT64(2, t.flows[99].packets);
  flow_table_free(&t);
}

void test_flow_table_print(void)
{
  flow_table t;
  flow_table_init(&t);
  frame_info u = flow_info(17, IP_10_0_0_1, 5000, IP_10_0_0_2, 6000);
  frame_info tc = flow_info(6, 0x44550265u, 49152, 0x40e9a969u, 80);
  frame_info tr = flow_info(6, 0x40e9a969u, 80, 0x44550265u, 49152);
  flow_table_add(&t, &u, 47);
  flow_table_add(&t, &tc, 66);
  flow_table_add(&t, &tr, 66);
  FILE *f = tmpfile();
  TEST_ASSERT_NOT_NULL(f);
  flow_table_print(&t, f);
  char *s = slurp(f);
  TEST_ASSERT_EQUAL_STRING("UDP 10.0.0.1:5000 <> 10.0.0.2:6000 packets=1 bytes=47\n"
                           "TCP 68.85.2.101:49152 <> 64.233.169.105:80 packets=2 bytes=132\n",
                           s);
  free(s);
  flow_table_free(&t);

  /* An empty table prints nothing. */
  f = tmpfile();
  TEST_ASSERT_NOT_NULL(f);
  flow_table_print(&t, f);
  s = slurp(f);
  TEST_ASSERT_EQUAL_STRING("", s);
  free(s);
}

/* ======================================================================== */
/* Layer 3: report                                                          */
/* ======================================================================== */

void test_print_frame_line(void)
{
  FILE *f = tmpfile();
  TEST_ASSERT_NOT_NULL(f);
  print_frame_line(f, 1, 0, "ARP op=3");
  print_frame_line(f, 7, 21101, "x");
  print_frame_line(f, 23, 1204511, "y");
  print_frame_line(f, 4294967295u, 86400000000LL, "z");
  print_frame_line(f, 2, -1500, "early");
  char *s = slurp(f);
  TEST_ASSERT_EQUAL_STRING("1 0.000000 ARP op=3\n"
                           "7 0.021101 x\n"
                           "23 1.204511 y\n"
                           "4294967295 86400.000000 z\n"
                           "2 -0.001500 early\n",
                           s);
  free(s);
}

void test_report_malformed_capture_matches_expected(void)
{
  size_t len, exp_len;
  uint8_t *buf = load("malformed.pcap", &len);
  uint8_t *exp = load("malformed.txt", &exp_len);
  exp[exp_len] = '\0';
  report_result r = run_report(buf, len, false);
  TEST_ASSERT_EQUAL_INT(0, r.status);
  TEST_ASSERT_EQUAL_STRING((char *)exp, r.out);
  TEST_ASSERT_EQUAL_STRING("", r.err);
  free_result(&r);
  free(buf);
  free(exp);
}

void test_report_day_in_the_life_both_byte_orders(void)
{
  size_t le_len, be_len;
  uint8_t *le = load("day-in-the-life.pcap", &le_len);
  uint8_t *be = load("day-in-the-life-be.pcap", &be_len);
  report_result a = run_report(le, le_len, false);
  report_result b = run_report(be, be_len, false);
  TEST_ASSERT_EQUAL_INT(0, a.status);
  TEST_ASSERT_EQUAL_INT(0, b.status);
  TEST_ASSERT_EQUAL_STRING(a.out, b.out);
  TEST_ASSERT_NOT_NULL(strstr(a.out, "7 0.021101 ARP reply 68.85.2.1 is-at 00:22:5f:4d:5e:6f\n"));
  TEST_ASSERT_NOT_NULL(strstr(a.out,
      "10 0.040210 TCP 68.85.2.101:49152 > 64.233.169.105:80 [S] seq=3127851020 ack=0 win=64240 len=0 cksum=ok\n"
      "11 0.068433 TCP 64.233.169.105:80 > 68.85.2.101:49152 [S.] seq=2215467233 ack=3127851021 win=1050 len=0 cksum=ok\n"
      "12 0.068512 TCP 68.85.2.101:49152 > 64.233.169.105:80 [.] seq=3127851021 ack=2215467234 win=502 len=0 cksum=ok\n"
      "13 0.068790 TCP 68.85.2.101:49152 > 64.233.169.105:80 [P.] seq=3127851021 ack=2215467234 win=502 len=77 cksum=ok\n"));
  TEST_ASSERT_NOT_NULL(strstr(a.out, "\n\nUDP 0.0.0.0:68 <> 255.255.255.255:67 packets=2 bytes=684\n"));
  TEST_ASSERT_NOT_NULL(strstr(a.out, "TCP 68.85.2.101:49152 <> 64.233.169.105:80 packets=13 bytes=4403\n"));
  free_result(&a);
  free_result(&b);
  free(le);
  free(be);
}

void test_report_summary_only(void)
{
  size_t len;
  uint8_t *buf = load("day-in-the-life.pcap", &len);
  report_result r = run_report(buf, len, true);
  TEST_ASSERT_EQUAL_INT(0, r.status);
  TEST_ASSERT_EQUAL_STRING("UDP 0.0.0.0:68 <> 255.255.255.255:67 packets=2 bytes=684\n"
                           "UDP 68.85.2.1:67 <> 255.255.255.255:68 packets=2 bytes=684\n"
                           "UDP 68.85.2.101:51334 <> 68.87.71.226:53 packets=2 bytes=164\n"
                           "TCP 68.85.2.101:49152 <> 64.233.169.105:80 packets=13 bytes=4403\n"
                           "UDP 68.85.2.101:41337 <> 64.233.169.105:33434 packets=1 bytes=82\n",
                           r.out);
  free_result(&r);
  free(buf);
}

void test_report_snaplen_capture(void)
{
  size_t len;
  uint8_t *buf = load("snaplen.pcap", &len);
  report_result r = run_report(buf, len, false);
  TEST_ASSERT_EQUAL_INT(0, r.status);
  TEST_ASSERT_NOT_NULL(strstr(r.out,
      "15 0.097004 TCP 64.233.169.105:80 > 68.85.2.101:49152 [.] seq=2215467234 ack=3127851098 win=1050 len=1460 cksum=partial\n"));
  /* Flow bytes are original lengths, not captured lengths. */
  TEST_ASSERT_NOT_NULL(strstr(r.out, "TCP 68.85.2.101:49152 <> 64.233.169.105:80 packets=13 bytes=4403\n"));
  free_result(&r);
  free(buf);
}

void test_report_truncated_capture(void)
{
  size_t len;
  uint8_t *buf = load("truncated.pcap", &len);
  report_result r = run_report(buf, len, false);
  TEST_ASSERT_EQUAL_INT(2, r.status);
  TEST_ASSERT_NOT_NULL(strstr(r.out, "\n12 0.068512 TCP"));
  TEST_ASSERT_NULL(strstr(r.out, "\n13 "));
  TEST_ASSERT_NULL(strstr(r.out, "packets="));
  TEST_ASSERT_EQUAL_STRING("myapp: test.pcap: frame 13: record data runs past the end of the file\n", r.err);
  free_result(&r);
  free(buf);
}

void test_report_bad_file_header(void)
{
  const uint8_t junk[] = "this is not a capture file";
  report_result r = run_report(junk, sizeof(junk) - 1, false);
  TEST_ASSERT_EQUAL_INT(2, r.status);
  TEST_ASSERT_EQUAL_STRING("", r.out);
  TEST_ASSERT_EQUAL_STRING("myapp: test.pcap: not a pcap file (bad magic number)\n", r.err);
  free_result(&r);

  r = run_report(junk, 0, true);
  TEST_ASSERT_EQUAL_INT(2, r.status);
  TEST_ASSERT_EQUAL_STRING("", r.out);
  TEST_ASSERT_NOT_NULL(strstr(r.err, "24 byte"));
  free_result(&r);
}

void test_report_built_capture(void)
{
  /* Two frames of one UDP flow in both directions, a non-flow frame, and
   * timestamps that go backwards. */
  uint8_t u[] = {ETH_IP, 0x45, 0x00, 0x00, 0x21, 0x00, 0x07, 0x00, 0x00, 0x40, 0x11, 0, 0, ADDRS,
                 0x13, 0x88, 0x17, 0x70, 0x00, 0x0d, 0x00, 0x00, 'h', 'e', 'l', 'l', 'o'};
  fix_ip(u);
  uint8_t v[] = {ETH_IP, 0x45, 0x00, 0x00, 0x21, 0x00, 0x08, 0x00, 0x00, 0x40, 0x11, 0, 0,
                 10, 0, 0, 2, 10, 0, 0, 1,
                 0x17, 0x70, 0x13, 0x88, 0x00, 0x0d, 0x00, 0x00, 'w', 'o', 'r', 'l', 'd'};
  fix_ip(v);
  fix_l4(v, 13);
  const uint8_t ipv6[] = {ETH(0x86, 0xdd), 0x60, 0, 0, 0};

  pcap_writer w;
  pcap_begin(&w, true);
  pcap_add(&w, 1000, 500000, u, sizeof(u), sizeof(u));
  pcap_add(&w, 1001, 0, ipv6, sizeof(ipv6), sizeof(ipv6));
  pcap_add(&w, 1000, 0, v, sizeof(v), 60);
  report_result r = run_report(w.buf, w.len, false);
  TEST_ASSERT_EQUAL_INT(0, r.status);
  TEST_ASSERT_EQUAL_STRING("1 0.000000 UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=5 cksum=none\n"
                           "2 0.500000 Ethernet type=0x86dd\n"
                           "3 -0.500000 UDP 10.0.0.2:6000 > 10.0.0.1:5000 len=5 cksum=ok\n"
                           "\n"
                           "UDP 10.0.0.1:5000 <> 10.0.0.2:6000 packets=2 bytes=107\n",
                           r.out);
  free_result(&r);
}

void test_report_empty_capture(void)
{
  pcap_writer w;
  pcap_begin(&w, false);
  report_result r = run_report(w.buf, w.len, false);
  TEST_ASSERT_EQUAL_INT(0, r.status);
  TEST_ASSERT_EQUAL_STRING("\n", r.out);
  free_result(&r);
  r = run_report(w.buf, w.len, true);
  TEST_ASSERT_EQUAL_INT(0, r.status);
  TEST_ASSERT_EQUAL_STRING("", r.out);
  free_result(&r);
}

void test_report_bad_record_after_good_ones(void)
{
  uint8_t u[] = {ETH_IP, 0x45, 0x00, 0x00, 0x21, 0x00, 0x07, 0x00, 0x00, 0x40, 0x11, 0, 0, ADDRS,
                 0x13, 0x88, 0x17, 0x70, 0x00, 0x0d, 0x00, 0x00, 'h', 'e', 'l', 'l', 'o'};
  fix_ip(u);
  pcap_writer w;
  pcap_begin(&w, false);
  pcap_add(&w, 1, 0, u, sizeof(u), sizeof(u));
  pcap_add(&w, 1, 1, u, sizeof(u), 10); /* captured more than the wire had */
  report_result r = run_report(w.buf, w.len, false);
  TEST_ASSERT_EQUAL_INT(2, r.status);
  TEST_ASSERT_EQUAL_STRING("1 0.000000 UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=5 cksum=none\n", r.out);
  TEST_ASSERT_EQUAL_STRING(
      "myapp: test.pcap: frame 2: captured length is larger than the original length\n", r.err);
  free_result(&r);

  /* A pcapng file gets a message that says so. */
  const uint8_t ng[] = {0x0a, 0x0d, 0x0d, 0x0a, 0x1c, 0, 0, 0, 0x4d, 0x3c, 0x2b, 0x1a};
  r = run_report(ng, sizeof(ng), false);
  TEST_ASSERT_EQUAL_INT(2, r.status);
  TEST_ASSERT_NOT_NULL(strstr(r.err, "pcapng"));
  free_result(&r);
}

int main(void)
{
  UNITY_BEGIN();
  RUN_TEST(test_byte_order_helpers);

  RUN_TEST(test_pcap_little_endian);
  RUN_TEST(test_pcap_big_endian);
  RUN_TEST(test_pcap_header_only_is_empty_capture);
  RUN_TEST(test_pcap_cut_inside_file_header);
  RUN_TEST(test_pcap_pcapng_detected);
  RUN_TEST(test_pcap_bad_magic);
  RUN_TEST(test_pcap_bad_version);
  RUN_TEST(test_pcap_bad_linktype);
  RUN_TEST(test_pcap_cut_inside_record_header);
  RUN_TEST(test_pcap_cut_inside_record_data);
  RUN_TEST(test_pcap_caplen_larger_than_origlen);
  RUN_TEST(test_pcap_huge_caplen_does_not_overflow);
  RUN_TEST(test_pcap_strerror);

  RUN_TEST(test_eth_parse);
  RUN_TEST(test_arp_parse);
  RUN_TEST(test_arp_parse_not_ipv4_over_ethernet);
  RUN_TEST(test_ipv4_parse);
  RUN_TEST(test_ipv4_parse_with_options);
  RUN_TEST(test_ipv4_parse_ethernet_padding);
  RUN_TEST(test_ipv4_parse_snapped);
  RUN_TEST(test_ipv4_parse_malformed);
  RUN_TEST(test_ipv4_is_fragment);
  RUN_TEST(test_tcp_parse);
  RUN_TEST(test_tcp_parse_malformed);
  RUN_TEST(test_udp_parse);
  RUN_TEST(test_udp_parse_malformed);

  RUN_TEST(test_checksum_rfc1071_example);
  RUN_TEST(test_checksum_odd_length);
  RUN_TEST(test_checksum_carries_more_than_once);
  RUN_TEST(test_checksum_of_valid_header_is_zero);
  RUN_TEST(test_pseudo_header_sum);

  RUN_TEST(test_format_mac);
  RUN_TEST(test_format_ipv4);
  RUN_TEST(test_format_tcp_flags);
  RUN_TEST(test_cksum_status_str);

  RUN_TEST(test_decode_malformed_ethernet);
  RUN_TEST(test_decode_other_ethertype);
  RUN_TEST(test_decode_arp_request_unpadded);
  RUN_TEST(test_decode_arp_reply_padded);
  RUN_TEST(test_decode_arp_other_op);
  RUN_TEST(test_decode_malformed_arp_short);
  RUN_TEST(test_decode_malformed_arp_not_ipv4_over_ethernet);
  RUN_TEST(test_decode_malformed_ipv4_short);
  RUN_TEST(test_decode_malformed_ipv4_version);
  RUN_TEST(test_decode_malformed_ipv4_ihl_under_5);
  RUN_TEST(test_decode_malformed_ipv4_ihl_past_capture);
  RUN_TEST(test_decode_malformed_ipv4_total_shorter_than_header);
  RUN_TEST(test_decode_malformed_ipv4_total_longer_than_capture);
  RUN_TEST(test_decode_ipv4_bad_header_checksum);
  RUN_TEST(test_decode_ipv4_fragment_more_fragments);
  RUN_TEST(test_decode_ipv4_fragment_offset);
  RUN_TEST(test_decode_ipv4_other_protocol);
  RUN_TEST(test_decode_udp);
  RUN_TEST(test_decode_udp_odd_length_with_padding);
  RUN_TEST(test_decode_udp_over_ipv4_options);
  RUN_TEST(test_decode_udp_partial_when_snapped);
  RUN_TEST(test_decode_malformed_udp_short);
  RUN_TEST(test_decode_malformed_udp_length_under_8);
  RUN_TEST(test_decode_malformed_udp_length_past_ipv4);
  RUN_TEST(test_decode_tcp);
  RUN_TEST(test_decode_tcp_with_payload_and_options);
  RUN_TEST(test_decode_tcp_padded_frame);
  RUN_TEST(test_decode_tcp_snapped);
  RUN_TEST(test_decode_tcp_no_flags);
  RUN_TEST(test_decode_malformed_tcp_short);
  RUN_TEST(test_decode_malformed_tcp_short_hidden_by_padding);
  RUN_TEST(test_decode_malformed_tcp_offset_under_5);
  RUN_TEST(test_decode_malformed_tcp_header_past_capture);

  RUN_TEST(test_flow_both_directions);
  RUN_TEST(test_flow_each_field_matters);
  RUN_TEST(test_flow_many);
  RUN_TEST(test_flow_table_print);

  RUN_TEST(test_print_frame_line);
  RUN_TEST(test_report_malformed_capture_matches_expected);
  RUN_TEST(test_report_day_in_the_life_both_byte_orders);
  RUN_TEST(test_report_summary_only);
  RUN_TEST(test_report_snaplen_capture);
  RUN_TEST(test_report_truncated_capture);
  RUN_TEST(test_report_bad_file_header);
  RUN_TEST(test_report_built_capture);
  RUN_TEST(test_report_empty_capture);
  RUN_TEST(test_report_bad_record_after_good_ones);
  return UNITY_END();
}

```

## Scripts Files
Report generated on 12/01/2026 at 17:57:32


---

## End of Report

SHA-256 Hash of the report: f50b3009aa57f28718ac1e9148f3fb44d6ffc9bb4e52324210f1075dadee6e70

Do not edit the generated report. Any changes will be reported as academic dishonesty

---
## GitHub Info
- GitHub repo name: lquainta/cs425-p4
- The repository visibility is public.
- The workflow was triggered by lquainta
