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