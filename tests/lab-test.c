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
