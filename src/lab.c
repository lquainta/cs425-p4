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
