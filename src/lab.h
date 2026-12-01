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
