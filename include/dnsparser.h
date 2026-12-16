// Interface definitions for DNS parser

#ifndef _NM_DNS_H_
#define _NM_DNS_H_

#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <string>

#ifdef WIN32
#include <Ws2tcpip.h>   // in_addr
#else // WIN32
#include <netinet/in.h> // in_addr
#endif // WIN32

/**
 * Implement this interface and pass to DnsParserNew() to
 * receive DNS query and response records.
 */
class DnsParserListener
{
public:
  virtual ~DnsParserListener() = default;

  /**
   * @param name Domain name requested.
   * @param addr Binary IPV4 or IPV6 address in network order.
   */
  virtual void onDnsRec(std::string name, in_addr addr) = 0;
  virtual void onDnsRec(std::string name, in6_addr addr) = 0;
  virtual void onDnsRec(std::string name, std::string cname) = 0;

  /**
   * Called for PTR answer records (type 12).
   */
  virtual void onDnsPtr(std::string /*name*/, std::string /*ptr*/) {}

  /**
   * Called for non-A/AAAA query questions.
   */
  virtual void onDnsQuery(std::string /*name*/, uint16_t /*qtype*/) {}

  /**
   * Hint invoked with the number of records about to be delivered for a message.
   */
  virtual void onDnsReserve(size_t /*count*/) {}
};

class DnsParser
{
public:
  /**
   * parse
   * Parses a single DNS message at the start of payload.
   * When standard query or response records are discovered, DnsParserListener
   * callbacks are invoked after the full DNS message is validated.
   * @param payload Pointer to first byte of DNS message buffer.
   * @param payloadLen Length in bytes of payload buffer.
   * @return Number of wire bytes consumed (> 0) on success, or -1 on error.
   */
  virtual int parse(const char *payload, int payloadLen) = 0;

  virtual bool parse(const char *payload, size_t payloadLen, size_t *bytesConsumed) {
    if (payloadLen > static_cast<size_t>(std::numeric_limits<int>::max())) {
      return false;
    }
    int ret = parse(payload, static_cast<int>(payloadLen));
    if (ret < 0) {
      return false;
    }
    if (bytesConsumed != nullptr) {
      *bytesConsumed = static_cast<size_t>(ret);
    }
    return true;
  }

  /**
   * Returns the RFC 1035 / RFC 3597 string representation of a DNS RR type.
   */
  static std::string typeName(uint16_t type);

  virtual ~DnsParser() = default;
};

/**
 * Create and return a new instance of DnsParser and register listener.
 *
 * @param listener       For callbacks
 */
std::unique_ptr<DnsParser> DnsParserNew(DnsParserListener *listener);

#endif // _NM_DNS_H_
