#include "../include/dnsparser.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace {

// Sizes of DNS message sections (RFC 1035 section 4.1).
constexpr size_t kHeaderSize = 12;
constexpr size_t kQuestionFixedSize = 4;   // QTYPE + QCLASS
constexpr size_t kRecordFixedSize = 10;    // TYPE + CLASS + TTL + RDLENGTH
constexpr size_t kRDLengthOffset = 8;
constexpr size_t kMaxNameSize = 255;
// A domain name has at most 127 labels, and every compression pointer except the first follows a label.
constexpr size_t kMaxNamePointers = 128;

// Bounds on per-message work and memory allocation.
constexpr uint16_t kMaxQuestions = 4;
constexpr size_t kMaxAnswers = 256;

constexpr uint16_t kDnsFlagResponse = 0x8000;
constexpr uint16_t kDnsTypeA = 1;
constexpr uint16_t kDnsTypeNS = 2;
constexpr uint16_t kDnsTypeCNAME = 5;
constexpr uint16_t kDnsTypeSOA = 6;
constexpr uint16_t kDnsTypePTR = 12;
constexpr uint16_t kDnsTypeMX = 15;
constexpr uint16_t kDnsTypeTXT = 16;
constexpr uint16_t kDnsTypeAAAA = 28;
constexpr uint16_t kDnsTypeSRV = 33;
constexpr uint16_t kDnsTypeNAPTR = 35;
constexpr uint16_t kDnsTypeSVCB = 64;
constexpr uint16_t kDnsTypeHTTPS = 65;
constexpr uint16_t kDnsTypeANY = 255;

inline uint16_t readU16(const uint8_t *buf, size_t pos) {
  return static_cast<uint16_t>((static_cast<uint16_t>(buf[pos]) << 8) |
                               static_cast<uint16_t>(buf[pos + 1]));
}

inline uint16_t dnsOpcode(uint16_t flags) {
  return static_cast<uint16_t>((flags >> 11) & 0x0f);
}

// Reads the domain name starting at pos, following RFC 1035 section 4.1.4 compression pointers.
// Sets *end to the wire offset immediately after the name at pos, and *name (if non-null)
// to the decoded dotted name.
bool dnsReadName(const uint8_t *buf, size_t bufLen, size_t pos, size_t *end, std::string *name) {
  char dotted[kMaxNameSize];
  size_t numPointers = 0;
  size_t nameSize = 0;

  while (pos < bufLen) {
    const uint8_t len = buf[pos];
    if (len == 0) {
      if (numPointers == 0) {
        *end = pos + 1;
      }
      if (name != nullptr) {
        if (nameSize > 0) {
          name->assign(dotted, nameSize - 1);
        } else {
          name->clear();
        }
      }
      return true;
    }

    if ((len & 0xc0) == 0xc0) {
      if (pos + 1 >= bufLen) {
        return false;
      }
      const size_t target = (static_cast<size_t>(len & 0x3f) << 8) | buf[pos + 1];
      // RFC 1035 s4.1.4: a compression pointer refers to a prior occurrence, preventing loops.
      if (target >= pos || numPointers == kMaxNamePointers) {
        return false;
      }
      if (numPointers == 0) {
        *end = pos + 2;
      }
      ++numPointers;
      pos = target;
      continue;
    }

    // Label types 0x40 and 0x80 are reserved.
    if ((len & 0xc0) != 0) {
      return false;
    }

    // Total wire name size including root label cannot exceed 255 octets.
    if (nameSize + len + 2 > kMaxNameSize || pos + 1 + len > bufLen) {
      return false;
    }

    std::memcpy(dotted + nameSize, buf + pos + 1, len);
    nameSize += static_cast<size_t>(len) + 1;
    dotted[nameSize - 1] = '.';
    pos += 1 + static_cast<size_t>(len);
  }

  return false;
}

enum class RecordKind : uint8_t {
  kIPv4,
  kIPv6,
  kCname,
  kPtr,
  kQuery,
};

struct ParsedRecord {
  RecordKind kind;
  uint16_t qtype = 0;
  std::string name;
  std::string target;
  union {
    in6_addr v6;
    in_addr v4;
  } addr{};
};

class DnsParserImpl : public DnsParser {
public:
  explicit DnsParserImpl(DnsParserListener *listener) : _listener(listener) {}
  ~DnsParserImpl() override = default;

  int parse(const char *payload, int payloadLen) override;

private:
  DnsParserListener *_listener;
};

int DnsParserImpl::parse(const char *payload, int payloadLen) {
  if (payload == nullptr || payloadLen < static_cast<int>(kHeaderSize)) {
    return -1;
  }

  const auto *buf = reinterpret_cast<const uint8_t *>(payload);
  const size_t bufLen = static_cast<size_t>(payloadLen);

  const uint16_t flags = readU16(buf, 2);
  const uint16_t numQueries = readU16(buf, 4);
  const uint16_t numAnswers = readU16(buf, 6);
  const uint16_t numAuth = readU16(buf, 8);
  const uint16_t numAddl = readU16(buf, 10);

  if (numQueries > kMaxQuestions) {
    return -1;
  }

  const bool isResponse = (flags & kDnsFlagResponse) != 0;
  const bool isStandardOpcode = dnsOpcode(flags) == 0;
  const bool emitRecords = isStandardOpcode && (_listener != nullptr);

  std::vector<ParsedRecord> records;
  size_t pos = kHeaderSize;

  if (!isResponse && emitRecords && numQueries > 0) {
    records.reserve(numQueries);
  }

  for (uint16_t i = 0; i < numQueries; ++i) {
    std::string qname;
    const bool decodeQuery = !isResponse && emitRecords;
    if (!dnsReadName(buf, bufLen, pos, &pos, decodeQuery ? &qname : nullptr) ||
        pos + kQuestionFixedSize > bufLen) {
      return -1;
    }
    if (decodeQuery) {
      const uint16_t qtype = readU16(buf, pos);
      ParsedRecord rec;
      rec.name = std::move(qname);
      if (qtype == kDnsTypeA) {
        rec.kind = RecordKind::kIPv4;
        rec.addr.v4 = in_addr{};
      } else if (qtype == kDnsTypeAAAA) {
        rec.kind = RecordKind::kIPv6;
        rec.addr.v6 = in6_addr{};
      } else {
        rec.kind = RecordKind::kQuery;
        rec.qtype = qtype;
      }
      records.push_back(std::move(rec));
    }
    pos += kQuestionFixedSize;
  }

  const size_t totalRecords =
      static_cast<size_t>(numAnswers) + static_cast<size_t>(numAuth) + static_cast<size_t>(numAddl);
  if (isResponse && emitRecords && numAnswers > 0) {
    records.reserve(
        std::min<size_t>({numAnswers, kMaxAnswers, bufLen / (kRecordFixedSize + 1)}));
  }

  size_t reportedAnswers = 0;
  for (size_t i = 0; i < totalRecords; ++i) {
    const bool isCandidateAnswer =
        isResponse && i < numAnswers && reportedAnswers < kMaxAnswers;
    std::string ownerName;
    if (!dnsReadName(buf, bufLen, pos, &pos,
                     (isCandidateAnswer && emitRecords) ? &ownerName : nullptr) ||
        pos + kRecordFixedSize > bufLen) {
      return -1;
    }

    const uint16_t type = readU16(buf, pos);
    const size_t rdlength = readU16(buf, pos + kRDLengthOffset);
    pos += kRecordFixedSize;
    if (pos + rdlength > bufLen) {
      return -1;
    }

    const size_t rdataEnd = pos + rdlength;
    if (isCandidateAnswer) {
      size_t nameEnd = 0;
      ParsedRecord rec;
      rec.name = std::move(ownerName);
      switch (type) {
        case kDnsTypeA:
          if (rdlength != sizeof(in_addr)) {
            return -1;
          }
          rec.kind = RecordKind::kIPv4;
          std::memcpy(&rec.addr.v4, buf + pos, sizeof(in_addr));
          break;
        case kDnsTypeAAAA:
          if (rdlength != sizeof(in6_addr)) {
            return -1;
          }
          rec.kind = RecordKind::kIPv6;
          std::memcpy(&rec.addr.v6, buf + pos, sizeof(in6_addr));
          break;
        case kDnsTypeCNAME:
          if (!dnsReadName(buf, bufLen, pos, &nameEnd, emitRecords ? &rec.target : nullptr) ||
              nameEnd != rdataEnd) {
            return -1;
          }
          rec.kind = RecordKind::kCname;
          break;
        case kDnsTypePTR:
          if (!dnsReadName(buf, bufLen, pos, &nameEnd, emitRecords ? &rec.target : nullptr) ||
              nameEnd != rdataEnd) {
            return -1;
          }
          rec.kind = RecordKind::kPtr;
          break;
        default:
          pos = rdataEnd;
          continue;
      }
      ++reportedAnswers;
      if (emitRecords) {
        records.push_back(std::move(rec));
      }
    }
    pos = rdataEnd;
  }

  if (emitRecords && !records.empty()) {
    _listener->onDnsReserve(records.size());
    for (auto &rec : records) {
      switch (rec.kind) {
        case RecordKind::kIPv4:
          _listener->onDnsRec(std::move(rec.name), rec.addr.v4);
          break;
        case RecordKind::kIPv6:
          _listener->onDnsRec(std::move(rec.name), rec.addr.v6);
          break;
        case RecordKind::kCname:
          _listener->onDnsRec(std::move(rec.name), std::move(rec.target));
          break;
        case RecordKind::kPtr:
          _listener->onDnsPtr(std::move(rec.name), std::move(rec.target));
          break;
        case RecordKind::kQuery:
          _listener->onDnsQuery(std::move(rec.name), rec.qtype);
          break;
      }
    }
  }

  return static_cast<int>(pos);
}

}  // namespace

std::string DnsParser::typeName(uint16_t type) {
  switch (type) {
    case kDnsTypeA:
      return "A";
    case kDnsTypeNS:
      return "NS";
    case kDnsTypeCNAME:
      return "CNAME";
    case kDnsTypeSOA:
      return "SOA";
    case kDnsTypePTR:
      return "PTR";
    case kDnsTypeMX:
      return "MX";
    case kDnsTypeTXT:
      return "TXT";
    case kDnsTypeAAAA:
      return "AAAA";
    case kDnsTypeSRV:
      return "SRV";
    case kDnsTypeNAPTR:
      return "NAPTR";
    case kDnsTypeSVCB:
      return "SVCB";
    case kDnsTypeHTTPS:
      return "HTTPS";
    case kDnsTypeANY:
      return "ANY";
    default:
      // Unknown RR type mnemonic per RFC 3597 section 5.
      return "TYPE" + std::to_string(type);
  }
}

std::unique_ptr<DnsParser> DnsParserNew(DnsParserListener *listener) {
  return std::unique_ptr<DnsParser>(new DnsParserImpl(listener));
}
