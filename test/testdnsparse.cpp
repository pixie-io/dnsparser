#include <gtest/gtest.h>

#include <cstring>
#include <map>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "../include/dnsparser.h"
#include "../src/cname_tracker.h"

#ifdef WIN32
#include <Ws2tcpip.h>
#else  // WIN32
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif  // WIN32

namespace {

std::string addr2text(const in_addr &addr) {
  char buf[INET_ADDRSTRLEN];
  if (inet_ntop(AF_INET, &addr, buf, sizeof(buf)) != nullptr) {
    return buf;
  }
  return "errIPv4";
}

std::string addr2text(const in6_addr &addr) {
  char buf[INET6_ADDRSTRLEN];
  if (inet_ntop(AF_INET6, &addr, buf, sizeof(buf)) != nullptr) {
    return buf;
  }
  return "errIPV6";
}

std::string hexToBytes(const std::string &s) {
  std::string out;
  out.reserve(s.size() / 2);
  for (size_t i = 0; i + 1 < s.size(); i += 2) {
    const char hexbyte[] = {s[i], s[i + 1], 0};
    out.push_back(static_cast<char>(strtol(hexbyte, nullptr, 16)));
  }
  return out;
}

std::string u16be(uint16_t v) {
  return std::string{static_cast<char>(v >> 8), static_cast<char>(v & 0xff)};
}

std::string encodeName(const std::string &dotted) {
  std::string out;
  size_t start = 0;
  while (start < dotted.size()) {
    size_t dot = dotted.find('.', start);
    if (dot == std::string::npos) {
      dot = dotted.size();
    }
    out.push_back(static_cast<char>(dot - start));
    out.append(dotted.substr(start, dot - start));
    start = dot + 1;
  }
  out.push_back('\0');
  return out;
}

std::string makeHeader(uint16_t txid, uint16_t flags, uint16_t qd, uint16_t an, uint16_t ns = 0,
                       uint16_t ar = 0) {
  return u16be(txid) + u16be(flags) + u16be(qd) + u16be(an) + u16be(ns) + u16be(ar);
}

std::string makeRR(const std::string &ownerWire, uint16_t type, const std::string &rdata) {
  return ownerWire + u16be(type) + u16be(1) + u16be(0) + u16be(5) +
         u16be(static_cast<uint16_t>(rdata.size())) + rdata;
}

// Payloads captured from Wireshark DNS traces.
const std::string kDnsPayload1 =
    "9cfb81800001000300000000017007747970656b6974036e65740000010001c00c000500010000005f001b01700774"
    "7970656b6974066e65742d763207656467656b6579c016c02b0005000100000180001805653833383504647363670a"
    "616b616d616965646765c016c05200010001000000140004174cc31a";

const std::string kDnsPayloadV6 =
    "01d181800001000400000000017007747970656b6974036e657400001c0001c00c000500010000005f001b01700774"
    "7970656b6974066e65742d763207656467656b6579c016c02b0005000100000180001805653833383504647363670a"
    "616b616d616965646765c016c052001c000100000014001026001404002702a200000000000020c1c052001c000100"
    "0000140010260014040027029900000000000020c1";

const std::string kDnsPayload14Answers =
    "8da281800001000e00000000026c620367656f096f666669636533363503636f6d0000010001c00c00050001000000"
    "97001a076f75746c6f6f6b096f666669636533363503636f6d0167c013c032000500010000010d0013106f75746c6f"
    "6f6b2d6e616d736f757468c013c05800010001000000de000428619652c05800010001000000de000428611e82c058"
    "00010001000000de0004286131b2c05800010001000000de000428619432c05800010001000000de000428618d72c0"
    "5800010001000000de000428619662c05800010001000000de00042861aa1ac05800010001000000de0004286180d2"
    "c05800010001000000de000428618402c05800010001000000de0004286177d2c05800010001000000de0004286191"
    "b2c05800010001000000de0004286191ba";

// 97-byte DNS response followed by 31 trailing trailer bytes.
const std::string kDnsPayloadWithTrailer =
    "ABF8818000010004000000000377777709746F6D73697470726F03636F6D0000010001C00C000500010000007A0002"
    "C010C010000100010000003C000434214FC0C010000100010000003C000422D10D32C010000100010000003C000423"
    "A5F1EF491BDA1E720359CEB10C0062000000620000001200D4AE52A13E839801A7B1";

const std::string kDnsAnsNoCnames =
    "9663818000010002000000000667697468756203636f6d0000010001c00c00010001000000050004c01efd70c00c00"
    "010001000000050004c01efd71";

const std::string kPtrQueryHex =
    "123401000001000000000000023132013002343202313007696e2d61646472046172706100000c0001";

const std::string kPtrRespHex =
    "123485000001000100000000023132013002343202313007696e2d61646472046172706100000c0001023132"
    "013002343202313007696e2d61646472046172706100000c00010000000500330a31302d34322d302d313208"
    "6b7562652d646e730b6b7562652d73797374656d0373766307636c7573746572056c6f63616c00";

struct RecordedEvent {
  std::string kind;
  std::string name;
  std::string value;
};

class RecordingListener : public DnsParserListener {
public:
  void onDnsRec(std::string name, in_addr addr) override {
    events.push_back({"A", std::move(name), addr2text(addr)});
  }
  void onDnsRec(std::string name, in6_addr addr) override {
    events.push_back({"AAAA", std::move(name), addr2text(addr)});
  }
  void onDnsRec(std::string name, std::string cname) override {
    events.push_back({"CNAME", std::move(name), std::move(cname)});
  }
  void onDnsPtr(std::string name, std::string ptr) override {
    events.push_back({"PTR", std::move(name), std::move(ptr)});
  }
  void onDnsQuery(std::string name, uint16_t qtype) override {
    events.push_back({"QUERY", std::move(name), DnsParser::typeName(qtype)});
  }
  void onDnsReserve(size_t count) override {
    reserved += count;
  }

  std::vector<RecordedEvent> events;
  size_t reserved = 0;
};

// Backwards-compatibility listener implementing only the three original pure virtual methods.
class LegacyListener : public DnsParserListener {
public:
  void onDnsRec(std::string name, in_addr addr) override {
    v4[addr2text(addr)] = std::move(name);
  }
  void onDnsRec(std::string name, in6_addr addr) override {
    v6[addr2text(addr)] = std::move(name);
  }
  void onDnsRec(std::string name, std::string cname) override {
    cnames[std::move(name)] = std::move(cname);
  }

  std::map<std::string, std::string> v4;
  std::map<std::string, std::string> v6;
  std::map<std::string, std::string> cnames;
};

class ParseDnsTest : public ::testing::Test {};

TEST_F(ParseDnsTest, SingleIPv4WithCnames) {
  const std::string data = hexToBytes(kDnsPayload1);
  LegacyListener listener;
  auto parser = DnsParserNew(&listener);
  ASSERT_EQ(parser->parse(data.data(), static_cast<int>(data.size())),
            static_cast<int>(data.size()));

  EXPECT_EQ(listener.cnames["p.typekit.net"], "p.typekit.net-v2.edgekey.net");
  EXPECT_EQ(listener.cnames["p.typekit.net-v2.edgekey.net"], "e8385.dscg.akamaiedge.net");
  EXPECT_EQ(listener.v4["23.76.195.26"], "e8385.dscg.akamaiedge.net");
}

TEST_F(ParseDnsTest, FourteenAnswers) {
  const std::string data = hexToBytes(kDnsPayload14Answers);
  RecordingListener listener;
  auto parser = DnsParserNew(&listener);
  ASSERT_EQ(parser->parse(data.data(), static_cast<int>(data.size())),
            static_cast<int>(data.size()));
  ASSERT_EQ(listener.events.size(), 14u);
  EXPECT_EQ(listener.reserved, 14u);
  EXPECT_EQ(listener.events[0].kind, "CNAME");
  EXPECT_EQ(listener.events[0].name, "lb.geo.office365.com");
  EXPECT_EQ(listener.events[13].kind, "A");
  EXPECT_EQ(listener.events[13].value, "40.97.145.186");
}

TEST_F(ParseDnsTest, NoCnames) {
  const std::string data = hexToBytes(kDnsAnsNoCnames);
  LegacyListener listener;
  auto parser = DnsParserNew(&listener);
  ASSERT_EQ(parser->parse(data.data(), static_cast<int>(data.size())),
            static_cast<int>(data.size()));
  EXPECT_EQ(listener.v4["192.30.253.112"], "github.com");
  EXPECT_EQ(listener.v4["192.30.253.113"], "github.com");
}

TEST_F(ParseDnsTest, ReturnsExactMessageLengthIgnoringTrailingBytes) {
  const std::string data = hexToBytes(kDnsPayloadWithTrailer);
  LegacyListener listener;
  auto parser = DnsParserNew(&listener);
  size_t consumed = 0;
  ASSERT_TRUE(parser->parse(data.data(), data.size(), &consumed));
  EXPECT_EQ(consumed, 97u);
  EXPECT_EQ(listener.v4["35.165.241.239"], "tomsitpro.com");
}

TEST_F(ParseDnsTest, SingleIPv6) {
  const std::string data = hexToBytes(kDnsPayloadV6);
  LegacyListener listener;
  auto parser = DnsParserNew(&listener);
  ASSERT_EQ(parser->parse(data.data(), static_cast<int>(data.size())),
            static_cast<int>(data.size()));
  EXPECT_EQ(listener.v6["2600:1404:27:2a2::20c1"], "e8385.dscg.akamaiedge.net");
  EXPECT_EQ(listener.v6["2600:1404:27:299::20c1"], "e8385.dscg.akamaiedge.net");
  EXPECT_EQ(listener.v6.count("0:1404:0:2a2::"), 0u);
}

TEST_F(ParseDnsTest, CompressionOffsetAbove255Bytes) {
  // Build a packet where a domain name appears past offset 256, and a later RR
  // references it via a 14-bit compression pointer (0xc1XX).
  const std::string qname = "query.example.com";
  std::string msg = makeHeader(0x1111, 0x8180, 1, 3) + encodeName(qname) + u16be(16) + u16be(1);
  // Pad with a large TXT RR so the next RR starts past byte offset 260.
  const std::string bigTxt = std::string(1, static_cast<char>(240)) + std::string(240, 'x');
  msg += makeRR(std::string("\xc0\x0c", 2), 16, bigTxt);

  const size_t targetOffset = msg.size();
  ASSERT_GT(targetOffset, 256u);
  const std::string deepName = "deep-offset.svc.cluster.local";
  msg += makeRR(encodeName(deepName), 1, std::string{10, 1, 2, 3});

  // Third answer uses 14-bit compression pointer to targetOffset (> 255), plus a prefix label.
  const uint16_t ptrWord = static_cast<uint16_t>(0xc000u | targetOffset);
  const std::string hybridOwner = std::string("\x03pod", 4) + u16be(ptrWord);
  msg += makeRR(hybridOwner, 1, std::string{10, 1, 2, 4});

  RecordingListener listener;
  auto parser = DnsParserNew(&listener);
  ASSERT_EQ(parser->parse(msg.data(), static_cast<int>(msg.size())),
            static_cast<int>(msg.size()));
  ASSERT_EQ(listener.events.size(), 2u);
  EXPECT_EQ(listener.events[0].name, deepName);
  EXPECT_EQ(listener.events[0].value, "10.1.2.3");
  EXPECT_EQ(listener.events[1].name, "pod." + deepName);
  EXPECT_EQ(listener.events[1].value, "10.1.2.4");
}

TEST_F(ParseDnsTest, PtrAndQueryTypesAndMultiMessageStream) {
  const std::string stream =
      hexToBytes(kPtrQueryHex) +
      makeHeader(2, 0x0100, 1, 0) + encodeName("svc.local") + u16be(65) + u16be(1) +
      makeHeader(3, 0x0100, 1, 0) + encodeName("svc.local") + u16be(4242) + u16be(1) +
      makeHeader(4, 0x0100, 1, 0) + encodeName("svc.local") + u16be(28) + u16be(1) +
      hexToBytes(kPtrRespHex);

  RecordingListener listener;
  auto parser = DnsParserNew(&listener);

  size_t offset = 0;
  size_t msgCount = 0;
  while (offset < stream.size()) {
    size_t consumed = 0;
    ASSERT_TRUE(parser->parse(stream.data() + offset, stream.size() - offset, &consumed));
    ASSERT_GT(consumed, 0u);
    offset += consumed;
    ++msgCount;
  }
  EXPECT_EQ(msgCount, 5u);
  ASSERT_EQ(listener.events.size(), 5u);
  EXPECT_EQ(listener.events[0].kind, "QUERY");
  EXPECT_EQ(listener.events[0].name, "12.0.42.10.in-addr.arpa");
  EXPECT_EQ(listener.events[0].value, "PTR");
  EXPECT_EQ(listener.events[1].value, "HTTPS");
  EXPECT_EQ(listener.events[2].value, "TYPE4242");
  EXPECT_EQ(listener.events[3].kind, "AAAA");
  EXPECT_EQ(listener.events[3].value, "::");
  EXPECT_EQ(listener.events[4].kind, "PTR");
  EXPECT_EQ(listener.events[4].name, "12.0.42.10.in-addr.arpa");
  EXPECT_EQ(listener.events[4].value, "10-42-0-12.kube-dns.kube-system.svc.cluster.local");
}

TEST_F(ParseDnsTest, MoreThanTwentyAnswersAndCapAt256) {
  std::string msg = makeHeader(1, 0x8180, 1, 300) + encodeName("a.example.com") + u16be(1) + u16be(1);
  for (int i = 0; i < 300; ++i) {
    msg += makeRR(std::string("\xc0\x0c", 2), 1,
                  std::string{10, 0, static_cast<char>((i >> 8) & 0xff), static_cast<char>(i & 0xff)});
  }

  RecordingListener listener;
  auto parser = DnsParserNew(&listener);
  ASSERT_EQ(parser->parse(msg.data(), static_cast<int>(msg.size())),
            static_cast<int>(msg.size()));
  EXPECT_EQ(listener.events.size(), 256u);
}

TEST_F(ParseDnsTest, TruncatedMessagesRejectedWithoutPartialCallbacks) {
  for (const std::string &msg : {hexToBytes(kDnsPayload14Answers), hexToBytes(kPtrRespHex)}) {
    for (size_t cut = 1; cut < msg.size(); ++cut) {
      // Allocate exact-sized buffer so ASAN catches any 1-byte overread.
      std::vector<char> exact(msg.begin(), msg.end() - static_cast<std::ptrdiff_t>(cut));
      RecordingListener listener;
      auto parser = DnsParserNew(&listener);
      EXPECT_EQ(parser->parse(exact.data(), static_cast<int>(exact.size())), -1) << "cut=" << cut;
      EXPECT_TRUE(listener.events.empty()) << "cut=" << cut;
    }
  }
}

TEST_F(ParseDnsTest, MalformedInputsRejected) {
  const std::string question = encodeName("a.example.com") + u16be(1) + u16be(1);
  const std::string qPtr("\xc0\x0c", 2);
  const std::string ipv4("\x0a\x00\x00\x01", 4);
  const std::string longLabel = std::string(1, 63) + std::string(63, 'a');

  std::string pointerChain = qPtr;
  for (int i = 0; i < 200; ++i) {
    pointerChain += u16be(static_cast<uint16_t>(0xc000 + 43 + 2 * i));
  }

  const std::map<std::string, std::string> cases = {
      {"too_many_questions",
       makeHeader(1, 0x8180, 5, 0) + question + question + question + question + question},
      {"self_pointer", makeHeader(1, 0x8180, 1, 0) + qPtr + u16be(1) + u16be(1)},
      {"forward_pointer",
       makeHeader(1, 0x8180, 1, 0) + std::string("\xc0\x10", 2) + u16be(1) + u16be(1) + encodeName("a")},
      {"pointer_loop_via_label",
       makeHeader(1, 0x8180, 1, 1) + question + makeRR(std::string("\x01\x61\xc0\x1f", 4), 1, ipv4)},
      {"excess_pointer_chain",
       makeHeader(1, 0x8180, 1, 2) + question + makeRR(qPtr, 16, pointerChain) +
           makeRR(u16be(static_cast<uint16_t>(0xc000 + 43 + 2 * 200)), 1, ipv4)},
      {"pointer_past_end",
       makeHeader(1, 0x8180, 1, 1) + question + makeRR(std::string("\xff\xff", 2), 1, ipv4)},
      {"reserved_label_0x40",
       makeHeader(1, 0x8180, 1, 0) + std::string(1, 0x41) + std::string(0x41, 'a') +
           encodeName("") + u16be(1) + u16be(1)},
      {"reserved_label_0x80",
       makeHeader(1, 0x8180, 1, 0) + std::string(1, '\x81') + std::string(0x81, 'a') +
           encodeName("") + u16be(1) + u16be(1)},
      {"name_over_255",
       makeHeader(1, 0x8180, 1, 0) + longLabel + longLabel + longLabel + std::string(1, 62) +
           std::string(62, 'a') + encodeName("") + u16be(1) + u16be(1)},
      {"bad_a_rdlen_3", makeHeader(1, 0x8180, 1, 1) + question + makeRR(qPtr, 1, ipv4.substr(0, 3))},
      {"bad_a_rdlen_5", makeHeader(1, 0x8180, 1, 1) + question + makeRR(qPtr, 1, ipv4 + "x")},
      {"bad_aaaa_rdlen_4", makeHeader(1, 0x8180, 1, 1) + question + makeRR(qPtr, 28, ipv4)},
      {"cname_trailing_rdata",
       makeHeader(1, 0x8180, 1, 1) + question + makeRR(qPtr, 5, encodeName("b") + "x")},
      {"ptr_overflows_rdata",
       makeHeader(1, 0x8180, 1, 1) + question +
           makeRR(qPtr, 12, encodeName("b.example.com").substr(0, 2)) +
           encodeName("b.example.com").substr(2)},
  };

  for (const auto &kv : cases) {
    std::vector<char> exact(kv.second.begin(), kv.second.end());
    RecordingListener listener;
    auto parser = DnsParserNew(&listener);
    EXPECT_EQ(parser->parse(exact.data(), static_cast<int>(exact.size())), -1) << kv.first;
    EXPECT_TRUE(listener.events.empty()) << kv.first;
  }
}

TEST_F(ParseDnsTest, MaxValidName255Octets) {
  const std::string longLabel = std::string(1, 63) + std::string(63, 'a');
  const std::string msg = makeHeader(1, 0x0100, 1, 0) + longLabel + longLabel + longLabel +
                          std::string(1, 61) + std::string(61, 'a') + encodeName("") + u16be(1) +
                          u16be(1);
  RecordingListener listener;
  auto parser = DnsParserNew(&listener);
  ASSERT_EQ(parser->parse(msg.data(), static_cast<int>(msg.size())),
            static_cast<int>(msg.size()));
  ASSERT_EQ(listener.events.size(), 1u);
  EXPECT_EQ(listener.events[0].name.size(), 253u);
}

TEST_F(ParseDnsTest, CnameTracker) {
  std::unique_ptr<CnameTracker> ct = CnameTrackerNew(true);
  ct->addCname("a", "b");
  ct->addCname("b", "c");

  name_path_tuple npt = ct->getWithPath("c");
  ASSERT_EQ("a", npt.name);
  ASSERT_EQ("a||b||c", npt.path);

  npt = ct->getWithPath("b");
  ASSERT_EQ("a", npt.name);
  ASSERT_EQ("a||b", npt.path);

  npt = ct->getWithPath("blah");
  ASSERT_EQ("blah", npt.name);
  ASSERT_EQ("blah", npt.path);

  ct->clear();
  npt = ct->getWithPath("c");
  ASSERT_EQ("c", npt.name);
  ASSERT_EQ("c", npt.path);
}

TEST_F(ParseDnsTest, CnameTrackerNoPath) {
  std::unique_ptr<CnameTracker> ct = CnameTrackerNew(false);
  ct->addCname("a", "b");
  ct->addCname("b", "c");

  name_path_tuple npt = ct->getWithPath("c");
  ASSERT_EQ("a", npt.name);
  ASSERT_EQ("", npt.path);
}

TEST_F(ParseDnsTest, RandomizedMutationsExactHeapBuffers) {
  const std::vector<std::string> seeds = {
      hexToBytes(kDnsPayload1),
      hexToBytes(kDnsPayloadV6),
      hexToBytes(kDnsPayload14Answers),
      hexToBytes(kPtrQueryHex),
      hexToBytes(kPtrRespHex),
  };

  uint64_t rng = 0x9e3779b97f4a7c15ULL;
  auto nextRand = [&rng]() -> uint64_t {
    rng ^= rng << 13;
    rng ^= rng >> 7;
    rng ^= rng << 17;
    return rng;
  };

  for (int iter = 0; iter < 50000; ++iter) {
    std::string buf = seeds[static_cast<size_t>(iter) % seeds.size()];
    const uint64_t op = nextRand() % 5;
    if (op == 0 && !buf.empty()) {
      buf.resize(static_cast<size_t>(nextRand()) % buf.size());
    } else if (op == 1 && !buf.empty()) {
      const size_t flips = 1 + (static_cast<size_t>(nextRand()) % 4);
      for (size_t f = 0; f < flips; ++f) {
        buf[static_cast<size_t>(nextRand()) % buf.size()] = static_cast<char>(nextRand() & 0xff);
      }
    } else if (op == 2 && buf.size() >= 2) {
      const size_t idx = static_cast<size_t>(nextRand()) % (buf.size() - 1);
      buf[idx] = static_cast<char>(0xc0 | ((nextRand() >> 8) & 0x3f));
      buf[idx + 1] = static_cast<char>(nextRand() & 0xff);
    } else if (op == 3) {
      buf += seeds[static_cast<size_t>(nextRand()) % seeds.size()];
    } else if (op == 4 && !buf.empty()) {
      const size_t pos = static_cast<size_t>(nextRand()) % buf.size();
      buf.insert(pos, 1 + (static_cast<size_t>(nextRand()) % 8),
                 static_cast<char>(nextRand() & 0xff));
    }

    std::vector<char> exact(buf.begin(), buf.end());
    RecordingListener listener;
    auto parser = DnsParserNew(&listener);
    const int ret = parser->parse(exact.data(), static_cast<int>(exact.size()));
    if (ret < 0) {
      ASSERT_EQ(ret, -1);
      ASSERT_TRUE(listener.events.empty());
    } else {
      ASSERT_GE(ret, 12);
      ASSERT_LE(static_cast<size_t>(ret), exact.size());
      ASSERT_LE(listener.events.size(), 256u);
      for (const auto &ev : listener.events) {
        ASSERT_LE(ev.name.size(), 253u);
      }
    }
  }
}

}  // namespace

int main(int argc, char **argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
