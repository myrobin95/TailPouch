#include "ipv4_packet.h"

#include <cstring>

namespace {
constexpr size_t ipHeaderSize = 20;
constexpr size_t maxTrackedFlows = 4096;

uint16_t readNetworkShort(const uint8_t* bytes)
{
    return static_cast<uint16_t>((static_cast<unsigned>(bytes[0]) << 8) | bytes[1]);
}
}

std::optional<Ipv4Packet> parseIpv4Packet(std::span<const uint8_t> bytes)
{
    if (bytes.size() < ipHeaderSize || bytes[0] != 0x45) {
        return std::nullopt;
    }
    const auto ipLength = readNetworkShort(bytes.data() + 2);
    // Accept only the Don't Fragment bit. Noninitial fragments cannot be checked against a port policy.
    if (ipLength < ipHeaderSize || ipLength > bytes.size() || (readNetworkShort(bytes.data() + 6) & 0xbfff)) {
        return std::nullopt;
    }

    Ipv4Packet packet{};
    packet.length = ipLength;
    std::memcpy(&packet.source, bytes.data() + 12, sizeof(packet.source));
    std::memcpy(&packet.destination, bytes.data() + 16, sizeof(packet.destination));
    packet.protocol = static_cast<PacketProtocol>(bytes[9]);
    const auto payload = bytes.subspan(ipHeaderSize, ipLength - ipHeaderSize);
    switch (packet.protocol) {
    case PacketProtocol::Tcp:
        if (payload.size() < 20 || (payload[12] >> 4) < 5 || (payload[12] >> 4) * 4u > payload.size()) {
            return std::nullopt;
        }
        packet.initialSyn = (payload[13] & 0x12) == 0x02;
        packet.tcpReset = (payload[13] & 0x04) != 0;
        break;
    case PacketProtocol::Udp:
        if (payload.size() < 8 || readNetworkShort(payload.data() + 4) != payload.size()) {
            return std::nullopt;
        }
        break;
    case PacketProtocol::Icmp:
        if (payload.size() < 8 || payload[1] != 0 || (payload[0] != 0 && payload[0] != 8)) {
            return std::nullopt;
        }
        packet.echoRequest = payload[0] == 8;
        packet.sourceSelector = readNetworkShort(payload.data() + 4);
        packet.destinationSelector = packet.sourceSelector;
        return packet;
    default:
        return std::nullopt;
    }
    packet.sourceSelector = readNetworkShort(payload.data());
    packet.destinationSelector = readNetworkShort(payload.data() + 2);
    return packet;
}

bool isSharedTailnetIpv4(uint32_t networkAddress)
{
    uint8_t bytes[sizeof(networkAddress)]{};
    std::memcpy(bytes, &networkAddress, sizeof(bytes));
    return bytes[0] == 100 && (bytes[1] & 0xc0) == 0x40;
}

void OutboundFlows::observe(const Ipv4Packet& packet)
{
    using namespace std::chrono_literals;
    const auto now = Clock::now();
    if (now >= nextPrune_) {
        std::erase_if(replies_, [&](const auto& entry) { return entry.second <= now; });
        nextPrune_ = now + 5s;
    }
    const Tuple reply{packet.destination, packet.source, packet.destinationSelector, packet.sourceSelector,
        packet.protocol};
    if (packet.tcpReset) {
        replies_.erase(reply);
        return;
    }
    const auto tracked = replies_.find(reply);
    if (tracked != replies_.end()) {
        tracked->second = now + (packet.protocol == PacketProtocol::Tcp ? 2h : 1min);
        return;
    }
    if (replies_.size() < maxTrackedFlows
        && (packet.initialSyn || packet.protocol == PacketProtocol::Udp || packet.echoRequest)) {
        replies_.emplace(reply, now + (packet.protocol == PacketProtocol::Tcp ? 2h : 1min));
    }
}

bool OutboundFlows::allowsReply(const Ipv4Packet& packet) const
{
    if (packet.initialSyn || packet.echoRequest) {
        return false;
    }
    const Tuple incoming{packet.source, packet.destination, packet.sourceSelector, packet.destinationSelector,
        packet.protocol};
    const auto tracked = replies_.find(incoming);
    return tracked != replies_.end() && tracked->second > Clock::now();
}

void OutboundFlows::clear()
{
    replies_.clear();
    nextPrune_ = {};
}
