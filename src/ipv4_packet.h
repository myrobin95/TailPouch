#pragma once

#include <chrono>
#include <compare>
#include <cstdint>
#include <map>
#include <optional>
#include <span>

enum class PacketProtocol : uint8_t { Icmp = 1, Tcp = 6, Udp = 17 };

constexpr uint8_t protocolMask(PacketProtocol protocol)
{
    switch (protocol) {
    case PacketProtocol::Tcp: return 1;
    case PacketProtocol::Udp: return 2;
    case PacketProtocol::Icmp: return 4;
    }
    return 0;
}

struct Ipv4Packet {
    // Address fields retain their wire byte order. Selectors are host-order TCP/UDP ports or ICMP echo IDs.
    uint32_t source{};
    uint32_t destination{};
    uint16_t sourceSelector{};
    uint16_t destinationSelector{};
    uint16_t length{};
    PacketProtocol protocol{};
    bool initialSyn{};
    bool tcpReset{};
    bool echoRequest{};
};

// Accept unfragmented IPv4 TCP, UDP and ICMP echo. WireGuard can pad past the declared IPv4 length.
std::optional<Ipv4Packet> parseIpv4Packet(std::span<const uint8_t> bytes);
bool isSharedTailnetIpv4(uint32_t networkAddress);

class OutboundFlows {
public:
    // Only locally initiated flows grant a temporary exception for matching replies.
    void observe(const Ipv4Packet& packet);
    bool allowsReply(const Ipv4Packet& packet) const;
    void clear();

private:
    struct Tuple {
        uint32_t source;
        uint32_t destination;
        uint16_t sourceSelector;
        uint16_t destinationSelector;
        PacketProtocol protocol;
        auto operator<=>(const Tuple&) const = default;
    };

    using Clock = std::chrono::steady_clock;
    std::map<Tuple, Clock::time_point> replies_;
    Clock::time_point nextPrune_{};
};
