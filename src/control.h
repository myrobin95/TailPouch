#pragma once

#include "state.h"
#include "ipv4_packet.h"

#include <functional>
#include <stdexcept>
#include <vector>

inline constexpr wchar_t tailscaleControlServer[] = L"https://controlplane.tailscale.com";

// Followup URLs identify a pending browser login. Keep them in memory for
// retries on the same control server and never include them in diagnostics.
struct BrowserLogin {
    std::function<void(std::wstring)> onUrlChanged;
    std::string followup;
    bool allowLocalTest = false;
};

class AuthorizationPending : public std::runtime_error {
public:
    AuthorizationPending() : std::runtime_error("Waiting for browser authorization") {}
};

struct Peer {
    Key publicKey{};
    Key discoveryKey{};
    std::string address;
    std::vector<std::string> endpoints;
    int homeRelay{};
    bool operator==(const Peer&) const = default;
};

struct PacketRule {
    std::vector<std::string> sources;
    std::string destination;
    int firstPort;
    int lastPort;
    uint8_t protocols;
    bool operator==(const PacketRule&) const = default;
};

struct RelayRegion {
    int id{};
    std::wstring origin;
    bool operator==(const RelayRegion&) const = default;
};

struct NodeStatus {
    std::string address;
    std::string name;
    std::vector<Peer> peers;
    std::vector<PacketRule> packetRules;
    std::vector<RelayRegion> relays;
    bool operator==(const NodeStatus&) const = default;
};

/// Registers or resumes the specified identity and returns its authenticated network address.
NodeStatus connectNode(const std::wstring& server, const Identity& identity,
    const std::string& enrollmentKey, bool localIntegration = false,
    const std::vector<std::string>& endpoints = {}, int homeRelay = 0,
    BrowserLogin* browserLogin = nullptr);

/// Validates the destination before passing a login URL to the Windows shell.
std::wstring validatedBrowserLoginUrl(const std::string& url, bool allowLocalTest = false);

#ifdef PORTABLE_HEADSCALE_TEST_BUILD
bool packetFilterSelfTest();
#endif
