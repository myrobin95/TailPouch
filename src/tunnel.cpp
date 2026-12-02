#include <winsock2.h>
#include <ws2tcpip.h>

#include "tunnel.h"
#include "transport.h"
#include "relay.h"
#include "system_tunnel.h"
#include "microlink_internal.h"

extern "C" {
#include "lwip/init.h"
#include "lwip/tcp.h"
#include "lwip/timeouts.h"
#pragma warning(push)
#pragma warning(disable: 4200)
#include "wireguardif.h"
#pragma warning(pop)
#include "wireguard-filter.h"
#include "nacl_box.h"
void wireguardif_network_rx(void*, struct udp_pcb*, struct pbuf*, const ip_addr_t*, u16_t);
}

#include <wincrypt.h>
#include <objbase.h>
#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstring>
#include <fstream>
#include <limits>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <thread>
#include <utility>

namespace {
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;
constexpr size_t maximumBridges = 24;
constexpr size_t maximumBufferedBytes = 32768;
constexpr uint8_t networkClientData = LWIP_NETIF_CLIENT_DATA_INDEX_MAX;
constexpr std::array<uint8_t, 6> discoveryMagic{0x54, 0x53, 0xf0, 0x9f, 0x92, 0xac};
constexpr size_t discoveryHeader = discoveryMagic.size() + 32 + NACL_BOX_NONCEBYTES;

class Socket {
public:
    explicit Socket(SOCKET value = INVALID_SOCKET) : value_(value) {}
    ~Socket() { if (value_ != INVALID_SOCKET) { closesocket(value_); } }

    Socket(Socket&& other) noexcept : value_(std::exchange(other.value_, INVALID_SOCKET)) {}
    Socket& operator=(Socket&& other) noexcept
    {
        std::swap(value_, other.value_);
        return *this;
    }
    SOCKET get() const { return value_; }

private:
    SOCKET value_;
};

class Winsock {
public:
    Winsock()
    {
        WSADATA data{};
        const auto error = WSAStartup(MAKEWORD(2, 2), &data);
        if (error) {
            windowsError("Initialize Winsock", error);
        }
    }
    ~Winsock() { WSACleanup(); }
};

Socket createSocket(int kind, int protocol)
{
    Socket socket(::socket(AF_INET, kind, protocol));
    if (socket.get() == INVALID_SOCKET) {
        windowsError("Open socket", WSAGetLastError());
    }
    u_long mode = 1;
    if (ioctlsocket(socket.get(), FIONBIO, &mode) != 0) {
        windowsError("Configure nonblocking socket", WSAGetLastError());
    }
    return socket;
}

sockaddr_in socketAddress(uint32_t networkAddress, uint16_t port)
{
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = networkAddress;
    address.sin_port = htons(port);
    return address;
}

void bindSocket(const Socket& socket, uint32_t address, uint16_t port)
{
    const int enabled = 1;
    const auto endpoint = socketAddress(address, port);
    if (setsockopt(socket.get(), SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
            reinterpret_cast<const char*>(&enabled), sizeof(enabled)) != 0
        || bind(socket.get(), reinterpret_cast<const sockaddr*>(&endpoint), sizeof(endpoint)) != 0) {
        windowsError("Bind local port", WSAGetLastError());
    }
}

uint32_t v4(std::string_view value)
{
    in_addr address{};
    const std::string text(value);
    return InetPtonA(AF_INET, text.c_str(), &address) == 1 ? address.s_addr : 0;
}

uint32_t nodeAddress(std::string_view value)
{
    return v4(value.substr(0, value.find('/')));
}

uint16_t portNumber(std::string_view value)
{
    unsigned port = 0;
    const auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), port);
    if (error != std::errc{} || end != value.data() + value.size() || port < 1 || port > 65535) {
        throw std::runtime_error("Port must be between 1 and 65535");
    }
    return static_cast<uint16_t>(port);
}

bool addressMatches(std::string_view rule, uint32_t networkAddress)
{
    if (rule == "*") {
        return true;
    }
    const uint32_t address = ntohl(networkAddress);
    const auto slash = rule.find('/');
    const auto dash = rule.find('-');
    if (dash != std::string_view::npos) {
        const auto first = v4(rule.substr(0, dash));
        const auto last = v4(rule.substr(dash + 1));
        return first && last && address >= ntohl(first) && address <= ntohl(last);
    }
    if (slash == std::string_view::npos) {
        return v4(rule) == networkAddress;
    }
    unsigned bits = 0;
    const auto [end, error] = std::from_chars(rule.data() + slash + 1, rule.data() + rule.size(), bits);
    if (error != std::errc{} || end != rule.data() + rule.size() || bits > 32) {
        return false;
    }
    const auto mask = bits == 0 ? 0 : UINT32_MAX << (32 - bits);
    const auto base = v4(rule.substr(0, slash));
    return (base || rule.substr(0, slash) == "0.0.0.0")
        && (address & mask) == (ntohl(base) & mask);
}

bool policyAllows(std::span<const PacketRule> rules, PacketProtocol protocol,
    uint32_t source, uint32_t destination, uint16_t destinationPort)
{
    return std::any_of(rules.begin(), rules.end(), [&](const PacketRule& rule) {
        return (rule.protocols & protocolMask(protocol)) != 0
            && (protocol == PacketProtocol::Icmp
                || (rule.firstPort <= destinationPort && rule.lastPort >= destinationPort))
            && addressMatches(rule.destination, destination)
            && std::any_of(rule.sources.begin(), rule.sources.end(),
                [&](const std::string& range) { return addressMatches(range, source); });
    });
}

std::string base64(const Key& key)
{
    std::array<char, 45> result{};
    DWORD size = DWORD(result.size());
    if (!CryptBinaryToStringA(key.data(), DWORD(key.size()), CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF,
            result.data(), &size)) {
        windowsError("Encode WireGuard key");
    }
    return std::string(result.data(), size);
}

std::vector<std::string> localEndpoints(SOCKET datagrams, uint32_t systemAddress)
{
    sockaddr_in local{};
    int size = sizeof(local);
    char hostname[256]{};
    if (getsockname(datagrams, reinterpret_cast<sockaddr*>(&local), &size) != 0
        || gethostname(hostname, sizeof(hostname)) != 0) {
        windowsError("List local UDP endpoints", WSAGetLastError());
    }
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    addrinfo* rawAddresses = nullptr;
    if (getaddrinfo(hostname, nullptr, &hints, &rawAddresses) != 0) {
        return {};
    }
    const std::unique_ptr<addrinfo, decltype(&freeaddrinfo)> addresses(rawAddresses, freeaddrinfo);
    std::vector<std::string> endpoints;
    for (const auto* item = addresses.get(); item && endpoints.size() < 16; item = item->ai_next) {
        const auto address = reinterpret_cast<const sockaddr_in*>(item->ai_addr)->sin_addr;
        char text[INET_ADDRSTRLEN]{};
        if (address.s_addr != systemAddress && wg_endpoint_ip4_is_valid_underlay(ntohl(address.s_addr))
            && InetNtopA(AF_INET, &address, text, sizeof(text))) {
            endpoints.push_back(std::string(text) + ":" + std::to_string(ntohs(local.sin_port)));
        }
    }
    return endpoints;
}

struct Bridge {
    Socket local;
    tcp_pcb* remote{};
    bool localReady{};
    bool remoteReady{};
    bool localEof{};
    bool remoteEof{};
    bool localSentFin{};
    bool remoteSentFin{};
    bool failed{};
    Clock::time_point started = Clock::now();
    std::vector<char> toLocal;
    std::vector<char> toRemote;
    size_t localOffset{};
    size_t remoteOffset{};
    uint32_t pendingAddress{};
    uint16_t pendingPort{};
    uint32_t peerAddress{};
    bool incoming{};
};

struct LocalListener {
    Socket socket;
    ForwardRule rule;
};

struct NetworkPeer {
    uint32_t address{};
    Key key{};
    uint8_t index{};
    int region{};
    Peer configuration;
    std::vector<sockaddr_in> candidates;
    size_t candidate{};
    Clock::time_point nextProbe{};
    bool relayed{};
    std::array<uint8_t, 12> transaction{};
    bool discoveryPending{};
};

class Network {
public:
    explicit Network(const Services& services, bool localIntegration, bool relayOnly, bool systemMode,
        const std::function<void(std::wstring)>& report)
        : services_(services), localIntegration_(localIntegration), relayOnly_(relayOnly), systemMode_(systemMode),
          report_(report),
          udp_(createSocket(SOCK_DGRAM, IPPROTO_UDP))
    {
        bindSocket(udp_, INADDR_ANY, 0);
        lwip_init();
    }

    ~Network()
    {
        clear();
    }

    std::vector<std::string> endpoints() const
    {
        return relayOnly_ ? std::vector<std::string>{}
                          : localEndpoints(udp_.get(), systemTunnel_ ? address_.addr : 0);
    }

    void replaceMap(const NodeStatus& status, const Identity& identity)
    {
        const auto address = nodeAddress(status.address);
        if (active_ && address_.addr == address) {
            reconcileMap(status);
            return;
        }
        clear();
        address_.addr = address;
        if (!address_.addr) {
            throw std::runtime_error("An IPv4 address is required for TCP forwarding");
        }
        rules_ = status.packetRules;
        const ip4_addr_t mask{UINT32_MAX};
        const ip4_addr_t gateway{};
        auto privateKey = base64(identity.node);
        wireguardif_init_data configuration{privateKey.c_str(), 0, nullptr};
        wireguardif_disable_socket_bind();
        const auto* attached = netif_add(&interface_, &address_, &mask, &gateway,
            &configuration, wireguardif_init, systemMode_ ? deliverSystemPacket : ip_input);
        SecureZeroMemory(privateKey.data(), privateKey.size());
        if (!attached) {
            throw std::runtime_error("Unable to initialize the user-mode WireGuard interface");
        }
        active_ = true;
        netif_set_client_data(&interface_, networkClientData, this);
        wireguardif_set_udp_output(&interface_, sendDatagram, this);
        wireguardif_set_derp_output(&interface_, sendRelayed, this);
        netif_set_up(&interface_);
        netif_set_default(&interface_);
        netif_set_link_up(&interface_);

        try {
            identity_ = &identity;
            setRelayMap(status.relays);
            for (const auto& peer : status.peers) {
                addPeer(peer);
            }
            if (systemMode_) {
                systemTunnel_ = std::make_unique<SystemTunnel>(address_.addr);
                updateSystemRoutes();
                return;
            }
            for (const auto& rule : services_.forwards) {
                auto listener = createSocket(SOCK_STREAM, IPPROTO_TCP);
                bindSocket(listener, htonl(INADDR_LOOPBACK), rule.loopbackPort);
                if (listen(listener.get(), 8) != 0) {
                    windowsError("Listen on loopback port", WSAGetLastError());
                }
                listeners_.push_back(LocalListener{std::move(listener), rule});
            }
            for (const auto& rule : services_.publishes) {
                addPublishedPort(rule.tailnetPort);
            }
        } catch (...) {
            clear();
            throw;
        }
    }

    void clear() noexcept
    {
        systemTunnel_.reset();
        outboundFlows_.clear();
        for (auto& bridge : bridges_) {
            closeBridge(bridge);
        }
        bridges_.clear();
        listeners_.clear();
        for (auto* listener : published_) {
            tcp_accept(listener, nullptr);
            tcp_close(listener);
        }
        published_.clear();
        if (active_) {
            wireguardif_shutdown(&interface_);
            netif_remove(&interface_);
            wireguardif_free(&interface_);
            active_ = false;
        }
        peers_.clear();
        rules_.clear();
        relays_.clear();
        relayRegions_.clear();
        homeRelay_ = 0;
    }

    void poll()
    {
        if (!active_) {
            return;
        }
        if (!relayOnly_) {
            ingestDatagrams();
        }
        ingestRelays();
        if (systemTunnel_) {
            sendSystemPackets();
        }
        sys_check_timeouts();
        if (Clock::now() >= nextKeepalive_) {
            selectPaths();
            wireguardif_periodic(&interface_);
            nextKeepalive_ = Clock::now() + 400ms;
        }
        for (auto& listener : listeners_) {
            acceptLocal(listener);
        }
        bridges_.remove_if([this](Bridge& bridge) {
            if (!bridge.failed) {
                if (bridge.pendingPort) {
                    startForward(bridge);
                } else {
                    pump(bridge);
                }
            }
            if (bridge.failed) {
                closeBridge(bridge);
            }
            return bridge.failed;
        });
    }

    std::wstring pathStatus()
    {
        for (const auto& rule : services_.forwards) {
            const auto destination = nodeAddress(rule.peer);
            const auto peer = std::find_if(peers_.begin(), peers_.end(),
                [destination](const NetworkPeer& entry) { return entry.address == destination; });
            if (peer == peers_.end()) {
                continue;
            }
            ip_addr_t endpoint{};
            uint16_t port = 0;
            if (wireguardif_peer_is_up(&interface_, peer->index, &endpoint, &port) == ERR_OK) {
                return wide(rule.peer) + (endpoint.addr && port ? L" · 已建立直连" : L" · 已建立中继");
            }
        }
        return services_.forwards.empty() ? L"" : L" · 等待业务对端";
    }

    std::wstring relayStatus() const
    {
        std::wstring summary;
        for (const auto& [region, relay] : relays_) {
            summary += L" · relay " + std::to_wstring(region)
                + (relay->ready() ? L" ready" : L" " + wide(relay->failure()));
        }
        return summary;
    }

private:
    void updateSystemRoutes()
    {
        if (!systemTunnel_) {
            return;
        }
        std::vector<uint32_t> addresses;
        addresses.reserve(peers_.size());
        for (const auto& peer : peers_) {
            addresses.push_back(peer.address);
        }
        systemTunnel_->replacePeerRoutes(addresses);
    }

    static err_t deliverSystemPacket(pbuf* packet, netif* networkInterface) noexcept
    {
        auto& network = *static_cast<Network*>(netif_get_client_data(networkInterface, networkClientData));
        std::array<uint8_t, 2048> buffer{};
        const auto copied = pbuf_copy_partial(packet, buffer.data(), static_cast<u16_t>(buffer.size()), 0);
        pbuf_free(packet);

        // WireGuard already checked that the decrypted source belongs to the authenticated peer.
        const auto ipv4 = parseIpv4Packet(std::span<const uint8_t>(buffer).first(copied));
        if (network.systemTunnel_ && ipv4 && ipv4->destination == network.address_.addr
            && (network.outboundFlows_.allowsReply(*ipv4)
                || policyAllows(network.rules_, ipv4->protocol, ipv4->source,
                    ipv4->destination, ipv4->destinationSelector))) {
            network.systemTunnel_->injectPacket(std::span<const uint8_t>(buffer).first(ipv4->length));
        }
        return ERR_OK;
    }

    void sendSystemPackets()
    {
        std::array<uint8_t, systemTunnelMtu> buffer{};
        for (unsigned count = 0; count < 128; ++count) {
            const auto length = systemTunnel_->readPacket(buffer);
            if (!length) {
                return;
            }
            const auto ipv4 = parseIpv4Packet(std::span<const uint8_t>(buffer).first(*length));
            if (!ipv4 || ipv4->source != address_.addr || !isSharedTailnetIpv4(ipv4->destination)) {
                continue;
            }
            auto* packet = pbuf_alloc(PBUF_RAW, ipv4->length, PBUF_RAM);
            if (!packet) {
                return;
            }
            const ip4_addr_t destination{ipv4->destination};
            if (pbuf_take(packet, buffer.data(), ipv4->length) == ERR_OK
                && interface_.output(&interface_, packet, &destination) == ERR_OK) {
                outboundFlows_.observe(*ipv4);
            }
            pbuf_free(packet);
        }
    }

    void setRelayMap(const std::vector<RelayRegion>& fresh)
    {
        if (fresh != relayRegions_) {
            std::erase_if(relays_, [&](const auto& entry) {
                const auto previous = std::find_if(relayRegions_.begin(), relayRegions_.end(),
                    [&](const RelayRegion& region) { return region.id == entry.first; });
                return previous == relayRegions_.end()
                    || std::find(fresh.begin(), fresh.end(), *previous) == fresh.end();
            });
            relayRegions_ = fresh;
        }
        homeRelay_ = relayRegions_.empty() ? 0 : relayRegions_.front().id;
        ensureRelay(homeRelay_);
    }

    void reconcileMap(const NodeStatus& status)
    {
        if (rules_ != status.packetRules) {
            rules_ = status.packetRules;
            outboundFlows_.clear();
            for (auto& bridge : bridges_) {
                if (bridge.incoming) {
                    bridge.failed = true;
                    closeBridge(bridge);
                }
            }
        }
        setRelayMap(status.relays);
        const auto removed = std::erase_if(peers_, [&](const NetworkPeer& current) {
            const auto fresh = std::find_if(status.peers.begin(), status.peers.end(), [&](const Peer& entry) {
                return entry.publicKey == current.key && nodeAddress(entry.address) == current.address;
            });
            if (fresh != status.peers.end()) {
                return false;
            }
            for (auto& bridge : bridges_) {
                if (bridge.peerAddress == current.address) {
                    bridge.failed = true;
                    closeBridge(bridge);
                }
            }
            wireguardif_remove_peer(&interface_, current.index);
            return true;
        });
        if (removed) {
            outboundFlows_.clear();
        }
        for (const auto& peer : status.peers) {
            const auto current = std::find_if(peers_.begin(), peers_.end(),
                [&](const NetworkPeer& entry) { return entry.key == peer.publicKey; });
            if (current == peers_.end()) {
                addPeer(peer);
                continue;
            }
            if (current->configuration != peer) {
                current->configuration = peer;
                current->region = peer.homeRelay ? peer.homeRelay : homeRelay_;
                ensureRelay(current->region);
                current->candidates = peerEndpoints(peer);
                current->candidate = 0;
                current->relayed = false;
                current->nextProbe = Clock::now();
            }
        }
        updateSystemRoutes();
    }

    void trace(const wchar_t* event) const
    {
        if (localIntegration_) {
            report_(event);
        }
    }

    void ensureRelay(int id)
    {
        if (id <= 0 || relays_.contains(id) || relays_.size() >= 5) {
            return;
        }
        const auto configured = std::find_if(relayRegions_.begin(), relayRegions_.end(),
            [id](const RelayRegion& region) { return region.id == id; });
        if (configured == relayRegions_.end()) {
            return;
        }
        auto url = configured->origin;
        if (localIntegration_ && url.starts_with(L"https://127.0.0.1:")) {
            url.replace(0, 5, L"http");
        }
        relays_.emplace(id, std::make_unique<Relay>(std::move(url), identity_->node, localIntegration_));
    }

    void selectPaths()
    {
        for (auto& peer : peers_) {
            if (wireguardif_peer_is_up(&interface_, peer.index, nullptr, nullptr) == ERR_OK
                || Clock::now() < peer.nextProbe) {
                continue;
            }
            if (peer.candidate == peer.candidates.size() && relays_.contains(peer.region)
                && relays_.at(peer.region)->ready()) {
                if (peer.relayed) {
                    continue;
                }
                const ip_addr_t relay{};
                wireguardif_set_endpoint(&interface_, peer.index, &relay, 0);
                wireguardif_connect_derp(&interface_, peer.index);
                peer.relayed = true;
                continue;
            }
            if (peer.candidates.empty()) {
                continue;
            }
            if (peer.candidate == peer.candidates.size()) {
                peer.candidate = 0;
            }
            const auto& candidate = peer.candidates[peer.candidate++];
            const ip_addr_t address{candidate.sin_addr.s_addr};
            const auto port = ntohs(candidate.sin_port);
            probeDiscovery(peer, candidate);
            wireguardif_set_endpoint(&interface_, peer.index, &address, port);
            wireguardif_connect(&interface_, peer.index);
            peer.nextProbe = Clock::now() + 600ms;
        }
    }

    void sendDiscovery(const Peer& peer, std::span<const uint8_t> message, const sockaddr_in& destination)
    {
        if (peer.discoveryKey == Key{} || !identity_ || relayOnly_) {
            return;
        }
        std::vector<uint8_t> packet(discoveryHeader + NACL_BOX_MACBYTES + message.size());
        std::copy(discoveryMagic.begin(), discoveryMagic.end(), packet.begin());
        const auto ownKey = publicKey(identity_->disco);
        std::copy(ownKey.begin(), ownKey.end(), packet.begin() + discoveryMagic.size());
        auto* nonce = packet.data() + discoveryMagic.size() + ownKey.size();
        esp_fill_random(nonce, NACL_BOX_NONCEBYTES);
        if (nacl_box(packet.data() + discoveryHeader, message.data(), message.size(), nonce,
                peer.discoveryKey.data(), identity_->disco.data()) == 0) {
            sendto(udp_.get(), reinterpret_cast<const char*>(packet.data()), int(packet.size()), 0,
                reinterpret_cast<const sockaddr*>(&destination), sizeof(destination));
        }
    }

    void probeDiscovery(NetworkPeer& peer, const sockaddr_in& destination)
    {
        if (peer.configuration.discoveryKey == Key{}) {
            return;
        }
        std::array<uint8_t, 46> ping{1, 0};
        esp_fill_random(peer.transaction.data(), peer.transaction.size());
        peer.discoveryPending = true;
        std::copy(peer.transaction.begin(), peer.transaction.end(), ping.begin() + 2);
        const auto ownKey = publicKey(identity_->node);
        std::copy(ownKey.begin(), ownKey.end(), ping.begin() + 14);
        sendDiscovery(peer.configuration, ping, destination);
    }

    bool receiveDiscovery(std::span<const uint8_t> packet, const sockaddr_in& source)
    {
        if (packet.size() < discoveryMagic.size()
            || !std::equal(discoveryMagic.begin(), discoveryMagic.end(), packet.begin())) {
            return false;
        }
        if (packet.size() < discoveryHeader + NACL_BOX_MACBYTES + 14
            || !wg_endpoint_ip4_is_valid_underlay(ntohl(source.sin_addr.s_addr))) {
            return true;
        }
        Key sender{};
        std::copy_n(packet.begin() + discoveryMagic.size(), sender.size(), sender.begin());
        auto peer = std::find_if(peers_.begin(), peers_.end(), [&](const NetworkPeer& entry) {
            return sender != Key{} && entry.configuration.discoveryKey == sender;
        });
        if (peer == peers_.end()) {
            return true;
        }
        std::vector<uint8_t> message(packet.size() - discoveryHeader - NACL_BOX_MACBYTES);
        if (nacl_box_open(message.data(), packet.data() + discoveryHeader, packet.size() - discoveryHeader,
                packet.data() + discoveryMagic.size() + sender.size(), sender.data(), identity_->disco.data())
            != 0 || message[1] != 0) {
            return true;
        }
        if (message[0] == 1) {
            // The reported source is an IPv4-mapped IPv6 address followed by the UDP port.
            std::array<uint8_t, 32> pong{2, 0};
            std::copy_n(message.begin() + 2, 12, pong.begin() + 2);
            pong[24] = 0xff;
            pong[25] = 0xff;
            const auto* address = reinterpret_cast<const uint8_t*>(&source.sin_addr.s_addr);
            std::copy_n(address, 4, pong.begin() + 26);
            const auto* port = reinterpret_cast<const uint8_t*>(&source.sin_port);
            std::copy_n(port, 2, pong.begin() + 30);
            sendDiscovery(peer->configuration, pong, source);
        } else if (message[0] == 2 && message.size() >= 32 && peer->discoveryPending
            && std::equal(peer->transaction.begin(), peer->transaction.end(), message.begin() + 2)) {
            peer->discoveryPending = false;
            const ip_addr_t address{source.sin_addr.s_addr};
            const auto port = ntohs(source.sin_port);
            wireguardif_set_endpoint(&interface_, peer->index, &address, port);
            if (wireguardif_peer_is_up(&interface_, peer->index, nullptr, nullptr) != ERR_OK) {
                wireguardif_connect(&interface_, peer->index);
            }
        }
        return true;
    }

    static err_t sendRelayed(const uint8_t* peerKey, const uint8_t* data, size_t length, void* context)
    {
        auto& self = *static_cast<Network*>(context);
        Key destination{};
        std::copy_n(peerKey, destination.size(), destination.begin());
        const auto peer = std::find_if(self.peers_.begin(), self.peers_.end(),
            [&](const NetworkPeer& entry) { return entry.key == destination; });
        if (peer == self.peers_.end()) {
            return ERR_RTE;
        }
        const auto relay = self.relays_.find(peer->region);
        if (relay == self.relays_.end()) {
            return ERR_RTE;
        }
        return static_cast<err_t>(relay->second->send(destination, std::span(data, length)) ? ERR_OK : ERR_IF);
    }

    void ingestRelays()
    {
        for (auto& [region, relay] : relays_) {
            for (const auto& packet : relay->receive()) {
                const auto peer = std::find_if(peers_.begin(), peers_.end(),
                    [&](const NetworkPeer& entry) { return entry.key == packet.peer; });
                if (peer == peers_.end()) {
                    continue;
                }
                auto* buffer = pbuf_alloc(PBUF_RAW, u16_t(packet.payload.size()), PBUF_RAM);
                if (!buffer) {
                    continue;
                }
                if (pbuf_take(buffer, packet.payload.data(), u16_t(packet.payload.size())) != ERR_OK) {
                    pbuf_free(buffer);
                    continue;
                }
                const ip_addr_t relayAddress{};
                wireguardif_network_rx(interface_.state, nullptr, buffer, &relayAddress, 0);
            }
        }
    }

    std::vector<sockaddr_in> peerEndpoints(const Peer& peer) const
    {
        std::vector<sockaddr_in> candidates;
        for (const auto& endpoint : peer.endpoints) {
            if (relayOnly_) {
                break;
            }
            const auto colon = endpoint.find(':');
            if (colon == std::string::npos) {
                continue;
            }
            const auto endpointAddress = v4(std::string_view(endpoint).substr(0, colon));
            if (wg_endpoint_ip4_is_valid_underlay(ntohl(endpointAddress))) {
                const auto port = portNumber(std::string_view(endpoint).substr(colon + 1));
                candidates.push_back(socketAddress(endpointAddress, port));
            }
        }
        return candidates;
    }

    void addPeer(const Peer& peer)
    {
        const auto remoteAddress = nodeAddress(peer.address);
        if (!remoteAddress || remoteAddress == address_.addr || peers_.size() >= WIREGUARD_MAX_PEERS
            || (systemMode_ && !isSharedTailnetIpv4(remoteAddress))) {
            return;
        }
        if (systemMode_ && std::any_of(peers_.begin(), peers_.end(), [&](const NetworkPeer& existing) {
                return existing.address == remoteAddress;
            })) {
            return;
        }
        auto key = base64(peer.publicKey);
        wireguardif_peer wireguardPeer{};
        wireguardif_peer_init(&wireguardPeer);
        wireguardPeer.public_key = key.c_str();
        wireguardPeer.allowed_ip.addr = remoteAddress;
        wireguardPeer.allowed_mask.addr = UINT32_MAX;
        uint8_t index = WIREGUARDIF_INVALID_INDEX;
        if (wireguardif_add_peer(&interface_, &wireguardPeer, &index) == ERR_OK) {
            const int region = peer.homeRelay ? peer.homeRelay : homeRelay_;
            ensureRelay(region);
            peers_.push_back(NetworkPeer{remoteAddress, peer.publicKey, index, region, peer, peerEndpoints(peer)});
        } else {
            trace(L"WireGuard peer initialization failed");
        }
    }

    void addPublishedPort(uint16_t port)
    {
        auto* control = tcp_new_ip_type(IPADDR_TYPE_V4);
        if (!control || tcp_bind(control, &address_, port) != ERR_OK) {
            if (control) {
                tcp_abort(control);
            }
            throw std::runtime_error("Unable to bind published tailnet port");
        }
        auto* listener = tcp_listen(control);
        if (!listener) {
            tcp_abort(control);
            throw std::runtime_error("Unable to listen on published tailnet port");
        }
        tcp_arg(listener, this);
        tcp_accept(listener, acceptTailnet);
        published_.push_back(listener);
    }

    static err_t sendDatagram(uint32_t ip, uint16_t port, const uint8_t* data, size_t size, void* context)
    {
        const auto& self = *static_cast<Network*>(context);
        if (self.relayOnly_) {
            return ERR_RTE;
        }
        const auto destination = socketAddress(ip, port);
        const int count = sendto(self.udp_.get(), reinterpret_cast<const char*>(data), int(size), 0,
            reinterpret_cast<const sockaddr*>(&destination), sizeof(destination));
        return static_cast<err_t>(count == int(size) ? ERR_OK : ERR_IF);
    }

    void ingestDatagrams()
    {
        for (unsigned packets = 0; packets < 64; ++packets) {
            std::array<char, 1536> data{};
            sockaddr_in from{};
            int size = sizeof(from);
            const int count = recvfrom(udp_.get(), data.data(), int(data.size()), 0,
                reinterpret_cast<sockaddr*>(&from), &size);
            if (count <= 0) {
                return;
            }
            if (receiveDiscovery(std::span(reinterpret_cast<const uint8_t*>(data.data()), size_t(count)), from)) {
                continue;
            }
            auto* packet = pbuf_alloc(PBUF_RAW, u16_t(count), PBUF_RAM);
            if (!packet) {
                return;
            }
            if (pbuf_take(packet, data.data(), u16_t(count)) != ERR_OK) {
                pbuf_free(packet);
                continue;
            }
            ip_addr_t source{from.sin_addr.s_addr};
            wireguardif_network_rx(interface_.state, nullptr, packet, &source, ntohs(from.sin_port));
        }
    }

    void acceptLocal(LocalListener& listener)
    {
        Socket socket(accept(listener.socket.get(), nullptr, nullptr));
        if (socket.get() == INVALID_SOCKET || bridges_.size() >= maximumBridges) {
            return;
        }
        const auto destination = nodeAddress(listener.rule.peer);
        if (std::none_of(peers_.begin(), peers_.end(),
                [destination](const NetworkPeer& peer) { return peer.address == destination; })) {
            trace(L"Forward destination absent from active peers");
            return;
        }
        auto& bridge = bridges_.emplace_back();
        bridge.local = std::move(socket);
        bridge.localReady = true;
        bridge.pendingAddress = destination;
        bridge.pendingPort = listener.rule.peerPort;
        bridge.peerAddress = destination;
    }

    void startForward(Bridge& bridge)
    {
        const auto peer = std::find_if(peers_.begin(), peers_.end(),
            [&](const NetworkPeer& entry) { return entry.address == bridge.pendingAddress; });
        if (peer == peers_.end()
            || wireguardif_peer_is_up(&interface_, peer->index, nullptr, nullptr) != ERR_OK) {
            bridge.failed = Clock::now() - bridge.started > 15s;
            return;
        }
        auto* remote = tcp_new_ip_type(IPADDR_TYPE_V4);
        if (!remote) {
            bridge.failed = true;
            return;
        }
        setCallbacks(bridge, remote);
        const ip_addr_t address{bridge.pendingAddress};
        const auto bindError = tcp_bind(remote, &address_, 0);
        const auto connectError = bindError == ERR_OK
            ? tcp_connect(remote, &address, bridge.pendingPort, connected) : bindError;
        bridge.pendingPort = 0;
        if (connectError != ERR_OK) {
            trace((L"Unable to open forward TCP connection · " + std::to_wstring(connectError)).c_str());
            bridge.failed = true;
        }
    }

    static err_t acceptTailnet(void* owner, tcp_pcb* remote, err_t error)
    {
        auto& self = *static_cast<Network*>(owner);
        if (error != ERR_OK || self.bridges_.size() >= maximumBridges
            || !policyAllows(self.rules_, PacketProtocol::Tcp, remote->remote_ip.addr,
                remote->local_ip.addr, remote->local_port)) {
            self.trace(L"Incoming TCP connection rejected by access policy");
            tcp_abort(remote);
            return ERR_ABRT;
        }
        try {
            const auto rule = std::find_if(self.services_.publishes.begin(), self.services_.publishes.end(),
                [remote](const PublishRule& entry) { return entry.tailnetPort == remote->local_port; });
            if (rule == self.services_.publishes.end()) {
                tcp_abort(remote);
                return ERR_ABRT;
            }
            auto socket = createSocket(SOCK_STREAM, IPPROTO_TCP);
            const auto target = socketAddress(htonl(INADDR_LOOPBACK), rule->loopbackPort);
            const bool ready = connect(socket.get(), reinterpret_cast<const sockaddr*>(&target), sizeof(target)) == 0;
            if (!ready && WSAGetLastError() != WSAEWOULDBLOCK) {
                self.trace(L"Unable to connect to published loopback service");
                tcp_abort(remote);
                return ERR_ABRT;
            }
            auto& bridge = self.bridges_.emplace_back();
            bridge.local = std::move(socket);
            bridge.localReady = ready;
            bridge.remoteReady = true;
            bridge.incoming = true;
            bridge.peerAddress = remote->remote_ip.addr;
            setCallbacks(bridge, remote);
            self.trace(L"Incoming TCP connection authorized");
            return ERR_OK;
        } catch (...) {
            tcp_abort(remote);
            return ERR_ABRT;
        }
    }

    static void setCallbacks(Bridge& bridge, tcp_pcb* remote)
    {
        bridge.remote = remote;
        tcp_arg(remote, &bridge);
        tcp_err(remote, connectionError);
        tcp_recv(remote, receiveTailnet);
    }

    static err_t connected(void* context, tcp_pcb*, err_t error)
    {
        auto& bridge = *static_cast<Bridge*>(context);
        bridge.remoteReady = error == ERR_OK;
        bridge.failed = !bridge.remoteReady;
        return ERR_OK;
    }

    static void connectionError(void* context, err_t)
    {
        if (context) {
            auto& bridge = *static_cast<Bridge*>(context);
            bridge.remote = nullptr;
            bridge.failed = true;
        }
    }

    static err_t receiveTailnet(void* context, tcp_pcb*, pbuf* packet, err_t error)
    {
        auto& bridge = *static_cast<Bridge*>(context);
        if (error != ERR_OK) {
            bridge.failed = true;
        }
        if (!packet) {
            bridge.remoteEof = true;
            return ERR_OK;
        }

        // Return ERR_MEM without taking ownership so lwIP retries after back-pressure eases.
        if (bridge.toLocal.size() + packet->tot_len > maximumBufferedBytes) {
            return ERR_MEM;
        }
        try {
            const auto previousSize = bridge.toLocal.size();
            bridge.toLocal.resize(previousSize + packet->tot_len);
            pbuf_copy_partial(packet, bridge.toLocal.data() + previousSize, packet->tot_len, 0);
        } catch (...) {
            return ERR_MEM;
        }
        pbuf_free(packet);
        return ERR_OK;
    }

    static void closeBridge(Bridge& bridge)
    {
        if (bridge.remote) {
            tcp_arg(bridge.remote, nullptr);
            tcp_err(bridge.remote, nullptr);
            tcp_recv(bridge.remote, nullptr);
            tcp_abort(bridge.remote);
            bridge.remote = nullptr;
        }
    }

    static void pump(Bridge& bridge)
    {
        if (!bridge.localReady) {
            WSAPOLLFD descriptor{bridge.local.get(), POLLWRNORM, 0};
            if (WSAPoll(&descriptor, 1, 0) == 1) {
                int error = 0;
                int size = sizeof(error);
                if (getsockopt(bridge.local.get(), SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &size)
                    || error || (descriptor.revents & (POLLERR | POLLHUP))) {
                    bridge.failed = true;
                    return;
                }
                bridge.localReady = true;
            }
        }
        if (!bridge.localReady || !bridge.remoteReady) {
            bridge.failed = Clock::now() - bridge.started > 15s;
            return;
        }

        if (bridge.localOffset < bridge.toLocal.size()) {
            const auto count = send(bridge.local.get(), bridge.toLocal.data() + bridge.localOffset,
                int(bridge.toLocal.size() - bridge.localOffset), 0);
            if (count > 0) {
                bridge.localOffset += size_t(count);
                tcp_recved(bridge.remote, u16_t(count));
            } else if (count == SOCKET_ERROR && WSAGetLastError() != WSAEWOULDBLOCK) {
                bridge.failed = true;
                return;
            }
        }
        if (bridge.localOffset == bridge.toLocal.size()) {
            bridge.toLocal.clear();
            bridge.localOffset = 0;
            if (bridge.remoteEof && !bridge.localSentFin) {
                shutdown(bridge.local.get(), SD_SEND);
                bridge.localSentFin = true;
            }
        }

        if (bridge.toRemote.empty() && !bridge.localEof) {
            std::array<char, 8192> data{};
            const auto count = recv(bridge.local.get(), data.data(), int(data.size()), 0);
            if (count > 0) {
                bridge.toRemote.assign(data.data(), data.data() + count);
            } else if (count == 0) {
                bridge.localEof = true;
            } else if (WSAGetLastError() != WSAEWOULDBLOCK) {
                bridge.failed = true;
                return;
            }
        }
        if (bridge.remoteOffset < bridge.toRemote.size()) {
            const auto count = (std::min)(size_t(tcp_sndbuf(bridge.remote)),
                bridge.toRemote.size() - bridge.remoteOffset);
            if (count && tcp_write(bridge.remote, bridge.toRemote.data() + bridge.remoteOffset,
                    u16_t(count), TCP_WRITE_FLAG_COPY) == ERR_OK) {
                bridge.remoteOffset += count;
                tcp_output(bridge.remote);
            }
        }
        if (bridge.remoteOffset == bridge.toRemote.size()) {
            bridge.toRemote.clear();
            bridge.remoteOffset = 0;
            if (bridge.localEof && !bridge.remoteSentFin) {
                bridge.remoteSentFin = tcp_shutdown(bridge.remote, 0, 1) == ERR_OK;
            }
        }

        if (bridge.localSentFin && bridge.remoteSentFin
            && tcp_sndbuf(bridge.remote) == TCP_SND_BUF) {
            tcp_arg(bridge.remote, nullptr);
            tcp_err(bridge.remote, nullptr);
            tcp_recv(bridge.remote, nullptr);
            if (tcp_close(bridge.remote) == ERR_OK) {
                bridge.remote = nullptr;
                bridge.failed = true;
            } else {
                setCallbacks(bridge, bridge.remote);
            }
        }
    }

    const Services& services_;
    bool localIntegration_{};
    bool relayOnly_{};
    bool systemMode_{};
    const std::function<void(std::wstring)>& report_;
    Socket udp_;
    netif interface_{};
    ip4_addr_t address_{};
    bool active_{};
    std::list<Bridge> bridges_;
    std::vector<LocalListener> listeners_;
    std::vector<tcp_pcb*> published_;
    std::vector<NetworkPeer> peers_;
    std::vector<PacketRule> rules_;
    std::unique_ptr<SystemTunnel> systemTunnel_;
    OutboundFlows outboundFlows_;
    std::vector<RelayRegion> relayRegions_;
    std::map<int, std::unique_ptr<Relay>> relays_;
    const Identity* identity_{};
    int homeRelay_{};
    Clock::time_point nextKeepalive_{};
};

std::optional<std::string> readServiceContents(const std::filesystem::path& path)
{
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        if (!std::filesystem::exists(path)) {
            return std::nullopt;
        }
        throw std::runtime_error("Unable to open port mappings");
    }
    std::string contents;
    std::array<char, 4096> buffer{};
    while (input.read(buffer.data(), buffer.size()) || input.gcount()) {
        contents.append(buffer.data(), static_cast<size_t>(input.gcount()));
    }
    if (input.bad() || !input.eof()) {
        throw std::runtime_error("Unable to read port mappings");
    }
    return contents;
}

constexpr std::string_view utf8Bom = "\xEF\xBB\xBF";

std::string_view serviceText(std::string_view contents)
{
    if (contents.starts_with(utf8Bom)) {
        contents.remove_prefix(utf8Bom.size());
    }
    return contents;
}
}

Services readServices(const std::filesystem::path& path)
{
    return readServicesFile(path).rules;
}

ServicesFile readServicesFile(const std::filesystem::path& path)
{
    ServicesFile file;
    file.contents = readServiceContents(path);
    if (!file.contents) {
        return file;
    }
    std::istringstream settings{std::string(serviceText(*file.contents))};
    size_t lineNumber = 0;
    for (std::string line; std::getline(settings, line);) {
        ++lineNumber;
        std::istringstream tokens(line);
        std::string verb;
        if (!(tokens >> verb) || verb.starts_with('#')) {
            continue;
        }
        std::string from;
        std::string to;
        std::string port;
        std::string extra;
        try {
            if (!(tokens >> from >> to)) {
                throw std::runtime_error("Missing service parameters");
            }
            if ((verb == "forward" || verb == "rdp") && tokens >> port && !(tokens >> extra) && v4(to)) {
                file.rules.forwards.push_back({portNumber(from), to, portNumber(port), verb == "rdp"});
            } else if (verb == "publish" && !(tokens >> extra)) {
                file.rules.publishes.push_back({portNumber(from), portNumber(to)});
            } else {
                throw std::runtime_error("Invalid forward or publish service definition");
            }
        } catch (const std::runtime_error& failure) {
            throw std::runtime_error("Line " + std::to_string(lineNumber) + ": " + failure.what());
        }
    }
    return file;
}

void saveServicesFile(const std::filesystem::path& path, const ServicesFile& previous, const Services& updated)
{
    if (previous.rules == updated) {
        return;
    }

    std::ostringstream contents;
    if (previous.contents) {
        if (previous.contents->starts_with(utf8Bom)) {
            contents << utf8Bom;
        }
        std::istringstream original{std::string(serviceText(*previous.contents))};
        for (std::string line; std::getline(original, line);) {
            const auto first = line.find_first_not_of(" \t");
            if (first != std::string::npos && line[first] == '#') {
                if (line.ends_with('\r')) {
                    line.pop_back();
                }
                contents << line << "\r\n";
            }
        }
    }
    for (const auto& rule : updated.forwards) {
        contents << (rule.remoteDesktop ? "rdp " : "forward ")
            << rule.loopbackPort << ' ' << rule.peer << ' ' << rule.peerPort << "\r\n";
    }
    for (const auto& rule : updated.publishes) {
        contents << "publish " << rule.tailnetPort << ' ' << rule.loopbackPort << "\r\n";
    }
    const auto bytes = contents.str();
    if (bytes.size() > std::numeric_limits<DWORD>::max()) {
        throw std::runtime_error("Port mappings are too large to save");
    }

    GUID identifier{};
    wchar_t suffix[40]{};
    if (FAILED(CoCreateGuid(&identifier)) || !StringFromGUID2(identifier, suffix, int(std::size(suffix)))) {
        throw std::runtime_error("Unable to generate a temporary filename");
    }
    auto temporary = path;
    temporary += suffix;
    HANDLE output = CreateFileW(temporary.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (output == INVALID_HANDLE_VALUE) {
        throw std::runtime_error("Unable to create temporary port mappings");
    }
    DWORD written = 0;
    const auto size = static_cast<DWORD>(bytes.size());
    const bool saved = WriteFile(output, bytes.data(), size, &written, nullptr)
        && written == size && FlushFileBuffers(output);
    CloseHandle(output);
    try {
        if (!saved) {
            throw std::runtime_error("Unable to write port mappings");
        }
        // Replace only after the complete file has been written, keeping the old rules on failure.
        if (readServiceContents(path) != previous.contents) {
            throw std::runtime_error("Port mappings changed on disk. Reopen the editor to load them.");
        }
        if (!MoveFileExW(temporary.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            throw std::runtime_error("Unable to replace port mappings");
        }
    } catch (...) {
        DeleteFileW(temporary.c_str());
        throw;
    }
}

#ifdef PORTABLE_HEADSCALE_TEST_BUILD
bool systemPacketSelfTest()
{
    Winsock winsock;
    const auto local = v4("100.64.0.1");
    const auto peer = v4("100.64.0.2");
    if (!isSharedTailnetIpv4(local) || !isSharedTailnetIpv4(v4("100.127.255.255"))
        || isSharedTailnetIpv4(v4("100.128.0.1")) || isSharedTailnetIpv4(v4("192.168.1.5"))) {
        return false;
    }

    // IPv4 TCP SYN, then the reply with endpoints swapped. Extra bytes model WireGuard's padding.
    std::array<uint8_t, 48> bytes{};
    bytes[0] = 0x45;
    bytes[3] = 40;
    bytes[6] = 0x40;
    bytes[9] = 6;
    std::memcpy(bytes.data() + 12, &local, 4);
    std::memcpy(bytes.data() + 16, &peer, 4);
    bytes[20] = 0xc0;
    bytes[22] = 0x0d;
    bytes[23] = 0x3d;
    bytes[32] = 0x50;
    bytes[33] = 0x02;
    const auto syn = parseIpv4Packet(bytes);
    if (!syn || !syn->initialSyn || syn->length != 40 || syn->destinationSelector != 3389) {
        return false;
    }
    const std::vector<PacketRule> rules{
        {{"100.64.0.1/32"}, "100.64.0.2", 3389, 3389, protocolMask(PacketProtocol::Tcp)}};
    if (!policyAllows(rules, PacketProtocol::Tcp, local, peer, 3389)
        || policyAllows(rules, PacketProtocol::Udp, local, peer, 3389)
        || policyAllows(rules, PacketProtocol::Tcp, local, peer, 1445)
        || policyAllows(rules, PacketProtocol::Tcp, v4("100.64.0.3"), peer, 3389)
        || policyAllows({}, PacketProtocol::Tcp, local, peer, 3389)) {
        return false;
    }

    auto reply = *syn;
    std::swap(reply.source, reply.destination);
    std::swap(reply.sourceSelector, reply.destinationSelector);
    OutboundFlows flows;
    flows.observe(*syn);
    if (flows.allowsReply(reply)) {
        return false;
    }
    reply.initialSyn = false;
    if (!flows.allowsReply(reply)) {
        return false;
    }
    ++reply.destinationSelector;
    if (flows.allowsReply(reply)) {
        return false;
    }
    --reply.destinationSelector;
    flows.clear();
    if (flows.allowsReply(reply)) {
        return false;
    }

    bytes[6] = 0x20;
    if (parseIpv4Packet(bytes)) {
        return false;
    }
    bytes[6] = 0;
    bytes[3] = 49;
    if (parseIpv4Packet(bytes)) {
        return false;
    }
    bytes[3] = 28;
    bytes[9] = 17;
    bytes[24] = 0;
    bytes[25] = 8;
    const auto udp = parseIpv4Packet(bytes);
    if (!udp || udp->protocol != PacketProtocol::Udp) {
        return false;
    }
    flows.observe(*udp);
    reply.protocol = PacketProtocol::Udp;
    if (!flows.allowsReply(reply)) {
        return false;
    }
    bytes[25] = 9;
    return !parseIpv4Packet(bytes);
}
#endif

void runTunnel(const std::wstring& origin, const Identity& identity, std::string& enrollmentKey,
    const Services& services, const std::atomic<bool>& stopping,
    const std::function<void(std::wstring)>& update, bool localIntegration, bool relayOnly,
    BrowserLogin* browserLogin, bool systemMode)
{
    Winsock winsock;
    Network network(services, localIntegration, relayOnly, systemMode, update);
    const wchar_t* connectedLabel = systemMode ? L"系统已入网 · " : L"已入网 · ";
    auto endpoints = network.endpoints();
    std::mutex mapLock;
    std::optional<NodeStatus> newMap;
    std::wstring error;
    bool waitingForBrowser = false;
    uint64_t revision = 0;

    // The control worker publishes whole maps. The data worker applies one revision
    // at a time, and an expired or rejected map closes the affected connections.
    std::jthread control([&](std::stop_token cancel) {
        unsigned delayTicks = 10;
        int homeRelay = 0;
        while (!cancel.stop_requested()) {
            try {
                std::vector<std::string> currentEndpoints;
                {
                    std::lock_guard guard(mapLock);
                    currentEndpoints = endpoints;
                }
                auto status = connectNode(origin, identity, enrollmentKey, localIntegration, currentEndpoints,
                    homeRelay, browserLogin);
                homeRelay = status.relays.empty() ? 0 : status.relays.front().id;
                if (!enrollmentKey.empty()) {
                    SecureZeroMemory(enrollmentKey.data(), enrollmentKey.size());
                    enrollmentKey.clear();
                    if (!localIntegration) {
                        clearEnrollmentCredential(origin);
                    }
                }
                {
                    std::lock_guard guard(mapLock);
                    newMap = std::move(status);
                    error.clear();
                    waitingForBrowser = false;
                    ++revision;
                }
                delayTicks = 10;
            } catch (const AuthorizationPending&) {
                {
                    std::lock_guard guard(mapLock);
                    newMap.reset();
                    error.clear();
                    waitingForBrowser = true;
                    ++revision;
                }
                delayTicks = 4;
            } catch (const std::exception& failure) {
                {
                    std::lock_guard guard(mapLock);
                    newMap.reset();
                    error = wide(failure.what());
                    waitingForBrowser = browserLogin && !browserLogin->followup.empty();
                    ++revision;
                }
                delayTicks = browserLogin && !browserLogin->followup.empty()
                    ? 4 : (std::min)(delayTicks * 2, 60u);
            }
            for (unsigned tick = 0; tick < delayTicks && !cancel.stop_requested(); ++tick) {
                std::this_thread::sleep_for(500ms);
            }
        }
    });

    uint64_t applied = 0;
    std::optional<NodeStatus> activeMap;
    auto validUntil = Clock::now();
    auto nextStatus = Clock::now();
    auto nextEndpoints = Clock::now() + 5s;
    std::wstring previousPath;
    while (!stopping.load()) {
        if (Clock::now() >= nextEndpoints) {
            auto currentEndpoints = network.endpoints();
            bool changed = false;
            {
                std::lock_guard guard(mapLock);
                changed = endpoints != currentEndpoints;
                endpoints = std::move(currentEndpoints);
            }
            if (changed && activeMap) {
                network.clear();
                activeMap.reset();
                update(L"本机网络变化，正在重连");
            }
            nextEndpoints = Clock::now() + 5s;
        }
        std::optional<NodeStatus> candidate;
        std::wstring controlError;
        bool updated = false;
        bool awaitingAuthorization = false;
        {
            std::lock_guard guard(mapLock);
            if (revision != applied) {
                applied = revision;
                candidate = newMap;
                controlError = error;
                awaitingAuthorization = waitingForBrowser;
                updated = true;
            }
        }
        if (updated && candidate) {
            if (candidate != activeMap) {
                network.replaceMap(*candidate, identity);
                auto message = connectedLabel + wide(candidate->address);
                if (localIntegration) {
                    message += L" · peers=" + std::to_wstring(candidate->peers.size())
                        + L" acl=" + std::to_wstring(candidate->packetRules.size())
                        + L" endpoints=" + std::to_wstring(endpoints.size())
                        + L" regions=" + std::to_wstring(candidate->relays.size());
                    for (const auto& peer : candidate->peers) {
                        message += L" " + wide(peer.address) + L"/" + std::to_wstring(peer.endpoints.size());
                    }
                }
                update(std::move(message));
                activeMap = std::move(candidate);
            }
            validUntil = Clock::now() + 16s;
        } else if (updated || (activeMap && Clock::now() > validUntil)) {
            network.clear();
            activeMap.reset();
            if (awaitingAuthorization) {
                update(L"等待 Tailscale 浏览器授权");
            } else {
                update(controlError.empty() ? L"控制连接超时，正在重连" : L"正在重连 · " + controlError);
            }
        }
        network.poll();
        if (activeMap && Clock::now() >= nextStatus) {
            const auto path = localIntegration ? network.relayStatus() : network.pathStatus();
            if (path != previousPath) {
                previousPath = path;
                update(connectedLabel + wide(activeMap->address) + L" " + path);
            }
            nextStatus = Clock::now() + 1s;
        }
        std::this_thread::sleep_for(5ms);
    }
    control.request_stop();
    network.clear();
}
