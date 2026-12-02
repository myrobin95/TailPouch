#include "control.h"
#include "microlink_internal.h"
#include "transport.h"

#include <wincrypt.h>
#include <algorithm>
#include <array>
#include <cJSON.h>
#include <memory>
#include <stdexcept>
#include <vector>

namespace {
constexpr size_t noisePlaintextLimit = 4096 - 3 - 16;
constexpr size_t controlResponseLimit = 4 * 1024 * 1024;
constexpr std::array<uint8_t, 5> earlyNoiseMagic{0xff, 0xff, 0xff, 'T', 'S'};
using Json = std::unique_ptr<cJSON, decltype(&cJSON_Delete)>;

Json parseJson(std::string_view input)
{
    // REQUIRE_NULL_TERMINATED also rejects concatenated records and trailing data.
    const std::string terminated(input);
    Json document(cJSON_ParseWithLengthOpts(terminated.c_str(), terminated.size() + 1, nullptr, true),
        cJSON_Delete);
    if (!document || !cJSON_IsObject(document.get())) {
        throw std::runtime_error("Invalid JSON control response");
    }
    return document;
}

std::string getString(const cJSON* object, const char* field)
{
    const auto* item = cJSON_GetObjectItemCaseSensitive(object, field);
    return cJSON_IsString(item) ? item->valuestring : "";
}

std::string serialize(const cJSON* object)
{
    std::unique_ptr<char, decltype(&cJSON_free)> encoded(cJSON_PrintUnformatted(object), cJSON_free);
    if (!encoded) {
        throw std::runtime_error("Unable to encode control request");
    }
    return encoded.get();
}

std::wstring handshakeQuery(std::span<const uint8_t> bytes)
{
    DWORD count = 0;
    const DWORD flags = CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF;
    if (!CryptBinaryToStringW(bytes.data(), DWORD(bytes.size()), flags, nullptr, &count)) {
        windowsError("Size handshake public message");
    }
    std::wstring base64(count, L'\0');
    if (!CryptBinaryToStringW(bytes.data(), DWORD(bytes.size()), flags, base64.data(), &count)) {
        windowsError("Encode handshake public message");
    }
    base64.resize(count);
    std::wstring path = L"/ts2021?X-Tailscale-Handshake=";
    for (const auto character : base64) {
        switch (character) {
        case L'+': path += L"%2B"; break;
        case L'/': path += L"%2F"; break;
        case L'=': path += L"%3D"; break;
        default: path += character; break;
        }
    }
    return path;
}

class ControlChannel {
public:
    ControlChannel(HttpTransport& transport, const Identity& identity)
        : official_(transport.origin() == tailscaleControlServer)
    {
        const auto keyDocument = parseJson(transport.get(L"/key?v=131"));
        auto remote = parseKey(getString(keyDocument.get(), "publicKey"), "mkey:");
        const auto machinePublic = publicKey(identity.machine);
        ml_noise_init(&noise_.state, identity.machine.data(), machinePublic.data(), remote.data());

        std::array<uint8_t, 128> initiation{};
        size_t size = 0;
        if (ml_noise_write_msg1(&noise_.state, initiation.data(), &size) != ESP_OK) {
            throw std::runtime_error("Unable to start TS2021 handshake");
        }
        websocket_ = transport.websocket(
            handshakeQuery(std::span(initiation).first(size)), L"tailscale-control-protocol");

        std::array<uint8_t, 3> header{};
        websocket_->read(header);
        if (header != std::array<uint8_t, 3>{2, 0, 48}) {
            throw std::runtime_error("Invalid TS2021 handshake response");
        }
        std::array<uint8_t, 48> response{};
        websocket_->read(response);
        if (ml_noise_read_msg2(&noise_.state, response.data(), response.size()) != ESP_OK) {
            throw std::runtime_error("TS2021 server key authentication failed");
        }

        std::array<uint8_t, 64> preface{};
        sendBuilt(preface, ml_h2_build_preface(preface.data(), preface.size()));
        readInitialHeader();
    }

    std::string exchange(const std::string& authority, uint32_t stream,
        const char* path, const std::string& body, bool firstMap)
    {
        std::array<uint8_t, 8192> request{};
        sendBuilt(request, ml_h2_build_headers_frame(request.data(), request.size(), "POST",
            path, authority.c_str(), "application/json", stream, false, official_));
        sendBuilt(request, ml_h2_build_data_frame(request.data(), request.size(),
            reinterpret_cast<const uint8_t*>(body.data()), body.size(), stream, true));

        std::string payload;
        for (size_t frameCount = 0; frameCount < 4096; ++frameCount) {
            std::array<uint8_t, 9> header{};
            if (hasInitialHeader_) {
                header = initialHeader_;
                hasInitialHeader_ = false;
            } else {
                read(header);
            }
            const size_t length = size_t(header[0]) << 16 | size_t(header[1]) << 8 | header[2];
            const uint8_t type = header[3];
            const uint8_t flags = header[4];
            const uint32_t streamId = uint32_t(header[5] & 127) << 24 | uint32_t(header[6]) << 16
                | uint32_t(header[7]) << 8 | uint32_t(header[8]);
            if (length > 16384) {
                throw std::runtime_error("Invalid HTTP/2 frame length");
            }
            std::vector<uint8_t> content(length);
            read(content);
            if (type == 4 && !(flags & 1)) {
                std::array<uint8_t, 9> ack{};
                sendBuilt(ack, ml_h2_build_settings_ack(ack.data(), ack.size()));
            } else if (type == 6 && !(flags & 1) && length == 8 && streamId == 0) {
                header[4] |= 1;
                std::array<uint8_t, 17> pong{};
                std::copy(header.begin(), header.end(), pong.begin());
                std::copy(content.begin(), content.end(), pong.begin() + header.size());
                send(pong);
            } else if (type == 7 || (type == 3 && streamId == stream)) {
                throw std::runtime_error("The control server reset the HTTP/2 stream");
            } else if (type == 0 && streamId == stream) {
                if ((flags & 8) || payload.size() + length > controlResponseLimit) {
                    throw std::runtime_error("Unsupported or oversized HTTP/2 data frame");
                }
                if (length) {
                    payload.append(reinterpret_cast<const char*>(content.data()), length);
                    updateWindow(stream, static_cast<uint32_t>(length));
                }
                if (firstMap && payload.size() >= 4) {
                    const auto* prefix = reinterpret_cast<const uint8_t*>(payload.data());
                    const size_t mapSize = size_t(prefix[0]) | size_t(prefix[1]) << 8
                        | size_t(prefix[2]) << 16 | size_t(prefix[3]) << 24;
                    if (mapSize > controlResponseLimit - 4) {
                        throw std::runtime_error("Oversized Headscale network map");
                    }
                    if (mapSize && payload.size() >= mapSize + 4) {
                        return payload.substr(4, mapSize);
                    }
                }
            }
            if ((type == 0 || type == 1) && (flags & 1) && streamId == stream) {
                if (firstMap) {
                    throw std::runtime_error("Headscale closed the network map stream before sending its initial map");
                }
                return payload;
            }
        }
        throw std::runtime_error("Headscale response exceeded the frame budget");
    }

private:
    void readInitialHeader()
    {
        // Control servers can send EarlyNoise metadata before HTTP/2 SETTINGS.
        // Preserve the first frame verbatim when the server starts HTTP/2 immediately.
        read(initialHeader_);
        if (!std::equal(earlyNoiseMagic.begin(), earlyNoiseMagic.end(), initialHeader_.begin())) {
            hasInitialHeader_ = true;
            return;
        }

        const auto length = (uint32_t(initialHeader_[5]) << 24) | (uint32_t(initialHeader_[6]) << 16)
            | (uint32_t(initialHeader_[7]) << 8) | uint32_t(initialHeader_[8]);
        if (!length || length > 64 * 1024) {
            throw std::runtime_error("Invalid TS2021 early payload size");
        }
        std::string metadata(length, '\0');
        read(std::span(reinterpret_cast<uint8_t*>(metadata.data()), metadata.size()));
        parseJson(metadata);
    }

    struct SecretState {
        ml_noise_state_t state{};
        ~SecretState() { SecureZeroMemory(&state, sizeof(state)); }
    } noise_;

    void updateWindow(uint32_t stream, uint32_t length)
    {
        std::array<uint8_t, 13> update{};
        sendBuilt(update, ml_h2_build_window_update(update.data(), update.size(), 0, length));
        sendBuilt(update, ml_h2_build_window_update(update.data(), update.size(), stream, length));
    }

    void sendBuilt(std::span<const uint8_t> output, int length)
    {
        if (length < 0) {
            throw std::runtime_error("Unable to encode HTTP/2 frame");
        }
        send(output.first(static_cast<size_t>(length)));
    }

    void send(std::span<const uint8_t> data)
    {
        while (!data.empty()) {
            const size_t count = (std::min)(data.size(), noisePlaintextLimit);
            const size_t ciphertextSize = count + 16;
            std::array<uint8_t, 4096> record{};
            record[0] = 4;
            record[1] = static_cast<uint8_t>(ciphertextSize >> 8);
            record[2] = static_cast<uint8_t>(ciphertextSize);
            if (noise_.state.tx_nonce == UINT64_MAX || ml_noise_encrypt(noise_.state.tx_key,
                noise_.state.tx_nonce++, nullptr, 0, data.data(), count, record.data() + 3) != ESP_OK) {
                throw std::runtime_error("Unable to encrypt TS2021 data");
            }
            websocket_->write(std::span(record).first(ciphertextSize + 3));
            data = data.subspan(count);
        }
    }

    void read(std::span<uint8_t> destination)
    {
        while (!destination.empty()) {
            if (offset_ == plaintextSize_) {
                std::array<uint8_t, 3> header{};
                websocket_->read(header);
                const size_t length = size_t(header[1]) << 8 | header[2];
                std::array<uint8_t, 4093> encrypted{};
                if (header[0] != 4 || length <= 16 || length > encrypted.size()) {
                    throw std::runtime_error("Invalid TS2021 record");
                }
                websocket_->read(std::span(encrypted).first(length));
                if (noise_.state.rx_nonce == UINT64_MAX || ml_noise_decrypt(noise_.state.rx_key,
                    noise_.state.rx_nonce++, nullptr, 0, encrypted.data(), length, plaintext_.data()) != ESP_OK) {
                    throw std::runtime_error("TS2021 record authentication failed");
                }
                offset_ = 0;
                plaintextSize_ = length - 16;
            }
            const auto count = (std::min)(destination.size(), plaintextSize_ - offset_);
            std::copy_n(plaintext_.data() + offset_, count, destination.data());
            offset_ += count;
            destination = destination.subspan(count);
        }
    }

    std::unique_ptr<WebsocketStream> websocket_;
    std::array<uint8_t, noisePlaintextLimit> plaintext_{};
    size_t offset_ = 0;
    size_t plaintextSize_ = 0;
    std::array<uint8_t, 9> initialHeader_{};
    bool hasInitialHeader_ = false;
    bool official_ = false;
};

Json requestFor(const Identity& identity)
{
    Json request(cJSON_CreateObject(), cJSON_Delete);
    cJSON_AddNumberToObject(request.get(), "Version", ML_CTRL_PROTOCOL_VER);
    const auto nodeKey = "nodekey:" + hexKey(publicKey(identity.node));
    cJSON_AddStringToObject(request.get(), "NodeKey", nodeKey.c_str());

    auto* hostInfo = cJSON_AddObjectToObject(request.get(), "Hostinfo");
    wchar_t computerName[MAX_COMPUTERNAME_LENGTH + 1]{};
    DWORD count = DWORD(std::size(computerName));
    if (!GetComputerNameW(computerName, &count)) {
        windowsError("Read Windows computer name");
    }
    const auto hostname = utf8(computerName);
    cJSON_AddStringToObject(hostInfo, "Hostname", hostname.c_str());
    cJSON_AddStringToObject(hostInfo, "OS", "windows");
    cJSON_AddBoolToObject(hostInfo, "Userspace", true);
    return request;
}

NodeStatus decodeMap(const cJSON* map)
{
    const auto* node = cJSON_GetObjectItemCaseSensitive(map, "Node");
    const auto* addresses = cJSON_GetObjectItemCaseSensitive(node, "Addresses");
    const auto* first = cJSON_GetArrayItem(addresses, 0);
    if (!cJSON_IsString(first)) {
        throw std::runtime_error("Headscale did not assign a node address");
    }
    NodeStatus status{};
    status.address = first->valuestring;
    status.name = getString(node, "Name");

    const auto* peers = cJSON_GetObjectItemCaseSensitive(map, "Peers");
    const cJSON* entry = nullptr;
    cJSON_ArrayForEach(entry, peers) {
        const auto* address = cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(entry, "Addresses"), 0);
        if (!cJSON_IsString(address) || getString(entry, "Key").empty()) {
            continue;
        }
        Peer peer{};
        peer.address = address->valuestring;
        peer.publicKey = parseKey(getString(entry, "Key"), "nodekey:");
        const auto discoKey = getString(entry, "DiscoKey");
        if (!discoKey.empty()) {
            peer.discoveryKey = parseKey(discoKey, "discokey:");
        }
        const auto* relay = cJSON_GetObjectItemCaseSensitive(entry, "HomeDERP");
        if (cJSON_IsNumber(relay)) {
            peer.homeRelay = relay->valueint;
        }
        const cJSON* endpoint = nullptr;
        cJSON_ArrayForEach(endpoint, cJSON_GetObjectItemCaseSensitive(entry, "Endpoints")) {
            if (cJSON_IsString(endpoint) && peer.endpoints.size() < 16) {
                peer.endpoints.emplace_back(endpoint->valuestring);
            }
        }
        status.peers.push_back(std::move(peer));
    }

    const auto appendRules = [&](const cJSON* filter) {
        const cJSON* rule = nullptr;
        cJSON_ArrayForEach(rule, filter) {
            const auto* protocols = cJSON_GetObjectItemCaseSensitive(rule, "IPProto");
            constexpr uint8_t defaultProtocols = protocolMask(PacketProtocol::Tcp)
                | protocolMask(PacketProtocol::Udp) | protocolMask(PacketProtocol::Icmp);
            uint8_t allowedProtocols = 0;
            if (!protocols || (cJSON_IsArray(protocols) && cJSON_GetArraySize(protocols) == 0)) {
                allowedProtocols = defaultProtocols;
            }
            const cJSON* protocol = nullptr;
            if (cJSON_IsArray(protocols)) {
                cJSON_ArrayForEach(protocol, protocols) {
                    if (cJSON_IsNumber(protocol) && protocol->valuedouble == protocol->valueint
                        && protocol->valueint >= 0 && protocol->valueint <= 255) {
                        allowedProtocols |= protocolMask(static_cast<PacketProtocol>(protocol->valueint));
                    }
                }
            }
            if (!allowedProtocols || cJSON_GetObjectItemCaseSensitive(rule, "SrcBits")) {
                continue;
            }
            std::vector<std::string> sources;
            const cJSON* address = nullptr;
            cJSON_ArrayForEach(address, cJSON_GetObjectItemCaseSensitive(rule, "SrcIPs")) {
                if (cJSON_IsString(address)) {
                    sources.emplace_back(address->valuestring);
                }
            }
            const cJSON* destination = nullptr;
            cJSON_ArrayForEach(destination, cJSON_GetObjectItemCaseSensitive(rule, "DstPorts")) {
                if (cJSON_GetObjectItemCaseSensitive(destination, "Bits")) {
                    continue;
                }
                const auto* ports = cJSON_GetObjectItemCaseSensitive(destination, "Ports");
                const auto* firstPort = cJSON_GetObjectItemCaseSensitive(ports, "First");
                const auto* lastPort = cJSON_GetObjectItemCaseSensitive(ports, "Last");
                if (cJSON_IsNumber(firstPort) && cJSON_IsNumber(lastPort)
                    && firstPort->valuedouble == firstPort->valueint && lastPort->valuedouble == lastPort->valueint
                    && firstPort->valueint >= 0 && lastPort->valueint <= 65535
                    && firstPort->valueint <= lastPort->valueint) {
                    status.packetRules.push_back(PacketRule{
                        sources, getString(destination, "IP"), firstPort->valueint, lastPort->valueint,
                        allowedProtocols});
                }
            }
        }
    };
    const cJSON* filter = nullptr;
    const auto* namedFilters = cJSON_GetObjectItemCaseSensitive(map, "PacketFilters");
    const bool baseReplaced = cJSON_GetObjectItemCaseSensitive(namedFilters, "base") != nullptr;
    const bool clearAll = cJSON_IsNull(cJSON_GetObjectItemCaseSensitive(namedFilters, "*"));
    // Legacy PacketFilter is the implicit base entry. A named replacement or clear supersedes it.
    if (!baseReplaced && !clearAll) {
        appendRules(cJSON_GetObjectItemCaseSensitive(map, "PacketFilter"));
    }
    cJSON_ArrayForEach(filter, namedFilters) {
        if (cJSON_IsArray(filter)) {
            appendRules(filter);
        }
    }

    const auto* relayMap = cJSON_GetObjectItemCaseSensitive(map, "DERPMap");
    const cJSON* region = nullptr;
    cJSON_ArrayForEach(region, cJSON_GetObjectItemCaseSensitive(relayMap, "Regions")) {
        const auto* id = cJSON_GetObjectItemCaseSensitive(region, "RegionID");
        if (!cJSON_IsNumber(id) || id->valueint <= 0) {
            continue;
        }
        const cJSON* relay = nullptr;
        cJSON_ArrayForEach(relay, cJSON_GetObjectItemCaseSensitive(region, "Nodes")) {
            if (cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(relay, "STUNOnly"))) {
                continue;
            }
            const auto hostname = getString(relay, "HostName");
            if (hostname.empty() || hostname.find_first_not_of("abcdefghijklmnopqrstuvwxyz"
                    "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-") != std::string::npos) {
                continue;
            }
            std::wstring url = L"https://" + wide(hostname);
            const auto* port = cJSON_GetObjectItemCaseSensitive(relay, "DERPPort");
            if (cJSON_IsNumber(port) && port->valueint > 0 && port->valueint <= 65535) {
                url += L":" + std::to_wstring(port->valueint);
            }
            status.relays.push_back(RelayRegion{id->valueint, std::move(url)});
            break;
        }
    }
    return status;
}
}

#ifdef PORTABLE_HEADSCALE_TEST_BUILD
bool packetFilterSelfTest()
{
    const auto legacy = parseJson(R"({
        "Node":{"Addresses":["100.64.0.2/32"]},
        "PacketFilter":[{"SrcIPs":["*"],"DstPorts":[{"IP":"*","Ports":{"First":0,"Last":65535}}]}]
    })");
    const auto defaults = decodeMap(legacy.get()).packetRules;
    if (defaults.size() != 1 || (defaults[0].protocols & protocolMask(PacketProtocol::Tcp)) == 0
        || (defaults[0].protocols & protocolMask(PacketProtocol::Udp)) == 0
        || (defaults[0].protocols & protocolMask(PacketProtocol::Icmp)) == 0) {
        return false;
    }

    const auto cleared = parseJson(R"({
        "Node":{"Addresses":["100.64.0.2/32"]},
        "PacketFilter":[{"SrcIPs":["*"],"DstPorts":[{"IP":"*","Ports":{"First":0,"Last":65535}}]}],
        "PacketFilters":{"*":null,"udp":[{"IPProto":[17],"SrcIPs":["100.64.0.1"],
          "DstPorts":[{"IP":"100.64.0.2","Ports":{"First":53,"Last":53}}]}]}
    })");
    const auto replacement = decodeMap(cleared.get()).packetRules;
    return replacement.size() == 1 && replacement[0].protocols == protocolMask(PacketProtocol::Udp)
        && replacement[0].firstPort == 53 && replacement[0].lastPort == 53;
}
#endif

std::wstring validatedBrowserLoginUrl(const std::string& url, bool allowLocalTest)
{
    if (url.empty() || url.size() > 2048
        || std::any_of(url.begin(), url.end(),
            [](unsigned char byte) { return byte <= 32 || byte == 127 || byte == '\\'; })) {
        throw std::runtime_error("Invalid browser authorization URL");
    }
    const auto address = wide(url);
    URL_COMPONENTS parts{};
    parts.dwStructSize = sizeof(parts);
    parts.dwSchemeLength = DWORD(-1);
    parts.dwHostNameLength = DWORD(-1);
    parts.dwUserNameLength = DWORD(-1);
    parts.dwPasswordLength = DWORD(-1);
    parts.dwUrlPathLength = DWORD(-1);
    if (!WinHttpCrackUrl(address.c_str(), DWORD(address.size()), 0, &parts)
        || parts.dwUserNameLength || parts.dwPasswordLength || !parts.dwHostNameLength
        || !parts.dwUrlPathLength) {
        throw std::runtime_error("Invalid browser authorization URL");
    }
    const std::wstring_view host(parts.lpszHostName, parts.dwHostNameLength);
    const bool tailscaleLogin = parts.nScheme == INTERNET_SCHEME_HTTPS && parts.nPort == 443
        && CompareStringOrdinal(host.data(), int(host.size()), L"login.tailscale.com", -1, TRUE) == CSTR_EQUAL;
    const bool localTest = allowLocalTest && parts.nScheme == INTERNET_SCHEME_HTTP && host == L"127.0.0.1";
    if (!tailscaleLogin && !localTest) {
        throw std::runtime_error("Unexpected browser authorization destination");
    }
    return address;
}

NodeStatus connectNode(const std::wstring& server, const Identity& identity,
    const std::string& enrollmentKey, bool localIntegration, const std::vector<std::string>& endpoints,
    int homeRelay, BrowserLogin* browserLogin)
{
    HttpTransport transport(server, localIntegration);
    ControlChannel channel(transport, identity);
    auto registration = requestFor(identity);
    if (browserLogin && !browserLogin->followup.empty()) {
        cJSON_AddStringToObject(registration.get(), "Followup", browserLogin->followup.c_str());
    } else if (!enrollmentKey.empty()) {
        auto* auth = cJSON_AddObjectToObject(registration.get(), "Auth");
        cJSON_AddStringToObject(auth, "AuthKey", enrollmentKey.c_str());
    }
    const auto response = parseJson(channel.exchange(transport.authority(), 1, "/machine/register",
        serialize(registration.get()), false));
    if (!getString(response.get(), "Error").empty()) {
        if (browserLogin && !browserLogin->followup.empty()) {
            browserLogin->followup.clear();
            browserLogin->onUrlChanged({});
        }
        throw std::runtime_error("The control server rejected registration");
    }
    const auto authorizationUrl = getString(response.get(), "AuthURL");
    if (!authorizationUrl.empty() && browserLogin) {
        const auto url = validatedBrowserLoginUrl(authorizationUrl, browserLogin->allowLocalTest);
        if (browserLogin->followup != authorizationUrl) {
            browserLogin->followup = authorizationUrl;
            browserLogin->onUrlChanged(url);
        }
        throw AuthorizationPending();
    }
    if (!authorizationUrl.empty() || cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(response.get(), "NodeKeyExpired"))
        || !cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(response.get(), "MachineAuthorized"))) {
        throw std::runtime_error("Headscale requires device authorization");
    }
    if (browserLogin && !browserLogin->followup.empty()) {
        browserLogin->followup.clear();
        browserLogin->onUrlChanged({});
    }

    auto mapRequest = requestFor(identity);
    const auto disco = "discokey:" + hexKey(publicKey(identity.disco));
    cJSON_AddStringToObject(mapRequest.get(), "DiscoKey", disco.c_str());
    uint32_t mapStream = 3;
    if (!endpoints.empty() || homeRelay) {
        if (homeRelay) {
            auto* hostInfo = cJSON_GetObjectItemCaseSensitive(mapRequest.get(), "Hostinfo");
            auto* netInfo = cJSON_AddObjectToObject(hostInfo, "NetInfo");
            cJSON_AddNumberToObject(netInfo, "PreferredDERP", homeRelay);
        }
        auto* endpointList = cJSON_AddArrayToObject(mapRequest.get(), "Endpoints");
        for (const auto& endpoint : endpoints) {
            cJSON_AddItemToArray(endpointList, cJSON_CreateString(endpoint.c_str()));
        }
        cJSON_AddBoolToObject(mapRequest.get(), "OmitPeers", true);
        channel.exchange(transport.authority(), mapStream, "/machine/map", serialize(mapRequest.get()), false);
        cJSON_DeleteItemFromObjectCaseSensitive(mapRequest.get(), "OmitPeers");
        mapStream += 2;
    }
    cJSON_AddBoolToObject(mapRequest.get(), "Stream", true);
    cJSON_AddBoolToObject(mapRequest.get(), "KeepAlive", true);
    cJSON_AddStringToObject(mapRequest.get(), "Compress", "");
    const auto map = parseJson(channel.exchange(transport.authority(), mapStream, "/machine/map",
        serialize(mapRequest.get()), true));
    return decodeMap(map.get());
}
