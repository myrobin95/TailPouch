#include <winsock2.h>
#include "legacy_websocket.h"
#include "microlink_internal.h"

#include <curl/curl.h>
#include <wincrypt.h>
#include <array>
#include <chrono>
#include <mutex>
#include <stdexcept>
#include <string_view>

namespace {
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

void checkCurl(CURLcode status, const char* operation)
{
    if (status != CURLE_OK) {
        throw std::runtime_error(std::string(operation) + " (" + curl_easy_strerror(status) + ")");
    }
}

CURL* createCurlHandle()
{
    struct CurlRuntime {
        CurlRuntime() { checkCurl(curl_global_init(CURL_GLOBAL_DEFAULT), "Initialize WebSocket transport"); }
        ~CurlRuntime() { curl_global_cleanup(); }
    };
    static const CurlRuntime runtime;
    auto* handle = curl_easy_init();
    if (!handle) {
        throw std::runtime_error("Unable to allocate a WebSocket connection");
    }
    return handle;
}

std::string base64(std::span<const uint8_t> bytes)
{
    std::array<char, 48> encoded{};
    DWORD size = DWORD(encoded.size());
    if (!CryptBinaryToStringA(bytes.data(), DWORD(bytes.size()), CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF,
            encoded.data(), &size)) {
        windowsError("Encode WebSocket handshake");
    }
    return std::string(encoded.data(), size);
}

std::string expectedAccept(const std::string& key)
{
    // RFC 6455 defines this SHA-1 value as an upgrade marker. Schannel
    // independently authenticates and encrypts the connection.
    const auto input = key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    std::array<uint8_t, 20> digest{};
    DWORD size = DWORD(digest.size());
    if (!CryptHashCertificate(0, CALG_SHA1, 0, reinterpret_cast<const BYTE*>(input.data()),
            DWORD(input.size()), digest.data(), &size)) {
        windowsError("Hash WebSocket upgrade marker");
    }
    return base64(std::span(digest).first(size));
}

class LegacyWebsocketStream final : public WebsocketStream {
public:
    LegacyWebsocketStream(const std::string& url, const std::string& protocol, bool secure);

    void write(std::span<const uint8_t> bytes) override;
    void read(std::span<uint8_t> destination) override;
    void shutdown() noexcept override;

private:
    void appendHeader(const std::string& header);
    void waitForSocket(bool writing, Clock::time_point deadline) const;

    std::unique_ptr<curl_slist, decltype(&curl_slist_free_all)> headers_{nullptr, curl_slist_free_all};
    std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> connection_{createCurlHandle(), curl_easy_cleanup};
    curl_socket_t socket_ = CURL_SOCKET_BAD;
    std::chrono::seconds receiveTimeout_;
    // DERP reads and writes on separate threads. libcurl handles may move
    // between threads but each call must be serialized. Wait outside this lock.
    std::mutex curlLock_;
};

LegacyWebsocketStream::LegacyWebsocketStream(const std::string& url, const std::string& protocol, bool secure)
    : receiveTimeout_(protocol == "derp" ? 75s : 10s)
{
    auto* connection = connection_.get();
    std::array<uint8_t, 16> nonce{};
    esp_fill_random(nonce.data(), nonce.size());
    const auto key = base64(nonce);
    appendHeader("Sec-WebSocket-Key: " + key);
    appendHeader("Sec-WebSocket-Protocol: " + protocol);

    checkCurl(curl_easy_setopt(connection, CURLOPT_URL, url.c_str()), "Set WebSocket destination");
    checkCurl(curl_easy_setopt(connection, CURLOPT_PROTOCOLS_STR, secure ? "wss" : "ws"),
        "Restrict WebSocket protocol");
    checkCurl(curl_easy_setopt(connection, CURLOPT_HTTPHEADER, headers_.get()), "Set WebSocket subprotocol");
    checkCurl(curl_easy_setopt(connection, CURLOPT_USERAGENT, "PortableHeadscale/Windows"),
        "Set WebSocket client name");
    checkCurl(curl_easy_setopt(connection, CURLOPT_CONNECT_ONLY, 2L), "Enable WebSocket mode");
    checkCurl(curl_easy_setopt(connection, CURLOPT_CONNECTTIMEOUT_MS, 8000L), "Set WebSocket connect timeout");
    checkCurl(curl_easy_setopt(connection, CURLOPT_TIMEOUT_MS, 12000L), "Set WebSocket handshake timeout");
    checkCurl(curl_easy_setopt(connection, CURLOPT_SSLVERSION, long(CURL_SSLVERSION_TLSv1_2)),
        "Set minimum TLS version");
    checkCurl(curl_easy_setopt(connection, CURLOPT_SSL_VERIFYPEER, 1L), "Require trusted TLS certificate");
    checkCurl(curl_easy_setopt(connection, CURLOPT_SSL_VERIFYHOST, 2L), "Require TLS hostname verification");
    checkCurl(curl_easy_setopt(connection, CURLOPT_FOLLOWLOCATION, 0L), "Disable WebSocket redirects");
    // Keep the TS2021 query as supplied. Loopback HTTP is used by local integration tests.
    checkCurl(curl_easy_setopt(connection, CURLOPT_PATH_AS_IS, 1L), "Preserve WebSocket request path");
    if (!secure) {
        checkCurl(curl_easy_setopt(connection, CURLOPT_NOPROXY, "127.0.0.1"), "Use local test endpoint directly");
    }

    checkCurl(curl_easy_perform(connection), "Open compatible WebSocket");
    // libcurl stores the HTTP 101 upgrade headers separately from final responses.
    constexpr auto upgradeHeaders = CURLH_1XX;
    curl_header* selected = nullptr;
    if (curl_easy_header(connection, "Sec-WebSocket-Protocol", 0, upgradeHeaders, -1, &selected) != CURLHE_OK
        || selected->amount != 1 || std::string_view(selected->value) != protocol) {
        throw std::runtime_error("Unexpected WebSocket subprotocol");
    }
    if (curl_easy_header(connection, "Sec-WebSocket-Accept", 0, upgradeHeaders, -1, &selected) != CURLHE_OK
        || selected->amount != 1 || std::string_view(selected->value) != expectedAccept(key)) {
        throw std::runtime_error("Invalid WebSocket upgrade marker");
    }
    if (curl_easy_header(connection, "Sec-WebSocket-Extensions", 0, upgradeHeaders, -1, &selected) == CURLHE_OK) {
        throw std::runtime_error("Unexpected WebSocket extension");
    }
    checkCurl(curl_easy_getinfo(connection, CURLINFO_ACTIVESOCKET, &socket_), "Read WebSocket socket");
    if (socket_ == CURL_SOCKET_BAD) {
        throw std::runtime_error("WebSocket handshake did not leave an active socket");
    }
}

void LegacyWebsocketStream::appendHeader(const std::string& header)
{
    auto* list = curl_slist_append(headers_.get(), header.c_str());
    if (!list) {
        throw std::runtime_error("Unable to allocate a WebSocket header");
    }
    headers_.release();
    headers_.reset(list);
}

void LegacyWebsocketStream::waitForSocket(bool writing, Clock::time_point deadline) const
{
    const auto remaining = std::chrono::duration_cast<std::chrono::microseconds>(deadline - Clock::now());
    if (remaining <= 0us) {
        windowsError("Compatible WebSocket timed out", WSAETIMEDOUT);
    }

    fd_set ready;
    FD_ZERO(&ready);
    FD_SET(socket_, &ready);
    timeval timeout{long(remaining.count() / 1000000), long(remaining.count() % 1000000)};
    const int status = select(0, writing ? nullptr : &ready, writing ? &ready : nullptr, nullptr, &timeout);
    if (status == SOCKET_ERROR) {
        windowsError("Wait for compatible WebSocket", WSAGetLastError());
    }
    if (status == 0) {
        windowsError("Compatible WebSocket timed out", WSAETIMEDOUT);
    }
}

void LegacyWebsocketStream::write(std::span<const uint8_t> bytes)
{
    const auto deadline = Clock::now() + 8s;
    while (!bytes.empty()) {
        size_t sent = 0;
        CURLcode status;
        {
            std::lock_guard guard(curlLock_);
            status = curl_ws_send(connection_.get(), bytes.data(), bytes.size(), &sent, 0, CURLWS_BINARY);
        }
        bytes = bytes.subspan(sent);
        if (status != CURLE_AGAIN) {
            checkCurl(status, "Write compatible WebSocket");
        }
        if (!bytes.empty()) {
            waitForSocket(true, deadline);
        }
    }
}

void LegacyWebsocketStream::read(std::span<uint8_t> destination)
{
    auto deadline = Clock::now() + receiveTimeout_;
    while (!destination.empty()) {
        if (Clock::now() >= deadline) {
            windowsError("Compatible WebSocket timed out", WSAETIMEDOUT);
        }
        size_t received = 0;
        int flags = 0;
        CURLcode status;
        {
            std::lock_guard guard(curlLock_);
            const curl_ws_frame* metadata = nullptr;
            status = curl_ws_recv(connection_.get(), destination.data(), destination.size(), &received, &metadata);
            if (status == CURLE_OK && metadata) {
                flags = metadata->flags;
            }
        }
        if (status == CURLE_AGAIN) {
            waitForSocket(false, deadline);
            continue;
        }
        checkCurl(status, "Read compatible WebSocket");
        if (flags & (CURLWS_PING | CURLWS_PONG)) {
            continue;
        }
        if (!(flags & CURLWS_BINARY) || (flags & CURLWS_CLOSE)) {
            throw std::runtime_error("Expected binary data on compatible WebSocket");
        }
        if (received) {
            destination = destination.subspan(received);
            deadline = Clock::now() + receiveTimeout_;
        }
    }
}

void LegacyWebsocketStream::shutdown() noexcept
{
    // Wake a blocked reader without racing libcurl handle cleanup. The owner
    // keeps the connection alive until both the reader and writer have left.
    ::shutdown(socket_, SD_BOTH);
}
}

std::unique_ptr<WebsocketStream> openLegacyWebsocket(
    const std::string& url, const std::string& protocol, bool secure)
{
    return std::make_unique<LegacyWebsocketStream>(url, protocol, secure);
}
