#include "transport.h"
#include "legacy_websocket.h"

#include <array>
#include <algorithm>
#include <cctype>
#include <bit>
#include <stdexcept>
#include <utility>

namespace {
struct NativeWebsocketApi {
    decltype(&WinHttpWebSocketCompleteUpgrade) complete;
    decltype(&WinHttpWebSocketShutdown) shutdown;
    decltype(&WinHttpWebSocketSend) send;
    decltype(&WinHttpWebSocketReceive) receive;

    bool available() const { return complete && shutdown && send && receive; }
};

const NativeWebsocketApi& nativeWebsocketApi()
{
    // WinHTTP is a process dependency. Resolve these Windows 8 exports at
    // runtime so the Windows 7 loader can still start the application.
    static const auto api = [] {
        const auto module = GetModuleHandleW(L"winhttp.dll");
        return NativeWebsocketApi{
            std::bit_cast<decltype(NativeWebsocketApi::complete)>(
                GetProcAddress(module, "WinHttpWebSocketCompleteUpgrade")),
            std::bit_cast<decltype(NativeWebsocketApi::shutdown)>(GetProcAddress(module, "WinHttpWebSocketShutdown")),
            std::bit_cast<decltype(NativeWebsocketApi::send)>(GetProcAddress(module, "WinHttpWebSocketSend")),
            std::bit_cast<decltype(NativeWebsocketApi::receive)>(GetProcAddress(module, "WinHttpWebSocketReceive"))
        };
    }();
    return api;
}

class NativeWebsocketStream final : public WebsocketStream {
public:
    explicit NativeWebsocketStream(InternetHandle handle) : handle_(std::move(handle)) {}
    void write(std::span<const uint8_t> bytes) override;
    void read(std::span<uint8_t> destination) override;
    void shutdown() noexcept override;

private:
    InternetHandle handle_;
};
}

void windowsError(const char* operation, DWORD error)
{
    throw std::runtime_error(std::string(operation) + " (Windows error " + std::to_string(error) + ")");
}

std::string utf8(const std::wstring& value)
{
    if (value.empty()) {
        return {};
    }
    const int count = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
        static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (!count) {
        windowsError("Convert UTF-16");
    }
    std::string bytes(count, '\0');
    WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
        static_cast<int>(value.size()), bytes.data(), count, nullptr, nullptr);
    return bytes;
}

std::wstring wide(const std::string& value)
{
    if (value.empty()) {
        return {};
    }
    const int count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
        value.data(), static_cast<int>(value.size()), nullptr, 0);
    if (!count) {
        windowsError("Convert UTF-8");
    }
    std::wstring output(count, L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
        static_cast<int>(value.size()), output.data(), count);
    return output;
}

InternetHandle::~InternetHandle()
{
    if (handle_) {
        WinHttpCloseHandle(handle_);
    }
}

InternetHandle::InternetHandle(InternetHandle&& other) noexcept
    : handle_(std::exchange(other.handle_, nullptr))
{
}

InternetHandle& InternetHandle::operator=(InternetHandle&& other) noexcept
{
    std::swap(handle_, other.handle_);
    return *this;
}

HttpTransport::HttpTransport(const std::wstring& url, bool allowLoopbackHttp)
{
    URL_COMPONENTS parsed{};
    parsed.dwStructSize = sizeof(parsed);
    parsed.dwSchemeLength = DWORD(-1);
    parsed.dwHostNameLength = DWORD(-1);
    parsed.dwUrlPathLength = DWORD(-1);
    parsed.dwExtraInfoLength = DWORD(-1);
    parsed.dwUserNameLength = DWORD(-1);
    parsed.dwPasswordLength = DWORD(-1);
    if (!WinHttpCrackUrl(url.c_str(), 0, 0, &parsed)) {
        windowsError("Parse Headscale URL");
    }
    const std::wstring host(parsed.lpszHostName, parsed.dwHostNameLength);
    secure_ = parsed.nScheme == INTERNET_SCHEME_HTTPS;
    const bool localTest = allowLoopbackHttp && parsed.nScheme == INTERNET_SCHEME_HTTP
        && host == L"127.0.0.1";
    if ((!secure_ && !localTest) || host.empty() || parsed.dwExtraInfoLength
        || parsed.dwUserNameLength || parsed.dwPasswordLength
        || (parsed.dwUrlPathLength && std::wstring_view(parsed.lpszUrlPath, parsed.dwUrlPathLength) != L"/")) {
        throw std::runtime_error("Headscale URL must be an HTTPS origin");
    }
    authority_ = utf8(host);
    std::transform(authority_.begin(), authority_.end(), authority_.begin(), [](unsigned char character) {
        return static_cast<char>(std::tolower(character));
    });
    if (parsed.nPort != (secure_ ? 443 : 80)) {
        authority_ += ":" + std::to_string(parsed.nPort);
    }

    useNativeWebsocket_ = nativeWebsocketApi().available();
#ifdef PORTABLE_HEADSCALE_TEST_BUILD
    wchar_t forceLegacy[2]{};
    if (GetEnvironmentVariableW(L"PORTABLE_HEADSCALE_TEST_WIN7_TRANSPORT", forceLegacy, 2) == 1
        && forceLegacy[0] == L'1') {
        useNativeWebsocket_ = false;
    }
#endif
    // Windows 7 WinHTTP supports its configured default proxy. Automatic
    // proxy selection is available on newer Windows versions.
    const DWORD proxyAccess = useNativeWebsocket_
        ? WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY : WINHTTP_ACCESS_TYPE_DEFAULT_PROXY;
    session_ = InternetHandle(WinHttpOpen(L"PortableHeadscale/Windows", proxyAccess,
        WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0));
    if (!session_.get() || !WinHttpSetTimeouts(session_.get(), 5000, 5000, 8000, 8000)) {
        windowsError("Initialize WinHTTP");
    }
    if (!useNativeWebsocket_ && secure_) {
        DWORD protocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
        if (!WinHttpSetOption(session_.get(), WINHTTP_OPTION_SECURE_PROTOCOLS, &protocols, sizeof(protocols))) {
            windowsError("Enable WinHTTP TLS 1.2");
        }
    }
    connection_ = InternetHandle(WinHttpConnect(session_.get(), host.c_str(), parsed.nPort, 0));
    if (!connection_.get()) {
        windowsError("Connect WinHTTP");
    }
}

std::wstring HttpTransport::origin() const
{
    return std::wstring(secure_ ? L"https://" : L"http://") + wide(authority_);
}

InternetHandle HttpTransport::request(const std::wstring& path)
{
    InternetHandle handle(WinHttpOpenRequest(connection_.get(), L"GET", path.c_str(), nullptr,
        WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, secure_ ? WINHTTP_FLAG_SECURE : 0));
    DWORD flags = WINHTTP_DISABLE_REDIRECTS;
    if (!handle.get() || !WinHttpSetOption(handle.get(), WINHTTP_OPTION_DISABLE_FEATURE, &flags, sizeof(flags))) {
        windowsError("Open HTTP request");
    }
    return handle;
}

std::string HttpTransport::get(const std::wstring& path)
{
    auto handle = request(path);
    if (!WinHttpSendRequest(handle.get(), nullptr, 0, nullptr, 0, 0, 0)
        || !WinHttpReceiveResponse(handle.get(), nullptr)) {
        windowsError("Read control server public key");
    }
    DWORD status = 0;
    DWORD size = sizeof(status);
    if (!WinHttpQueryHeaders(handle.get(), WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
        WINHTTP_HEADER_NAME_BY_INDEX, &status, &size, WINHTTP_NO_HEADER_INDEX) || status != 200) {
        throw std::runtime_error("Control server public key endpoint returned HTTP " + std::to_string(status));
    }
    std::array<char, 1024> buffer{};
    std::string body;
    for (;;) {
        DWORD received = 0;
        if (!WinHttpReadData(handle.get(), buffer.data(), DWORD(buffer.size()), &received)) {
            windowsError("Read control server public key body");
        }
        if (!received) {
            return body;
        }
        body.append(buffer.data(), received);
        if (body.size() > 8192) {
            throw std::runtime_error("Oversized public key response");
        }
    }
}

std::unique_ptr<WebsocketStream> HttpTransport::websocket(const std::wstring& path, const wchar_t* protocol)
{
    if (!useNativeWebsocket_) {
        const auto url = std::string(secure_ ? "wss://" : "ws://") + authority_ + utf8(path);
        return openLegacyWebsocket(url, utf8(protocol), secure_);
    }
    auto handle = request(path);
    const std::wstring header = std::wstring(L"Sec-WebSocket-Protocol: ") + protocol + L"\r\n";
    if (!WinHttpSetOption(handle.get(), WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, nullptr, 0)
        || !WinHttpSendRequest(handle.get(), header.c_str(), DWORD(header.size()), nullptr, 0, 0, 0)
        || !WinHttpReceiveResponse(handle.get(), nullptr)) {
        windowsError("Open WebSocket connection");
    }

    DWORD status = 0;
    DWORD statusSize = sizeof(status);
    if (!WinHttpQueryHeaders(handle.get(), WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
        WINHTTP_HEADER_NAME_BY_INDEX, &status, &statusSize, WINHTTP_NO_HEADER_INDEX) || status != 101) {
        throw std::runtime_error("WebSocket upgrade returned HTTP " + std::to_string(status));
    }

    wchar_t selectedProtocol[128]{};
    DWORD selectedSize = sizeof(selectedProtocol);
    if (!WinHttpQueryHeaders(handle.get(), WINHTTP_QUERY_CUSTOM, L"Sec-WebSocket-Protocol",
        selectedProtocol, &selectedSize, WINHTTP_NO_HEADER_INDEX)
        || std::wstring_view(selectedProtocol) != protocol) {
        throw std::runtime_error("Unexpected WebSocket subprotocol");
    }

    InternetHandle websocket(nativeWebsocketApi().complete(handle.get(), 0));
    if (!websocket.get()) {
        windowsError("Complete Headscale WebSocket upgrade");
    }
    return std::make_unique<NativeWebsocketStream>(std::move(websocket));
}

void NativeWebsocketStream::shutdown() noexcept
{
    nativeWebsocketApi().shutdown(handle_.get(), WINHTTP_WEB_SOCKET_SUCCESS_CLOSE_STATUS, nullptr, 0);
}

void NativeWebsocketStream::write(std::span<const uint8_t> bytes)
{
    const DWORD error = nativeWebsocketApi().send(handle_.get(), WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE,
        const_cast<uint8_t*>(bytes.data()), DWORD(bytes.size()));
    if (error) {
        windowsError("Write WebSocket stream", error);
    }
}

void NativeWebsocketStream::read(std::span<uint8_t> destination)
{
    while (!destination.empty()) {
        DWORD count = 0;
        WINHTTP_WEB_SOCKET_BUFFER_TYPE type{};
        const DWORD error = nativeWebsocketApi().receive(handle_.get(), destination.data(),
            DWORD(destination.size()), &count, &type);
        if (error) {
            windowsError("Read WebSocket stream", error);
        }
        if (type != WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE
            && type != WINHTTP_WEB_SOCKET_BINARY_FRAGMENT_BUFFER_TYPE) {
            throw std::runtime_error("Expected binary data on WebSocket stream");
        }
        destination = destination.subspan(count);
    }
}
