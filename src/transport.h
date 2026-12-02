#pragma once

#include <windows.h>
#include <winhttp.h>
#include <cstdint>
#include <memory>
#include <span>
#include <string>

// TS2021 and DERP consume binary WebSocket messages as a byte stream.
class WebsocketStream {
public:
    virtual ~WebsocketStream() = default;
    virtual void write(std::span<const uint8_t> data) = 0;
    virtual void read(std::span<uint8_t> destination) = 0;
    virtual void shutdown() noexcept = 0;
};

class InternetHandle {
public:
    explicit InternetHandle(HINTERNET handle = nullptr) : handle_(handle) {}
    ~InternetHandle();
    InternetHandle(const InternetHandle&) = delete;
    InternetHandle& operator=(const InternetHandle&) = delete;
    InternetHandle(InternetHandle&& other) noexcept;
    InternetHandle& operator=(InternetHandle&& other) noexcept;
    HINTERNET get() const { return handle_; }

private:
    HINTERNET handle_;
};

class HttpTransport {
public:
    explicit HttpTransport(const std::wstring& url, bool allowLoopbackHttp = false);
    std::string get(const std::wstring& path);
    std::unique_ptr<WebsocketStream> websocket(const std::wstring& path, const wchar_t* protocol);
    const std::string& authority() const { return authority_; }
    std::wstring origin() const;

private:
    InternetHandle request(const std::wstring& path);
    InternetHandle session_;
    InternetHandle connection_;
    std::string authority_;
    bool secure_ = true;
    bool useNativeWebsocket_ = false;
};

std::string utf8(const std::wstring& wide);
std::wstring wide(const std::string& utf8Text);
[[noreturn]] void windowsError(const char* operation, DWORD error = GetLastError());
