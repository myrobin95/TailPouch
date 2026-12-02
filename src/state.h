#pragma once

#include <array>
#include <cstdint>
#include <filesystem>
#include <string>

using Key = std::array<uint8_t, 32>;

struct Identity {
    Key machine{};
    Key node{};
    Key disco{};

    Identity() = default;
    ~Identity();
    Identity(const Identity&) = delete;
    Identity& operator=(const Identity&) = delete;
};

std::filesystem::path applicationDirectory();
void loadIdentity(const std::filesystem::path& path, Identity& identity);
std::wstring storedServer();
void storeServer(const std::wstring& server);
enum class LoginMode : uint32_t { Headscale = 0, Tailscale = 1 };
LoginMode storedLoginMode();
void storeLoginMode(LoginMode mode);
bool storedSystemTunnelMode();
void storeSystemTunnelMode(bool enabled);
bool storedAutoConnect();
void storeAutoConnect(bool enabled);
enum class CloseAction : uint32_t { Ask = 0, MinimizeToTray = 1, Exit = 2 };
CloseAction storedCloseAction();
void storeCloseAction(CloseAction action);
enum class StartupRegistration { Disabled, CurrentLocation, OtherLocation };
StartupRegistration startupRegistration();
// Register this executable for the current Windows account or remove its registration.
void setStartupRegistration(bool enabled);
std::string enrollmentCredential(const std::wstring& server);
void clearEnrollmentCredential(const std::wstring& server);
Key publicKey(const Key& privateKey);
std::string hexKey(const Key& key);
Key parseKey(const std::string& text, const std::string& prefix);
