#include "state.h"
#include "transport.h"
#include "microlink_internal.h"

extern "C" {
#include "x25519.h"
}

#include <wincred.h>
#include <wincrypt.h>
#include <shlobj.h>
#include <algorithm>
#include <fstream>
#include <stdexcept>
#include <vector>

namespace {
constexpr wchar_t settingsKey[] = L"Software\\PortableHeadscale";
constexpr wchar_t startupKey[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
constexpr wchar_t startupEntry[] = L"TailPouch";

std::wstring startupCommand()
{
    std::wstring executable(32768, L'\0');
    const DWORD length = GetModuleFileNameW(nullptr, executable.data(), DWORD(executable.size()));
    if (length == 0 || length >= executable.size()) {
        windowsError("Read TailPouch executable path");
    }
    executable.resize(length);
    return L"\"" + executable + L"\" --startup";
}

struct OwnedBlob {
    DATA_BLOB value{};
    ~OwnedBlob()
    {
        if (value.pbData) {
            SecureZeroMemory(value.pbData, value.cbData);
            LocalFree(value.pbData);
        }
    }
};

std::wstring credentialTarget(const std::wstring& server)
{
    return L"PortableHeadscale/enrollment/" + server;
}

void generate(Key& privateKey)
{
    esp_fill_random(privateKey.data(), privateKey.size());
    privateKey.front() &= 248;
    privateKey.back() = (privateKey.back() & 127) | 64;
}

void writeState(const std::filesystem::path& path, const DATA_BLOB& encrypted)
{
    auto temporary = path;
    temporary += L".tmp";
    HANDLE output = CreateFileW(temporary.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (output == INVALID_HANDLE_VALUE) {
        windowsError("Open identity file");
    }
    DWORD written = 0;
    const bool saved = WriteFile(output, encrypted.pbData, encrypted.cbData, &written, nullptr)
        && written == encrypted.cbData && FlushFileBuffers(output);
    const DWORD saveError = GetLastError();
    CloseHandle(output);
    if (!saved) {
        DeleteFileW(temporary.c_str());
        windowsError("Write identity file", saveError);
    }
    if (!MoveFileExW(temporary.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        const DWORD moveError = GetLastError();
        DeleteFileW(temporary.c_str());
        windowsError("Commit identity file", moveError);
    }
}

void storeSetting(const wchar_t* name, DWORD type, const void* data, DWORD size)
{
    HKEY registryKey = nullptr;
    const LSTATUS createStatus = RegCreateKeyExW(HKEY_CURRENT_USER, settingsKey, 0, nullptr,
        REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, nullptr, &registryKey, nullptr);
    if (createStatus != ERROR_SUCCESS) {
        windowsError("Open connection settings", createStatus);
    }
    const LSTATUS status = RegSetValueExW(registryKey, name, 0, type, static_cast<const BYTE*>(data), size);
    RegCloseKey(registryKey);
    if (status != ERROR_SUCCESS) {
        windowsError("Save connection settings", status);
    }
}

DWORD storedDword(const wchar_t* name, DWORD fallback, const char* operation)
{
    DWORD value = 0;
    DWORD size = sizeof(value);
    const auto status = RegGetValueW(HKEY_CURRENT_USER, settingsKey, name,
        RRF_RT_REG_DWORD, nullptr, &value, &size);
    if (status == ERROR_FILE_NOT_FOUND) {
        return fallback;
    }
    if (status != ERROR_SUCCESS) {
        windowsError(operation, status);
    }
    return value;
}

void storeDword(const wchar_t* name, DWORD value)
{
    storeSetting(name, REG_DWORD, &value, sizeof(value));
}
}

Identity::~Identity()
{
    SecureZeroMemory(machine.data(), machine.size());
    SecureZeroMemory(node.data(), node.size());
    SecureZeroMemory(disco.data(), disco.size());
}

StartupRegistration startupRegistration()
{
    wchar_t command[MAX_PATH + 1]{};
    DWORD size = sizeof(command);
    const LSTATUS status = RegGetValueW(HKEY_CURRENT_USER, startupKey, startupEntry,
        RRF_RT_REG_SZ, nullptr, command, &size);
    if (status == ERROR_FILE_NOT_FOUND) {
        return StartupRegistration::Disabled;
    }
    if (status == ERROR_MORE_DATA || status == ERROR_UNSUPPORTED_TYPE) {
        return StartupRegistration::OtherLocation;
    }
    if (status != ERROR_SUCCESS) {
        windowsError("Read Windows startup registration", status);
    }
    const auto expected = startupCommand();
    return CompareStringOrdinal(command, -1, expected.c_str(), -1, TRUE) == CSTR_EQUAL
        ? StartupRegistration::CurrentLocation : StartupRegistration::OtherLocation;
}

void setStartupRegistration(bool enabled)
{
    if (!enabled) {
        const LSTATUS status = RegDeleteKeyValueW(HKEY_CURRENT_USER, startupKey, startupEntry);
        if (status != ERROR_SUCCESS && status != ERROR_FILE_NOT_FOUND) {
            windowsError("Remove Windows startup registration", status);
        }
        return;
    }

    const auto command = startupCommand();
    // Windows limits Run command lines to 260 characters, including the startup argument.
    if (command.size() > MAX_PATH) {
        throw std::runtime_error("TailPouch 路径太长，请放到较短的目录后再启用开机启动。");
    }
    HKEY registryKey = nullptr;
    const LSTATUS openStatus = RegCreateKeyExW(HKEY_CURRENT_USER, startupKey, 0, nullptr,
        REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, nullptr, &registryKey, nullptr);
    if (openStatus != ERROR_SUCCESS) {
        windowsError("Open Windows startup settings", openStatus);
    }
    const DWORD size = DWORD((command.size() + 1) * sizeof(wchar_t));
    const LSTATUS status = RegSetValueExW(registryKey, startupEntry, 0, REG_SZ,
        reinterpret_cast<const BYTE*>(command.c_str()), size);
    RegCloseKey(registryKey);
    if (status != ERROR_SUCCESS) {
        windowsError("Save Windows startup registration", status);
    }
}

std::filesystem::path applicationDirectory()
{
    PWSTR rawPath = nullptr;
    if (FAILED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &rawPath))) {
        throw std::runtime_error("LocalAppData is unavailable");
    }
    std::filesystem::path path(rawPath);
    CoTaskMemFree(rawPath);
    path /= L"PortableHeadscale";
    std::filesystem::create_directories(path);
    return path;
}

void loadIdentity(const std::filesystem::path& path, Identity& identity)
{
    static_assert(sizeof(Identity) == 96);
    if (std::filesystem::exists(path)) {
        const auto size = std::filesystem::file_size(path);
        if (size == 0 || size > 8192) {
            throw std::runtime_error("Invalid encrypted identity file size");
        }
        std::ifstream input(path, std::ios::binary);
        std::vector<BYTE> ciphertext(static_cast<size_t>(size));
        if (!input.read(reinterpret_cast<char*>(ciphertext.data()), ciphertext.size())) {
            throw std::runtime_error("Unable to read identity file");
        }
        DATA_BLOB source{DWORD(ciphertext.size()), ciphertext.data()};
        OwnedBlob plaintext;
        if (!CryptUnprotectData(&source, nullptr, nullptr, nullptr, nullptr,
                CRYPTPROTECT_UI_FORBIDDEN, &plaintext.value)
            || plaintext.value.cbData != sizeof(Identity)) {
            throw std::runtime_error("Unable to decrypt this user's device identity");
        }
        std::copy_n(plaintext.value.pbData, 32, identity.machine.begin());
        std::copy_n(plaintext.value.pbData + 32, 32, identity.node.begin());
        std::copy_n(plaintext.value.pbData + 64, 32, identity.disco.begin());
        return;
    }

    generate(identity.machine);
    generate(identity.node);
    generate(identity.disco);
    DATA_BLOB plaintext{sizeof(Identity), reinterpret_cast<BYTE*>(&identity)};
    OwnedBlob ciphertext;
    if (!CryptProtectData(&plaintext, L"PortableHeadscale device identity", nullptr,
            nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &ciphertext.value)) {
        windowsError("Encrypt device identity");
    }
    writeState(path, ciphertext.value);
}

std::wstring storedServer()
{
    wchar_t value[2048]{};
    DWORD size = sizeof(value);
    const LSTATUS status = RegGetValueW(HKEY_CURRENT_USER, settingsKey,
        L"Server", RRF_RT_REG_SZ, nullptr, value, &size);
    if (status == ERROR_FILE_NOT_FOUND) {
        return {};
    }
    if (status != ERROR_SUCCESS) {
        windowsError("Read server setting", status);
    }
    return value;
}

void storeServer(const std::wstring& server)
{
    storeSetting(L"Server", REG_SZ, server.c_str(), DWORD((server.size() + 1) * sizeof(wchar_t)));
}

LoginMode storedLoginMode()
{
    // Installations predating the mode selector store only their Headscale address.
    const auto value = storedDword(L"LoginMode", 0, "Read login mode");
    return value == static_cast<DWORD>(LoginMode::Tailscale) ? LoginMode::Tailscale : LoginMode::Headscale;
}

void storeLoginMode(LoginMode mode)
{
    storeDword(L"LoginMode", static_cast<DWORD>(mode));
}

bool storedSystemTunnelMode()
{
    return storedDword(L"SystemTunnel", 0, "Read system tunnel setting") == 1;
}

void storeSystemTunnelMode(bool enabled)
{
    storeDword(L"SystemTunnel", enabled ? 1 : 0);
}

bool storedAutoConnect()
{
    // Previous releases always connected on launch when a node was configured.
    return storedDword(L"AutoConnect", 1, "Read auto-connect setting") == 1;
}

void storeAutoConnect(bool enabled)
{
    storeDword(L"AutoConnect", enabled ? 1 : 0);
}

CloseAction storedCloseAction()
{
    const auto value = storedDword(L"CloseAction", 0, "Read window close action");
    switch (static_cast<CloseAction>(value)) {
    case CloseAction::MinimizeToTray: return CloseAction::MinimizeToTray;
    case CloseAction::Exit: return CloseAction::Exit;
    default: return CloseAction::Ask;
    }
}

void storeCloseAction(CloseAction action)
{
    storeDword(L"CloseAction", static_cast<DWORD>(action));
}

std::string enrollmentCredential(const std::wstring& server)
{
    PCREDENTIALW credential = nullptr;
    if (!CredReadW(credentialTarget(server).c_str(), CRED_TYPE_GENERIC, 0, &credential)) {
        const auto error = GetLastError();
        if (error == ERROR_NOT_FOUND) {
            return {};
        }
        windowsError("Read enrollment credential", error);
    }
    std::string authKey;
    if (credential->CredentialBlobSize) {
        // Generic credentials written by PowerShell or cmdkey commonly use UTF-16.
        if (credential->CredentialBlobSize % sizeof(wchar_t) == 0
            && credential->CredentialBlob[1] == 0) {
            auto* text = reinterpret_cast<const wchar_t*>(credential->CredentialBlob);
            auto size = credential->CredentialBlobSize / sizeof(wchar_t);
            if (text[size - 1] == 0) {
                --size;
            }
            authKey = utf8(std::wstring(text, size));
        } else {
            authKey.assign(reinterpret_cast<const char*>(credential->CredentialBlob),
                credential->CredentialBlobSize);
        }
        SecureZeroMemory(credential->CredentialBlob, credential->CredentialBlobSize);
    }
    CredFree(credential);
    return authKey;
}

void clearEnrollmentCredential(const std::wstring& server)
{
    CredDeleteW(credentialTarget(server).c_str(), CRED_TYPE_GENERIC, 0);
}

Key publicKey(const Key& privateKey)
{
    Key basePoint{9};
    Key publicBytes{};
    auto privateCopy = privateKey;
    x25519(publicBytes.data(), privateCopy.data(), basePoint.data(), 1);
    SecureZeroMemory(privateCopy.data(), privateCopy.size());
    return publicBytes;
}

std::string hexKey(const Key& key)
{
    const char digits[] = "0123456789abcdef";
    std::string encoded;
    encoded.reserve(64);
    for (uint8_t byte : key) {
        encoded.push_back(digits[byte >> 4]);
        encoded.push_back(digits[byte & 15]);
    }
    return encoded;
}

Key parseKey(const std::string& text, const std::string& prefix)
{
    if (!text.starts_with(prefix) || text.size() != prefix.size() + 64) {
        throw std::runtime_error("Invalid Tailscale key encoding");
    }
    Key decoded{};
    for (size_t index = 0; index < decoded.size(); ++index) {
        const auto position = prefix.size() + index * 2;
        const auto high = std::string_view("0123456789abcdef").find(text[position]);
        const auto low = std::string_view("0123456789abcdef").find(text[position + 1]);
        if (high == std::string_view::npos || low == std::string_view::npos) {
            throw std::runtime_error("Invalid hexadecimal Tailscale key");
        }
        decoded[index] = static_cast<uint8_t>(high * 16 + low);
    }
    return decoded;
}
