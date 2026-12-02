#include <winsock2.h>
#include <ws2tcpip.h>

#include "system_tunnel.h"
#include "ipv4_packet.h"
#include "transport.h"

#include <iphlpapi.h>
#include <netioapi.h>
#include <objbase.h>
#include <sddl.h>
#include "wintun.h"
#include <algorithm>
#include <cstring>
#include <filesystem>
#include <map>
#include <stdexcept>

namespace {
constexpr int driverResource = 102;
constexpr DWORD ringCapacity = 4 * 1024 * 1024;

HRSRC driverResourceHandle()
{
    return FindResourceW(nullptr, MAKEINTRESOURCEW(driverResource), RT_RCDATA);
}

class EmbeddedDriver {
public:
    EmbeddedDriver()
    {
        const auto executable = GetModuleHandleW(nullptr);
        const auto resource = driverResourceHandle();
        if (!resource) {
            throw std::runtime_error("此构建未包含系统组网驱动。");
        }
        const DWORD length = SizeofResource(executable, resource);
        const auto payload = LockResource(LoadResource(executable, resource));
        if (!payload || !length) {
            throw std::runtime_error("无法读取内置 Wintun 驱动。");
        }

        wchar_t systemDirectory[MAX_PATH]{};
        const auto directoryLength = GetSystemDirectoryW(systemDirectory, DWORD(std::size(systemDirectory)));
        if (directoryLength == 0 || directoryLength >= std::size(systemDirectory)) {
            windowsError("Read protected system directory");
        }
        GUID suffix{};
        wchar_t identifier[39]{};
        if (FAILED(CoCreateGuid(&suffix)) || !StringFromGUID2(suffix, identifier, int(std::size(identifier)))) {
            throw std::runtime_error("无法创建 Wintun 临时目录。");
        }
        // Both files and their directory are owned by Administrators, even under a split UAC token.
        PSECURITY_DESCRIPTOR descriptor{};
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                L"O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", SDDL_REVISION_1, &descriptor, nullptr)) {
            windowsError("Protect embedded Wintun directory");
        }
        const std::unique_ptr<void, decltype(&LocalFree)> securityOwner(descriptor, LocalFree);
        SECURITY_ATTRIBUTES security{sizeof(security), descriptor, FALSE};
        directory_ = std::filesystem::path(systemDirectory) / (std::wstring(L"TailPouch-") + identifier);
        path_ = directory_ / L"wintun.dll";
        if (!CreateDirectoryW(directory_.c_str(), &security)) {
            windowsError("Create protected Wintun directory");
        }
        try {
            writeLibrary(payload, length, security);
            module_ = LoadLibraryExW(path_.c_str(), nullptr,
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
            if (!module_) {
                windowsError("Load embedded Wintun");
            }
        } catch (...) {
            cleanup();
            throw;
        }
    }

    ~EmbeddedDriver()
    {
        cleanup();
    }

    template<class Function>
    Function resolve(const char* name) const
    {
        const auto entry = GetProcAddress(module_, name);
        if (!entry) {
            windowsError(name);
        }
#pragma warning(push)
#pragma warning(disable: 4191)
        return reinterpret_cast<Function>(entry);
#pragma warning(pop)
    }

private:
    void writeLibrary(const void* payload, DWORD length, SECURITY_ATTRIBUTES& security)
    {
        const auto handle = CreateFileW(path_.c_str(), GENERIC_WRITE, 0, &security, CREATE_NEW,
            FILE_ATTRIBUTE_TEMPORARY, nullptr);
        if (handle == INVALID_HANDLE_VALUE) {
            windowsError("Extract Wintun");
        }
        const std::unique_ptr<void, decltype(&CloseHandle)> file(handle, CloseHandle);
        DWORD written = 0;
        if (!WriteFile(handle, payload, length, &written, nullptr)) {
            windowsError("Write embedded Wintun");
        }
        if (written != length) {
            throw std::runtime_error("内置 Wintun 驱动写入不完整。");
        }
    }

    void cleanup() noexcept
    {
        if (module_) {
            FreeLibrary(module_);
        }
        DeleteFileW(path_.c_str());
        RemoveDirectoryW(directory_.c_str());
    }

    std::filesystem::path directory_;
    std::filesystem::path path_;
    HMODULE module_{};
};
}

bool hasSystemTunnelPrivileges()
{
    HANDLE rawToken{};
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &rawToken)) {
        return false;
    }
    const std::unique_ptr<void, decltype(&CloseHandle)> token(rawToken, CloseHandle);
    TOKEN_ELEVATION elevation{};
    DWORD size{};
    return GetTokenInformation(rawToken, TokenElevation, &elevation, sizeof(elevation), &size)
        && elevation.TokenIsElevated;
}

bool hasSystemTunnelDriver()
{
    return driverResourceHandle() != nullptr;
}

struct SystemTunnel::DriverSession {
    explicit DriverSession(uint32_t address)
    {
        const auto name = L"TailPouch " + std::to_wstring(GetCurrentProcessId());
        adapter = createAdapter(name.c_str(), L"TailPouch", nullptr);
        if (!adapter) {
            windowsError("Create Wintun adapter");
        }
        try {
            adapterLuid(adapter, &interfaceLuid);
            configureIpv4(address);
            session = startSession(adapter, ringCapacity);
            if (!session) {
                windowsError("Start Wintun packet session");
            }
        } catch (...) {
            cleanup();
            throw;
        }
    }

    ~DriverSession() { cleanup(); }

    void configureIpv4(uint32_t address)
    {
        MIB_IPINTERFACE_ROW interfaceRow{};
        InitializeIpInterfaceEntry(&interfaceRow);
        interfaceRow.InterfaceLuid = interfaceLuid;
        interfaceRow.Family = AF_INET;
        auto result = GetIpInterfaceEntry(&interfaceRow);
        if (result != ERROR_SUCCESS) {
            windowsError("Read TailPouch IPv4 interface", result);
        }
        interfaceRow.NlMtu = systemTunnelMtu;
        interfaceRow.SitePrefixLength = 0;
        interfaceRow.DisableDefaultRoutes = TRUE;
        interfaceRow.ForwardingEnabled = FALSE;
        result = SetIpInterfaceEntry(&interfaceRow);
        if (result != ERROR_SUCCESS) {
            windowsError("Configure TailPouch IPv4 interface", result);
        }

        PMIB_UNICASTIPADDRESS_TABLE rawAddresses{};
        result = GetUnicastIpAddressTable(AF_INET, &rawAddresses);
        if (result != ERROR_SUCCESS) {
            windowsError("List existing IPv4 addresses", result);
        }
        const std::unique_ptr<MIB_UNICASTIPADDRESS_TABLE, decltype(&FreeMibTable)> addresses(rawAddresses,
            FreeMibTable);
        for (ULONG i = 0; i < addresses->NumEntries; ++i) {
            if (addresses->Table[i].Address.Ipv4.sin_addr.s_addr == address) {
                throw std::runtime_error("组网地址已被本机另一张网卡使用。");
            }
        }

        InitializeUnicastIpAddressEntry(&ownAddress);
        ownAddress.InterfaceLuid = interfaceLuid;
        ownAddress.Address.Ipv4.sin_family = AF_INET;
        ownAddress.Address.Ipv4.sin_addr.s_addr = address;
        ownAddress.OnLinkPrefixLength = 32;
        ownAddress.DadState = IpDadStatePreferred;
        result = CreateUnicastIpAddressEntry(&ownAddress);
        if (result != ERROR_SUCCESS) {
            windowsError("Assign TailPouch IPv4 address", result);
        }
        ownsAddress = true;
    }

    void replaceRoutes(std::span<const uint32_t> peers)
    {
        for (auto route = routes.begin(); route != routes.end();) {
            if (std::find(peers.begin(), peers.end(), route->first) != peers.end()) {
                ++route;
                continue;
            }
            const auto result = DeleteIpForwardEntry2(&route->second);
            if (result != ERROR_SUCCESS && result != ERROR_NOT_FOUND) {
                windowsError("Remove TailPouch peer route", result);
            }
            route = routes.erase(route);
        }
        if (std::all_of(peers.begin(), peers.end(), [&](uint32_t peer) { return routes.contains(peer); })) {
            return;
        }

        PMIB_IPFORWARD_TABLE2 rawRoutes{};
        const auto result = GetIpForwardTable2(AF_INET, &rawRoutes);
        if (result != ERROR_SUCCESS) {
            windowsError("List existing IPv4 routes", result);
        }
        const std::unique_ptr<MIB_IPFORWARD_TABLE2, decltype(&FreeMibTable)> existing(rawRoutes, FreeMibTable);
        for (const auto peer : peers) {
            if (!routes.contains(peer)) {
                addRoute(peer, *existing);
            }
        }
    }

    void addRoute(uint32_t peer, const MIB_IPFORWARD_TABLE2& existing)
    {
        if (!isSharedTailnetIpv4(peer) || peer == ownAddress.Address.Ipv4.sin_addr.s_addr) {
            throw std::runtime_error("系统组网只接受有效的对端组网 IPv4 地址。");
        }
        for (ULONG i = 0; i < existing.NumEntries; ++i) {
            const auto& prefix = existing.Table[i].DestinationPrefix;
            if (prefix.PrefixLength == 32 && prefix.Prefix.Ipv4.sin_addr.s_addr == peer) {
                throw std::runtime_error("已有另一条主机路由通往此组网地址。");
            }
        }

        // Record ownership only when Windows creates the route. Foreign entries are never removed.
        const auto position = routes.try_emplace(peer).first;
        auto& route = position->second;
        InitializeIpForwardEntry(&route);
        route.InterfaceLuid = interfaceLuid;
        route.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
        route.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr = peer;
        route.DestinationPrefix.PrefixLength = 32;
        route.NextHop.Ipv4.sin_family = AF_INET;
        route.Metric = 0;
        route.Protocol = MIB_IPPROTO_NETMGMT;
        const auto result = CreateIpForwardEntry2(&route);
        if (result != ERROR_SUCCESS) {
            routes.erase(position);
            windowsError("Install TailPouch peer /32 route", result);
        }
    }

    void cleanup() noexcept
    {
        if (session) {
            endSession(session);
        }
        for (const auto& [peer, route] : routes) {
            DeleteIpForwardEntry2(&route);
        }
        if (ownsAddress) {
            DeleteUnicastIpAddressEntry(&ownAddress);
        }
        closeAdapter(adapter);
    }

    EmbeddedDriver library;
    WINTUN_CREATE_ADAPTER_FUNC* createAdapter = library.resolve<decltype(createAdapter)>("WintunCreateAdapter");
    WINTUN_CLOSE_ADAPTER_FUNC* closeAdapter = library.resolve<decltype(closeAdapter)>("WintunCloseAdapter");
    WINTUN_GET_ADAPTER_LUID_FUNC* adapterLuid = library.resolve<decltype(adapterLuid)>("WintunGetAdapterLUID");
    WINTUN_START_SESSION_FUNC* startSession = library.resolve<decltype(startSession)>("WintunStartSession");
    WINTUN_END_SESSION_FUNC* endSession = library.resolve<decltype(endSession)>("WintunEndSession");
    WINTUN_RECEIVE_PACKET_FUNC* receive = library.resolve<decltype(receive)>("WintunReceivePacket");
    WINTUN_RELEASE_RECEIVE_PACKET_FUNC* release = library.resolve<decltype(release)>("WintunReleaseReceivePacket");
    WINTUN_ALLOCATE_SEND_PACKET_FUNC* allocate = library.resolve<decltype(allocate)>("WintunAllocateSendPacket");
    WINTUN_SEND_PACKET_FUNC* send = library.resolve<decltype(send)>("WintunSendPacket");
    WINTUN_ADAPTER_HANDLE adapter{};
    WINTUN_SESSION_HANDLE session{};
    NET_LUID interfaceLuid{};
    MIB_UNICASTIPADDRESS_ROW ownAddress{};
    bool ownsAddress{};
    std::map<uint32_t, MIB_IPFORWARD_ROW2> routes;
};

SystemTunnel::SystemTunnel(uint32_t address)
{
    if (!hasSystemTunnelPrivileges()) {
        throw std::runtime_error("系统组网需要以管理员身份运行 TailPouch。");
    }
    if (!isSharedTailnetIpv4(address)) {
        throw std::runtime_error("系统组网需要 100.64.0.0/10 范围内的组网 IPv4 地址。");
    }
    driver_ = std::make_unique<DriverSession>(address);
}

SystemTunnel::~SystemTunnel() = default;

void SystemTunnel::replacePeerRoutes(std::span<const uint32_t> peers)
{
    driver_->replaceRoutes(peers);
}

std::optional<size_t> SystemTunnel::readPacket(std::span<uint8_t> destination)
{
    DWORD length{};
    const auto packet = driver_->receive(driver_->session, &length);
    if (!packet) {
        const auto error = GetLastError();
        if (error == ERROR_NO_MORE_ITEMS) {
            return std::nullopt;
        }
        windowsError("Read local packet from Wintun", error);
    }
    const size_t size = length <= destination.size() ? length : 0;
    std::memcpy(destination.data(), packet, size);
    driver_->release(driver_->session, packet);
    return size;
}

void SystemTunnel::injectPacket(std::span<const uint8_t> packet) noexcept
{
    if (const auto buffer = driver_->allocate(driver_->session, static_cast<DWORD>(packet.size()))) {
        std::memcpy(buffer, packet.data(), packet.size());
        driver_->send(driver_->session, buffer);
    }
}
