#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>

inline constexpr uint32_t systemTunnelMtu = 1280;

bool hasSystemTunnelPrivileges();
bool hasSystemTunnelDriver();

class SystemTunnel {
public:
    /// Creates an elevated Wintun interface with the authenticated node's IPv4 address.
    explicit SystemTunnel(uint32_t address);
    ~SystemTunnel();
    SystemTunnel(const SystemTunnel&) = delete;
    SystemTunnel& operator=(const SystemTunnel&) = delete;

    // Addresses use network byte order. Own only the /32 routes created on this adapter.
    void replacePeerRoutes(std::span<const uint32_t> peers);
    std::optional<size_t> readPacket(std::span<uint8_t> destination);
    void injectPacket(std::span<const uint8_t> packet) noexcept;

private:
    struct DriverSession;
    std::unique_ptr<DriverSession> driver_;
};
