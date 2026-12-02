#pragma once

#include "control.h"

#include <atomic>
#include <filesystem>
#include <functional>
#include <optional>

struct ForwardRule {
    uint16_t loopbackPort{};
    std::string peer;
    uint16_t peerPort{};
    bool remoteDesktop{};
    bool operator==(const ForwardRule&) const = default;
};

struct PublishRule {
    uint16_t tailnetPort{};
    uint16_t loopbackPort{};
    bool operator==(const PublishRule&) const = default;
};

struct Services {
    std::vector<ForwardRule> forwards;
    std::vector<PublishRule> publishes;
    bool operator==(const Services&) const = default;
};

struct ServicesFile {
    Services rules;
    // The original bytes distinguish an absent file from an empty file and detect external edits.
    std::optional<std::string> contents;
};

Services readServices(const std::filesystem::path& path);
ServicesFile readServicesFile(const std::filesystem::path& path);
void saveServicesFile(const std::filesystem::path& path, const ServicesFile& previous, const Services& updated);

/// Runs the authenticated packet path and owns the selected forwarding or Windows tunnel interface.
void runTunnel(const std::wstring& origin, const Identity& identity, std::string& enrollmentKey,
    const Services& services, const std::atomic<bool>& stopping,
    const std::function<void(std::wstring)>& update, bool localIntegration = false,
    bool relayOnly = false, BrowserLogin* browserLogin = nullptr, bool systemMode = false);

#ifdef PORTABLE_HEADSCALE_TEST_BUILD
bool systemPacketSelfTest();
#endif
