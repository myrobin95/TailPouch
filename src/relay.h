#pragma once

#include "state.h"
#include <memory>
#include <span>
#include <string>
#include <vector>

struct RelayedPacket {
    Key peer{};
    std::vector<uint8_t> payload;
};

/// One authenticated connection to a DERP region over the same TLS stack as Headscale.
class Relay {
public:
    Relay(std::wstring origin, const Key& privateKey, bool localIntegration);
    ~Relay();
    Relay(const Relay&) = delete;
    Relay& operator=(const Relay&) = delete;
    bool send(const Key& destination, std::span<const uint8_t> payload);
    std::vector<RelayedPacket> receive();
    bool ready() const;
    std::string failure() const;

private:
    struct Worker;
    std::unique_ptr<Worker> worker_;
};
