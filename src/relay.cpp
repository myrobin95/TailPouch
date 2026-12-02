#include "relay.h"
#include "microlink_internal.h"
#include "transport.h"

extern "C" {
#include "nacl_box.h"
}

#include <algorithm>
#include <chrono>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <utility>

namespace {
constexpr uint8_t serverKeyFrame = 1;
constexpr uint8_t clientInfoFrame = 2;
constexpr uint8_t serverInfoFrame = 3;
constexpr uint8_t sendPacketFrame = 4;
constexpr uint8_t receivedPacketFrame = 5;
constexpr uint8_t pingFrame = 0x12;
constexpr uint8_t pongFrame = 0x13;
constexpr size_t maximumFrame = 64 * 1024 + 32;

struct Frame {
    uint8_t type;
    std::vector<uint8_t> body;
};

Frame readFrame(WebsocketStream& stream)
{
    std::array<uint8_t, 5> header{};
    stream.read(header);
    const auto size = (size_t(header[1]) << 24) | (size_t(header[2]) << 16)
        | (size_t(header[3]) << 8) | size_t(header[4]);
    if (size > maximumFrame) {
        throw std::runtime_error("DERP frame exceeds the size limit");
    }
    Frame frame{header[0], std::vector<uint8_t>(size)};
    stream.read(frame.body);
    return frame;
}

void sendFrame(WebsocketStream& stream, uint8_t type, std::span<const uint8_t> body)
{
    const auto size = body.size();
    std::vector<uint8_t> frame(5 + size);
    frame[0] = type;
    frame[1] = uint8_t(size >> 24);
    frame[2] = uint8_t(size >> 16);
    frame[3] = uint8_t(size >> 8);
    frame[4] = uint8_t(size);
    std::copy(body.begin(), body.end(), frame.begin() + 5);
    stream.write(frame);
}

void authenticate(WebsocketStream& stream, const Key& privateKey)
{
    constexpr std::array<uint8_t, 8> magic{0x44, 0x45, 0x52, 0x50, 0xf0, 0x9f, 0x94, 0x91};
    auto frame = readFrame(stream);
    if (frame.type != serverKeyFrame || frame.body.size() < magic.size() + 32
        || !std::equal(magic.begin(), magic.end(), frame.body.begin())) {
        throw std::runtime_error("Invalid DERP server greeting");
    }
    Key serverKey{};
    std::copy_n(frame.body.begin() + magic.size(), 32, serverKey.begin());
    const auto nodeKey = publicKey(privateKey);
    constexpr std::string_view protocol = R"({"version":2,"CanAckPings":true})";
    std::vector<uint8_t> info(nodeKey.size() + NACL_BOX_NONCEBYTES + NACL_BOX_MACBYTES + protocol.size());
    std::copy(nodeKey.begin(), nodeKey.end(), info.begin());
    auto* nonce = info.data() + nodeKey.size();
    esp_fill_random(nonce, NACL_BOX_NONCEBYTES);
    if (nacl_box(nonce + NACL_BOX_NONCEBYTES,
            reinterpret_cast<const uint8_t*>(protocol.data()), protocol.size(),
            nonce, serverKey.data(), privateKey.data()) != 0) {
        throw std::runtime_error("Unable to encrypt DERP client info");
    }
    sendFrame(stream, clientInfoFrame, info);
    frame = readFrame(stream);
    if (frame.type != serverInfoFrame || frame.body.size() <= NACL_BOX_NONCEBYTES + NACL_BOX_MACBYTES) {
        throw std::runtime_error("DERP rejected the client identity");
    }
    std::vector<uint8_t> serverInfo(frame.body.size() - NACL_BOX_NONCEBYTES - NACL_BOX_MACBYTES);
    if (nacl_box_open(serverInfo.data(), frame.body.data() + NACL_BOX_NONCEBYTES,
            frame.body.size() - NACL_BOX_NONCEBYTES, frame.body.data(), serverKey.data(),
            privateKey.data()) != 0) {
        throw std::runtime_error("DERP server info failed authentication");
    }
}
}

struct Relay::Worker {
    std::wstring origin;
    const Key& privateKey;
    bool localIntegration;
    mutable std::mutex lock;
    std::shared_ptr<WebsocketStream> live;
    std::vector<RelayedPacket> received;
    std::string error;
    std::jthread reader;

    Worker(std::wstring url, const Key& key, bool localTest)
        : origin(std::move(url)), privateKey(key), localIntegration(localTest),
          reader([this](std::stop_token stop) { run(stop); })
    {
    }

    ~Worker()
    {
        reader.request_stop();
        std::lock_guard guard(lock);
        if (live) {
            live->shutdown();
        }
    }

    void run(std::stop_token stop)
    {
        using namespace std::chrono_literals;
        while (!stop.stop_requested()) {
            try {
                HttpTransport transport(origin, localIntegration);
                std::shared_ptr<WebsocketStream> stream = transport.websocket(L"/derp", L"derp");
                authenticate(*stream, privateKey);
                {
                    std::lock_guard guard(lock);
                    live = stream;
                    error.clear();
                }
                while (!stop.stop_requested()) {
                    auto frame = readFrame(*stream);
                    std::lock_guard guard(lock);
                    if (frame.type == pingFrame && frame.body.size() == 8) {
                        sendFrame(*stream, pongFrame, frame.body);
                    } else if (frame.type == receivedPacketFrame && frame.body.size() > 32
                        && frame.body.size() <= 32 + 1536 && received.size() < 128) {
                        RelayedPacket packet{};
                        std::copy_n(frame.body.begin(), 32, packet.peer.begin());
                        packet.payload.assign(frame.body.begin() + 32, frame.body.end());
                        received.emplace_back(std::move(packet));
                    }
                }
            } catch (const std::exception& failure) {
                // A fresh relay session is attempted after network loss or TLS failure.
                std::lock_guard guard(lock);
                error = failure.what();
            }
            {
                std::lock_guard guard(lock);
                live.reset();
            }
            for (int tick = 0; tick < 10 && !stop.stop_requested(); ++tick) {
                std::this_thread::sleep_for(200ms);
            }
        }
    }
};

Relay::Relay(std::wstring origin, const Key& privateKey, bool localIntegration)
    : worker_(std::make_unique<Worker>(std::move(origin), privateKey, localIntegration))
{
}

Relay::~Relay() = default;

bool Relay::send(const Key& destination, std::span<const uint8_t> payload)
{
    std::lock_guard guard(worker_->lock);
    if (!worker_->live || payload.size() > 1536) {
        return false;
    }
    std::array<uint8_t, 32 + 1536> bytes{};
    std::copy(destination.begin(), destination.end(), bytes.begin());
    std::copy(payload.begin(), payload.end(), bytes.begin() + 32);
    try {
        sendFrame(*worker_->live, sendPacketFrame, std::span(bytes).first(32 + payload.size()));
        return true;
    } catch (const std::exception&) {
        worker_->live.reset();
        return false;
    }
}

std::vector<RelayedPacket> Relay::receive()
{
    std::lock_guard guard(worker_->lock);
    return std::exchange(worker_->received, {});
}

bool Relay::ready() const
{
    std::lock_guard guard(worker_->lock);
    return bool(worker_->live);
}

std::string Relay::failure() const
{
    std::lock_guard guard(worker_->lock);
    return worker_->error;
}
