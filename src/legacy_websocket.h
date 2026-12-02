#pragma once

#include "transport.h"

/// Opens a WebSocket using Schannel on systems without native WinHTTP WebSockets.
std::unique_ptr<WebsocketStream> openLegacyWebsocket(
    const std::string& url, const std::string& protocol, bool secure);
