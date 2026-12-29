#pragma once

#include "../app_context.h"
#include "../utilities/json.h"

#include <cstdint>
#include <string>

namespace fwmigrate::launcher {

void ResolveJsBridgeCall(AppState& app, int64_t callId, bool ok, const JsonValue& resultPayload);
struct BridgeMessage {
    std::string json;
    fs::path selectedFile;  // Supplied only by WebView2, never parsed from JSON.
};
void ProcessBridgeMessage(AppState& app, const BridgeMessage& message);

}  // namespace fwmigrate::launcher
