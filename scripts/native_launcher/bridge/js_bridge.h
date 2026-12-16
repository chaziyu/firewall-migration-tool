#pragma once

#include "../app_context.h"
#include "../utilities/json.h"

#include <cstdint>
#include <string>

namespace fwmigrate::launcher {

void ResolveJsBridgeCall(AppState& app, int64_t callId, bool ok, const JsonValue& resultPayload);
void ProcessBridgeMessage(AppState& app, const std::string& utf8Msg);

}  // namespace fwmigrate::launcher
