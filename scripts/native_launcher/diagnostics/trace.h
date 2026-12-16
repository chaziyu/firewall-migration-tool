#pragma once

#include <windows.h>

#include <string>
#include <string_view>

namespace fwmigrate::launcher {

struct DiagnosticRecord {
    std::string event;
    DWORD code = 0;
    long long elapsed_ms = 0;
};

void InitializeStartupTrace();
bool IsStartupTraceEnabled();
void RecordStartupEvent(std::string_view event);
void RecordDiagnosticEvent(std::string_view event, DWORD code = 0);
void WriteDiagnosticRecord(const DiagnosticRecord& record);

}  // namespace fwmigrate::launcher
