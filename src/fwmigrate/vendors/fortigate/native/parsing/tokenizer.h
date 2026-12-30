#pragma once

#include <string>
#include <string_view>
#include <vector>

#include "token.h"

namespace fwmigrate::fortigate::parsing {

// Pure C++ tokenizer; never touches Python API and reports errors via out_err instead of throwing
// across Py_BEGIN_ALLOW_THREADS / Py_END_ALLOW_THREADS.
bool TokenizeFortiGate(
    std::string_view text,
    std::vector<NativeToken>& tokens,
    std::string& out_err);

}  // namespace fwmigrate::fortigate::parsing
