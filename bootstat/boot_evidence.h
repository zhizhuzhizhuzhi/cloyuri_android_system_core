// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <string>
#include <string_view>

namespace cloyuri::boot_evidence {
using PropertyReader = std::string (*)(std::string_view);
std::string Filter(std::string_view console);
int Capture(bool complete, PropertyReader property);
}  // namespace cloyuri::boot_evidence
