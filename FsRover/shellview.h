// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <windows.h>
#include <cstdint>
#include <string>

namespace plugins
{
void show_shell (HWND &active, const std::string &path, uint64_t source, const bool &exiting);
}
