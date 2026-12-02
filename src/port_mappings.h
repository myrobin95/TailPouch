#pragma once

#include "state.h"

#include <windows.h>

// Edit the selected login profile's driverless rules while the connection is stopped.
void editPortMappings(HWND owner, const std::filesystem::path& path, LoginMode mode);

#ifdef PORTABLE_HEADSCALE_TEST_BUILD
bool portMappingsSelfTest();
#endif
