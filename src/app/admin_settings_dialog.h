#pragma once

#include <windows.h>

namespace synccrest {

// Launches Administrator Settings elevated via UAC if not already elevated.
// Returns true if the dialog ran inline (already elevated) or UAC launch succeeded.
bool OpenOrLaunchAdminSettings(HWND owner);

// Runs the Administrator Settings dialog modally in the current elevated process.
int RunAdminSettingsDialogModal(HWND owner = nullptr);

}  // namespace synccrest
