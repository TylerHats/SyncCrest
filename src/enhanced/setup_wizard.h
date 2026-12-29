#pragma once

#include <windows.h>

namespace synccrest::enhanced {

// Runs the Enhanced Client Setup & Known Folder Redirection Wizard modally
// in the current user context (so file browsers see user files & mapped drives).
int RunSetupWizardModal(HWND owner = nullptr);

}  // namespace synccrest::enhanced
