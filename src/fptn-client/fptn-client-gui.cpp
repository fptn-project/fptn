/*=============================================================================
Copyright (c) 2024-2026 Stas Skokov

Distributed under the MIT License (https://opensource.org/licenses/MIT)
=============================================================================*/

#include <iostream>
#include <memory>

#include <QApplication>   // NOLINT(build/include_order)
#include <QStyleFactory>  // NOLINT(build/include_order)

#include "common/logger/logger.h"

#include "fptn-protocol-lib/time/time_provider.h"

#include "gui/tray/tray.h"
#include "routing/route_manager.h"

namespace {
#if defined(_WIN32)
BOOL WINAPI SignalHandler(DWORD ctrlType) {
  if (ctrlType == CTRL_C_EVENT || ctrlType == CTRL_BREAK_EVENT) {
    qApp->quit();
    return TRUE;
  }
  return FALSE;
}
#endif

}  // namespace

int main(int argc, char* argv[]) {
  try {
    // Initialize logger
    if (fptn::logger::init("fptn-client-gui")) {
      SPDLOG_INFO("Application started successfully.");
    } else {
      std::cerr << "Logger initialization failed. Exiting application."
                << std::endl;
      return EXIT_FAILURE;
    }

    fptn::time::TimeProvider::Instance();

    // Setup signal handler
    SetConsoleCtrlHandler(SignalHandler, TRUE);

    // Initialize GUI app
    QApplication::setDesktopSettingsAware(true);
    QApplication::setQuitOnLastWindowClosed(false);
    QApplication::setStyle(QStyleFactory::create("windowsvista"));

    QApplication app(argc, argv);
    const auto settings =
        std::make_shared<fptn::gui::SettingsModel>(
            QMap<QString, QString>{{"en", "English"}, {"ru", "Русский"}});

    // Start GUI app
    fptn::gui::TrayApp tray(settings);

    // NOLINTNEXTLINE(readability-static-accessed-through-instance)
    const int code = app.exec();

    // Clean resources
    tray.stop();
    // No spdlog::shutdown(): a detached ApiClient worker may still be logging.
    return code;
  } catch (const std::exception& ex) {
    SPDLOG_ERROR("An error occurred: {}. Exiting...", ex.what());
  } catch (...) {
    SPDLOG_ERROR("An unknown error occurred. Exiting...");
  }
  return EXIT_FAILURE;
}
