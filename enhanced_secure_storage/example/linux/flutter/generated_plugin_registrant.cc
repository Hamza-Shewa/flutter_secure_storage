//
//  Generated file. Do not edit.
//

// clang-format off

#include "generated_plugin_registrant.h"

#include <enhanced_secure_storage_linux/enhanced_secure_storage_linux_plugin.h>

void fl_register_plugins(FlPluginRegistry* registry) {
  g_autoptr(FlPluginRegistrar) enhanced_secure_storage_linux_registrar =
      fl_plugin_registry_get_registrar_for_plugin(registry, "EnhancedSecureStorageLinuxPlugin");
  enhanced_secure_storage_linux_plugin_register_with_registrar(enhanced_secure_storage_linux_registrar);
}
