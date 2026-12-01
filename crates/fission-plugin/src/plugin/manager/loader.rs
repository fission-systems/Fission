use super::core::PluginManager;
use super::types::{LoadedPlugin, PluginDestroy, release_library_instance};
use crate::plugin::FissionPlugin;
use crate::plugin::api::{PluginInfo, PluginType};
use crate::security::{NATIVE_PLUGIN_ABI_VERSION, PluginManifest, PluginTrustTier};
use std::path::Path;

/// Symbol exported by a Rust dynamic plugin.
///
/// A plugin must be built against the same `fission-plugin` contract and
/// expose `fission_plugin_create` with this signature:
///
/// ```ignore
/// #[unsafe(no_mangle)]
/// pub extern "C" fn fission_plugin_create() -> *mut dyn FissionPlugin {
///     Box::into_raw(Box::new(MyPlugin::default()))
/// }
/// ```
///
/// The trait object is intentionally kept behind the existing Rust contract;
/// this is a version-matched plugin ABI, not a stable C ABI.  A future stable
/// plugin ABI should replace this boundary with an explicit `repr(C)` vtable.
#[allow(improper_ctypes_definitions)]
type PluginCreate = unsafe extern "C" fn() -> *mut dyn FissionPlugin;
type PluginAbiVersion = unsafe extern "C" fn() -> u32;

const PLUGIN_CREATE_SYMBOL: &[u8] = b"fission_plugin_create\0";
const PLUGIN_DESTROY_SYMBOL: &[u8] = b"fission_plugin_destroy\0";
const PLUGIN_ABI_VERSION_SYMBOL: &[u8] = b"fission_plugin_abi_version\0";

impl PluginManager {
    pub fn register_native_plugin(
        &mut self,
        mut plugin: Box<dyn FissionPlugin>,
    ) -> Result<String, String> {
        let id = plugin.id().to_string();
        if id.is_empty() {
            return Err("Plugin returned an empty plugin id".to_string());
        }

        if self.plugins.contains_key(&id) {
            return Err(format!("Plugin '{}' already loaded", id));
        }

        if let Some(api) = &self.api {
            let ctx = self.context_for_plugin(api, &id);
            if let Err(e) = plugin.on_load(&ctx) {
                if let Some(bus) = &self.event_bus {
                    bus.unsubscribe_owner(&id);
                }
                return Err(format!("Failed to load plugin '{}': {:?}", id, e));
            }
        }

        let info = PluginInfo {
            id: id.clone(),
            name: plugin.name().to_string(),
            version: plugin.version().to_string(),
            author: "Unknown".into(),
            description: plugin.description().to_string(),
            plugin_type: PluginType::Native,
            trust_tier: PluginTrustTier::TrustedNative,
            enabled: true,
        };

        let on_load_called = self.api.is_some();
        let loaded = LoadedPlugin {
            on_load_called,
            on_load_failed: false,
            info,
            hooks: Vec::new(),
            instance: Some(plugin),
            library: None,
            destroy: None,
            state: None,
        };

        self.plugins.insert(id.clone(), loaded);
        Ok(id)
    }

    /// Load a trusted native dynamic plugin only if authorized by `self.security_policy`.
    pub fn load_plugin<P: AsRef<Path>>(&mut self, path: P) -> Result<String, String> {
        self.load_plugin_internal(path.as_ref(), None)
    }

    /// Load a trusted native dynamic plugin verified against an explicit [`PluginManifest`].
    pub fn load_plugin_with_manifest<P: AsRef<Path>>(
        &mut self,
        path: P,
        manifest: &PluginManifest,
    ) -> Result<String, String> {
        self.load_plugin_internal(path.as_ref(), Some(manifest))
    }

    fn load_plugin_internal(
        &mut self,
        path: &Path,
        manifest: Option<&PluginManifest>,
    ) -> Result<String, String> {
        let plugin_type = match path.extension().and_then(|e| e.to_str()) {
            Some("so") | Some("dll") | Some("dylib") => PluginType::Native,
            Some(ext) => return Err(format!("Unsupported plugin type: .{ext}")),
            _ => return Err("Unknown plugin type".into()),
        };

        let verified = self
            .security_policy
            .authorize_native_load(path, manifest)
            .map_err(|err| format!("Failed to open plugin {:?}: {err}", path))?;

        let library = unsafe { libloading::Library::new(verified.staged_path()) }
            .map_err(|error| format!("Failed to open plugin {:?}: {error}", path))?;

        if let Ok(abi_fn) = unsafe { library.get::<PluginAbiVersion>(PLUGIN_ABI_VERSION_SYMBOL) } {
            let exported_abi = unsafe { abi_fn() };
            if exported_abi != NATIVE_PLUGIN_ABI_VERSION {
                return Err(format!(
                    "Plugin {:?} exported ABI version {} (expected {})",
                    path, exported_abi, NATIVE_PLUGIN_ABI_VERSION
                ));
            }
        }

        let raw_plugin = unsafe {
            let constructor: libloading::Symbol<'_, PluginCreate> =
                library.get(PLUGIN_CREATE_SYMBOL).map_err(|error| {
                    format!(
                        "Plugin {:?} does not export {}: {error}",
                        path,
                        String::from_utf8_lossy(
                            &PLUGIN_CREATE_SYMBOL[..PLUGIN_CREATE_SYMBOL.len() - 1]
                        )
                    )
                })?;
            constructor()
        };
        if raw_plugin.is_null() {
            return Err(format!(
                "Plugin {:?} returned a null instance from {}",
                path,
                String::from_utf8_lossy(&PLUGIN_CREATE_SYMBOL[..PLUGIN_CREATE_SYMBOL.len() - 1])
            ));
        }

        // The constructor transfers ownership of the Box allocation to the
        // manager.  It is dropped before `library`, so its vtable and drop
        // glue remain mapped for the entire lifetime of the object.
        // The library may export how to free it; see `release_library_instance`.
        let destroy: Option<PluginDestroy> = unsafe {
            library
                .get::<PluginDestroy>(PLUGIN_DESTROY_SYMBOL)
                .ok()
                .map(|symbol| *symbol)
        };
        let mut plugin = unsafe { Box::from_raw(raw_plugin) };
        let plugin_id = plugin.id().to_string();
        if plugin_id.is_empty() {
            release_library_instance(plugin, destroy);
            return Err(format!("Plugin {:?} returned an empty plugin id", path));
        }
        if let Some(m) = manifest {
            let plugin_version = plugin.version().to_string();
            if plugin_id != m.id || plugin_version != m.version {
                release_library_instance(plugin, destroy);
                return Err(format!(
                    "Plugin {:?} runtime identity ({}, {}) disagrees with manifest ({}, {})",
                    path, plugin_id, plugin_version, m.id, m.version
                ));
            }
        }
        if self.plugins.contains_key(&plugin_id) {
            release_library_instance(plugin, destroy);
            return Err(format!("Plugin '{}' already loaded", plugin_id));
        }

        if let Some(api) = &self.api {
            let ctx = self.context_for_plugin(api, &plugin_id);
            if let Err(error) = plugin.on_load(&ctx) {
                if let Some(bus) = &self.event_bus {
                    bus.unsubscribe_owner(&plugin_id);
                }
                release_library_instance(plugin, destroy);
                return Err(format!("Failed to load plugin '{}': {error:?}", plugin_id));
            }
        }

        let info = PluginInfo {
            id: plugin_id.clone(),
            name: plugin.name().to_string(),
            version: plugin.version().to_string(),
            author: "Unknown".into(),
            description: plugin.description().to_string(),
            plugin_type,
            trust_tier: PluginTrustTier::TrustedNative,
            enabled: true,
        };

        let on_load_called = self.api.is_some();
        let loaded = LoadedPlugin {
            on_load_called,
            on_load_failed: false,
            info,
            hooks: Vec::new(),
            instance: Some(plugin),
            library: Some(library),
            destroy,
            // Keeps the staged copy alive for as long as the library is mapped (required on
            // Windows); `state` is declared after `library`, so it drops after the unmap.
            state: Some(Box::new(verified.into_staged())),
        };

        self.plugins.insert(plugin_id.clone(), loaded);
        Ok(plugin_id)
    }

    pub fn unload_plugin(&mut self, plugin_id: &str) -> Result<(), String> {
        if let Some(mut plugin) = self.plugins.remove(plugin_id) {
            if plugin.on_load_called
                && let (Some(instance_ref), Some(api)) = (plugin.instance.as_mut(), &self.api)
            {
                let ctx = self.context_for_plugin(api, plugin_id);
                let _ = instance_ref.on_unload(&ctx);
            }

            // Drop all hook and EventBus callbacks originating from this plugin
            // BEFORE releasing the plugin instance or unmapping its library.
            for hook_id in std::mem::take(&mut plugin.hooks) {
                self.hooks.remove(&hook_id);
            }
            if let Some(bus) = &self.event_bus {
                bus.unsubscribe_owner(plugin_id);
            }

            // Release the instance while the originating library is still
            // mapped; its vtable and drop glue live in that library.
            plugin.release_instance();

            drop(plugin.library.take());

            Ok(())
        } else {
            Err(format!("Plugin '{}' not found", plugin_id))
        }
    }
}
