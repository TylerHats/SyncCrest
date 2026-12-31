use crate::platform::wide_null;
use std::ffi::c_void;
use std::path::Path;
use std::sync::{Arc, Mutex};
use synccrest_core::pin_dedup::deduplicate_pinned_paths;
use windows_sys::Win32::Foundation::{CloseHandle, FreeLibrary, HMODULE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::CloudFilters::{
    CF_CALLBACK_INFO, CF_CALLBACK_PARAMETERS, CF_CALLBACK_REGISTRATION,
    CF_CALLBACK_TYPE_FETCH_DATA, CF_CALLBACK_TYPE_NONE, CF_CONNECT_FLAG_REQUIRE_FULL_FILE_PATH,
    CF_CONNECTION_KEY, CF_HARDLINK_POLICY_ALLOWED, CF_HYDRATION_POLICY,
    CF_HYDRATION_POLICY_MODIFIER_AUTO_DEHYDRATION_ALLOWED,
    CF_HYDRATION_POLICY_MODIFIER_STREAMING_ALLOWED, CF_HYDRATION_POLICY_PARTIAL,
    CF_IN_SYNC_STATE_IN_SYNC, CF_OPERATION_INFO, CF_OPERATION_PARAMETERS,
    CF_OPERATION_TRANSFER_DATA_FLAG_NONE, CF_OPERATION_TYPE_TRANSFER_DATA,
    CF_PIN_STATE_PINNED, CF_PIN_STATE_UNPINNED, CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC,
    CF_PLACEHOLDER_CREATE_INFO, CF_PLACEHOLDER_MANAGEMENT_POLICY_DEFAULT,
    CF_POPULATION_POLICY, CF_POPULATION_POLICY_MODIFIER_NONE, CF_POPULATION_POLICY_PARTIAL,
    CF_REGISTER_FLAG_NONE, CF_SET_IN_SYNC_FLAG_NONE, CF_SET_PIN_FLAG_NONE,
    CF_SET_PIN_FLAG_RECURSE, CF_SYNC_POLICIES, CF_SYNC_REGISTRATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_READ_DATA, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, OPEN_EXISTING,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};

const FILE_ATTRIBUTE_PINNED: u32 = 0x0008_0000;
const STATUS_SUCCESS: i32 = 0;
const STATUS_CLOUD_FILE_UNSUCCESSFUL: i32 = 0xC000_CF08u32 as i32;
const CF_PLACEHOLDER_CREATE_INFO_SIZE: usize = std::mem::size_of::<CF_PLACEHOLDER_CREATE_INFO>();

type PfnCfRegisterSyncRoot = unsafe extern "system" fn(
    *const u16,
    *const CF_SYNC_REGISTRATION,
    *const CF_SYNC_POLICIES,
    i32,
) -> i32;
type PfnCfUnregisterSyncRoot = unsafe extern "system" fn(*const u16) -> i32;
type PfnCfConnectSyncRoot = unsafe extern "system" fn(
    *const u16,
    *const CF_CALLBACK_REGISTRATION,
    *const c_void,
    i32,
    *mut CF_CONNECTION_KEY,
) -> i32;
type PfnCfDisconnectSyncRoot = unsafe extern "system" fn(CF_CONNECTION_KEY) -> i32;
type PfnCfCreatePlaceholders = unsafe extern "system" fn(
    *const u16,
    *mut CF_PLACEHOLDER_CREATE_INFO,
    u32,
    i32,
    *mut u32,
) -> i32;
type PfnCfExecute =
    unsafe extern "system" fn(*const CF_OPERATION_INFO, *mut CF_OPERATION_PARAMETERS) -> i32;
type PfnCfSetPinState =
    unsafe extern "system" fn(*mut c_void, i32, i32, *mut c_void) -> i32;
type PfnCfSetInSyncState =
    unsafe extern "system" fn(*mut c_void, i32, i32, *mut i64) -> i32;
type PfnCfDehydratePlaceholder =
    unsafe extern "system" fn(*mut c_void, i64, i64, i32, *mut c_void) -> i32;

struct CldApiTable {
    _module: HMODULE,
    register_sync_root: Option<PfnCfRegisterSyncRoot>,
    unregister_sync_root: Option<PfnCfUnregisterSyncRoot>,
    connect_sync_root: Option<PfnCfConnectSyncRoot>,
    disconnect_sync_root: Option<PfnCfDisconnectSyncRoot>,
    create_placeholders: Option<PfnCfCreatePlaceholders>,
    execute: Option<PfnCfExecute>,
    set_pin_state: Option<PfnCfSetPinState>,
    set_in_sync_state: Option<PfnCfSetInSyncState>,
    dehydrate_placeholder: Option<PfnCfDehydratePlaceholder>,
}

unsafe impl Send for CldApiTable {}
unsafe impl Sync for CldApiTable {}

impl Drop for CldApiTable {
    fn drop(&mut self) {
        if !self._module.is_null() {
            unsafe {
                FreeLibrary(self._module);
            }
        }
    }
}

impl CldApiTable {
    fn load() -> Option<Self> {
        let name = wide_null("cldapi.dll");
        let h = unsafe { LoadLibraryExW(name.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if h.is_null() {
            return None;
        }
        unsafe {
            let get = |sym: &[u8]| -> Option<unsafe extern "system" fn() -> isize> {
                GetProcAddress(h, sym.as_ptr())
            };
            Some(Self {
                _module: h,
                register_sync_root: get(b"CfRegisterSyncRoot\0").map(|f| std::mem::transmute(f)),
                unregister_sync_root: get(b"CfUnregisterSyncRoot\0").map(|f| std::mem::transmute(f)),
                connect_sync_root: get(b"CfConnectSyncRoot\0").map(|f| std::mem::transmute(f)),
                disconnect_sync_root: get(b"CfDisconnectSyncRoot\0").map(|f| std::mem::transmute(f)),
                create_placeholders: get(b"CfCreatePlaceholders\0").map(|f| std::mem::transmute(f)),
                execute: get(b"CfExecute\0").map(|f| std::mem::transmute(f)),
                set_pin_state: get(b"CfSetPinState\0").map(|f| std::mem::transmute(f)),
                set_in_sync_state: get(b"CfSetInSyncState\0").map(|f| std::mem::transmute(f)),
                dehydrate_placeholder: get(b"CfDehydratePlaceholder\0").map(|f| std::mem::transmute(f)),
            })
        }
    }
}

pub type FetchCallback = Arc<dyn Fn(&str, u64, u64) -> Option<Vec<u8>> + Send + Sync + 'static>;

struct CallbackState {
    api: Arc<CldApiTable>,
    on_fetch: FetchCallback,
}

#[derive(Clone)]
pub struct CfApiProvider {
    api: Option<Arc<CldApiTable>>,
    inner: Arc<Mutex<CfInner>>,
}

struct CfInner {
    root_path: String,
    conn_key: Option<CF_CONNECTION_KEY>,
    cb_state: Option<Box<CallbackState>>,
}

// CF_CONNECTION_KEY is a plain integer handle.
unsafe impl Send for CfInner {}

impl Default for CfApiProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl CfApiProvider {
    pub fn new() -> Self {
        Self {
            api: CldApiTable::load().map(Arc::new),
            inner: Arc::new(Mutex::new(CfInner {
                root_path: String::new(),
                conn_key: None,
                cb_state: None,
            })),
        }
    }

    pub fn is_available(&self) -> bool {
        self.api.is_some()
    }

    pub fn set_root_path(&self, root: &str) {
        if let Ok(mut g) = self.inner.lock() {
            g.root_path = root.to_string();
        }
    }

    pub fn register_sync_root(
        &self,
        root_path: &str,
        display_name: &str,
    ) -> Result<String, String> {
        let api = self
            .api
            .as_ref()
            .ok_or_else(|| "Windows Cloud Files API (cldapi.dll) is not available".to_string())?;
        let reg_fn = api
            .register_sync_root
            .ok_or_else(|| "CfRegisterSyncRoot not exported".to_string())?;

        let _ = std::fs::create_dir_all(root_path);
        let root_w = wide_null(root_path);
        let prov_name = wide_null(display_name);
        let prov_ver = wide_null(crate::APP_VERSION);

        let reg = CF_SYNC_REGISTRATION {
            StructSize: std::mem::size_of::<CF_SYNC_REGISTRATION>() as u32,
            ProviderName: prov_name.as_ptr(),
            ProviderVersion: prov_ver.as_ptr(),
            SyncRootIdentity: std::ptr::null(),
            SyncRootIdentityLength: 0,
            FileIdentity: std::ptr::null(),
            FileIdentityLength: 0,
            ProviderId: windows_sys::core::GUID {
                data1: 0xA24F6D18,
                data2: 0x7F4B,
                data3: 0x4E1A,
                data4: [0x9D, 0x55, 0x51, 0xA6, 0xC7, 0x30, 0x8D, 0x12],
            },
        };

        let policies = CF_SYNC_POLICIES {
            StructSize: std::mem::size_of::<CF_SYNC_POLICIES>() as u32,
            Hydration: CF_HYDRATION_POLICY {
                Primary: CF_HYDRATION_POLICY_PARTIAL,
                Modifier: CF_HYDRATION_POLICY_MODIFIER_STREAMING_ALLOWED
                    | CF_HYDRATION_POLICY_MODIFIER_AUTO_DEHYDRATION_ALLOWED,
            },
            Population: CF_POPULATION_POLICY {
                Primary: CF_POPULATION_POLICY_PARTIAL,
                Modifier: CF_POPULATION_POLICY_MODIFIER_NONE,
            },
            InSync: 0,
            HardLink: CF_HARDLINK_POLICY_ALLOWED,
            PlaceholderManagement: CF_PLACEHOLDER_MANAGEMENT_POLICY_DEFAULT,
        };

        let hr = unsafe { reg_fn(root_w.as_ptr(), &reg, &policies, CF_REGISTER_FLAG_NONE) };
        if hr < 0 {
            return Err(format!("CfRegisterSyncRoot failed: HRESULT 0x{:08X}", hr as u32));
        }

        let sid = crate::platform::current_user_sid_string().unwrap_or_else(|| "S-1-5-18".into());
        let sync_root_id = format!("SyncCrest!{sid}!Default");
        Ok(sync_root_id)
    }

    pub fn unregister_sync_root(&self, root_path: &str) {
        if let Some(api) = &self.api
            && let Some(unreg_fn) = api.unregister_sync_root
        {
            let root_w = wide_null(root_path);
            unsafe {
                let _ = unreg_fn(root_w.as_ptr());
            }
        }
    }

    pub fn connect_sync_root(&self, root_path: &str, on_fetch: FetchCallback) -> bool {
        self.disconnect_sync_root();
        let Some(api) = self.api.clone() else {
            return false;
        };
        let Some(conn_fn) = api.connect_sync_root else {
            return false;
        };
        let root_w = wide_null(root_path);
        let cb_state = Box::new(CallbackState { api, on_fetch });
        let cb_ptr = &*cb_state as *const CallbackState as *const c_void;

        let table = [
            CF_CALLBACK_REGISTRATION {
                Type: CF_CALLBACK_TYPE_FETCH_DATA,
                Callback: Some(on_fetch_data_thunk),
            },
            CF_CALLBACK_REGISTRATION {
                Type: CF_CALLBACK_TYPE_NONE,
                Callback: None,
            },
        ];

        let mut key: CF_CONNECTION_KEY = 0;
        let hr = unsafe {
            conn_fn(
                root_w.as_ptr(),
                table.as_ptr(),
                cb_ptr,
                CF_CONNECT_FLAG_REQUIRE_FULL_FILE_PATH,
                &mut key,
            )
        };
        if hr >= 0 {
            if let Ok(mut g) = self.inner.lock() {
                g.root_path = root_path.to_string();
                g.conn_key = Some(key);
                g.cb_state = Some(cb_state);
            }
            true
        } else {
            false
        }
    }

    pub fn disconnect_sync_root(&self) {
        let (key_opt, _old_state) = match self.inner.lock() {
            Ok(mut g) => (g.conn_key.take(), g.cb_state.take()),
            Err(_) => return,
        };
        if let Some(key) = key_opt
            && let Some(api) = &self.api
            && let Some(disc_fn) = api.disconnect_sync_root
        {
            unsafe {
                let _ = disc_fn(key);
            }
        }
    }

    pub fn create_placeholder_file(
        &self,
        base_dir: &str,
        rel_name: &str,
        file_size: u64,
        mtime_unix_ms: i64,
        identity_utf8: &str,
    ) -> bool {
        let Some(api) = &self.api else {
            return false;
        };
        let Some(create_fn) = api.create_placeholders else {
            return false;
        };
        let _ = CF_PLACEHOLDER_CREATE_INFO_SIZE;
        let base_w = wide_null(base_dir);
        let rel_w = wide_null(rel_name);
        let id_bytes = identity_utf8.as_bytes();
        let ft = unix_ms_to_filetime_i64(mtime_unix_ms);

        let mut info: CF_PLACEHOLDER_CREATE_INFO = unsafe { std::mem::zeroed() };
        info.RelativeFileName = rel_w.as_ptr();
        info.FsMetadata.FileSize = file_size as i64;
        info.FsMetadata.BasicInfo.LastWriteTime = ft;
        info.FsMetadata.BasicInfo.CreationTime = ft;
        info.FsMetadata.BasicInfo.FileAttributes = FILE_ATTRIBUTE_NORMAL;
        info.FileIdentity = id_bytes.as_ptr().cast();
        info.FileIdentityLength = id_bytes.len() as u32;
        info.Flags = CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC;

        let mut processed = 0u32;
        let hr = unsafe {
            create_fn(base_w.as_ptr(), &mut info, 1, 0, &mut processed)
        };
        hr >= 0
    }

    pub fn set_pin_state(&self, path: &str, pinned: bool, recurse: bool) -> bool {
        let Some(api) = &self.api else {
            return false;
        };
        let Some(pin_fn) = api.set_pin_state else {
            return false;
        };
        let wide = wide_null(path);
        unsafe {
            let h = CreateFileW(
                wide.as_ptr(),
                FILE_READ_DATA | FILE_WRITE_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                0x0200_0000, // FILE_FLAG_BACKUP_SEMANTICS
                std::ptr::null_mut(),
            );
            if h == INVALID_HANDLE_VALUE {
                return false;
            }
            let state = if pinned {
                CF_PIN_STATE_PINNED
            } else {
                CF_PIN_STATE_UNPINNED
            };
            let flags = if recurse {
                CF_SET_PIN_FLAG_RECURSE
            } else {
                CF_SET_PIN_FLAG_NONE
            };
            let hr = pin_fn(h.cast(), state, flags, std::ptr::null_mut());
            CloseHandle(h);
            hr >= 0
        }
    }

    pub fn mark_in_sync(&self, path: &str) -> bool {
        let Some(api) = &self.api else {
            return false;
        };
        let Some(sync_fn) = api.set_in_sync_state else {
            return false;
        };
        let wide = wide_null(path);
        unsafe {
            let h = CreateFileW(
                wide.as_ptr(),
                FILE_READ_DATA | FILE_WRITE_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            );
            if h == INVALID_HANDLE_VALUE {
                return false;
            }
            let hr = sync_fn(h.cast(), CF_IN_SYNC_STATE_IN_SYNC, CF_SET_IN_SYNC_FLAG_NONE, std::ptr::null_mut());
            CloseHandle(h);
            hr >= 0
        }
    }

    pub fn dehydrate_file(&self, path: &str) -> bool {
        let Some(api) = &self.api else {
            return false;
        };
        let Some(deh_fn) = api.dehydrate_placeholder else {
            return false;
        };
        let wide = wide_null(path);
        unsafe {
            let h = CreateFileW(
                wide.as_ptr(),
                FILE_READ_DATA | FILE_WRITE_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            );
            if h == INVALID_HANDLE_VALUE {
                return false;
            }
            let hr = deh_fn(h.cast(), 0, -1, 0, std::ptr::null_mut());
            CloseHandle(h);
            hr >= 0
        }
    }

    pub fn get_deduplicated_pinned_paths(&self) -> Vec<String> {
        let root = self
            .inner
            .lock()
            .map(|g| g.root_path.clone())
            .unwrap_or_default();
        if root.is_empty() {
            return Vec::new();
        }
        let mut found = Vec::new();
        scan_pinned_recursive(Path::new(&root), 0, &mut found);
        deduplicate_pinned_paths(&found)
    }
}

impl Drop for CfApiProvider {
    fn drop(&mut self) {
        if Arc::strong_count(&self.inner) == 1 {
            self.disconnect_sync_root();
        }
    }
}

unsafe extern "system" fn on_fetch_data_thunk(
    info: *const CF_CALLBACK_INFO,
    params: *const CF_CALLBACK_PARAMETERS,
) {
    if info.is_null() || params.is_null() {
        return;
    }
    let info_ref = unsafe { &*info };
    if info_ref.CallbackContext.is_null() {
        return;
    }
    let state = unsafe { &*(info_ref.CallbackContext as *const CallbackState) };
    let Some(exec_fn) = state.api.execute else {
        return;
    };

    let identity = if !info_ref.FileIdentity.is_null() && info_ref.FileIdentityLength > 0 {
        let bytes = unsafe {
            std::slice::from_raw_parts(
                info_ref.FileIdentity as *const u8,
                info_ref.FileIdentityLength as usize,
            )
        };
        String::from_utf8_lossy(bytes).to_string()
    } else {
        String::new()
    };

    let fetch = unsafe { (*params).Anonymous.FetchData };
    let offset = fetch.RequiredFileOffset.max(0) as u64;
    let length = fetch.RequiredLength.max(0) as u64;

    let data_opt = (state.on_fetch)(&identity, offset, length);

    let mut op_info: CF_OPERATION_INFO = unsafe { std::mem::zeroed() };
    op_info.StructSize = std::mem::size_of::<CF_OPERATION_INFO>() as u32;
    op_info.Type = CF_OPERATION_TYPE_TRANSFER_DATA;
    op_info.ConnectionKey = info_ref.ConnectionKey;
    op_info.TransferKey = info_ref.TransferKey;
    op_info.RequestKey = info_ref.RequestKey;

    let mut op_params: CF_OPERATION_PARAMETERS = unsafe { std::mem::zeroed() };
    op_params.ParamSize = std::mem::size_of::<CF_OPERATION_PARAMETERS>() as u32;
    unsafe {
        if let Some(buf) = data_opt {
            op_params.Anonymous.TransferData.Flags = CF_OPERATION_TRANSFER_DATA_FLAG_NONE;
            op_params.Anonymous.TransferData.CompletionStatus = STATUS_SUCCESS;
            op_params.Anonymous.TransferData.Buffer = buf.as_ptr().cast();
            op_params.Anonymous.TransferData.Offset = offset as i64;
            op_params.Anonymous.TransferData.Length = buf.len() as i64;
            let _ = exec_fn(&op_info, &mut op_params);
        } else {
            op_params.Anonymous.TransferData.Flags = CF_OPERATION_TRANSFER_DATA_FLAG_NONE;
            op_params.Anonymous.TransferData.CompletionStatus = STATUS_CLOUD_FILE_UNSUCCESSFUL;
            op_params.Anonymous.TransferData.Buffer = std::ptr::null();
            op_params.Anonymous.TransferData.Offset = offset as i64;
            op_params.Anonymous.TransferData.Length = length as i64;
            let _ = exec_fn(&op_info, &mut op_params);
        }
    }
}

fn unix_ms_to_filetime_i64(unix_ms: i64) -> i64 {
    if unix_ms <= 0 {
        return 0;
    }
    const EPOCH_DIFF: u64 = 116_444_736_000_000_000;
    (unix_ms as u64).saturating_mul(10_000).saturating_add(EPOCH_DIFF) as i64
}

fn scan_pinned_recursive(dir: &Path, depth: u32, out: &mut Vec<String>) {
    if depth > 32 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        let Ok(meta) = ent.metadata() else { continue };
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            let attrs = meta.file_attributes();
            if (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0
                && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            {
                continue;
            }
            if (attrs & FILE_ATTRIBUTE_PINNED) != 0 {
                out.push(p.to_string_lossy().to_string());
                continue;
            }
        }
        if meta.is_dir() {
            scan_pinned_recursive(&p, depth + 1, out);
        }
    }
}
