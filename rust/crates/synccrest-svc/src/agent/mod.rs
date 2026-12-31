#[cfg(windows)]
pub mod cfapi_win;
pub mod client;

use crate::platform::filetime_unix_ms;
use client::SyncClient;
use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use synccrest_core::tunnel_tuner::{
    TunnelManualOverrides, TunnelMetrics, TunnelProfile, TunnelTuningMode, compute_tunnel_profile,
};
use synccrest_core::turnbuckle::TurnBuckleSnapshot;
use tokio::sync::Notify;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentFolderPair {
    pub id: String,
    pub label: String,
    #[serde(default)]
    pub known_folder_id: String,
    pub remote_share_id: String,
    #[serde(default)]
    pub remote_subpath: String,
    pub local_path: String,
    /// 0 = keep local, 1 = on-demand
    #[serde(default)]
    pub hydration_policy: i32,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentConfig {
    pub server_host: String,
    #[serde(default = "default_port")]
    pub server_port: u16,
    #[serde(default)]
    pub server_tls_fingerprint: String,
    #[serde(default)]
    pub server_auth_token: String,
    #[serde(default)]
    pub enhanced_root_path: String,
    #[serde(default = "default_poll")]
    pub poll_seconds: u64,
    #[serde(default = "default_debounce")]
    pub upload_debounce_seconds: u64,
    #[serde(default = "default_true")]
    pub instant_upload_on_edit: bool,
    #[serde(default)]
    pub tunnel_tuning_mode: i32,
    #[serde(default = "default_chunk_kb")]
    pub manual_chunk_size_kb: u32,
    #[serde(default = "default_streams")]
    pub manual_max_streams: u32,
    #[serde(default = "default_true")]
    pub compression_enabled: bool,
    #[serde(default)]
    pub folder_pairs: Vec<AgentFolderPair>,
}

fn default_port() -> u16 {
    9443
}
fn default_poll() -> u64 {
    5
}
fn default_debounce() -> u64 {
    2
}
fn default_chunk_kb() -> u32 {
    1024
}
fn default_streams() -> u32 {
    6
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentPendingItem {
    pub path: String,
    /// 0 = PendingUpload, 1 = Conflict, 2 = PendingDownload, 3 = SyncingNow
    pub kind: i32,
    pub bytes: i64,
    pub detail: String,
    pub sync_state: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentActivityEntry {
    pub timestamp_unix_ms: i64,
    pub trigger: String,
    pub duration_ms: u64,
    pub error_code: u32,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSnapshot {
    pub generation: u64,
    /// Visual state matching C++ SyncVisualState:
    /// 0 = Synced, 1 = Syncing, 2 = Conflict, 3 = Paused, 4 = OfflineWaiting, 5 = CatchingUp, 6 = Disabled
    pub visual_state: i32,
    pub left_fill: f32,
    pub right_fill: f32,
    pub total_items: i32,
    pub dirty_count: i32,
    pub sparse_count: i32,
    pub conflict_count: i32,
    pub total_pending_count: i32,
    pub local_dirty_bytes: i64,
    pub remote_dirty_bytes: i64,
    pub transfer_bytes_per_sec: f64,
    pub transfer_eta_seconds: f64,
    pub server_reachable: bool,
    pub last_rtt_ms: f64,
    pub sync_running: bool,
    pub paused: bool,
    pub has_conflicts: bool,
    pub has_completed_sync: bool,
    pub last_sync_unix_ms: i64,
    pub status_text: String,
    pub current_sync_file: String,
    pub transport: String,
    pub active_profile: TunnelProfile,
    pub pending_items: Vec<AgentPendingItem>,
}

impl Default for AgentSnapshot {
    fn default() -> Self {
        Self {
            generation: 1,
            visual_state: 4,
            left_fill: 0.15,
            right_fill: 1.0,
            total_items: 0,
            dirty_count: 0,
            sparse_count: 0,
            conflict_count: 0,
            total_pending_count: 0,
            local_dirty_bytes: 0,
            remote_dirty_bytes: 0,
            transfer_bytes_per_sec: 0.0,
            transfer_eta_seconds: -1.0,
            server_reachable: false,
            last_rtt_ms: -1.0,
            sync_running: false,
            paused: false,
            has_conflicts: false,
            has_completed_sync: false,
            last_sync_unix_ms: 0,
            status_text: "Connecting...".into(),
            current_sync_file: String::new(),
            transport: String::new(),
            active_profile: compute_tunnel_profile(
                &TunnelMetrics::default(),
                &TunnelManualOverrides::default(),
            ),
            pending_items: Vec::new(),
        }
    }
}

#[derive(Clone)]
pub struct AgentEngine {
    inner: Arc<EngineInner>,
}

struct EngineInner {
    cfg: RwLock<AgentConfig>,
    snap: RwLock<AgentSnapshot>,
    tb: RwLock<TurnBuckleSnapshot>,
    activity: RwLock<Vec<AgentActivityEntry>>,
    dirty_files: RwLock<HashMap<String, Instant>>,
    recent_downloads: RwLock<HashMap<String, Instant>>,
    conflict_remote_mtime: RwLock<HashMap<String, i64>>,
    force_redownload: RwLock<HashSet<String>>,
    snap_notify: Notify,
    wake: Notify,
    paused: std::sync::atomic::AtomicBool,
    force_upload: std::sync::atomic::AtomicBool,
    reset_cursors: std::sync::atomic::AtomicBool,
    client: Arc<SyncClient>,
    #[cfg(windows)]
    cf_api: cfapi_win::CfApiProvider,
    watcher: RwLock<Option<RecommendedWatcher>>,
}

impl Default for AgentEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl AgentEngine {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(EngineInner {
                cfg: RwLock::new(AgentConfig::default()),
                snap: RwLock::new(AgentSnapshot::default()),
                tb: RwLock::new(TurnBuckleSnapshot::default()),
                activity: RwLock::new(Vec::new()),
                dirty_files: RwLock::new(HashMap::new()),
                recent_downloads: RwLock::new(HashMap::new()),
                conflict_remote_mtime: RwLock::new(HashMap::new()),
                force_redownload: RwLock::new(HashSet::new()),
                snap_notify: Notify::new(),
                wake: Notify::new(),
                paused: std::sync::atomic::AtomicBool::new(false),
                force_upload: std::sync::atomic::AtomicBool::new(false),
                reset_cursors: std::sync::atomic::AtomicBool::new(false),
                client: Arc::new(SyncClient::new()),
                #[cfg(windows)]
                cf_api: cfapi_win::CfApiProvider::new(),
                watcher: RwLock::new(None),
            }),
        }
    }

    pub fn update_config(&self, cfg: AgentConfig) {
        let root_changed = self
            .inner
            .cfg
            .read()
            .map(|old| !old.enhanced_root_path.eq_ignore_ascii_case(&cfg.enhanced_root_path))
            .unwrap_or(true);
        let root = cfg.enhanced_root_path.clone();
        if let Ok(mut g) = self.inner.cfg.write() {
            *g = cfg;
        }
        self.recompute_profile();
        if root_changed && !root.is_empty() {
            self.start_watcher(&root);
            #[cfg(windows)]
            {
                let cli = self.inner.client.clone();
                let rt = tokio::runtime::Handle::current();
                self.inner.cf_api.set_root_path(&root);
                self.inner.cf_api.connect_sync_root(
                    &root,
                    Arc::new(move |identity: &str, offset: u64, length: u64| {
                        let (share_id, rel_path) = identity.split_once('\n')?;
                        let cli = cli.clone();
                        let share = share_id.to_string();
                        let rel = rel_path.to_string();
                        rt.block_on(async move {
                            cli.fetch_chunk_bytes(
                                &share,
                                &rel,
                                offset,
                                length,
                                synccrest_core::codec::CompressionCodec::Lz4,
                            )
                            .await
                            .ok()
                        })
                    }),
                );
            }
        }
        self.inner.wake.notify_waiters();
    }

    fn start_watcher(&self, root: &str) {
        let root_path = PathBuf::from(root);
        if !root_path.is_dir() {
            return;
        }
        let me = self.clone();
        let watcher_res = notify::recommended_watcher(move |res: Result<Event, notify::Error>| {
            let Ok(ev) = res else { return };
            for p in ev.paths {
                let ps = p.to_string_lossy().to_string();
                if ps.ends_with(".synccrest.tmp") {
                    continue;
                }
                if let Ok(rd) = me.inner.recent_downloads.read()
                    && let Some(ts) = rd.get(&ps.to_ascii_lowercase())
                    && ts.elapsed() < Duration::from_secs(4)
                {
                    continue;
                }
                if let Ok(mut df) = me.inner.dirty_files.write() {
                    df.insert(ps, Instant::now());
                }
                me.inner.wake.notify_waiters();
            }
        });
        if let Ok(mut w) = watcher_res
            && w.watch(&root_path, RecursiveMode::Recursive).is_ok()
            && let Ok(mut g) = self.inner.watcher.write()
        {
            *g = Some(w);
        }
    }

    pub fn snapshot(&self) -> AgentSnapshot {
        self.inner
            .snap
            .read()
            .map(|s| s.clone())
            .unwrap_or_default()
    }

    pub async fn wait_snapshot(&self, since_gen: u64, timeout_ms: u64) -> AgentSnapshot {
        let cur = self.snapshot();
        if cur.generation > since_gen {
            return cur;
        }
        let _ = tokio::time::timeout(
            Duration::from_millis(timeout_ms.min(30_000)),
            self.inner.snap_notify.notified(),
        )
        .await;
        self.snapshot()
    }

    pub fn activity_log(&self) -> Vec<AgentActivityEntry> {
        self.inner
            .activity
            .read()
            .map(|a| a.clone())
            .unwrap_or_default()
    }

    pub fn get_pinned_locations(&self) -> Vec<String> {
        #[cfg(windows)]
        {
            self.inner.cf_api.get_deduplicated_pinned_paths()
        }
        #[cfg(not(windows))]
        {
            Vec::new()
        }
    }

    pub fn unpin_location(&self, path: &str, dehydrate: bool) -> bool {
        #[cfg(windows)]
        {
            let is_dir = Path::new(path).is_dir();
            let ok = self.inner.cf_api.set_pin_state(path, false, is_dir);
            if ok && dehydrate && !is_dir {
                let _ = self.inner.cf_api.dehydrate_file(path);
            }
            ok
        }
        #[cfg(not(windows))]
        {
            let _ = (path, dehydrate);
            false
        }
    }

    pub fn set_paused(&self, paused: bool) {
        self.inner
            .paused
            .store(paused, std::sync::atomic::Ordering::Relaxed);
        self.bump_snap(|s| {
            s.paused = paused;
            if paused {
                s.visual_state = 3; // Paused
                s.status_text = "Paused".into();
            }
        });
        if !paused {
            self.inner.wake.notify_waiters();
        }
    }

    pub fn trigger_manual_sync(&self) {
        self.inner.wake.notify_waiters();
    }

    pub fn trigger_upload_now(&self) {
        self.inner
            .force_upload
            .store(true, std::sync::atomic::Ordering::Relaxed);
        self.inner.wake.notify_waiters();
    }

    pub fn on_turnbuckle_update(&self, tb: TurnBuckleSnapshot) {
        let was_conn = self
            .inner
            .tb
            .read()
            .map(|s| s.is_connected())
            .unwrap_or(false);
        let now_conn = tb.is_connected();
        if let Ok(mut g) = self.inner.tb.write() {
            *g = tb;
        }
        self.recompute_profile();
        if !was_conn && now_conn {
            self.inner.wake.notify_waiters();
        }
    }

    pub fn resolve_conflicts(&self, paths: &[String], policy: i32) {
        // Policy: 1=keep_latest, 2=keep_local, 3=keep_remote, 4=keep_all
        for p in paths {
            let remote_ms = self
                .inner
                .conflict_remote_mtime
                .read()
                .ok()
                .and_then(|m| m.get(p).copied())
                .unwrap_or(0);
            let mut eff = policy;
            if eff == 1 {
                let local_ms = std::fs::metadata(p)
                    .ok()
                    .map(|m| filetime_unix_ms(&m))
                    .unwrap_or(0);
                eff = if local_ms >= remote_ms { 2 } else { 3 };
            }
            if eff == 4 {
                let copy = format!("{p}.conflict");
                let _ = std::fs::copy(p, copy);
                eff = 3;
            }
            if eff == 2 {
                if let Ok(mut df) = self.inner.dirty_files.write() {
                    df.insert(p.clone(), Instant::now() - Duration::from_secs(60));
                }
                self.inner
                    .force_upload
                    .store(true, std::sync::atomic::Ordering::Relaxed);
            } else if eff == 3 {
                if let Ok(mut df) = self.inner.dirty_files.write() {
                    df.remove(p);
                }
                if let Ok(mut fr) = self.inner.force_redownload.write() {
                    fr.insert(p.clone());
                }
                self.inner
                    .reset_cursors
                    .store(true, std::sync::atomic::Ordering::Relaxed);
            }
            if let Ok(mut cm) = self.inner.conflict_remote_mtime.write() {
                cm.remove(p);
            }
            self.bump_snap(|s| {
                s.pending_items.retain(|it| !it.path.eq_ignore_ascii_case(p));
                s.conflict_count = s.pending_items.iter().filter(|it| it.kind == 1).count() as i32;
                s.has_conflicts = s.conflict_count > 0;
                s.total_pending_count = s.pending_items.len() as i32;
            });
        }
        self.inner.wake.notify_waiters();
    }

    fn recompute_profile(&self) {
        let (cfg, tb, rtt) = (
            self.inner.cfg.read().ok().map(|c| c.clone()).unwrap_or_default(),
            self.inner.tb.read().ok().map(|t| t.clone()).unwrap_or_default(),
            self.inner.snap.read().ok().map(|s| s.last_rtt_ms).unwrap_or(-1.0),
        );
        let metrics = TunnelMetrics {
            rtt_ms: if tb.rtt_ms >= 0.0 { tb.rtt_ms } else { rtt },
            throughput_bytes_per_sec: 0.0,
            is_vpn: tb.is_connected(),
            is_relayed: tb.is_relayed(),
            is_metered: tb.is_metered,
            packet_loss_hint: 0.0,
        };
        let ov = TunnelManualOverrides {
            mode: TunnelTuningMode::from_i32(cfg.tunnel_tuning_mode),
            chunk_size_kb: cfg.manual_chunk_size_kb,
            max_concurrent_streams: cfg.manual_max_streams,
            enable_compression: cfg.compression_enabled,
        };
        let prof = compute_tunnel_profile(&metrics, &ov);
        self.bump_snap(|s| {
            s.active_profile = prof;
        });
    }

    fn bump_snap(&self, f: impl FnOnce(&mut AgentSnapshot)) {
        if let Ok(mut s) = self.inner.snap.write() {
            f(&mut s);
            s.generation = s.generation.wrapping_add(1).max(1);
        }
        self.inner.snap_notify.notify_waiters();
    }

    fn record_activity(&self, trigger: &str, duration_ms: u64, error_code: u32, detail: &str) {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        if let Ok(mut log) = self.inner.activity.write() {
            log.insert(
                0,
                AgentActivityEntry {
                    timestamp_unix_ms: now_ms,
                    trigger: trigger.into(),
                    duration_ms,
                    error_code,
                    detail: detail.into(),
                },
            );
            if log.len() > 200 {
                log.truncate(200);
            }
        }
    }

    pub fn spawn_worker(&self, shutdown: Arc<Notify>) {
        let me = self.clone();
        tokio::spawn(async move {
            me.run_worker_loop(shutdown).await;
        });
    }

    async fn run_worker_loop(&self, shutdown: Arc<Notify>) {
        let mut cursors: HashMap<String, u64> = HashMap::new();
        loop {
            if self.inner.paused.load(std::sync::atomic::Ordering::Relaxed) {
                tokio::select! {
                    _ = shutdown.notified() => break,
                    _ = self.inner.wake.notified() => continue,
                    _ = tokio::time::sleep(Duration::from_secs(2)) => continue,
                }
            }

            let cfg = self
                .inner
                .cfg
                .read()
                .map(|c| c.clone())
                .unwrap_or_default();

            if cfg.server_host.is_empty() {
                self.bump_snap(|s| {
                    s.server_reachable = false;
                    s.visual_state = 4;
                    s.status_text = "Not configured".into();
                });
                tokio::select! {
                    _ = shutdown.notified() => break,
                    _ = self.inner.wake.notified() => continue,
                    _ = tokio::time::sleep(Duration::from_secs(2)) => continue,
                }
            }

            if !self.inner.client.is_connected().await {
                let fp = (!cfg.server_tls_fingerprint.is_empty())
                    .then_some(cfg.server_tls_fingerprint.as_str());
                match self
                    .inner
                    .client
                    .connect_and_auth(&cfg.server_host, cfg.server_port, fp, &cfg.server_auth_token)
                    .await
                {
                    Ok(_) => {
                        let transport = self.inner.client.active_transport();
                        self.bump_snap(|s| {
                            s.server_reachable = true;
                            s.transport = transport;
                            s.status_text = "Connected".into();
                        });
                    }
                    Err(e) => {
                        self.bump_snap(|s| {
                            s.server_reachable = false;
                            s.visual_state = 4;
                            s.status_text = format!("Waiting for server ({e})");
                        });
                        tokio::select! {
                            _ = shutdown.notified() => break,
                            _ = self.inner.wake.notified() => continue,
                            _ = tokio::time::sleep(Duration::from_secs(4)) => continue,
                        }
                    }
                }
            }

            let t0 = Instant::now();
            if let Ok(rtt) = self.inner.client.ping().await {
                self.bump_snap(|s| s.last_rtt_ms = rtt);
                self.recompute_profile();
            } else {
                self.inner.client.disconnect().await;
                continue;
            }

            if self
                .inner
                .reset_cursors
                .swap(false, std::sync::atomic::Ordering::Relaxed)
            {
                cursors.clear();
            }

            let profile = self
                .inner
                .snap
                .read()
                .map(|s| s.active_profile.clone())
                .unwrap_or_else(|_| {
                    compute_tunnel_profile(
                        &TunnelMetrics::default(),
                        &TunnelManualOverrides::default(),
                    )
                });
            let codec = profile.codec();

            // 1) Process dirty local uploads
            let force_up = self
                .inner
                .force_upload
                .swap(false, std::sync::atomic::Ordering::Relaxed);
            self.process_dirty_uploads(&cfg, &profile, force_up).await;

            // 2) Reconcile enabled folder pairs
            let mut total_items = 0i32;
            let mut synced_ok = true;
            for pair in &cfg.folder_pairs {
                if !pair.enabled || pair.remote_share_id.is_empty() || pair.local_path.is_empty() {
                    continue;
                }
                let since = cursors.get(&pair.id).copied().unwrap_or(0);
                let delta = match self
                    .inner
                    .client
                    .get_tree_delta(&pair.remote_share_id, since)
                    .await
                {
                    Ok(d) => d,
                    Err(_) => {
                        synced_ok = false;
                        self.inner.client.disconnect().await;
                        break;
                    }
                };
                cursors.insert(pair.id.clone(), delta.current_seq);

                let sub_prefix = pair.remote_subpath.trim_matches(['/', '\\']).replace('\\', "/");
                for ent in &delta.entries {
                    if ent.deleted {
                        continue;
                    }
                    let rel = if !sub_prefix.is_empty() {
                        let pfx = format!("{sub_prefix}/");
                        if let Some(rest) = ent.rel_path.strip_prefix(&pfx) {
                            rest
                        } else {
                            continue;
                        }
                    } else {
                        ent.rel_path.as_str()
                    };
                    if rel.is_empty() {
                        continue;
                    }
                    total_items += 1;
                    let local_full = Path::new(&pair.local_path).join(rel.replace('/', std::path::MAIN_SEPARATOR_STR));
                    if ent.is_dir {
                        let _ = std::fs::create_dir_all(&local_full);
                        continue;
                    }

                    let force_dl = self
                        .inner
                        .force_redownload
                        .write()
                        .ok()
                        .map(|mut s| s.remove(&local_full.to_string_lossy().to_string()))
                        .unwrap_or(false);

                    let exists = local_full.is_file();
                    if !force_dl && exists {
                        let l_ms = std::fs::metadata(&local_full)
                            .ok()
                            .map(|m| filetime_unix_ms(&m))
                            .unwrap_or(0);
                        if (l_ms - ent.mtime_unix_ms).abs() <= 2000 {
                            continue;
                        }
                    }

                    if pair.hydration_policy == 1 && !exists && !force_dl {
                        #[cfg(windows)]
                        {
                            let base_dir = local_full
                                .parent()
                                .map(|p| p.to_string_lossy().to_string())
                                .unwrap_or_default();
                            let file_name = local_full
                                .file_name()
                                .map(|n| n.to_string_lossy().to_string())
                                .unwrap_or_default();
                            let _ = std::fs::create_dir_all(&base_dir);
                            let identity = format!("{}\n{}", pair.remote_share_id, ent.rel_path);
                            self.inner.cf_api.create_placeholder_file(
                                &base_dir,
                                &file_name,
                                ent.size,
                                ent.mtime_unix_ms,
                                &identity,
                            );
                        }
                        continue;
                    }

                    if let Ok(mut rd) = self.inner.recent_downloads.write() {
                        rd.insert(local_full.to_string_lossy().to_ascii_lowercase(), Instant::now());
                    }
                    self.bump_snap(|s| {
                        s.sync_running = true;
                        s.visual_state = 1;
                        s.current_sync_file = rel.to_string();
                        s.status_text = format!("Downloading {rel}");
                    });
                    if self
                        .inner
                        .client
                        .download_file(&pair.remote_share_id, &ent.rel_path, &local_full, codec)
                        .await
                        .is_ok()
                    {
                        #[cfg(windows)]
                        {
                            let lp = local_full.to_string_lossy().to_string();
                            let _ = self.inner.cf_api.mark_in_sync(&lp);
                        }
                    }
                }
            }

            if synced_ok {
                let dur = t0.elapsed().as_millis() as u64;
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(0);
                self.bump_snap(|s| {
                    s.sync_running = false;
                    s.has_completed_sync = true;
                    s.last_sync_unix_ms = now_ms;
                    s.current_sync_file.clear();
                    if total_items > 0 {
                        s.total_items = total_items;
                    }
                    s.left_fill = 1.0;
                    s.right_fill = 1.0;
                    s.visual_state = if s.has_conflicts { 2 } else { 0 };
                    s.status_text = if s.has_conflicts {
                        format!("{} conflict(s)", s.conflict_count)
                    } else {
                        "Up to date".into()
                    };
                });
                self.record_activity("Reconcile", dur, 0, "Enhanced sync cycle complete");
            }

            let wait_secs = cfg.poll_seconds.clamp(2, 60);
            tokio::select! {
                _ = shutdown.notified() => break,
                _ = self.inner.wake.notified() => {}
                _ = tokio::time::sleep(Duration::from_secs(wait_secs)) => {}
            }
        }
        self.inner.client.disconnect().await;
    }

    async fn process_dirty_uploads(
        &self,
        cfg: &AgentConfig,
        profile: &TunnelProfile,
        force_immediate: bool,
    ) {
        let debounce = Duration::from_secs(cfg.upload_debounce_seconds.clamp(1, 30));
        let due: Vec<String> = self
            .inner
            .dirty_files
            .read()
            .ok()
            .map(|m| {
                m.iter()
                    .filter(|(_, ts)| force_immediate || ts.elapsed() >= debounce)
                    .map(|(k, _)| k.clone())
                    .collect()
            })
            .unwrap_or_default();

        if due.is_empty() {
            return;
        }

        for local_str in due {
            let p = Path::new(&local_str);
            if !p.is_file() {
                if let Ok(mut m) = self.inner.dirty_files.write() {
                    m.remove(&local_str);
                }
                continue;
            }
            // Match against enabled pair
            let matched = cfg.folder_pairs.iter().find(|pair| {
                pair.enabled
                    && !pair.local_path.is_empty()
                    && local_str
                        .to_ascii_lowercase()
                        .starts_with(&pair.local_path.to_ascii_lowercase())
            });
            let Some(pair) = matched else {
                if let Ok(mut m) = self.inner.dirty_files.write() {
                    m.remove(&local_str);
                }
                continue;
            };

            let rel_local = local_str[pair.local_path.len()..]
                .trim_start_matches(['\\', '/'])
                .replace('\\', "/");
            let remote_rel = if pair.remote_subpath.trim_matches(['/', '\\']).is_empty() {
                rel_local
            } else {
                format!(
                    "{}/{}",
                    pair.remote_subpath.trim_matches(['/', '\\']).replace('\\', "/"),
                    rel_local
                )
            };

            self.bump_snap(|s| {
                s.sync_running = true;
                s.visual_state = 1;
                s.current_sync_file = remote_rel.clone();
                s.status_text = format!("Uploading {remote_rel}");
            });

            match self
                .inner
                .client
                .upload_file(
                    &pair.remote_share_id,
                    &remote_rel,
                    p,
                    0,
                    profile.chunk_size_bytes as usize,
                    profile.codec(),
                )
                .await
            {
                Ok(done) => {
                    if let Ok(mut m) = self.inner.dirty_files.write() {
                        m.remove(&local_str);
                    }
                    if done.conflict {
                        if let Ok(mut cm) = self.inner.conflict_remote_mtime.write() {
                            cm.insert(local_str.clone(), done.remote_mtime_unix_ms);
                        }
                        self.bump_snap(|s| {
                            s.pending_items.push(AgentPendingItem {
                                path: local_str.clone(),
                                kind: 1,
                                bytes: 0,
                                detail: "Modified on both client and server".into(),
                                sync_state: 0,
                            });
                            s.conflict_count =
                                s.pending_items.iter().filter(|it| it.kind == 1).count() as i32;
                            s.has_conflicts = s.conflict_count > 0;
                            s.total_pending_count = s.pending_items.len() as i32;
                        });
                    } else {
                        #[cfg(windows)]
                        {
                            let _ = self.inner.cf_api.mark_in_sync(&local_str);
                        }
                    }
                }
                Err(_) => {
                    // Keep dirty for retry on next cycle
                }
            }
        }
    }
}

#[cfg(windows)]
pub fn run_user_agent(parent_pid: Option<u32>) -> i32 {
    let sid = crate::platform::current_user_sid_string().unwrap_or_else(|| "default".into());
    let pipe_name = format!(r"\\.\pipe\SyncCrest\v1\agent-{sid}");
    let sddl = format!("D:P(A;;GA;;;SY)(A;;GA;;;{sid})");

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    rt.block_on(async move {
        let shutdown = Arc::new(Notify::new());
        let engine = AgentEngine::new();
        engine.spawn_worker(shutdown.clone());

        if let Some(pid) = parent_pid {
            let sd = shutdown.clone();
            std::thread::spawn(move || {
                use windows_sys::Win32::Foundation::CloseHandle;
                use windows_sys::Win32::System::Threading::{
                    INFINITE, OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
                };
                unsafe {
                    let h = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
                    if !h.is_null() {
                        WaitForSingleObject(h, INFINITE);
                        CloseHandle(h);
                        sd.notify_waiters();
                    }
                }
            });
        }

        let mut first = true;
        loop {
            let pipe = match crate::service_win::create_svc_pipe_with_sddl(
                &pipe_name,
                &sddl,
                first,
            ) {
                Ok(p) => {
                    first = false;
                    p
                }
                Err(_) => {
                    first = false;
                    tokio::select! {
                        _ = shutdown.notified() => break,
                        _ = tokio::time::sleep(Duration::from_millis(250)) => continue,
                    }
                }
            };

            tokio::select! {
                _ = shutdown.notified() => break,
                res = pipe.connect() => {
                    if res.is_err() {
                        continue;
                    }
                    let eng = engine.clone();
                    let sd = shutdown.clone();
                    tokio::spawn(async move {
                        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
                        let (rd, mut wr) = tokio::io::split(pipe);
                        let mut reader = BufReader::new(rd);
                        let mut line = String::new();
                        if let Ok(n) = tokio::time::timeout(
                            Duration::from_secs(35),
                            reader.read_line(&mut line),
                        ).await.unwrap_or(Ok(0))
                            && n > 0
                        {
                            let reply = handle_agent_cmd(line.trim(), &eng, &sd).await;
                            let _ = wr.write_all(reply.as_bytes()).await;
                            let _ = wr.flush().await;
                        }
                    });
                }
            }
        }
    });
    0
}

#[cfg(windows)]
async fn handle_agent_cmd(line: &str, engine: &AgentEngine, shutdown: &Arc<Notify>) -> String {
    use serde_json::{Value, json};
    let Ok(req) = serde_json::from_str::<Value>(line) else {
        return format!("{}\n", json!({ "ok": false, "error": "invalid_json" }));
    };
    let cmd = req.get("cmd").and_then(Value::as_str).unwrap_or("");
    let resp = match cmd {
        "configure" => {
            if let Some(cfg_val) = req.get("config")
                && let Ok(cfg) = serde_json::from_value::<AgentConfig>(cfg_val.clone())
            {
                engine.update_config(cfg);
                json!({ "ok": true })
            } else {
                json!({ "ok": false, "error": "bad_config" })
            }
        }
        "wait_snapshot" => {
            let since = req.get("since_gen").and_then(Value::as_u64).unwrap_or(0);
            let timeout = req.get("timeout_ms").and_then(Value::as_u64).unwrap_or(15_000);
            let snap = engine.wait_snapshot(since, timeout).await;
            json!({ "ok": true, "snapshot": snap })
        }
        "get_snapshot" => {
            json!({ "ok": true, "snapshot": engine.snapshot() })
        }
        "get_activity_log" => {
            json!({ "ok": true, "entries": engine.activity_log() })
        }
        "get_pinned_locations" => {
            json!({ "ok": true, "paths": engine.get_pinned_locations() })
        }
        "unpin_location" => {
            let path = req.get("path").and_then(Value::as_str).unwrap_or("");
            let deh = req.get("dehydrate").and_then(Value::as_bool).unwrap_or(false);
            json!({ "ok": engine.unpin_location(path, deh) })
        }
        "trigger_manual_sync" | "system_wake" | "network_changed" => {
            engine.trigger_manual_sync();
            json!({ "ok": true })
        }
        "trigger_upload_now" => {
            engine.trigger_upload_now();
            json!({ "ok": true })
        }
        "set_paused" => {
            let paused = req.get("paused").and_then(Value::as_bool).unwrap_or(false);
            engine.set_paused(paused);
            json!({ "ok": true })
        }
        "resolve_conflicts" => {
            let policy = req.get("policy").and_then(Value::as_i64).unwrap_or(0) as i32;
            let paths: Vec<String> = req
                .get("paths")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).map(ToString::to_string).collect())
                .unwrap_or_default();
            engine.resolve_conflicts(&paths, policy);
            json!({ "ok": true })
        }
        "turnbuckle_update" => {
            if let Some(tb_val) = req.get("snapshot")
                && let Ok(tb) = serde_json::from_value::<TurnBuckleSnapshot>(tb_val.clone())
            {
                engine.on_turnbuckle_update(tb);
            }
            json!({ "ok": true })
        }
        "shutdown" => {
            shutdown.notify_waiters();
            json!({ "ok": true })
        }
        _ => json!({ "ok": false, "error": "unknown_cmd" }),
    };
    format!("{resp}\n")
}
