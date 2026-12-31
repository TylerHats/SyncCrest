use crate::platform::filetime_unix_ms;
use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use synccrest_core::config::ServerShareConfig;
use synccrest_core::protocol::FileIndexEntry;
use tokio::sync::broadcast;

#[derive(Debug, Clone, Serialize)]
pub struct ShareStatus {
    pub id: String,
    pub name: String,
    pub indexing_enabled: bool,
    pub file_count: usize,
    pub change_seq: u64,
    pub watch_active: bool,
}

#[derive(Debug, Clone)]
pub struct IndexChangeEvent {
    pub share_id: String,
    pub current_seq: u64,
}

struct ShareState {
    cfg: ServerShareConfig,
    change_seq: u64,
    entries: HashMap<String, FileIndexEntry>,
    watch_active: bool,
}

#[derive(Clone)]
pub struct ServerIndexer {
    inner: Arc<Inner>,
}

struct Inner {
    shares: RwLock<Vec<ShareState>>,
    tx: broadcast::Sender<IndexChangeEvent>,
    watchers: RwLock<Vec<RecommendedWatcher>>,
}

impl Default for ServerIndexer {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerIndexer {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(256);
        Self {
            inner: Arc::new(Inner {
                shares: RwLock::new(Vec::new()),
                tx,
                watchers: RwLock::new(Vec::new()),
            }),
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<IndexChangeEvent> {
        self.inner.tx.subscribe()
    }

    pub fn start(&self, shares: &[ServerShareConfig]) {
        self.stop();
        let mut states = Vec::new();
        let mut watchers = Vec::new();

        for cfg in shares {
            let is_template = cfg.local_path.contains("{username}");
            let mut ss = ShareState {
                cfg: cfg.clone(),
                change_seq: 0,
                entries: HashMap::new(),
                watch_active: false,
            };

            if cfg.indexing_enabled && !is_template {
                let root = PathBuf::from(&cfg.local_path);
                if root.is_dir() {
                    ss.change_seq = 1;
                    walk_dir_live(&root, &root, ss.change_seq, &mut ss.entries);

                    let share_id = cfg.id.clone();
                    let root_clone = root.clone();
                    let me = self.clone();
                    let watcher_res = notify::recommended_watcher(
                        move |res: Result<Event, notify::Error>| {
                            let Ok(ev) = res else { return };
                            for p in ev.paths {
                                if let Ok(rel) = p.strip_prefix(&root_clone) {
                                    let rel_str = rel.to_string_lossy().replace('\\', "/");
                                    if !rel_str.is_empty() && !rel_str.ends_with(".synccrest.tmp") {
                                        me.notify_file_changed(&share_id, &rel_str);
                                    }
                                }
                            }
                        },
                    );
                    if let Ok(mut w) = watcher_res
                        && w.watch(&root, RecursiveMode::Recursive).is_ok()
                    {
                        ss.watch_active = true;
                        watchers.push(w);
                    }
                }
            }
            states.push(ss);
        }

        if let Ok(mut g) = self.inner.shares.write() {
            *g = states;
        }
        if let Ok(mut wg) = self.inner.watchers.write() {
            *wg = watchers;
        }
    }

    pub fn stop(&self) {
        if let Ok(mut wg) = self.inner.watchers.write() {
            wg.clear();
        }
        if let Ok(mut g) = self.inner.shares.write() {
            g.clear();
        }
    }

    pub fn trigger_reindex_all(&self) {
        let mut events = Vec::new();
        if let Ok(mut shares) = self.inner.shares.write() {
            for ss in shares.iter_mut() {
                if !ss.cfg.indexing_enabled || ss.cfg.local_path.contains("{username}") {
                    continue;
                }
                let root = PathBuf::from(&ss.cfg.local_path);
                if !root.is_dir() {
                    continue;
                }
                ss.change_seq += 1;
                ss.entries.clear();
                walk_dir_live(&root, &root, ss.change_seq, &mut ss.entries);
                events.push(IndexChangeEvent {
                    share_id: ss.cfg.id.clone(),
                    current_seq: ss.change_seq,
                });
            }
        }
        for ev in events {
            let _ = self.inner.tx.send(ev);
        }
    }

    pub fn notify_file_changed(&self, share_id: &str, rel_path: &str) {
        let norm = rel_path.replace('\\', "/");
        if norm.is_empty() {
            return;
        }
        let mut notify_ev = None;
        if let Ok(mut shares) = self.inner.shares.write() {
            for ss in shares.iter_mut() {
                if ss.cfg.id != share_id || !ss.cfg.indexing_enabled {
                    continue;
                }
                if ss.cfg.local_path.contains("{username}") {
                    continue;
                }
                let full = join_local_path(&ss.cfg.local_path, &norm);
                ss.change_seq += 1;
                if let Ok(meta) = std::fs::metadata(&full) {
                    let is_dir = meta.is_dir();
                    ss.entries.insert(
                        norm.clone(),
                        FileIndexEntry {
                            rel_path: norm,
                            is_dir,
                            size: if is_dir { 0 } else { meta.len() },
                            mtime_unix_ms: filetime_unix_ms(&meta),
                            attrs: if is_dir { 0x10 } else { 0x80 },
                            deleted: false,
                            rev: ss.change_seq,
                            blake3_hex: String::new(),
                        },
                    );
                } else if let Some(existing) = ss.entries.get_mut(&norm) {
                    existing.deleted = true;
                    existing.rev = ss.change_seq;
                }
                notify_ev = Some(IndexChangeEvent {
                    share_id: ss.cfg.id.clone(),
                    current_seq: ss.change_seq,
                });
                break;
            }
        }
        if let Some(ev) = notify_ev {
            let _ = self.inner.tx.send(ev);
        }
    }

    /// Returns `(current_seq, full_snapshot, entries)` for a share.
    pub fn get_tree_delta(
        &self,
        share_id: &str,
        resolved_root: &str,
        is_template: bool,
        since_seq: u64,
    ) -> (u64, bool, Vec<FileIndexEntry>) {
        if !is_template
            && let Ok(shares) = self.inner.shares.read()
            && let Some(ss) = shares.iter().find(|s| s.cfg.id == share_id)
            && ss.cfg.indexing_enabled
            && ss.change_seq > 0
        {
            if since_seq == 0 || since_seq > ss.change_seq {
                let entries: Vec<FileIndexEntry> = ss
                    .entries
                    .values()
                    .filter(|e| !e.deleted)
                    .cloned()
                    .collect();
                return (ss.change_seq, true, entries);
            }
            let entries: Vec<FileIndexEntry> = ss
                .entries
                .values()
                .filter(|e| e.rev > since_seq)
                .cloned()
                .collect();
            return (ss.change_seq, false, entries);
        }

        // Unindexed or per-user template share: live walk
        let root = PathBuf::from(resolved_root);
        let mut map = HashMap::new();
        if root.is_dir() {
            walk_dir_live(&root, &root, 1, &mut map);
        }
        let entries: Vec<FileIndexEntry> = map.into_values().collect();
        (1, true, entries)
    }

    pub fn statuses(&self) -> Vec<ShareStatus> {
        let Ok(shares) = self.inner.shares.read() else {
            return Vec::new();
        };
        shares
            .iter()
            .map(|ss| ShareStatus {
                id: ss.cfg.id.clone(),
                name: ss.cfg.name.clone(),
                indexing_enabled: ss.cfg.indexing_enabled,
                file_count: ss.entries.values().filter(|e| !e.deleted).count(),
                change_seq: ss.change_seq,
                watch_active: ss.watch_active,
            })
            .collect()
    }
}

pub fn join_local_path(root: &str, rel: &str) -> PathBuf {
    let mut pb = PathBuf::from(root);
    for seg in rel.split(['/', '\\']) {
        if !seg.is_empty() {
            pb.push(seg);
        }
    }
    pb
}

fn walk_dir_live(
    root: &Path,
    dir: &Path,
    seq: u64,
    out: &mut HashMap<String, FileIndexEntry>,
) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        let path = ent.path();
        let Ok(ft) = ent.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let Ok(rel) = path.strip_prefix(root) else {
            continue;
        };
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if rel_str.is_empty() || rel_str.ends_with(".synccrest.tmp") {
            continue;
        }
        let Ok(meta) = ent.metadata() else { continue };
        let is_dir = ft.is_dir();
        out.insert(
            rel_str.clone(),
            FileIndexEntry {
                rel_path: rel_str,
                is_dir,
                size: if is_dir { 0 } else { meta.len() },
                mtime_unix_ms: filetime_unix_ms(&meta),
                attrs: if is_dir { 0x10 } else { 0x80 },
                deleted: false,
                rev: seq,
                blake3_hex: String::new(),
            },
        );
        if is_dir {
            walk_dir_live(root, &path, seq, out);
        }
    }
}
