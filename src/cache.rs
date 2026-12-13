use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use uuid::Uuid;

#[derive(Debug)]
pub struct AnalysisCache {
    root: PathBuf,
    memory: DashMap<String, Value>,
    hits: AtomicU64,
    misses: AtomicU64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheStats {
    pub cache_dir: String,
    pub memory_entries: usize,
    pub hits: u64,
    pub misses: u64,
}

impl AnalysisCache {
    pub fn new(cache_dir: impl AsRef<Path>) -> Self {
        let root = cache_dir.as_ref().join("results");
        let _ = std::fs::create_dir_all(&root);
        Self {
            root,
            memory: DashMap::new(),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    pub fn cache_root(&self) -> &Path {
        &self.root
    }

    fn key_string(sha256: &str, namespace: &str, item_key: &str) -> String {
        format!("{sha256}:{namespace}:{item_key}")
    }

    fn disk_path(&self, sha256: &str, namespace: &str, item_key: &str) -> PathBuf {
        let prefix = &sha256[..sha256.len().min(16)];
        let safe_ns: String = namespace
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let safe_key: String = item_key
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        self.root
            .join(prefix)
            .join(format!("{safe_ns}_{safe_key}.json"))
    }

    pub fn get(&self, sha256: &str, namespace: &str, item_key: &str) -> Option<Value> {
        let mem_key = Self::key_string(sha256, namespace, item_key);
        if let Some(entry) = self.memory.get(&mem_key) {
            self.hits.fetch_add(1, Ordering::Relaxed);
            return Some(entry.value().clone());
        }

        let path = self.disk_path(sha256, namespace, item_key);
        if let Ok(bytes) = std::fs::read(&path) {
            if let Ok(val) = serde_json::from_slice::<Value>(&bytes) {
                self.memory.insert(mem_key, val.clone());
                self.hits.fetch_add(1, Ordering::Relaxed);
                return Some(val);
            }
        }

        self.misses.fetch_add(1, Ordering::Relaxed);
        None
    }

    pub fn put(&self, sha256: &str, namespace: &str, item_key: &str, value: &Value) {
        let mem_key = Self::key_string(sha256, namespace, item_key);
        self.memory.insert(mem_key, value.clone());

        let path = self.disk_path(sha256, namespace, item_key);
        if let Some(parent) = path.parent() {
            if std::fs::create_dir_all(parent).is_err() {
                return;
            }
        }
        let tmp_name = format!(
            ".tmp_{}_{}",
            path.file_name().and_then(|s| s.to_str()).unwrap_or("cache"),
            Uuid::new_v4().simple()
        );
        let tmp_path = path.with_file_name(tmp_name);
        if let Ok(serialized) = serde_json::to_vec_pretty(value) {
            if std::fs::write(&tmp_path, serialized).is_ok() {
                let _ = std::fs::rename(&tmp_path, &path);
            } else {
                let _ = std::fs::remove_file(&tmp_path);
            }
        }
    }

    pub fn stats(&self) -> CacheStats {
        CacheStats {
            cache_dir: self.root.display().to_string(),
            memory_entries: self.memory.len(),
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
        }
    }
}
