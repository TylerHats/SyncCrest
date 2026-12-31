/// Normalizes a Windows/POSIX path for deduplication (case-insensitive, trimmed trailing slash).
pub fn normalize_path_for_dedup(path: &str) -> String {
    let mut s = path.replace('/', "\\").to_ascii_lowercase();
    while s.len() > 3 && s.ends_with('\\') {
        s.pop();
    }
    if s.len() == 2 && s.as_bytes()[1] == b':' {
        s.push('\\');
    }
    s
}

/// Returns true if `child` is strictly inside or equal to `parent`.
pub fn is_same_or_subpath(parent_norm: &str, child_norm: &str) -> bool {
    if parent_norm == child_norm {
        return true;
    }
    if let Some(rest) = child_norm.strip_prefix(parent_norm) {
        return parent_norm.ends_with('\\') || rest.starts_with('\\');
    }
    false
}

/// Deduplicates pinned paths so that if a parent folder is pinned, redundant child paths are omitted.
pub fn deduplicate_pinned_paths(paths: &[String]) -> Vec<String> {
    let mut entries: Vec<(String, String)> = paths
        .iter()
        .filter(|p| !p.trim().is_empty())
        .map(|p| (normalize_path_for_dedup(p), p.clone()))
        .collect();

    entries.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));

    let mut kept_norm: Vec<String> = Vec::new();
    let mut result: Vec<String> = Vec::new();

    for (norm, orig) in entries {
        if kept_norm.iter().any(|p| is_same_or_subpath(p, &norm)) {
            continue;
        }
        kept_norm.push(norm);
        result.push(orig);
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dedup_keeps_parent_and_distinct_siblings() {
        let input = vec![
            r"C:\Users\Tyler\SyncCrest\Docs\Sub".into(),
            r"C:\Users\Tyler\SyncCrest\Docs".into(),
            r"c:\users\tyler\synccrest\docs\a.txt".into(),
            r"C:\Users\Tyler\SyncCrest\Docs2".into(),
        ];
        let out = deduplicate_pinned_paths(&input);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0], r"C:\Users\Tyler\SyncCrest\Docs");
        assert_eq!(out[1], r"C:\Users\Tyler\SyncCrest\Docs2");
    }
}
