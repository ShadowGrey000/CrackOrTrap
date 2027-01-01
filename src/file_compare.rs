//! Worker part that compares a file with its clean original: a small patch looks like a crack,
//! added code, functions or addresses do not.

use super::*;
use static_types::{ComparisonKind, FileComparison, SectionChange};

/// Both files are held in memory.
const MAX_BYTES: u64 = 250 * 1024 * 1024;

struct Layout {
    sections: Vec<(String, std::ops::Range<usize>)>,
    start_section: Option<String>,
    imports: BTreeSet<String>,
    /// Data after the last section that is not a signature.
    appended: u64,
}

fn layout(bytes: &[u8]) -> Option<Layout> {
    let options = ParseOptions { resolve_rva: true, parse_attribute_certificates: false };
    let pe = PE::parse_with_opts(bytes, &options).ok()?;
    let mut sections = Vec::new();
    let mut end = 0;
    let mut start_section = None;
    for s in &pe.sections {
        let name = String::from_utf8_lossy(&s.name).trim_end_matches('\0').to_string();
        let start = (s.pointer_to_raw_data as usize).min(bytes.len());
        let stop = start.saturating_add(s.size_of_raw_data as usize).min(bytes.len());
        end = end.max(stop);
        let span = s.virtual_address as u64..s.virtual_address as u64 + s.virtual_size.max(s.size_of_raw_data) as u64;
        if span.contains(&(pe.entry as u64)) {
            start_section = Some(name.clone());
        }
        sections.push((name, start..stop));
    }
    let signature = pe
        .header
        .optional_header
        .and_then(|o| o.data_directories.get_certificate_table().copied())
        .filter(|c| c.virtual_address as usize >= end)
        .map_or(0, |c| c.size as u64);
    Some(Layout {
        sections,
        start_section,
        imports: pe.imports.iter().map(|i| format!("{}!{}", i.dll.to_lowercase(), i.name)).collect(),
        appended: ((bytes.len() - end) as u64).saturating_sub(signature),
    })
}

/// Bytes that differ at the same position, plus the difference in length.
fn differing(a: &[u8], b: &[u8]) -> u64 {
    (a.iter().zip(b).filter(|(x, y)| x != y).count() + a.len().abs_diff(b.len())) as u64
}

fn read(path: &Path) -> Result<Vec<u8>> {
    let size = fs::metadata(path)?.len();
    if size > MAX_BYTES {
        return Err(anyhow!("{} is too large to compare (limit {})", path.display(), format_size(MAX_BYTES)));
    }
    Ok(fs::read(path)?)
}

pub fn compare_files(file: &Path, original: &Path, rules_dir: &Path) -> Result<FileComparison> {
    let (new, old) = (read(file)?, read(original)?);
    let ind = load_indicators(Some(rules_dir));
    let metrics = compute_basic_metrics(original, &|| Ok(true))?;
    let signature = check_authenticode_signature(original);

    let mut result = FileComparison {
        original_name: metrics.file_name,
        original_sha256: metrics.sha256,
        original_signature: signature["Status"].as_str().unwrap_or("Unknown").to_string(),
        kind: ComparisonKind::Identical,
        changed_bytes: 0,
        changed_percent: 0.0,
        size_difference: new.len() as i64 - old.len() as i64,
        sections: vec![],
        new_start_section: None,
        appended_bytes: 0,
        added_imports: vec![],
        added_risky_imports: vec![],
        removed_imports: 0,
        added_addresses: vec![],
        added_indicators: vec![],
    };
    if new == old {
        return Ok(result);
    }

    let mut compared = new.len().max(old.len()) as u64;
    match (layout(&new), layout(&old)) {
        (Some(new_pe), Some(old_pe)) => {
            // Compared section by section, so one that grew does not make all later ones look
            // changed. Names can repeat, so each old section is matched once.
            let mut unmatched: Vec<_> = old_pe.sections.iter().collect();
            compared = 0;
            for (name, range) in &new_pe.sections {
                let data = &new[range.clone()];
                let (change, bytes, size) = match unmatched.iter().position(|(n, _)| n == name) {
                    Some(i) => {
                        let before = &old[unmatched.remove(i).1.clone()];
                        ("changed", differing(data, before), data.len().max(before.len()))
                    }
                    None => ("added", data.len() as u64, data.len()),
                };
                compared += size as u64;
                result.changed_bytes += bytes;
                if bytes > 0 || change == "added" {
                    result.sections.push(SectionChange { name: name.clone(), change: change.into(), bytes });
                }
            }
            for (name, range) in unmatched {
                compared += range.len() as u64;
                result.changed_bytes += range.len() as u64;
                result.sections.push(SectionChange {
                    name: name.clone(),
                    change: "removed".into(),
                    bytes: range.len() as u64,
                });
            }
            if new_pe.start_section != old_pe.start_section {
                result.new_start_section = Some(new_pe.start_section.unwrap_or_else(|| "outside all sections".into()));
            }
            result.appended_bytes = new_pe.appended.saturating_sub(old_pe.appended);
            result.removed_imports = old_pe.imports.difference(&new_pe.imports).count();
            for import in new_pe.imports.difference(&old_pe.imports) {
                let function = import.split_once('!').map_or(import.as_str(), |(_, f)| f);
                if let Some(group) = classify_suspicious_api(function, &ind) {
                    result.added_risky_imports.push(format!("{}: {function}", group.replace('_', " ")));
                }
                result.added_imports.push(import.clone());
            }
            result.added_imports.truncate(200);
        }
        _ => result.changed_bytes = differing(&new, &old),
    }
    let share = result.changed_bytes as f64 * 100.0 / compared.max(1) as f64;
    result.changed_percent = (share * 1000.0).round() / 1000.0;

    let (new_text, old_text) = (
        extract_ioc_strings(file, new.len() as u64, &ind),
        extract_ioc_strings(original, old.len() as u64, &ind),
    );
    let known: BTreeSet<&String> = old_text.external_urls.iter().chain(&old_text.external_ips).collect();
    result.added_addresses = new_text
        .external_urls
        .iter()
        .chain(&new_text.external_ips)
        .filter(|a| !known.contains(a))
        .take(30)
        .cloned()
        .collect();
    let known: BTreeSet<&String> = old_text.suspicious_string_hits.iter().map(|h| &h.evidence).collect();
    result.added_indicators = new_text
        .suspicious_string_hits
        .iter()
        .filter(|h| !known.contains(&h.evidence))
        .take(20)
        .map(|h| format!("{}: {}", h.indicator.replace('_', " "), h.evidence))
        .collect();

    let added = result.sections.iter().any(|s| s.change == "added")
        || !result.added_imports.is_empty()
        || !result.added_addresses.is_empty()
        || !result.added_indicators.is_empty()
        || result.new_start_section.is_some()
        || result.appended_bytes > 0;
    result.kind = if result.changed_percent > 50.0 {
        ComparisonKind::DifferentProgram
    } else if added {
        ComparisonKind::AddedContent
    } else if result.changed_percent <= 2.0 {
        ComparisonKind::SmallPatch
    } else {
        ComparisonKind::LargeChange
    };
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_patch_is_told_apart_from_added_content() {
        let rules = Path::new(env!("CARGO_MANIFEST_DIR")).join("rules");
        let dir = std::env::temp_dir().join(format!("cot_compare_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let (original, changed) = (dir.join("original.exe"), dir.join("changed.exe"));
        fs::copy(system32("find.exe"), &original).unwrap();
        let clean = fs::read(&original).unwrap();
        let compare = |bytes: &[u8]| {
            fs::write(&changed, bytes).unwrap();
            compare_files(&changed, &original, &rules).unwrap()
        };
        assert_eq!(compare(&clean).kind, ComparisonKind::Identical);

        let code = layout(&clean).unwrap().sections[0].1.start;
        let mut patched = clean.clone();
        patched[code + 64] ^= 0xFF;
        patched[code + 65] ^= 0xFF;
        let result = compare(&patched);
        assert_eq!((result.kind, result.changed_bytes), (ComparisonKind::SmallPatch, 2));
        assert_eq!(result.sections.len(), 1);

        let mut joined = patched.clone();
        joined.extend_from_slice(b"payload from https://evil.example.ru/stage2.bin ");
        let result = compare(&joined);
        assert_eq!(result.kind, ComparisonKind::AddedContent);
        assert!(result.appended_bytes > 0 && result.added_addresses[0].contains("evil.example.ru"), "{result:?}");

        // A renamed section counts as a new one.
        let mut renamed = clean.clone();
        let at = clean.windows(6).position(|w| w == b".rdata").unwrap();
        renamed[at..at + 6].copy_from_slice(b".extra");
        let result = compare(&renamed);
        assert!(result.sections.iter().any(|s| s.name == ".extra" && s.change == "added"));

        fs::copy(system32("notepad.exe"), &changed).unwrap();
        assert_eq!(compare_files(&changed, &original, &rules).unwrap().kind, ComparisonKind::DifferentProgram);
        fs::remove_dir_all(dir).unwrap();
    }
}
