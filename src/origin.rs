//! Where a file was downloaded from, as Windows recorded it in the `Zone.Identifier` stream.

use crate::static_types::FileOrigin;
use std::io::Read;
use std::path::Path;

impl FileOrigin {
    pub fn zone_label(&self) -> &'static str {
        match self.zone {
            0 => "This PC",
            1 => "Local network",
            2 => "Trusted site",
            3 => "Internet",
            4 => "Restricted site",
            _ => "Unknown",
        }
    }
}

/// Web address without login, query and fragment: those often hold personal download tokens, and
/// reports get shared.
fn public_url(raw: &str) -> Option<String> {
    let raw = raw.trim();
    let (scheme, rest) = raw.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let rest = rest.split(['?', '#']).next()?;
    let (host, path) = rest.split_once('/').map_or((rest, None), |(h, p)| (h, Some(p)));
    let host = host.rsplit('@').next().filter(|h| !h.is_empty())?;
    let url = match path {
        Some(path) => format!("{}://{host}/{path}", scheme.to_lowercase()),
        None => format!("{}://{host}", scheme.to_lowercase()),
    };
    Some(url.chars().filter(|c| !c.is_control()).take(300).collect())
}

fn parse(text: &str) -> Option<FileOrigin> {
    let value = |name: &str| {
        text.lines()
            .filter_map(|l| l.split_once('='))
            .find(|(k, _)| k.trim().eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim())
    };
    Some(FileOrigin {
        zone: value("ZoneId")?.parse().ok()?,
        download_url: value("HostUrl").and_then(public_url),
        page_url: value("ReferrerUrl").and_then(public_url),
    })
}

pub fn read(file: &Path) -> Option<FileOrigin> {
    if !cfg!(windows) {
        return None;
    }
    let mut stream = file.as_os_str().to_os_string();
    stream.push(":Zone.Identifier");
    let mut bytes = Vec::new();
    std::fs::File::open(stream).ok()?.take(16 * 1024).read_to_end(&mut bytes).ok()?;
    parse(&String::from_utf8_lossy(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn download_address_is_read_without_personal_tokens() {
        let origin = parse(
            "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://me:pw@games.example/page#top\r\n\
             HostUrl=https://cdn.example/a/setup.exe?token=secret\r\n",
        )
        .unwrap();
        assert_eq!(origin.zone_label(), "Internet");
        assert_eq!(origin.download_url.as_deref(), Some("https://cdn.example/a/setup.exe"));
        assert_eq!(origin.page_url.as_deref(), Some("https://games.example/page"));
        assert_eq!(parse("ZoneId=3\nHostUrl=about:internet").unwrap().download_url, None);
        assert_eq!(parse("nothing here"), None);
    }

    #[cfg(windows)]
    #[test]
    fn the_windows_stream_is_read_from_a_real_file() {
        let file = std::env::temp_dir().join(format!("cot_origin_{}.bin", std::process::id()));
        std::fs::write(&file, b"x").unwrap();
        assert_eq!(read(&file), None);
        // Only NTFS has such streams.
        let stream = format!("{}:Zone.Identifier", file.display());
        if std::fs::write(stream, "[ZoneTransfer]\nZoneId=3\nHostUrl=https://a.example/x.exe").is_ok() {
            assert_eq!(read(&file).unwrap().download_url.as_deref(), Some("https://a.example/x.exe"));
        }
        std::fs::remove_file(file).unwrap();
    }
}
