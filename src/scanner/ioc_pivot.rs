//! Looks up addresses found in a file on ThreatFox, URLhaus and OTX.

use super::*;

/// True when `host` is `domain` or one of its subdomains (`evil-microsoft.com` does not match `microsoft.com`).
pub(super) fn host_in_domain(host: &str, domain: &str) -> bool {
    host.strip_suffix(domain)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

/// Hosts and URLs that say nothing about malware: private addresses, public DNS, OS and certificate services.
pub(super) fn is_benign_pivot_host(s: &str) -> bool {
    const SKIP: &[&str] = &[
        "microsoft.com",
        "windows.com",
        "windows.net",
        "windowsupdate.com",
        "msftncsi.com",
        "msftconnecttest.com",
        "msocsp.com",
        "live.com",
        "w3.org",
        "xmlsoap.org",
        "openxmlformats.org",
        "digicert.com",
        "sectigo.com",
        "usertrust.com",
        "verisign.com",
        "thawte.com",
        "symcb.com",
        "globalsign.com",
        "globalsign.net",
        "entrust.net",
        "comodoca.com",
        "letsencrypt.org",
        "lencr.org",
        "localhost",
        "in-addr.arpa",
        "ip6.arpa",
        "local",
    ];
    let raw = s.trim().to_lowercase();
    let host = if raw.contains("://") || raw.contains('/') {
        match extract_host_from_url(&raw) {
            Some(h) => h,
            None => return true,
        }
    } else {
        raw.trim_end_matches('.').to_string()
    };
    if host.len() < 4 {
        return true;
    }
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        let o = ip.octets();
        let public_dns = matches!(o, [8, 8, 8, 8] | [8, 8, 4, 4] | [1, 1, 1, 1] | [1, 0, 0, 1] | [9, 9, 9, 9]);
        // `6.0.0.0` and friends are version numbers that look like addresses.
        let version_like = o[1..] == [0, 0, 0];
        return public_dns
            || version_like
            || o[0] == 0
            || ip.is_private()
            || ip.is_loopback()
            || ip.is_link_local()
            || ip.is_multicast()
            || ip.is_broadcast()
            || ip.is_documentation();
    }
    SKIP.iter().any(|d| host_in_domain(&host, d))
}

/// Large shared platforms. A malicious file hosted there says nothing about the host itself,
/// so only the full URL is looked up, never the bare domain.
pub(super) fn is_shared_hosting(host: &str) -> bool {
    const SHARED: &[&str] = &[
        "github.com",
        "githubusercontent.com",
        "github.io",
        "gitlab.com",
        "bitbucket.org",
        "sourceforge.net",
        "google.com",
        "googleapis.com",
        "gstatic.com",
        "youtube.com",
        "discord.com",
        "discord.gg",
        "discordapp.com",
        "telegram.org",
        "t.me",
        "steampowered.com",
        "steamcommunity.com",
        "steamstatic.com",
        "epicgames.com",
        "unity3d.com",
        "facebook.com",
        "twitter.com",
        "x.com",
        "reddit.com",
        "pastebin.com",
        "dropbox.com",
        "mediafire.com",
        "mega.nz",
        "amazonaws.com",
        "cloudfront.net",
        "cloudflare.com",
        "akamaihd.net",
        "akamaized.net",
        "mozilla.org",
        "apple.com",
        "adobe.com",
        "gnu.org",
        "wikipedia.org",
    ];
    SHARED.iter().any(|d| host_in_domain(host, d))
}

pub(super) fn is_ipv4_literal(s: &str) -> bool {
    s.trim().parse::<std::net::Ipv4Addr>().is_ok()
}

pub(super) fn extract_host_from_url(url: &str) -> Option<String> {
    let after = url.split_once("://").map_or(url, |(_, r)| r);
    let authority = after.split(['/', '?', '#', '\\']).next().unwrap_or("");
    // Drop `user:password@`, which phishing links use to show a trusted name first.
    let host_port = authority.rsplit('@').next().unwrap_or("");
    let host = host_port
        .split(':')
        .next()
        .unwrap_or("")
        .trim()
        .trim_end_matches('.')
        .to_lowercase();
    (host.contains('.') && host.len() >= 4).then_some(host)
}

/// Collect unique external IPs, domains, and URLs discovered across local triage and sandbox scanners.
pub fn collect_discovered_iocs(
    local: &crate::static_types::LocalStaticReport,
    bundle: &MultiScanBundle,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    #[derive(Default)]
    struct Found {
        ips: Vec<String>,
        domains: Vec<String>,
        urls: Vec<String>,
    }
    impl Found {
        fn push(list: &mut Vec<String>, value: String) {
            if !list.contains(&value) {
                list.push(value);
            }
        }
        fn host(&mut self, raw: &str) {
            let host = raw.trim().trim_end_matches('.').to_lowercase();
            if !host.contains('.') || is_benign_pivot_host(&host) || is_shared_hosting(&host) {
                return;
            }
            if is_ipv4_literal(&host) {
                Self::push(&mut self.ips, host);
            } else {
                Self::push(&mut self.domains, host);
            }
        }
        fn url(&mut self, raw: &str) {
            let url = raw.trim();
            if url.is_empty() || is_benign_pivot_host(url) {
                return;
            }
            Self::push(&mut self.urls, url.to_string());
            if let Some(host) = extract_host_from_url(url) {
                self.host(&host);
            }
        }
    }

    /// Items are plain strings or objects that hold the value under `field`.
    fn values<'a>(v: Option<&'a Value>, field: &'a str) -> impl Iterator<Item = &'a str> {
        v.and_then(|v| v.as_array())
            .into_iter()
            .flatten()
            .filter_map(move |i| i.as_str().or_else(|| i.get(field).and_then(|x| x.as_str())))
    }

    let mut found = Found::default();
    // Addresses a sandbox saw being contacted are the strongest leads, so they come first.
    for intel in bundle.results.iter().filter_map(|r| r.intel.as_ref()) {
        let (rel, beh) = (&intel.relationships, &intel.behaviour_summary);
        for key in ["contacted_ips", "extracted_ips", "contacted_domains", "extracted_domains"] {
            values(rel.get(key), "id").for_each(|h| found.host(h));
        }
        values(beh.get("ip_traffic"), "destination_ip").for_each(|h| found.host(h));
        values(beh.get("dns_lookups"), "hostname").for_each(|h| found.host(h));
        values(rel.get("extracted_urls"), "url").for_each(|u| found.url(u));
        values(beh.get("memory_pattern_urls"), "url").for_each(|u| found.url(u));
    }
    local.ioc_strings.external_ips.iter().for_each(|ip| found.host(ip));
    local.ioc_strings.external_urls.iter().for_each(|u| found.url(u));

    found.ips.truncate(5);
    found.domains.truncate(5);
    found.urls.truncate(4);
    (found.ips, found.domains, found.urls)
}

/// One read-only reputation lookup made while pivoting.
#[derive(Clone)]
pub(super) enum PivotLookup {
    ThreatfoxIoc(String),
    UrlhausHost(String),
    UrlhausUrl(String),
    OtxIndicator(String),
}

#[derive(Clone)]
pub(super) struct PivotEndpoints {
    pub(super) threatfox: String,
    pub(super) abuse_key: String,
    pub(super) otx: String,
    pub(super) otx_key: String,
}

pub(super) async fn run_pivot_lookup(client: Client, ep: PivotEndpoints, lookup: PivotLookup) -> Vec<Value> {
    let abuse = |req: reqwest::RequestBuilder| {
        if ep.abuse_key.is_empty() {
            req
        } else {
            req.header("Auth-Key", &ep.abuse_key)
        }
    };
    let req = match &lookup {
        PivotLookup::ThreatfoxIoc(term) => abuse(
            client
                .post(&ep.threatfox)
                .json(&json!({"query": "search_ioc", "search_term": term})),
        ),
        PivotLookup::UrlhausHost(host) => abuse(
            client
                .post("https://urlhaus-api.abuse.ch/v1/host/")
                .form(&[("host", host.as_str())]),
        ),
        PivotLookup::UrlhausUrl(url) => abuse(
            client
                .post("https://urlhaus-api.abuse.ch/v1/url/")
                .form(&[("url", url.as_str())]),
        ),
        PivotLookup::OtxIndicator(term) => {
            let kind = if is_ipv4_literal(term) { "IPv4" } else { "domain" };
            client
                .get(format!("{}/indicators/{kind}/{term}/general", ep.otx))
                .header("X-OTX-API-KEY", &ep.otx_key)
        }
    };
    let Ok(resp) = req.send().await else { return vec![] };
    if !resp.status().is_success() {
        return vec![];
    }
    let Ok(j) = resp.json::<Value>().await else { return vec![] };
    parse_pivot_reply(&lookup, &j)
}

pub(super) fn parse_pivot_reply(lookup: &PivotLookup, j: &Value) -> Vec<Value> {
    let ok = j.get("query_status").and_then(|v| v.as_str()) == Some("ok");
    match lookup {
        PivotLookup::ThreatfoxIoc(term) if ok => j
            .get("data")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
            .take(4)
            .map(|item| {
                let family = item
                    .get("malware_printable")
                    .or_else(|| item.get("malware"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("ThreatFox IOC");
                json!({
                    "source": "ThreatFox",
                    "ioc": term,
                    "malware": family,
                    "threat_type": item.get("threat_type_desc").and_then(|v| v.as_str()).unwrap_or(""),
                    "confidence": item.get("confidence_level"),
                })
            })
            .collect(),
        PivotLookup::UrlhausHost(host) if ok => {
            // `url_count` arrives as a number or as text.
            let count = j
                .get("url_count")
                .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
                .unwrap_or(1);
            vec![json!({
                "source": "Abuse.ch URLhaus",
                "ioc": host,
                "malware": format!("URLhaus Malicious Host ({count} URLs)"),
                "threat_type": "malware_distribution",
            })]
        }
        PivotLookup::UrlhausUrl(url) if ok => {
            let threat = j.get("threat").and_then(|v| v.as_str()).unwrap_or("malware_download");
            vec![json!({
                "source": "Abuse.ch URLhaus",
                "ioc": url,
                "malware": format!("URLhaus Malicious URL ({threat})"),
                "threat_type": threat,
            })]
        }
        PivotLookup::OtxIndicator(term) => {
            let pulses = j.pointer("/pulse_info/count").and_then(|v| v.as_u64()).unwrap_or(0);
            if pulses == 0 {
                return vec![];
            }
            vec![json!({
                "indicator": term,
                "type": if is_ipv4_literal(term) { "IPv4" } else { "domain" },
                "pulse_count": pulses,
                "top_pulse": j
                    .pointer("/pulse_info/pulses/0/name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("OTX Threat Pulse"),
                "created": j
                    .pointer("/pulse_info/pulses/0/created")
                    .and_then(|v| v.as_str())
                    .unwrap_or(""),
            })]
        }
        _ => vec![],
    }
}

/// Add pivot hits to a scanner result. Hits already recorded by an earlier run (resume, retry)
/// are skipped so they are not counted twice. Returns the hits that were new.
pub(super) fn merge_pivot_hits(
    intel: &mut ScanIntelligence,
    hits: Vec<Value>,
    category: &str,
    label: impl Fn(&Value) -> (String, String),
) -> Vec<Value> {
    let mut known: Vec<Value> = intel
        .relationships
        .get("pivoted_ioc_hits")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let mut new_hits: Vec<Value> = Vec::new();
    for hit in hits {
        if !known.contains(&hit) && !new_hits.contains(&hit) {
            new_hits.push(hit);
        }
    }
    if new_hits.is_empty() {
        return new_hits;
    }

    let mut results = Map::new();
    for (i, hit) in new_hits.iter().enumerate() {
        let (source, text) = label(hit);
        results.insert(
            format!("{source} Pivot #{}", known.len() + i + 1),
            json!({"category": category, "result": text}),
        );
    }
    let cats = &mut intel.categorized_detections;
    for (bucket, entries) in categorize_vt_results(&results).buckets {
        let list = cats.buckets.entry(bucket.clone()).or_default();
        list.extend(entries);
        cats.counts_by_bucket.insert(bucket, list.len());
    }

    intel.found_in_db = true;
    intel.stats.undetected = 0;
    let count = new_hits.len() as u64;
    if category == "malicious" {
        intel.stats.malicious += count;
    } else {
        intel.stats.suspicious += count;
    }
    known.extend(new_hits.iter().cloned());
    if !intel.relationships.is_object() {
        intel.relationships = json!({});
    }
    intel.relationships["pivoted_ioc_hits"] = Value::Array(known);
    new_hits
}

pub(super) fn hit_str<'a>(hit: &'a Value, key: &str) -> &'a str {
    hit.get(key).and_then(|v| v.as_str()).unwrap_or("")
}

/// Replace the previous pivot note, so a resumed scan does not collect several of them.
pub(super) fn set_pivot_note(intel: &mut ScanIntelligence, note: String) {
    intel.enrichment_notes.retain(|n| !n.starts_with("IOC Pivot checked"));
    intel.enrichment_notes.push(note);
}

/// Pivot discovered contacted IPs, domains, and URLs against ThreatFox, Abuse.ch URLhaus, and AlienVault OTX
/// so newly packed/unseen malware can still be caught via its C2 infrastructure!
/// Returns the providers whose results were updated with pivot telemetry.
pub async fn pivot_iocs_for_bundle<F>(
    cfg: &AppConfig,
    local: &crate::static_types::LocalStaticReport,
    bundle: &mut MultiScanBundle,
    mut status_cb: F,
) -> Vec<ScannerProvider>
where
    F: FnMut(&str),
{
    let (ips, domains, urls) = collect_discovered_iocs(local, bundle);
    let hosts: Vec<String> = ips.into_iter().chain(domains).collect();
    if hosts.is_empty() && urls.is_empty() {
        return vec![];
    }

    let answered = |p: ScannerProvider| {
        bundle.results.iter().any(|r| r.provider == p && r.intel.is_some())
    };
    let has_tf = answered(ScannerProvider::Threatfox);
    let has_otx =
        answered(ScannerProvider::Otx) && !cfg.scanners.otx.api_key.trim().is_empty() && !hosts.is_empty();
    if !has_tf && !has_otx {
        return vec![];
    }

    let Ok(client) = Client::builder()
        .timeout(Duration::from_secs(12))
        .user_agent(concat!("CrackOrTrap/", env!("CARGO_PKG_VERSION")))
        .build()
    else {
        return vec![];
    };
    status_cb(&format!(
        "Pivoting {} discovered IP/domain/URL IOCs across ThreatFox, URLhaus & OTX...",
        hosts.len() + urls.len()
    ));

    let own_tf_key = cfg.scanners.threatfox.api_key.trim();
    let endpoints = PivotEndpoints {
        threatfox: cfg.scanners.threatfox.effective_url(ScannerProvider::Threatfox),
        abuse_key: if own_tf_key.is_empty() {
            shared_abusech_key(cfg)
        } else {
            own_tf_key.to_string()
        },
        otx: cfg.scanners.otx.effective_url(ScannerProvider::Otx),
        otx_key: cfg.scanners.otx.api_key.trim().to_string(),
    };

    let mut lookups: Vec<PivotLookup> = Vec::new();
    if has_tf {
        for h in &hosts {
            lookups.push(PivotLookup::ThreatfoxIoc(h.clone()));
            lookups.push(PivotLookup::UrlhausHost(h.clone()));
        }
        lookups.extend(urls.iter().cloned().map(PivotLookup::UrlhausUrl));
    }
    if has_otx {
        lookups.extend(hosts.iter().cloned().map(PivotLookup::OtxIndicator));
    }

    // Run the lookups side by side, a few at a time to stay polite to the free APIs.
    let limit = Arc::new(tokio::sync::Semaphore::new(6));
    let mut tasks = tokio::task::JoinSet::new();
    for (idx, lookup) in lookups.into_iter().enumerate() {
        let (client, endpoints, limit) = (client.clone(), endpoints.clone(), limit.clone());
        let is_otx = matches!(lookup, PivotLookup::OtxIndicator(_));
        tasks.spawn(async move {
            let _slot = limit.acquire_owned().await;
            (idx, is_otx, run_pivot_lookup(client, endpoints, lookup).await)
        });
    }
    let mut replies: Vec<(usize, bool, Vec<Value>)> = Vec::new();
    while let Some(done) = tasks.join_next().await {
        replies.extend(done.ok());
    }
    replies.sort_by_key(|(idx, _, _)| *idx);
    let (otx, abuse): (Vec<_>, Vec<_>) = replies.into_iter().partition(|(_, is_otx, _)| *is_otx);
    let flatten = |list: Vec<(usize, bool, Vec<Value>)>| list.into_iter().flat_map(|(_, _, h)| h).collect();
    let (otx_hits, abuse_hits): (Vec<Value>, Vec<Value>) = (flatten(otx), flatten(abuse));

    let mut updated = Vec::new();
    for run in &mut bundle.results {
        let provider = run.provider;
        let Some(intel) = run.intel.as_mut() else { continue };
        if has_tf && provider == ScannerProvider::Threatfox {
            set_pivot_note(
                intel,
                format!(
                    "IOC Pivot checked {} contacted IP/domain/URL(s) across ThreatFox & URLhaus ({} hit(s)).",
                    hosts.len() + urls.len(),
                    abuse_hits.len()
                ),
            );
            let new_hits = merge_pivot_hits(intel, abuse_hits.clone(), "malicious", |h| {
                (
                    hit_str(h, "source").to_string(),
                    format!("{} [{}]", hit_str(h, "malware"), hit_str(h, "ioc")),
                )
            });
            if let Some(first) = new_hits.first() {
                intel
                    .popular_threat_label
                    .get_or_insert_with(|| format!("C2 Pivot: {}", hit_str(first, "malware")));
                updated.push(provider);
            }
        } else if has_otx && provider == ScannerProvider::Otx {
            set_pivot_note(
                intel,
                format!(
                    "IOC Pivot checked {} contacted IP/domain(s) on AlienVault OTX ({} with pulses).",
                    hosts.len(),
                    otx_hits.len()
                ),
            );
            let describe = |h: &Value| {
                let pulses = h.get("pulse_count").and_then(|v| v.as_u64()).unwrap_or(0);
                format!("{pulses} pulse(s) — {}", hit_str(h, "top_pulse"))
            };
            let new_hits = merge_pivot_hits(intel, otx_hits.clone(), "suspicious", |h| {
                ("OTX".into(), format!("{}: {}", hit_str(h, "indicator"), describe(h)))
            });
            if !new_hits.is_empty() {
                for h in &new_hits {
                    intel.community_comments.push(json!({
                        "date": hit_str(h, "created"),
                        "text": format!(
                            "OTX {} Pivot ({}): {}",
                            hit_str(h, "type"), hit_str(h, "indicator"), describe(h)
                        ),
                    }));
                }
                let count = new_hits.len();
                intel.popular_threat_label.get_or_insert_with(|| {
                    format!("IP/Domain Pivot: {count} indicator(s) in OTX pulses")
                });
                updated.push(provider);
            }
        }
    }
    updated
}
