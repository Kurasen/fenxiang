mod common;

use common::TempDir;
use fenxiang_core::update::{
    HttpResponseData, PublishVariant, ReleaseHttpClient, ReleaseUpdateClient, ReleaseUpdateInfo,
    UpdateError, UpdateTransportError, Version,
};
use std::cell::RefCell;
use std::fs;
use std::path::Path;

fn release_json(
    tag_name: &str,
    name: Option<&str>,
    body: Option<&str>,
    html_url: Option<&str>,
    draft: bool,
    prerelease: bool,
    assets: &[(&str, &str)],
) -> String {
    let json_string = |v: Option<&str>| match v {
        None => "null".to_string(),
        Some(s) => format!("\"{}\"", s),
    };
    let mut s = String::from("{");
    s.push_str(&format!("\"tag_name\": \"{}\",", tag_name));
    s.push_str(&format!("\"name\": {},", json_string(name)));
    s.push_str(&format!("\"body\": {},", json_string(body)));
    s.push_str(&format!("\"html_url\": {},", json_string(html_url)));
    s.push_str(&format!("\"draft\": {},", if draft { "true" } else { "false" }));
    s.push_str(&format!(
        "\"prerelease\": {},",
        if prerelease { "true" } else { "false" }
    ));
    s.push_str("\"assets\": [");
    for (i, (asset_name, url)) in assets.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&format!(
            "{{\"name\": \"{}\", \"browser_download_url\": \"{}\"}}",
            asset_name, url
        ));
    }
    s.push_str("]}");
    s
}

#[test]
fn try_parse_semver_accepts_normalized_and_prerelease_forms() {
    assert_eq!(
        Some(Version::new(0, 3, 2)),
        ReleaseUpdateClient::try_parse_semver(Some("v0.3.2"))
    );
    assert_eq!(
        Some(Version::new(0, 3, 2)),
        ReleaseUpdateClient::try_parse_semver(Some("0.3.2.0"))
    );
    assert_eq!(
        Some(Version::new(0, 10, 0)),
        ReleaseUpdateClient::try_parse_semver(Some("0.10.0+abc123"))
    );
    assert_eq!(
        Some(Version::new(1, 2, 3)),
        ReleaseUpdateClient::try_parse_semver(Some("1.2.3-rc.1"))
    );
    assert_eq!(None, ReleaseUpdateClient::try_parse_semver(Some("")));
    assert_eq!(None, ReleaseUpdateClient::try_parse_semver(Some("abc")));
    assert_eq!(None, ReleaseUpdateClient::try_parse_semver(None));
}

#[test]
fn try_parse_semver_version_comparison_respects_numeric_ordering() {
    let a = ReleaseUpdateClient::try_parse_semver(Some("0.10.0")).unwrap();
    let b = ReleaseUpdateClient::try_parse_semver(Some("0.3.9")).unwrap();
    assert!(a > b);
}

#[test]
fn is_trusted_download_url_allows_approved_github_hosts() {
    assert!(ReleaseUpdateClient::is_trusted_download_url(Some(
        "https://github.com/ahuaiab/fenxiang/releases/download/v0.3.3/Fenxiang-0.3.3-win-x64-fdd.exe"
    )));
    assert!(ReleaseUpdateClient::is_trusted_download_url(Some(
        "https://objects.githubusercontent.com/github-production-release-asset-2e65be/Fenxiang.exe"
    )));
    assert!(ReleaseUpdateClient::is_trusted_download_url(Some(
        "https://release-assets.githubusercontent.com/asset/Fenxiang.exe"
    )));
    assert!(ReleaseUpdateClient::is_trusted_download_url(Some(
        "https://github-releases.githubusercontent.com/asset/Fenxiang.exe"
    )));
}

#[test]
fn is_trusted_download_url_rejects_untrusted_or_insecure_urls() {
    assert!(!ReleaseUpdateClient::is_trusted_download_url(Some(
        "http://github.com/ahuaiab/fenxiang/releases/download/v0.3.3/Fenxiang.exe"
    )));
    assert!(!ReleaseUpdateClient::is_trusted_download_url(Some(
        "https://github.com/other/repo/releases/download/v0.3.3/Fenxiang.exe"
    )));
    assert!(!ReleaseUpdateClient::is_trusted_download_url(Some(
        "https://evil.example.com/Fenxiang.exe"
    )));
    assert!(!ReleaseUpdateClient::is_trusted_download_url(Some("not a url")));
    assert!(!ReleaseUpdateClient::is_trusted_download_url(None));
}

#[test]
fn parse_latest_release_json_prefers_fdd_variant() {
    let json = release_json(
        "v0.3.3",
        None,
        None,
        None,
        false,
        false,
        &[
            (
                "SHA256SUMS.txt",
                "https://github.com/ahuaiab/fenxiang/releases/download/v0.3.3/SHA256SUMS.txt",
            ),
            (
                "Fenxiang-0.3.3-win-x64-standalone.exe",
                "https://github.com/ahuaiab/fenxiang/releases/download/v0.3.3/Fenxiang-0.3.3-win-x64-standalone.exe",
            ),
            (
                "Fenxiang-0.3.3-win-x64-fdd.exe",
                "https://github.com/ahuaiab/fenxiang/releases/download/v0.3.3/Fenxiang-0.3.3-win-x64-fdd.exe",
            ),
        ],
    );
    let result =
        ReleaseUpdateClient::parse_latest_release_json(&json, PublishVariant::Fdd).unwrap();
    assert_eq!("Fenxiang-0.3.3-win-x64-fdd.exe", result.asset_name);
    assert_eq!(Version::new(0, 3, 3), result.version);
    assert_eq!(
        Some("https://github.com/ahuaiab/fenxiang/releases/download/v0.3.3/SHA256SUMS.txt".to_string()),
        result.checksums_download_url
    );
}

#[test]
fn parse_latest_release_json_prefers_standalone_variant() {
    let json = release_json(
        "v0.3.3",
        None,
        None,
        None,
        false,
        false,
        &[
            (
                "SHA256SUMS.txt",
                "https://github.com/ahuaiab/fenxiang/releases/download/v0.3.3/SHA256SUMS.txt",
            ),
            (
                "Fenxiang-0.3.3-win-x64-fdd.exe",
                "https://github.com/ahuaiab/fenxiang/releases/download/v0.3.3/Fenxiang-0.3.3-win-x64-fdd.exe",
            ),
            (
                "Fenxiang-0.3.3-win-x64-standalone.exe",
                "https://github.com/ahuaiab/fenxiang/releases/download/v0.3.3/Fenxiang-0.3.3-win-x64-standalone.exe",
            ),
        ],
    );
    let result = ReleaseUpdateClient::parse_latest_release_json(&json, PublishVariant::Standalone)
        .unwrap();
    assert_eq!("Fenxiang-0.3.3-win-x64-standalone.exe", result.asset_name);
}

#[test]
fn parse_latest_release_json_missing_preferred_falls_back_to_first_exe() {
    let json = release_json(
        "v0.3.3",
        None,
        None,
        None,
        false,
        false,
        &[
            (
                "SHA256SUMS.txt",
                "https://github.com/ahuaiab/fenxiang/releases/download/v0.3.3/SHA256SUMS.txt",
            ),
            (
                "Fenxiang-0.3.3-win-x64-standalone.exe",
                "https://github.com/ahuaiab/fenxiang/releases/download/v0.3.3/Fenxiang-0.3.3-win-x64-standalone.exe",
            ),
        ],
    );
    let result =
        ReleaseUpdateClient::parse_latest_release_json(&json, PublishVariant::Fdd).unwrap();
    assert_eq!("Fenxiang-0.3.3-win-x64-standalone.exe", result.asset_name);
}

#[test]
fn parse_latest_release_json_draft_release_returns_null() {
    let json = release_json(
        "v0.3.3",
        None,
        None,
        None,
        true,
        false,
        &[(
            "Fenxiang-0.3.3-win-x64-fdd.exe",
            "https://github.com/ahuaiab/fenxiang/releases/download/v0.3.3/Fenxiang-0.3.3-win-x64-fdd.exe",
        )],
    );
    assert!(ReleaseUpdateClient::parse_latest_release_json(&json, PublishVariant::Fdd).is_none());
}

#[test]
fn parse_latest_release_json_prerelease_release_returns_null() {
    let json = release_json(
        "v0.3.3",
        None,
        None,
        None,
        false,
        true,
        &[(
            "Fenxiang-0.3.3-win-x64-fdd.exe",
            "https://github.com/ahuaiab/fenxiang/releases/download/v0.3.3/Fenxiang-0.3.3-win-x64-fdd.exe",
        )],
    );
    assert!(ReleaseUpdateClient::parse_latest_release_json(&json, PublishVariant::Fdd).is_none());
}

#[test]
fn parse_latest_release_json_untrusted_domain_returns_null() {
    let json = release_json(
        "v0.3.3",
        None,
        None,
        None,
        false,
        false,
        &[(
            "Fenxiang-0.3.3-win-x64-fdd.exe",
            "https://evil.example.com/Fenxiang-0.3.3-win-x64-fdd.exe",
        )],
    );
    assert!(ReleaseUpdateClient::parse_latest_release_json(&json, PublishVariant::Fdd).is_none());
}

#[test]
fn try_find_expected_sha256_parses_standard_double_space_format() {
    let name = "Fenxiang-0.3.3-win-x64-fdd.exe";
    let line = format!(
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff  {}\n",
        name
    );
    let sha = ReleaseUpdateClient::try_find_expected_sha256(&line, name).unwrap();
    assert_eq!(
        "00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF",
        sha
    );
}

#[test]
fn try_find_expected_sha256_parses_binary_star_format() {
    let name = "Fenxiang-0.3.3-win-x64-fdd.exe";
    let line = format!(
        "112233445566778899aabbccddeeff00112233445566778899aabbccddeeff11  *{}\n",
        name
    );
    let sha = ReleaseUpdateClient::try_find_expected_sha256(&line, name).unwrap();
    assert_eq!(
        "112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF11",
        sha
    );
}

#[test]
fn try_find_expected_sha256_matches_file_name_with_path_prefix() {
    let name = "Fenxiang-0.3.3-win-x64-fdd.exe";
    let line = format!(
        "2233445566778899aabbccddeeff00112233445566778899aabbccddeeff2233  releases/download/v0.3.3/{}\n",
        name
    );
    let sha = ReleaseUpdateClient::try_find_expected_sha256(&line, name).unwrap();
    assert_eq!(
        "2233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF2233",
        sha
    );
}

#[test]
fn try_find_expected_sha256_rejects_illegal_hash_lengths() {
    let name = "Fenxiang-0.3.3-win-x64-fdd.exe";
    let too_short = format!("{}  {}\n", "a".repeat(63), name);
    let too_long = format!("{}  {}\n", "a".repeat(65), name);
    assert!(ReleaseUpdateClient::try_find_expected_sha256(&too_short, name).is_none());
    assert!(ReleaseUpdateClient::try_find_expected_sha256(&too_long, name).is_none());
}

#[test]
fn try_find_expected_sha256_missing_entry_returns_false() {
    let name = "Fenxiang-0.3.3-win-x64-fdd.exe";
    let line = format!(
        "33445566778899aabbccddeeff00112233445566778899aabbccddeeff3344  SomeOtherAsset.exe\n"
    );
    assert!(ReleaseUpdateClient::try_find_expected_sha256(&line, name).is_none());
}

// ---- Injected fake HTTP client tests ---------------------------------------

struct FakeClient {
    responses: RefCell<Vec<Result<HttpResponseData, UpdateTransportError>>>,
    requests: RefCell<Vec<(String, Option<String>, Option<String>)>>,
}

impl FakeClient {
    fn new(responses: Vec<Result<HttpResponseData, UpdateTransportError>>) -> Self {
        Self {
            responses: RefCell::new(responses),
            requests: RefCell::new(Vec::new()),
        }
    }
}

impl ReleaseHttpClient for FakeClient {
    fn get(
        &self,
        url: &str,
        user_agent: Option<&str>,
        accept: Option<&str>,
    ) -> Result<HttpResponseData, UpdateTransportError> {
        self.requests.borrow_mut().push((
            url.to_string(),
            user_agent.map(|s| s.to_string()),
            accept.map(|s| s.to_string()),
        ));
        let mut responses = self.responses.borrow_mut();
        if responses.is_empty() {
            Err(UpdateTransportError::Network("no response".to_string()))
        } else {
            responses.remove(0)
        }
    }
}

#[test]
fn check_latest_with_fake_client_reports_update_and_headers() {
    let json = release_json(
        "v0.4.0",
        Some("Fenxiang 0.4.0"),
        Some("notes"),
        Some("https://github.com/ahuaiab/fenxiang/releases/tag/v0.4.0"),
        false,
        false,
        &[(
            "Fenxiang-0.4.0-win-x64-fdd.exe",
            "https://github.com/ahuaiab/fenxiang/releases/download/v0.4.0/Fenxiang-0.4.0-win-x64-fdd.exe",
        )],
    );
    let client = FakeClient::new(vec![Ok(HttpResponseData {
        bytes: json.into_bytes(),
        content_length: None,
    })]);
    let result = ReleaseUpdateClient::check_latest(
        &client,
        Version::new(0, 3, 3),
        PublishVariant::Fdd,
        None,
    );
    assert!(result.has_update);
    assert_eq!(Version::new(0, 3, 3), result.current_version);
    assert_eq!("Fenxiang 0.4.0", result.latest.unwrap().release_name);
    let requests = client.requests.borrow();
    assert_eq!(1, requests.len());
    assert_eq!("https://api.github.com/repos/ahuaiab/fenxiang/releases/latest", requests[0].0);
    assert_eq!(Some("Fenxiang/0.3.3".to_string()), requests[0].1);
    assert_eq!(
        Some("application/vnd.github+json".to_string()),
        requests[0].2
    );
}

#[test]
fn check_latest_with_fake_client_maps_timeout_and_network_errors() {
    let timeout_client = FakeClient::new(vec![Err(UpdateTransportError::Timeout)]);
    let result = ReleaseUpdateClient::check_latest(
        &timeout_client,
        Version::new(0, 3, 3),
        PublishVariant::Fdd,
        None,
    );
    assert!(!result.has_update);
    assert_eq!(Some("更新检查超时，请稍后重试。".to_string()), result.error_message);

    let network_client = FakeClient::new(vec![Err(UpdateTransportError::Network("down".to_string()))]);
    let result = ReleaseUpdateClient::check_latest(
        &network_client,
        Version::new(0, 3, 3),
        PublishVariant::Fdd,
        None,
    );
    assert!(!result.has_update);
    assert_eq!(
        Some("无法连接到更新服务器，请检查网络后重试。".to_string()),
        result.error_message
    );

    let empty_client = FakeClient::new(vec![Ok(HttpResponseData {
        bytes: b"{}".to_vec(),
        content_length: None,
    })]);
    let result = ReleaseUpdateClient::check_latest(
        &empty_client,
        Version::new(0, 3, 3),
        PublishVariant::Fdd,
        None,
    );
    assert!(!result.has_update);
    assert_eq!(
        Some("未找到可用的正式发布版本。".to_string()),
        result.error_message
    );
}

#[test]
fn download_and_verify_with_fake_client_checks_pe_size_and_sha256() {
    let temp = TempDir::new();
    let pe_bytes = vec![0x4Du8, 0x5A, 0x01, 0x02, 0x03];
    let digest = {
        use sha2::Digest;
        let mut hasher = sha2::Sha256::new();
        hasher.update(&pe_bytes);
        format!("{:x}", hasher.finalize()).to_uppercase()
    };
    let checksums = format!("{}  Fenxiang-0.3.3-win-x64-fdd.exe\n", digest.to_lowercase());
    let asset_url = "https://github.com/ahuaiab/fenxiang/releases/download/v0.3.3/Fenxiang-0.3.3-win-x64-fdd.exe";
    let checksums_url =
        "https://github.com/ahuaiab/fenxiang/releases/download/v0.3.3/SHA256SUMS.txt";
    let release = ReleaseUpdateInfo {
        version: Version::new(0, 3, 3),
        tag_name: "v0.3.3".to_string(),
        release_name: "v0.3.3".to_string(),
        release_notes: String::new(),
        html_url: String::new(),
        asset_name: "Fenxiang-0.3.3-win-x64-fdd.exe".to_string(),
        asset_download_url: asset_url.to_string(),
        checksums_download_url: Some(checksums_url.to_string()),
        asset_size_bytes: pe_bytes.len() as i64,
    };
    let client = FakeClient::new(vec![
        Ok(HttpResponseData {
            bytes: pe_bytes.clone(),
            content_length: Some(pe_bytes.len() as u64),
        }),
        Ok(HttpResponseData {
            bytes: checksums.into_bytes(),
            content_length: None,
        }),
    ]);
    let mut progress_items = Vec::new();
    let path = ReleaseUpdateClient::download_and_verify(
        &client,
        &release,
        &temp.path(),
        Some(&mut |p| progress_items.push(p)),
    )
    .unwrap();
    assert_eq!(Path::new(&temp.path()).join(&release.asset_name).to_string_lossy(), path);
    assert_eq!(pe_bytes, fs::read(&path).unwrap());
    assert!(!Path::new(&format!("{}.part", path)).exists());
    assert_eq!(1, progress_items.len());
    assert_eq!(pe_bytes.len() as i64, progress_items[0].bytes_received);
}

#[test]
fn download_and_verify_with_fake_client_rejects_checksum_mismatch_and_removes_part() {
    let temp = TempDir::new();
    let pe_bytes = vec![0x4Du8, 0x5A, 0x00, 0xFF];
    let wrong_hash = "0".repeat(64);
    let checksums = format!(
        "{}  Fenxiang-0.3.3-win-x64-fdd.exe\n",
        wrong_hash
    );
    let release = ReleaseUpdateInfo {
        version: Version::new(0, 3, 3),
        tag_name: "v0.3.3".to_string(),
        release_name: "v0.3.3".to_string(),
        release_notes: String::new(),
        html_url: String::new(),
        asset_name: "Fenxiang-0.3.3-win-x64-fdd.exe".to_string(),
        asset_download_url: "https://github.com/ahuaiab/fenxiang/releases/download/v0.3.3/Fenxiang-0.3.3-win-x64-fdd.exe".to_string(),
        checksums_download_url: Some(
            "https://github.com/ahuaiab/fenxiang/releases/download/v0.3.3/SHA256SUMS.txt"
                .to_string(),
        ),
        asset_size_bytes: 0,
    };
    let client = FakeClient::new(vec![
        Ok(HttpResponseData {
            bytes: pe_bytes,
            content_length: None,
        }),
        Ok(HttpResponseData {
            bytes: checksums.into_bytes(),
            content_length: None,
        }),
    ]);
    let err = ReleaseUpdateClient::download_and_verify(&client, &release, &temp.path(), None)
        .unwrap_err();
    assert!(matches!(err, UpdateError::InvalidData(ref m) if m.contains("SHA256 does not match")));
    let part = Path::new(&temp.path()).join(format!("{}.part", release.asset_name));
    assert!(!part.exists());
}
