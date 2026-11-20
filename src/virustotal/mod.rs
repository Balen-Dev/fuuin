//! VirusTotal hash lookup client. Only the SHA-256 is sent; never the file.

use std::time::Duration;

pub mod model;

pub use model::{Detection, Report, parse_report};

/// Result of asking VirusTotal about a hash.
#[derive(Debug, Clone, PartialEq)]
pub enum VtOutcome {
    Found(Report),
    Unknown,
    BadKey,
    RateLimited { retry_after_secs: Option<u64> },
    Network(String),
}

/// Maps an HTTP status to an outcome; `None` means "parse the body".
pub fn classify_status(status: u16, retry_after: Option<u64>) -> Option<VtOutcome> {
    match status {
        200 => None,
        404 => Some(VtOutcome::Unknown),
        401 | 403 => Some(VtOutcome::BadKey),
        429 => Some(VtOutcome::RateLimited {
            retry_after_secs: retry_after,
        }),
        other => Some(VtOutcome::Network(format!("unexpected status {other}"))),
    }
}

/// Looks up a SHA-256 on VirusTotal. The API key is never logged or put in errors.
pub async fn lookup(key: &str, sha256: &str) -> VtOutcome {
    let url = format!("https://www.virustotal.com/api/v3/files/{sha256}");
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
    {
        Ok(c) => c,
        Err(e) => return VtOutcome::Network(e.without_url().to_string()),
    };
    let resp = match client.get(url).header("x-apikey", key).send().await {
        Ok(r) => r,
        Err(e) => return VtOutcome::Network(e.without_url().to_string()),
    };
    let retry_after = resp
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok());
    if let Some(outcome) = classify_status(resp.status().as_u16(), retry_after) {
        return outcome;
    }
    match resp.text().await {
        Ok(body) => match parse_report(&body) {
            Ok(report) => VtOutcome::Found(report),
            Err(e) => VtOutcome::Network(format!("could not parse response: {e}")),
        },
        Err(e) => VtOutcome::Network(e.without_url().to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_statuses() {
        assert_eq!(classify_status(404, None), Some(VtOutcome::Unknown));
        assert_eq!(classify_status(401, None), Some(VtOutcome::BadKey));
        assert_eq!(classify_status(403, None), Some(VtOutcome::BadKey));
        assert_eq!(
            classify_status(429, None),
            Some(VtOutcome::RateLimited {
                retry_after_secs: None
            })
        );
        assert_eq!(
            classify_status(429, Some(30)),
            Some(VtOutcome::RateLimited {
                retry_after_secs: Some(30)
            })
        );
        assert_eq!(classify_status(200, None), None);
    }

    #[test]
    fn other_statuses_are_network_errors() {
        assert_eq!(
            classify_status(500, None),
            Some(VtOutcome::Network("unexpected status 500".into()))
        );
    }
}
