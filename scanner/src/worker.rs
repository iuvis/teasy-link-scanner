use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::json;
use std::time::Duration;

#[derive(Deserialize)]
pub struct PageResult {
    pub chain: Vec<Hop>,
    pub stop: Option<String>,
    #[serde(rename = "final")]
    pub final_page: Option<FinalPage>,
    #[serde(default)]
    pub scripts: Vec<Script>,
    pub error: Option<String>,
}

#[derive(Deserialize)]
pub struct Hop {
    pub url: String,
    pub status: u16,
    pub location: String,
}

#[derive(Deserialize)]
pub struct FinalPage {
    pub url: String,
    pub status: u16,
    pub content_type: String,
    pub content_disposition: Option<String>,
    pub body: String,
    pub truncated: bool,
}

#[derive(Deserialize)]
pub struct Script {
    pub url: String,
    pub status: u16,
    pub body: String,
    pub truncated: bool,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Deserialize)]
struct ResolveResult {
    resolved: Vec<Resolved>,
}

#[derive(Deserialize)]
pub struct Resolved {
    pub url: String,
    pub status: u16,
    pub location: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

/// The scanner never fetches user URLs itself — every request to a scanned site goes through the Worker.
pub struct Worker {
    client: reqwest::Client,
    url: String,
    key: String,
}

impl Worker {
    pub fn new(url: String, key: String) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(60))
            .build()
            .expect("http client");
        Self { client, url, key }
    }

    async fn call<T: DeserializeOwned>(&self, body: serde_json::Value) -> Result<T, String> {
        let res = self
            .client
            .post(&self.url)
            .header("X-Scan-Key", &self.key)
            .json(&body)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !res.status().is_success() {
            return Err(format!("worker responded {}", res.status()));
        }
        res.json::<T>().await.map_err(|e| e.to_string())
    }

    pub async fn page(&self, url: &str, ua: &str) -> Result<PageResult, String> {
        self.call(json!({ "action": "page", "url": url, "ua": ua })).await
    }

    pub async fn resolve(&self, urls: &[String], ua: &str) -> Result<Vec<Resolved>, String> {
        let r: ResolveResult = self.call(json!({ "action": "resolve", "urls": urls, "ua": ua })).await?;
        Ok(r.resolved)
    }
}
