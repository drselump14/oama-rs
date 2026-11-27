use anyhow::{Context, Result};
use std::time::Duration;

use crate::config::{HttpMethod, ParamsMode};

pub type Params<'a> = Vec<(&'a str, Option<String>)>;

fn client() -> Result<reqwest::blocking::Client> {
    Ok(reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(60))
        .user_agent(concat!("oama/", env!("CARGO_PKG_VERSION")))
        .build()?)
}

/// Send params (None values dropped). Returns the body whatever the HTTP status,
/// since OAuth servers report errors as JSON bodies on 4xx.
pub fn send(method: HttpMethod, mode: ParamsMode, url: &str, params: &Params) -> Result<String> {
    let ps: Vec<(&str, &str)> = params.iter().filter_map(|(k, v)| v.as_deref().map(|v| (*k, v))).collect();
    let c = client()?;
    let rb = match method {
        HttpMethod::POST => c.post(url),
        HttpMethod::GET => c.get(url),
    };
    let rb = match mode {
        ParamsMode::RequestBody => {
            let m: serde_json::Map<String, serde_json::Value> =
                ps.iter().map(|(k, v)| (k.to_string(), serde_json::Value::from(*v))).collect();
            rb.json(&m)
        }
        ParamsMode::RequestBodyForm => rb.form(&ps),
        ParamsMode::QueryString => rb.query(&ps),
    };
    let resp = rb.send().with_context(|| format!("request to {url} failed"))?;
    resp.text().context("reading response body failed")
}

/// Build `url?query` for a browser redirect.
pub fn url_with_query(url: &str, params: &Params) -> Result<String> {
    let mut u = url::Url::parse(url).with_context(|| format!("invalid URL: {url}"))?;
    {
        let mut q = u.query_pairs_mut();
        for (k, v) in params {
            if let Some(v) = v {
                q.append_pair(k, v);
            }
        }
    }
    Ok(u.into())
}
