use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::log;

pub const DEFAULT_CONFIG_ARG: &str = "~/.config/oama/config.yaml";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "tag", content = "contents")]
#[allow(clippy::upper_case_acronyms)]
pub enum Encryption {
    GPG(String),
    KEYRING,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[allow(clippy::upper_case_acronyms)]
pub enum HttpMethod {
    POST,
    GET,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum ParamsMode {
    RequestBody,
    RequestBodyForm,
    QueryString,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceApi {
    pub auth_endpoint: Option<String>,
    pub auth_http_method: Option<HttpMethod>,
    pub auth_params_mode: Option<ParamsMode>,
    pub token_endpoint: Option<String>,
    pub token_http_method: Option<HttpMethod>,
    pub token_params_mode: Option<ParamsMode>,
    pub auth_scope: Option<String>,
    pub redirect_uri: Option<String>,
    pub tenant: Option<String>,
    pub access_type: Option<String>,
    pub prompt: Option<String>,
    pub client_id: Option<String>,
    pub client_id_cmd: Option<String>,
    pub client_secret: Option<String>,
    pub client_secret_cmd: Option<String>,
}

impl ServiceApi {
    fn defaults() -> Self {
        ServiceApi {
            auth_http_method: Some(HttpMethod::POST),
            auth_params_mode: Some(ParamsMode::QueryString),
            token_http_method: Some(HttpMethod::POST),
            token_params_mode: Some(ParamsMode::RequestBody),
            ..Default::default()
        }
    }

    fn builtin(name: &str) -> Option<Self> {
        let s = |x: &str| Some(x.to_string());
        match name {
            "google" => Some(ServiceApi {
                auth_endpoint: s("https://accounts.google.com/o/oauth2/auth"),
                token_endpoint: s("https://accounts.google.com/o/oauth2/token"),
                auth_scope: s("https://mail.google.com/"),
                access_type: s("offline"),
                prompt: s("consent"),
                ..Self::defaults()
            }),
            "microsoft" => Some(ServiceApi {
                auth_endpoint: s("https://login.microsoftonline.com/common/oauth2/v2.0/devicecode"),
                auth_http_method: Some(HttpMethod::GET),
                token_params_mode: Some(ParamsMode::RequestBodyForm),
                token_endpoint: s("https://login.microsoftonline.com/common/oauth2/v2.0/token"),
                auth_scope: s("https://outlook.office.com/IMAP.AccessAsUser.All \
                     https://outlook.office.com/POP.AccessAsUser.All \
                     https://outlook.office.com/SMTP.Send offline_access"),
                tenant: s("common"),
                ..Self::defaults()
            }),
            _ => None,
        }
    }

    /// Config values win; client id/secret come only from config.
    fn merge(def: ServiceApi, cfg: &ServiceApi) -> ServiceApi {
        let c = cfg.clone();
        ServiceApi {
            auth_endpoint: c.auth_endpoint.or(def.auth_endpoint),
            auth_http_method: c.auth_http_method.or(def.auth_http_method),
            auth_params_mode: c.auth_params_mode.or(def.auth_params_mode),
            token_endpoint: c.token_endpoint.or(def.token_endpoint),
            token_http_method: c.token_http_method.or(def.token_http_method),
            token_params_mode: c.token_params_mode.or(def.token_params_mode),
            auth_scope: c.auth_scope.or(def.auth_scope),
            redirect_uri: c.redirect_uri.or(def.redirect_uri),
            tenant: c.tenant.or(def.tenant),
            access_type: c.access_type.or(def.access_type),
            prompt: c.prompt.or(def.prompt),
            client_id: c.client_id,
            client_id_cmd: c.client_id_cmd,
            client_secret: c.client_secret,
            client_secret_cmd: c.client_secret_cmd,
        }
    }

    pub fn auth_endpoint(&self) -> Result<&str> {
        self.auth_endpoint.as_deref().ok_or_else(|| anyhow!("auth_endpoint is not configured"))
    }

    pub fn token_endpoint(&self) -> Result<&str> {
        self.token_endpoint.as_deref().ok_or_else(|| anyhow!("token_endpoint is not configured"))
    }

    pub fn token_method(&self) -> HttpMethod {
        self.token_http_method.unwrap_or(HttpMethod::POST)
    }

    pub fn token_mode(&self) -> ParamsMode {
        self.token_params_mode.unwrap_or(ParamsMode::RequestBody)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Configuration {
    pub encryption: Encryption,
    #[serde(default)]
    pub services: BTreeMap<String, ServiceApi>,
}

#[derive(Debug, Serialize)]
pub struct Environment {
    pub oama_version: String,
    pub op_sys: String,
    pub state_dir: PathBuf,
    pub config_file: PathBuf,
    pub config: Configuration,
    /// merged with builtins, `_cmd`s not yet executed
    pub services: BTreeMap<String, ServiceApi>,
}

fn home() -> PathBuf {
    std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/"))
}

fn xdg_dir(var: &str, fallback: &str) -> PathBuf {
    match std::env::var_os(var).map(PathBuf::from) {
        Some(p) if p.is_absolute() => p.join("oama"),
        _ => home().join(fallback).join("oama"),
    }
}

fn expand_tilde(p: &str) -> PathBuf {
    if p == "~" {
        home()
    } else if let Some(rest) = p.strip_prefix("~/") {
        home().join(rest)
    } else {
        std::path::absolute(p).unwrap_or_else(|_| PathBuf::from(p))
    }
}

fn run_cmd(cmd: &str) -> Result<String> {
    let out = Command::new("/bin/sh")
        .arg("-c")
        .arg(cmd)
        .stdin(std::process::Stdio::inherit())
        .output()
        .with_context(|| format!("failed to spawn shell command: {cmd}"))?;
    if !out.status.success() {
        bail!(
            "Failed to execute shell command: {cmd}\n{}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

impl Environment {
    pub fn load(config_arg: &str) -> Result<Environment> {
        let config_dir = xdg_dir("XDG_CONFIG_HOME", ".config");
        let state_dir = xdg_dir("XDG_STATE_HOME", ".local/state");
        std::fs::create_dir_all(&state_dir)
            .with_context(|| format!("can't create state dir {}", state_dir.display()))?;

        let default_cfg = config_dir.join("config.yaml");
        let config_file = if config_arg == DEFAULT_CONFIG_ARG { default_cfg.clone() } else { expand_tilde(config_arg) };

        if !config_file.exists() {
            if config_file == default_cfg {
                std::fs::create_dir_all(&config_dir)?;
                let m = format!("WARNING -- Could not find config file: {}", config_file.display());
                eprintln!("{m}\nCreating initial config file ...");
                log::warning(&m);
                std::fs::write(&config_file, initial_config())?;
                eprintln!("... done.\nEdit it then start oama again.");
                std::process::exit(1);
            }
            bail!("Can't find/read configuration file: {}", config_file.display());
        }

        let config = read_config(&config_file)?;
        let services = config
            .services
            .iter()
            .map(|(name, cfg)| {
                let def = ServiceApi::builtin(name).unwrap_or_else(ServiceApi::defaults);
                let mut s = ServiceApi::merge(def, cfg);
                if name == "microsoft" {
                    if let Some(t) = s.tenant.clone() {
                        s.auth_endpoint = s.auth_endpoint.map(|e| e.replace("/common/", &format!("/{t}/")));
                        s.token_endpoint = s.token_endpoint.map(|e| e.replace("/common/", &format!("/{t}/")));
                    }
                }
                (name.clone(), s)
            })
            .collect();

        Ok(Environment {
            oama_version: env!("CARGO_PKG_VERSION").to_string(),
            op_sys: uname(),
            state_dir,
            config_file,
            config,
            services,
        })
    }

    /// Service with `client_*_cmd` resolved. Only the requested service's commands run.
    pub fn service(&self, name: &str) -> Result<ServiceApi> {
        let mut s = self
            .services
            .get(name)
            .cloned()
            .ok_or_else(|| anyhow!("No service named '{name}' is configured."))?;
        resolve_cmds(&mut s)?;
        Ok(s)
    }

    pub fn gpg_file(&self, email: &str) -> PathBuf {
        self.state_dir.join(format!("{email}.oama"))
    }

    pub fn pprint(&self) -> Result<()> {
        let mut shown = Environment {
            oama_version: self.oama_version.clone(),
            op_sys: self.op_sys.clone(),
            state_dir: self.state_dir.clone(),
            config_file: self.config_file.clone(),
            config: self.config.clone(),
            services: self.services.clone(),
        };
        for s in shown.services.values_mut() {
            resolve_cmds(s)?;
        }
        println!("### Secret Management Method: gpg secret-tool/security");
        println!("###  Runtime environment  ###");
        print!("{}", serde_yaml::to_string(&shown)?);
        println!("######");
        Ok(())
    }
}

fn resolve_cmds(s: &mut ServiceApi) -> Result<()> {
    if let Some(cmd) = s.client_id_cmd.take() {
        s.client_id = Some(run_cmd(&cmd)?);
    }
    if let Some(cmd) = s.client_secret_cmd.take() {
        s.client_secret = Some(run_cmd(&cmd)?);
    }
    Ok(())
}

fn read_config(p: &Path) -> Result<Configuration> {
    let txt = std::fs::read_to_string(p).with_context(|| format!("Can't read configuration file: {}", p.display()))?;
    serde_yaml::from_str(&txt).with_context(|| format!("Invalid configuration file: {}", p.display()))
}

fn uname() -> String {
    match Command::new("uname").arg("-a").output() {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).to_string(),
        _ => "Unknown operating system.\n".into(),
    }
}

pub fn initial_config() -> String {
    format!("## oama version {}\n{}", env!("CARGO_PKG_VERSION"), TEMPLATE)
}

const TEMPLATE: &str = r#"
## This is a YAML configuration file, indentation matters.
## Double ## indicates comments while single # default values.
## Not all defaults are shown, for full list run `oama printenv`
## and look at the `services:` section.

## Possible options for keeping refresh and access tokens:
## GPG - in a gpg encrypted file $XDG_STATE_HOME/oama/<email-address>.oama
##       (XDG_STATE_HOME defaults to ~/.local/state)
## KEYRING - in the keyring of a password manager with Secret Service API
##           (macOS: login keychain via `security`)
##
## Choose exactly one.

encryption:
    tag: KEYRING

# encryption:
#   tag: GPG
#   contents: your-KEY-ID

## Builtin service providers
## - google
## - microsoft
## Required fields: client_id, client_secret
##
services:
  google:
    client_id: application-CLIENT-ID
    client_secret: application-CLIENT-SECRET
  ## Alternatively get them from a password manager using a shell command.
  ## If both variants are present then the _cmd versions get the priority.
  ## For example:
  # client_id_cmd: |
  #   pass email/my-app | head -1
  # client_secret_cmd: |
  #   pass email/my-app | head -2 | tail -1
  #  auth_scope: https://mail.google.com/

  microsoft:
     client_id: application-CLIENT-ID
  ## client_secret is not needed for device code flow
  #  auth_endpoint: https://login.microsoftonline.com/common/oauth2/v2.0/devicecode
  ##
  ## client_secret might be needed for other authorization flows
  #  client_secret: application-CLIENT_SECRET
  ## auth_endpoint: https://login.microsoftonline.com/common/oauth2/v2.0/authorize
  #
  #  auth_scope: https://outlook.office.com/IMAP.AccessAsUser.All
  #     https://outlook.office.com/SMTP.Send
  #     offline_access
  #  tenant: common

  ## User configured providers
  ## Required fields: client_id, client_secret, auth_endpoint, auth_scope, token_endpoint
  ##
  ## For example:
  # yahoo:
  #   client_id: application-CLIENT-ID
  #   client_id_cmd: |
  #     password manager command ...
  #   client_secret: application-CLIENT_SECRET
  #   client_secret_cmd: |
  #     password manager command ...
  #   auth_endpoint: EDIT-ME!
  #   auth_scope: EDIT-ME!
  #   token_endpoint: EDIT-ME!
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_template() {
        let c: Configuration = serde_yaml::from_str(&initial_config()).unwrap();
        assert_eq!(c.encryption, Encryption::KEYRING);
        assert!(c.services.contains_key("google"));
    }

    #[test]
    fn parses_gpg_and_modes() {
        let y = "encryption:\n  tag: GPG\n  contents: ABCD\nservices:\n  x:\n    auth_http_method: GET\n    token_params_mode: RequestBodyForm\n    unknown_field: 1\n";
        let c: Configuration = serde_yaml::from_str(y).unwrap();
        assert_eq!(c.encryption, Encryption::GPG("ABCD".into()));
        let x = &c.services["x"];
        assert_eq!(x.auth_http_method, Some(HttpMethod::GET));
        assert_eq!(x.token_params_mode, Some(ParamsMode::RequestBodyForm));
    }

    #[test]
    fn merge_prefers_config() {
        let cfg = ServiceApi { auth_scope: Some("s".into()), client_id: Some("id".into()), ..Default::default() };
        let m = ServiceApi::merge(ServiceApi::builtin("google").unwrap(), &cfg);
        assert_eq!(m.auth_scope.as_deref(), Some("s"));
        assert_eq!(m.prompt.as_deref(), Some("consent"));
        assert_eq!(m.client_id.as_deref(), Some("id"));
    }
}
