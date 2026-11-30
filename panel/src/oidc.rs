//! The configuration ocserv's OIDC module reads for the browser login that
//! OIDC_ISSUER and OIDC_CLIENT_ID turn on: where the provider's metadata is,
//! the claims that name the user and their groups, and the client registered
//! with the provider, which ocserv uses for the authorization code flow.
//! ocserv's sec-mod reads the file as root, and it can contain the client's
//! secret, so only root reads it. Before ocserv starts with the login, the
//! entrypoint checks here that the provider responds, since ocserv fetches
//! its keys at start and exits when it cannot.

use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use serde_json::{Map, Value};

use crate::files;

/// The claim that names the user when OIDC_USER_CLAIM is unset.
const USER_CLAIM: &str = "preferred_username";

/// The CA bundle ocserv's libcurl reads in the image with single sign-on,
/// which the entrypoint builds at each start.
pub const CA_BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";

/// How long ocserv waits for the provider to accept a connection, and for
/// each response, when it fetches the provider's keys: OIDC_CONNECT_TIMEOUT
/// and OIDC_REQUEST_TIMEOUT in its openidconnect.c.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// The configuration for ocserv, from the variables read through `get`.
pub fn config<F>(get: &F) -> Result<Value, String>
where
    F: Fn(&str) -> Option<OsString>,
{
    let issuer = match text(get, "OIDC_ISSUER")? {
        Some(issuer) => https_address("OIDC_ISSUER", &issuer)?,
        None => return Err("OIDC_ISSUER is not set".to_owned()),
    };
    let client_id = match text(get, "OIDC_CLIENT_ID")? {
        Some(client_id) => client_id,
        None => {
            return Err(
                "OIDC_CLIENT_ID must be the client registered with the provider, since \
                 OIDC_ISSUER is set"
                    .to_owned(),
            );
        }
    };
    let redirect_uri = match text(get, "OIDC_REDIRECT_URI")? {
        Some(uri) => https_address("OIDC_REDIRECT_URI", &uri)?,
        None => {
            let address = crate::config::vpn_address(get).map_err(|error| error.to_string())?;
            let mut uri = format!("https://{}/sso/callback", address.text());
            if let Some(secret) = text(get, "CAMOUFLAGE_SECRET")? {
                uri.push('?');
                uri.push_str(&secret);
            }
            uri
        }
    };
    let user_claim = match text(get, "OIDC_USER_CLAIM")? {
        Some(claim) => claim_name("OIDC_USER_CLAIM", &claim)?,
        None => USER_CLAIM.to_owned(),
    };
    let mut object = Map::new();
    object.insert(
        "openid_configuration_url".to_owned(),
        Value::from(metadata_url(&issuer)),
    );
    object.insert("user_name_claim".to_owned(), Value::from(user_claim));
    object.insert("required_claims".to_owned(), Value::Object(Map::new()));
    object.insert("client_id".to_owned(), Value::from(client_id));
    if let Some(secret) = text(get, "OIDC_CLIENT_SECRET")? {
        object.insert("client_secret".to_owned(), Value::from(secret));
    }
    object.insert("redirect_uri".to_owned(), Value::from(redirect_uri));
    if let Some(claim) = text(get, "OIDC_GROUPS_CLAIM")? {
        object.insert(
            "groups_claim".to_owned(),
            Value::from(claim_name("OIDC_GROUPS_CLAIM", &claim)?),
        );
    }
    Ok(Value::Object(object))
}

/// Writes the configuration to `path`, readable by root only.
pub fn write<F>(get: &F, path: &Path) -> Result<(), String>
where
    F: Fn(&str) -> Option<OsString>,
{
    let config = config(get)?;
    let mut text = serde_json::to_string_pretty(&config)
        .map_err(|error| format!("the OIDC configuration could not be written as JSON: {error}"))?;
    text.push('\n');
    files::write_private(path, text.as_bytes())
}

/// Where the provider at `issuer` publishes its metadata document.
fn metadata_url(issuer: &str) -> String {
    format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    )
}

/// Fetches the metadata document of the provider OIDC_ISSUER names and the
/// keys it lists, as ocserv does at start, trusting the certificates in the
/// PEM file `bundle`; what failed when either does not respond with JSON.
pub fn check<F>(get: &F, bundle: &Path) -> Result<(), String>
where
    F: Fn(&str) -> Option<OsString>,
{
    let issuer = match text(get, "OIDC_ISSUER")? {
        Some(issuer) => https_address("OIDC_ISSUER", &issuer)?,
        None => return Err("OIDC_ISSUER is not set".to_owned()),
    };
    let agent = agent(bundle)?;
    let url = metadata_url(&issuer);
    let metadata = fetch_json(&agent, &url)?;
    let Some(keys) = metadata.get("jwks_uri").and_then(Value::as_str) else {
        return Err(format!(
            "the provider's metadata at {url} names no jwks_uri"
        ));
    };
    fetch_json(&agent, keys).map(|_keys| ())
}

/// An HTTPS client that trusts the certificates in the PEM file `bundle` and
/// waits as long as ocserv does.
fn agent(bundle: &Path) -> Result<ureq::Agent, String> {
    let pem = std::fs::read(bundle).map_err(|error| format!("{}: {error}", bundle.display()))?;
    let mut certs = Vec::new();
    for item in ureq::tls::parse_pem(&pem) {
        match item {
            Ok(ureq::tls::PemItem::Certificate(cert)) => certs.push(cert),
            // A key or another kind of section is no CA to trust.
            Ok(_) => {}
            Err(error) => return Err(format!("{}: {error}", bundle.display())),
        }
    }
    if certs.is_empty() {
        return Err(format!("{} contains no certificate", bundle.display()));
    }
    let tls = ureq::tls::TlsConfig::builder()
        .root_certs(ureq::tls::RootCerts::new_with_certs(&certs))
        .build();
    Ok(ureq::Agent::config_builder()
        .https_only(true)
        .timeout_connect(Some(CONNECT_TIMEOUT))
        .timeout_global(Some(REQUEST_TIMEOUT))
        .tls_config(tls)
        .build()
        .into())
}

/// The JSON document at `url`.
fn fetch_json(agent: &ureq::Agent, url: &str) -> Result<Value, String> {
    let mut response = agent
        .get(url)
        .call()
        .map_err(|error| format!("{url} did not reply: {error}"))?;
    let text = response
        .body_mut()
        .read_to_string()
        .map_err(|error| format!("{url} sent a reply that cannot be read: {error}"))?;
    serde_json::from_str(&text)
        .map_err(|error| format!("{url} replied with something other than JSON: {error}"))
}

/// A variable's value, trimmed; none when it is unset or empty. A value that
/// is not UTF-8 or contains a control character is refused, naming only the
/// variable and the value's length, since some of these values are secrets.
fn text<F>(get: &F, variable: &str) -> Result<Option<String>, String>
where
    F: Fn(&str) -> Option<OsString>,
{
    let value = match get(variable) {
        Some(value) => value.into_string().map_err(|value| {
            format!(
                "{variable} is not valid UTF-8 ({} bytes)",
                value.as_encoded_bytes().len()
            )
        })?,
        None => return Ok(None),
    };
    let value = value.trim();
    if value.chars().any(char::is_control) {
        return Err(format!(
            "{variable} must not contain tabs, line breaks or other control characters"
        ));
    }
    Ok((!value.is_empty()).then(|| value.to_owned()))
}

/// `value` when it is an `https://` address with a host and without spaces,
/// double quotes or backslashes.
fn https_address(variable: &str, value: &str) -> Result<String, String> {
    match value.strip_prefix("https://") {
        Some(rest)
            if !rest.is_empty()
                && !rest.starts_with('/')
                && !value.contains(|c: char| c.is_whitespace() || c == '"' || c == '\\') =>
        {
            Ok(value.to_owned())
        }
        Some(_) | None => Err(format!(
            "{variable} must be an https:// address with a host and without spaces, double \
             quotes or backslashes (got '{value}')"
        )),
    }
}

/// `value` when it can name a claim: letters, digits, dots, underscores,
/// colons and hyphens.
fn claim_name(variable: &str, value: &str) -> Result<String, String> {
    if value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
    {
        return Ok(value.to_owned());
    }
    Err(format!(
        "{variable}: '{value}' is not a claim name of letters, digits, dots, underscores, \
         colons and hyphens"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdir::TestDir;

    fn environment(
        values: &'static [(&'static str, &'static str)],
    ) -> impl Fn(&str) -> Option<OsString> {
        move |name: &str| {
            values
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| OsString::from(*value))
        }
    }

    fn config_of(values: &'static [(&'static str, &'static str)]) -> Value {
        config(&environment(values)).unwrap()
    }

    #[test]
    fn the_browser_login_takes_the_issuer_the_client_and_this_servers_callback() {
        assert_eq!(
            config_of(&[
                ("OIDC_ISSUER", "https://id.example.com/realms/vpn/"),
                ("OIDC_CLIENT_ID", "openconnect"),
                ("VPN_ADDRESS", "vpn.example.com"),
            ]),
            serde_json::json!({
                "openid_configuration_url":
                    "https://id.example.com/realms/vpn/.well-known/openid-configuration",
                "user_name_claim": "preferred_username",
                "required_claims": {},
                "client_id": "openconnect",
                "redirect_uri": "https://vpn.example.com/sso/callback",
            })
        );
    }

    #[test]
    fn the_secret_the_groups_and_camouflage_go_in_when_set() {
        let config = config_of(&[
            ("OIDC_ISSUER", "https://id.example.com"),
            ("OIDC_CLIENT_ID", "openconnect"),
            ("OIDC_CLIENT_SECRET", "s3cret \"value\""),
            ("OIDC_GROUPS_CLAIM", "groups"),
            ("OIDC_USER_CLAIM", "email"),
            ("SRV_CN", "vpn.example.com"),
            ("LISTEN_PORT", "4443"),
            ("CAMOUFLAGE_SECRET", "hidden"),
        ]);
        assert_eq!(config["client_secret"], "s3cret \"value\"");
        assert_eq!(config["groups_claim"], "groups");
        assert_eq!(config["user_name_claim"], "email");
        assert_eq!(
            config["redirect_uri"],
            "https://vpn.example.com:4443/sso/callback?hidden"
        );
        let given = config_of(&[
            ("OIDC_ISSUER", "https://id.example.com"),
            ("OIDC_CLIENT_ID", "openconnect"),
            ("OIDC_REDIRECT_URI", "https://vpn.example.com/sso/callback"),
            ("CAMOUFLAGE_SECRET", "hidden"),
        ]);
        assert_eq!(
            given["redirect_uri"],
            "https://vpn.example.com/sso/callback"
        );
    }

    #[test]
    fn a_bad_value_is_refused_without_showing_a_secret() {
        for (values, problem) in [
            (&[][..], "OIDC_ISSUER is not set"),
            (
                &[("OIDC_ISSUER", "https://id.example.com")][..],
                "OIDC_CLIENT_ID",
            ),
            (
                &[
                    ("OIDC_ISSUER", "http://id.example.com"),
                    ("OIDC_CLIENT_ID", "c"),
                ][..],
                "https://",
            ),
            (
                &[("OIDC_ISSUER", "https:///path"), ("OIDC_CLIENT_ID", "c")][..],
                "with a host",
            ),
            (
                &[
                    ("OIDC_ISSUER", "https://id.example.com"),
                    ("OIDC_CLIENT_ID", "c"),
                    ("OIDC_GROUPS_CLAIM", "group names"),
                ][..],
                "not a claim name",
            ),
            (
                &[
                    ("OIDC_ISSUER", "https://id.example.com"),
                    ("OIDC_CLIENT_ID", "c"),
                    ("OIDC_CLIENT_SECRET", "line\nbreak"),
                ][..],
                "OIDC_CLIENT_SECRET must not contain",
            ),
        ] {
            let error = config(&environment(values)).unwrap_err();
            assert!(error.contains(problem), "{error}");
            assert!(!error.contains("line\nbreak"), "{error}");
        }
    }

    #[test]
    fn the_check_says_what_keeps_it_from_reaching_the_provider() {
        let dir = TestDir::new();
        let issuer = environment(&[("OIDC_ISSUER", "https://id.example.com")]);
        let missing = dir.path().join("missing.crt");
        assert!(
            check(&environment(&[]), &missing)
                .unwrap_err()
                .contains("OIDC_ISSUER is not set")
        );
        assert!(
            check(&issuer, &missing)
                .unwrap_err()
                .contains("missing.crt")
        );
        let empty = dir.path().join("empty.crt");
        std::fs::write(&empty, "no certificate here\n").unwrap();
        assert!(
            check(&issuer, &empty)
                .unwrap_err()
                .contains("contains no certificate")
        );
    }

    #[test]
    fn the_file_is_json_only_root_reads() {
        let dir = TestDir::new();
        let path = dir.path().join("oidc.json");
        write(
            &environment(&[
                ("OIDC_ISSUER", "https://id.example.com"),
                ("OIDC_CLIENT_ID", "openconnect"),
            ]),
            &path,
        )
        .unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let parsed: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed["client_id"], "openconnect");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}
