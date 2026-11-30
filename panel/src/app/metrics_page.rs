//! The metrics on the panel's port: Prometheus's scrape with a bearer
//! token, and the tokens an owner makes and revokes on the Settings page's
//! Metrics tab, each change in a modal dialog.

use super::*;
use crate::protocol::MetricsToken;

/// The Metrics tab's slug, where the token changes come back to.
pub(super) const TAB: &str = "metrics";

/// A metrics token as the Metrics tab lists it.
pub(super) struct TokenRow {
    pub(super) id: u64,
    pub(super) name: String,
    pub(super) by: String,
    pub(super) created: Stamp,
    /// When a scraper last presented it since the panel's helper started.
    pub(super) last_used: Option<Stamp>,
}

/// A metrics token made just now, shown only this once.
pub(super) struct TokenShown {
    pub(super) name: String,
    pub(super) token: String,
}

pub(super) fn rows(tokens: Vec<MetricsToken>) -> Vec<TokenRow> {
    tokens
        .into_iter()
        .map(|token| TokenRow {
            id: token.id,
            name: token.name,
            by: token.by,
            created: stamp(token.created),
            last_used: token.last_used.map(stamp),
        })
        .collect()
}

/// The token a request's Authorization header bears; empty when it bears
/// none.
fn bearer(headers: &HeaderMap) -> Result<String, String> {
    let Some(value) = header_text(headers, &header::AUTHORIZATION)? else {
        return Ok(String::new());
    };
    Ok(match value.split_once(' ') {
        Some((scheme, token)) if scheme.eq_ignore_ascii_case("bearer") => token.trim().to_owned(),
        Some(_) | None => String::new(),
    })
}

/// Prometheus's scrape of the panel's port. Without a token there are no
/// metrics here; a scraper without one of the tokens is refused.
pub(super) async fn scrape(State(app): State<App>, headers: HeaderMap) -> Response {
    let token = match bearer(&headers) {
        Ok(token) => token,
        Err(error) => return bad_request(&error),
    };
    match app.helper.call(Ask::Metrics { token }).await {
        Ok(Answer::Metrics { text }) => exposition(text),
        Ok(Answer::MetricsOff) => not_found().await,
        Ok(Answer::Denied) => {
            let mut response = plain(
                StatusCode::UNAUTHORIZED,
                "The metrics need a token an owner made on the Settings page's Metrics tab.",
            );
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Bearer realm=\"metrics\""),
            );
            response
        }
        Ok(other) => failure(&format!(
            "the helper replied to a metrics scrape with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Prometheus's scrape of the plain metrics port, whose listener admits the
/// networks METRICS_NETWORKS lists and no others.
pub(super) async fn plain_scrape(State(app): State<App>) -> Response {
    match app.helper.call(Ask::MetricsPlain).await {
        Ok(Answer::Metrics { text }) => exposition(text),
        Ok(Answer::Denied) => plain(
            StatusCode::FORBIDDEN,
            "The plain metrics port was not opened at the container's start.",
        ),
        Ok(other) => failure(&format!(
            "the helper replied to a scrape of the plain metrics port with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// The metrics as Prometheus reads them.
fn exposition(text: String) -> Response {
    let mut response = text.into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    response
}

#[derive(Deserialize)]
pub(super) struct AddForm {
    csrf: String,
    name: String,
}

/// Makes a metrics token and shows it once, on the Metrics tab.
pub(super) async fn add_token(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<AddForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let answer = app
        .helper
        .call(Ask::AddMetricsToken {
            session: who.session.clone(),
            csrf: form.csrf,
            name: form.name,
        })
        .await;
    match answer {
        Ok(Answer::MetricsTokenAdded { name, token, .. }) => {
            let shown = TokenShown {
                name,
                token: token.0,
            };
            server_settings_view_with(&app, &who, None, Some(TAB), Some(shown)).await
        }
        Ok(Answer::Denied) => see_other("/login", &[]),
        Ok(Answer::Invalid { message }) => {
            let notice = Some(Notice::refused(sentence(&message)));
            server_settings_view(&app, &who, notice, Some(TAB)).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a request for a metrics token with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Deserialize)]
pub(super) struct RevokeForm {
    csrf: String,
    id: u64,
}

/// Revokes a metrics token; a scraper that presents it is refused from then
/// on.
pub(super) async fn revoke_token(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<RevokeForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let answer = app
        .helper
        .call(Ask::RemoveMetricsToken {
            session: who.session.clone(),
            csrf: form.csrf,
            id: form.id,
        })
        .await;
    match answer {
        Ok(Answer::Done) => see_other("/settings/metrics?done=revoked", &[]),
        Ok(Answer::Denied) => see_other("/login", &[]),
        Ok(Answer::Invalid { message }) => {
            let notice = Some(Notice::refused(sentence(&message)));
            server_settings_view(&app, &who, notice, Some(TAB)).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a token's revocation with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_token_is_read_from_a_bearer_authorization() {
        let mut headers = HeaderMap::new();
        assert_eq!(bearer(&headers).unwrap(), "");
        for (value, token) in [
            ("Bearer abc", "abc"),
            ("bearer  abc ", "abc"),
            ("BEARER abc", "abc"),
            ("Basic YWxleDpzZWNyZXQ=", ""),
            ("Bearer", ""),
        ] {
            headers.insert(header::AUTHORIZATION, HeaderValue::from_static(value));
            assert_eq!(bearer(&headers).unwrap(), token, "{value}");
        }
    }
}
