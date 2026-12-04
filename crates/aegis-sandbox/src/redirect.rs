use crate::SessionStore;
use reqwest::{Method, Url};

pub struct Redirect {
    method: Method,
    explicit_headers: bool,
    body_headers: bool,
}

impl Redirect {
    pub fn new(method: &str) -> Self {
        Self {
            method: method.parse().unwrap_or(Method::GET),
            explicit_headers: true,
            body_headers: true,
        }
    }

    pub fn method(&self) -> Method {
        self.method.clone()
    }

    pub fn forward_header(&self, name: &str) -> bool {
        self.explicit_headers
            && (self.body_headers
                || ![
                    "content-length",
                    "content-type",
                    "content-encoding",
                    "transfer-encoding",
                    "trailer",
                    "expect",
                ]
                .iter()
                .any(|h| name.eq_ignore_ascii_case(h)))
    }

    pub fn stored_cookie<'a>(&self, url: &Url, session: &'a SessionStore) -> Option<&'a str> {
        if !self.forward_header("cookie") {
            return None;
        }
        session.cookies.get(url.host_str()?).map(String::as_str)
    }

    pub fn next(
        &mut self,
        status: u16,
        current: &Url,
        location: Option<&str>,
        body: &mut Option<String>,
    ) -> anyhow::Result<Option<Url>> {
        let Some(location) = location.filter(|loc| !loc.is_empty()) else {
            return Ok(None);
        };
        if !matches!(status, 301 | 302 | 303 | 307 | 308) {
            return Ok(None);
        }
        let next = current.join(location)?;
        if !matches!(next.scheme(), "http" | "https")
            || !next.username().is_empty()
            || next.password().is_some()
        {
            anyhow::bail!("unsafe redirect URL");
        }
        if matches!(status, 307 | 308) && !matches!(self.method, Method::GET | Method::HEAD) {
            anyhow::bail!("refusing to replay a non-GET/HEAD request on redirect");
        }
        if matches!(status, 301 | 302 | 303) {
            if self.method != Method::HEAD {
                self.method = Method::GET;
            }
            *body = None;
            self.body_headers = false;
        }
        if next.origin() != current.origin() {
            self.explicit_headers = false;
            *body = None;
        }
        Ok(Some(next))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_cookie_never_crosses_an_origin_boundary() {
        let start = Url::parse("https://example.com/").unwrap();
        let mut session = SessionStore::default();
        session
            .cookies
            .insert("example.com".into(), "session=fixture".into());
        session
            .cookies
            .insert("other.example".into(), "other=fixture".into());
        for location in [
            "http://example.com/",
            "https://example.com:8443/",
            "https://other.example/",
        ] {
            let mut redirect = Redirect::new("GET");
            let same = redirect
                .next(302, &start, Some("/same"), &mut None)
                .unwrap()
                .unwrap();
            assert_eq!(
                redirect.stored_cookie(&same, &session),
                Some("session=fixture")
            );
            let next = redirect
                .next(302, &same, Some(location), &mut None)
                .unwrap()
                .unwrap();
            assert_eq!(redirect.stored_cookie(&next, &session), None);
            redirect
                .next(302, &next, Some(start.as_str()), &mut None)
                .unwrap();
            assert_eq!(redirect.stored_cookie(&start, &session), None);
        }
    }

    #[test]
    fn cross_origin_redirect_never_restores_explicit_credentials_or_body() {
        let start = Url::parse("https://example.com/").unwrap();
        let mut redirect = Redirect::new("GET");
        let mut body = Some("private fixture".into());
        assert!(redirect.forward_header("Authorization"));
        let next = redirect
            .next(307, &start, Some("https://evil.com/"), &mut body)
            .unwrap()
            .unwrap();
        assert_eq!(next.host_str(), Some("evil.com"));
        assert!(body.is_none());
        for header in [
            "Authorization",
            "Cookie",
            "Proxy-Authorization",
            "X-API-Key",
        ] {
            assert!(!redirect.forward_header(header));
        }
        redirect
            .next(302, &next, Some(start.as_str()), &mut body)
            .unwrap();
        assert!(!redirect.forward_header("Authorization"));
    }

    #[test]
    fn same_origin_303_discards_post_body_and_preserves_auth() {
        let start = Url::parse("https://example.com/").unwrap();
        let mut redirect = Redirect::new("POST");
        let mut body = Some("fixture".into());
        assert!(redirect
            .next(307, &start, Some("/next"), &mut body)
            .is_err());
        redirect
            .next(303, &start, Some("/next"), &mut body)
            .unwrap();
        assert_eq!(redirect.method(), Method::GET);
        assert!(body.is_none());
        assert!(!redirect.forward_header("Content-Length"));
        assert!(redirect.forward_header("Authorization"));
    }
}
