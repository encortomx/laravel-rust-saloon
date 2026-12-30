mod common;

use std::sync::{Arc, Mutex};

use laravel::Application;
use laravel::http::client::reqwest::redirect::Policy;
use laravel_saloon::oauth2::client_credentials;
use laravel_saloon::prelude::*;
use laravel_saloon::{MockClient, MockResponse, OAuthConfig, OAuthToken, SoloRequest, send_solo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct Api;

impl Connector for Api {
    fn base_url(&self) -> String {
        "https://api.example.com".to_owned()
    }
    fn authenticator(&self) -> Option<Authenticator> {
        Some(Authenticator::Token("secret-token".to_owned()))
    }
}

struct Get(&'static str);

impl Request for Get {
    fn method(&self) -> Method {
        Method::GET
    }
    fn endpoint(&self) -> String {
        self.0.to_owned()
    }
}

#[laravel::test(app = common::create)]
async fn an_absolute_endpoint_never_receives_the_credentials(_app: Application) {
    let mock = MockClient::new().add("*", MockResponse::status(200)).activate();

    for endpoint in [
        "https://evil.example.net/steal",
        "http://evil.example.net",
        "HTTPS://evil.example.net",
        " https://evil.example.net",
    ] {
        let error = Api.send(&Get(endpoint)).await.unwrap_err();
        assert!(matches!(error, Error::AbsoluteEndpoint), "{endpoint}: {error}");
    }

    mock.assert_sent_count(0);
}

struct Trusted;

impl Request for Trusted {
    fn method(&self) -> Method {
        Method::GET
    }
    fn endpoint(&self) -> String {
        "https://files.example.com/report".to_owned()
    }
    fn config(&self) -> Config {
        Config {
            allow_base_url_override: Some(true),
            ..Config::default()
        }
    }
}

#[laravel::test(app = common::create)]
async fn a_request_may_trust_an_absolute_endpoint(_app: Application) {
    let mock = MockClient::new().add("*", MockResponse::status(200)).activate();

    Api.send(&Trusted).await.unwrap();

    mock.assert_sent(|request| request.url() == "https://files.example.com/report");
}

#[laravel::test(app = common::create)]
async fn other_relative_forms_stay_on_the_base_host(_app: Application) {
    let mock = MockClient::new().add("*", MockResponse::status(200)).activate();

    for endpoint in [
        "//evil.example.net",
        "@evil.example.net",
        "\\\\evil.example.net",
        ":443@evil.example.net",
        "search?url=https://evil.example.net",
        "proxy/https://evil.example.net",
    ] {
        Api.send(&Get(endpoint)).await.unwrap();
    }

    mock.assert_sent_count(6);
    mock.assert_not_sent(|request| !request.url().starts_with("https://api.example.com/"));
}

#[test]
fn debug_output_hides_oauth_secrets() {
    let config = OAuthConfig::new("client", "https://auth.example.com/token").client_secret("top-secret");
    let token = OAuthToken::new("access-secret").with_refresh_token("refresh-secret");
    let output = format!("{config:?} {token:?}");

    assert!(output.contains("client"));
    assert!(!output.contains("secret\""), "{output}");
}

/// A server that sends the first request on to a second server, and the raw requests that one got.
async fn redirecting_server(status: &'static str) -> (String, Arc<Mutex<Vec<String>>>) {
    let other = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let location = format!("http://{}/elsewhere", other.local_addr().unwrap());
    let received = Arc::new(Mutex::new(Vec::new()));
    let log = received.clone();
    tokio::spawn(async move {
        loop {
            let request = answer(&other, "HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n").await;
            log.lock().unwrap().push(request);
        }
    });

    let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", first.local_addr().unwrap());
    tokio::spawn(async move {
        let response = format!("HTTP/1.1 {status}\r\nlocation: {location}\r\ncontent-length: 0\r\n\r\n");
        answer(&first, &response).await;
    });

    (base, received)
}

async fn answer(listener: &TcpListener, response: &str) -> String {
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut buffer = vec![0; 8192];
    let read = stream.read(&mut buffer).await.unwrap();
    stream.write_all(response.as_bytes()).await.unwrap();
    String::from_utf8_lossy(&buffer[..read]).into_owned()
}

struct KeyApi(String);

impl Connector for KeyApi {
    fn base_url(&self) -> String {
        self.0.clone()
    }
    fn authenticator(&self) -> Option<Authenticator> {
        Some(Authenticator::Multi(vec![Authenticator::Header {
            name: "x-api-key".to_owned(),
            value: "secret-key".to_owned(),
        }]))
    }
}

#[laravel::test(app = common::create)]
async fn a_redirect_to_another_host_never_receives_a_header_key(_app: Application) {
    let (base, received) = redirecting_server("302 Found").await;

    let response = KeyApi(base).send(&Get("start")).await.unwrap();

    assert_eq!(response.status().as_u16(), 302);
    assert!(received.lock().unwrap().is_empty());
}

#[laravel::test(app = common::create)]
async fn a_redirected_token_endpoint_never_receives_the_client_secret(_app: Application) {
    let (base, received) = redirecting_server("307 Temporary Redirect").await;
    let config = OAuthConfig::new("client", format!("{base}/token")).client_secret("top-secret");

    assert!(client_credentials(&config, &[]).await.is_err());
    assert!(received.lock().unwrap().is_empty());
}

#[laravel::test(app = common::create)]
async fn a_redirect_within_the_host_is_followed(_app: Application) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let moved = "HTTP/1.1 302 Found\r\nlocation: /moved\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
        answer(&listener, moved).await;
        answer(&listener, "HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n").await
    });

    let response = KeyApi(base).send(&Get("start")).await.unwrap();

    assert!(response.successful());
    assert!(server.await.unwrap().contains("secret-key"));
}

struct Post;

impl Request for Post {
    fn method(&self) -> Method {
        Method::POST
    }
    fn endpoint(&self) -> String {
        "start".to_owned()
    }
    fn headers(&self) -> Vec<(String, String)> {
        vec![("x-api-key".to_owned(), "secret-key".to_owned())]
    }
    fn body(&self) -> Option<Body> {
        Some(Body::Json(serde_json::json!({ "password": "secret-value" })))
    }
}

struct Plain(String);

impl Connector for Plain {
    fn base_url(&self) -> String {
        self.0.clone()
    }
}

#[laravel::test(app = common::create)]
async fn a_redirect_to_another_host_never_receives_plain_headers_or_the_body(_app: Application) {
    let (base, received) = redirecting_server("307 Temporary Redirect").await;

    let response = Plain(base).send(&Post).await.unwrap();

    assert_eq!(response.status().as_u16(), 307);
    assert!(received.lock().unwrap().is_empty());
}

#[laravel::test(app = common::create)]
async fn a_solo_request_never_follows_a_redirect_to_another_host(_app: Application) {
    let (base, received) = redirecting_server("302 Found").await;
    let solo = SoloRequest::new(Method::GET, format!("{base}/start")).header("x-api-key", "secret-key");

    let response = send_solo(&solo).await.unwrap();

    assert_eq!(response.status().as_u16(), 302);
    assert!(received.lock().unwrap().is_empty());
}

struct Following(String);

impl Connector for Following {
    fn base_url(&self) -> String {
        self.0.clone()
    }
    fn middleware(&self) -> Middleware {
        Middleware::default()
            .on_request(|pending| pending.configure_transport(|transport| transport.redirect(Policy::limited(3))))
    }
}

#[laravel::test(app = common::create)]
async fn a_middleware_may_follow_redirects_to_another_host(_app: Application) {
    let (base, received) = redirecting_server("302 Found").await;

    let response = Following(base).send(&Get("start")).await.unwrap();

    assert!(response.successful());
    assert_eq!(received.lock().unwrap().len(), 1);
}
