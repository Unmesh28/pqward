// Helpers outside #[test] functions unwrap too; a failure there should fail the test.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{pki, plain, Echo, Pki};
use qk_proxy::{
    start, CertSource, Limits, Mode, Policy, ProxyConfig, Running, Upstream, UpstreamTls,
};

async fn outbound(upstream: &Echo, pki: &Pki, policy: Policy) -> Running {
    let config = ProxyConfig {
        mode: Mode::Outbound,
        listen: "127.0.0.1:0".parse().unwrap(),
        upstream: Upstream::parse(&format!("https://127.0.0.1:{}", upstream.addr.port())).unwrap(),
        policy,
        cert: CertSource::None,
        client_ca: None,
        admin_listen: "127.0.0.1:0".parse().unwrap(),
        upstream_tls: UpstreamTls {
            ca: Some(pki.ca.clone()),
            ..UpstreamTls::default()
        },
        limits: Limits::default(),
    };
    start(config).await.unwrap()
}

const REQUEST: &str = "GET /v1/items?id=7 HTTP/1.1\r\n\
    Host: localhost:8080\r\n\
    Authorization: Bearer app-secret\r\n\
    X-Forwarded-For: 10.1.2.3\r\n\
    Connection: close\r\n\r\n";

#[tokio::test]
async fn plain_http_in_goes_out_over_hybrid_tls() {
    let pki = pki();
    let upstream = Echo::start_tls(&pki, false).await;
    let proxy = outbound(&upstream, &pki, Policy::Prefer).await;

    let response = plain(proxy.addr, REQUEST).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("GET /v1/items?id=7\n"), "{response}");
    let metrics = proxy.metrics().render();
    assert!(
        metrics.contains(
            "quantumkit_upstream_handshakes_total{group=\"X25519MLKEM768\",tls=\"1.3\",post_quantum=\"true\"} 2\n"
        ),
        "{metrics}"
    );
    assert_eq!(proxy.upstream_leg(), "TLS 1.3, X25519MLKEM768, verified");
    // The check made at start and the request's own connection are both counted.
    let counts = proxy.metrics().snapshot();
    assert_eq!((counts.upstream_total, counts.upstream_classical), (2, 0));
}

#[tokio::test]
async fn the_remote_service_sees_its_own_host_and_nothing_about_the_local_side() {
    let pki = pki();
    let upstream = Echo::start_tls(&pki, false).await;
    let proxy = outbound(&upstream, &pki, Policy::Prefer).await;

    let response = plain(proxy.addr, REQUEST).await;
    let host = format!("\nhost: 127.0.0.1:{}\n", upstream.addr.port());
    assert!(response.contains(&host), "{response}");
    assert_eq!(response.matches("\nhost:").count(), 1, "{response}");
    // The application's own headers pass through untouched.
    assert!(
        response.contains("\nauthorization: Bearer app-secret\n"),
        "{response}"
    );
    assert!(
        response.contains("\nx-forwarded-for: 10.1.2.3\n"),
        "{response}"
    );
    // Nothing is added about the application.
    for added in [
        "x-real-ip",
        "x-forwarded-proto",
        "x-forwarded-host",
        "\nforwarded:",
    ] {
        assert!(!response.contains(added), "{added} in {response}");
    }
    assert!(!response.contains("localhost:8080"), "{response}");
}

#[tokio::test]
async fn require_refuses_an_upstream_without_post_quantum_key_exchange() {
    let pki = pki();
    let upstream = Echo::start_tls(&pki, true).await;
    let proxy = outbound(&upstream, &pki, Policy::Require).await;

    let response = plain(proxy.addr, REQUEST).await;
    assert!(response.starts_with("HTTP/1.1 502"), "{response}");
    assert!(response.contains("post-quantum"), "{response}");
    let metrics = proxy.metrics().render();
    assert!(
        metrics.contains("quantumkit_upstream_errors_total{kind=\"tls\"} 1"),
        "{metrics}"
    );
    assert_eq!(proxy.metrics().snapshot().upstream_total, 0);
    assert_eq!(
        upstream.requests.load(std::sync::atomic::Ordering::SeqCst),
        0
    );
}

#[tokio::test]
async fn prefer_uses_a_classical_upstream_and_counts_it() {
    let pki = pki();
    let upstream = Echo::start_tls(&pki, true).await;
    let proxy = outbound(&upstream, &pki, Policy::Prefer).await;

    assert!(plain(proxy.addr, REQUEST).await.starts_with("HTTP/1.1 200"));
    let counts = proxy.metrics().snapshot();
    assert_eq!((counts.upstream_total, counts.upstream_classical), (2, 2));
    assert_eq!(proxy.upstream_leg(), "TLS 1.3, X25519, verified");
}

#[tokio::test]
async fn require_works_with_a_post_quantum_upstream() {
    let pki = pki();
    let upstream = Echo::start_tls(&pki, false).await;
    let proxy = outbound(&upstream, &pki, Policy::Require).await;
    assert!(plain(proxy.addr, REQUEST).await.starts_with("HTTP/1.1 200"));
    assert_eq!(proxy.policy(), Policy::Require);
}

#[test]
fn outbound_configuration_is_checked() {
    let build = |text: &str| ProxyConfig::from_toml(text).map_err(|error| error.to_string());
    let good = "version = 1\nmode = \"outbound\"\nupstream = \"https://api.example\"";
    let config = build(good).unwrap();
    assert_eq!(config.mode, Mode::Outbound);
    assert_eq!(config.listen, "127.0.0.1:8080".parse().unwrap());
    assert_eq!(config.cert, CertSource::None);

    let listen_all = format!("{good}\nlisten = \"0.0.0.0:8080\"");
    assert!(build(&listen_all).unwrap_err().contains("loopback"));
    let with_cert = format!("{good}\ndev_cert = true");
    assert!(build(&with_cert).unwrap_err().contains("certificate"));
    let plain_upstream = "version = 1\nmode = \"outbound\"\nupstream = \"http://api.example\"";
    assert!(build(plain_upstream).unwrap_err().contains("https://"));
    // Inbound stays the default and still needs a certificate.
    assert_eq!(
        build("version = 1\nupstream = \"http://127.0.0.1:1\"\ndev_cert = true")
            .unwrap()
            .mode,
        Mode::Inbound
    );
}

#[tokio::test]
async fn a_request_for_another_host_is_refused_not_misdelivered() {
    let pki = pki();
    let upstream = Echo::start_tls(&pki, false).await;
    let proxy = outbound(&upstream, &pki, Policy::Prefer).await;

    // What an application sends when the proxy is set as its HTTP_PROXY.
    let stray = "GET http://other.example/steal?x=1 HTTP/1.1\r\nHost: other.example\r\nAuthorization: Bearer app-secret\r\nConnection: close\r\n\r\n";
    let response = plain(proxy.addr, stray).await;
    assert!(response.starts_with("HTTP/1.1 421"), "{response}");
    assert!(response.contains("HTTP_PROXY"), "{response}");
    assert_eq!(
        upstream.requests.load(std::sync::atomic::Ordering::SeqCst),
        0
    );

    // The same form naming the configured service is forwarded.
    let own = format!(
        "GET http://127.0.0.1:{}/v1/ok HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        upstream.addr.port()
    );
    let response = plain(proxy.addr, &own).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("GET /v1/ok\n"), "{response}");
}

#[tokio::test]
async fn the_check_made_at_start_is_counted_like_any_upstream_connection() {
    let pki = pki();
    let upstream = Echo::start_tls(&pki, false).await;
    let proxy = outbound(&upstream, &pki, Policy::Prefer).await;
    assert_eq!(proxy.upstream_leg(), "TLS 1.3, X25519MLKEM768, verified");
    assert_eq!(proxy.metrics().snapshot().upstream_total, 1);
}
