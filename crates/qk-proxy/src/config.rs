//! Proxy configuration. Strict by design: an unknown key, a missing certificate or
//! an ambiguous upstream is an error at start, never a guess at run time.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use serde::Deserialize;

/// The only configuration file version this release reads.
const CONFIG_VERSION: u32 = 1;

/// Why a configuration cannot be used. The text names the key and the reason.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    #[error("{0}")]
    Invalid(String),
}

fn invalid(message: impl Into<String>) -> ConfigError {
    ConfigError::Invalid(message.into())
}

/// What the proxy does with a client that cannot do post-quantum key exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Policy {
    /// Offer post-quantum first; still accept classical clients, and count them.
    Prefer,
    /// Accept post-quantum key exchange only. Other clients fail the handshake.
    Require,
}

impl fmt::Display for Policy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Policy::Prefer => "prefer",
            Policy::Require => "require",
        })
    }
}

impl FromStr for Policy {
    type Err = ConfigError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "prefer" => Ok(Policy::Prefer),
            "require" => Ok(Policy::Require),
            other => Err(invalid(format!(
                "policy: `{other}` is not a policy; use `prefer` or `require`"
            ))),
        }
    }
}

/// Which side of the proxy speaks TLS to the outside world.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Clients connect to the proxy over TLS; it forwards to an application.
    Inbound,
    /// An application on this machine connects to the proxy in plain HTTP; the
    /// proxy makes the TLS connection out to a remote service.
    Outbound,
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Mode::Inbound => "inbound",
            Mode::Outbound => "outbound",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Http,
    Https,
}

/// The application the proxy forwards to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    pub scheme: Scheme,
    /// Host name or IP literal, without brackets.
    pub host: String,
    pub port: u16,
}

impl Upstream {
    /// Parse `http://host[:port]` or `https://host[:port]`. Paths are not supported.
    pub fn parse(text: &str) -> Result<Upstream, ConfigError> {
        let bad = |reason: &str| invalid(format!("upstream: `{text}` {reason}"));
        let uri: http::Uri = text.parse().map_err(|_| bad("is not a valid address"))?;
        let scheme = match uri.scheme_str() {
            Some("http") => Scheme::Http,
            Some("https") => Scheme::Https,
            _ => return Err(bad("must start with http:// or https://")),
        };
        let authority = uri.authority().ok_or_else(|| bad("has no host"))?.as_str();
        if authority.contains('@') {
            return Err(bad("must not contain a user name or password"));
        }
        if !matches!(uri.path(), "" | "/") || uri.query().is_some() {
            return Err(bad(
                "must not contain a path; the proxy forwards every path as is",
            ));
        }
        let host = uri.host().ok_or_else(|| bad("has no host"))?;
        let host = host
            .strip_prefix('[')
            .and_then(|inner| inner.strip_suffix(']'))
            .unwrap_or(host);
        if host.is_empty() {
            return Err(bad("has no host"));
        }
        let port = uri.port_u16().unwrap_or(match scheme {
            Scheme::Http => 80,
            Scheme::Https => 443,
        });
        if port == 0 {
            return Err(bad("has port 0"));
        }
        Ok(Upstream {
            scheme,
            host: host.to_ascii_lowercase(),
            port,
        })
    }

    /// True when the upstream is on this machine.
    pub fn is_loopback(&self) -> bool {
        match self.host.parse::<IpAddr>() {
            Ok(address) => address.is_loopback(),
            Err(_) => self.host == "localhost",
        }
    }

    /// `host:port`, with brackets around an IPv6 literal.
    pub fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// The `Host` header a client of the upstream sends: the port is left out
    /// when it is the scheme's default.
    pub fn host_header(&self) -> String {
        let default_port = match self.scheme {
            Scheme::Http => 80,
            Scheme::Https => 443,
        };
        if self.port == default_port {
            if self.host.contains(':') {
                format!("[{}]", self.host)
            } else {
                self.host.clone()
            }
        } else {
            self.authority()
        }
    }

    /// The upstream as a URL without a path.
    pub fn url(&self) -> String {
        let scheme = match self.scheme {
            Scheme::Http => "http",
            Scheme::Https => "https",
        };
        format!("{scheme}://{}", self.authority())
    }
}

/// Where the listener's certificate comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertSource {
    Files {
        cert: PathBuf,
        key: PathBuf,
    },
    /// A self-signed certificate made at start. For local trials only.
    Dev,
    /// Outbound mode: the listener is plain HTTP on loopback and has no certificate.
    None,
}

/// How an `https` upstream is trusted. With neither field set, public roots are used.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpstreamTls {
    /// A private certificate authority to trust instead of the public roots.
    pub ca: Option<PathBuf>,
    /// `sha256:<64 hex>` of the upstream's public key, trusted instead of any authority.
    pub pin: Option<String>,
    /// A certificate the proxy presents to an upstream that asks clients for one.
    pub client_cert: Option<PathBuf>,
    /// The private key for `client_cert`.
    pub client_key: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    pub max_connections: usize,
    pub handshake_timeout: Duration,
    pub header_timeout: Duration,
    pub upstream_timeout: Duration,
    pub max_header_bytes: usize,
    pub max_body_bytes: u64,
    pub shutdown_grace: Duration,
    /// How long a connection may sit with no request in progress, and how long a
    /// request in progress may go without a single byte moving, before it is closed.
    pub idle_timeout: Duration,
    /// Most requests being forwarded at once, across all connections.
    pub max_in_flight: usize,
    /// How long an upgraded connection (a WebSocket) may carry no bytes in either
    /// direction before it is closed.
    pub tunnel_idle_timeout: Duration,
}

/// Ceilings on configurable limits. Above these a value is a typing mistake, and
/// some of them would overflow the timers and counters they feed.
const MAX_SECONDS: u64 = 24 * 60 * 60;
const MAX_COUNT: usize = 1_000_000;
const MAX_HEADER_BYTES: usize = 1024 * 1024;

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_connections: 1024,
            handshake_timeout: Duration::from_secs(10),
            header_timeout: Duration::from_secs(10),
            upstream_timeout: Duration::from_secs(30),
            max_header_bytes: 64 * 1024,
            max_body_bytes: 100 * 1024 * 1024,
            shutdown_grace: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(60),
            max_in_flight: 2048,
            tunnel_idle_timeout: Duration::from_secs(300),
        }
    }
}

/// A complete, validated proxy configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyConfig {
    pub mode: Mode,
    pub listen: SocketAddr,
    pub upstream: Upstream,
    pub policy: Policy,
    pub cert: CertSource,
    /// Inbound mode: when set, every client must present a certificate issued by
    /// an authority in this file. A client without one completes no request.
    pub client_ca: Option<PathBuf>,
    pub admin_listen: SocketAddr,
    pub upstream_tls: UpstreamTls,
    pub limits: Limits,
}

impl ProxyConfig {
    /// Read a configuration file.
    pub fn from_toml(text: &str) -> Result<ProxyConfig, ConfigError> {
        Settings::from_toml(text)?.build()
    }

    /// Things that are allowed but that the operator should know about.
    pub fn warnings(&self) -> Vec<String> {
        let mut warnings = Vec::new();
        if self.upstream.scheme == Scheme::Http && !self.upstream.is_loopback() {
            warnings.push(format!(
                "traffic between the proxy and {} is not encrypted: the upstream is plain HTTP on another machine",
                self.upstream.authority()
            ));
        }
        if !self.admin_listen.ip().is_loopback() {
            warnings.push(format!(
                "the admin port {} is reachable from other machines; it serves health and metrics without authentication",
                self.admin_listen
            ));
        }
        if self.cert == CertSource::Dev {
            warnings.push(
                "using a self-signed development certificate; clients cannot verify this server"
                    .to_string(),
            );
        }
        warnings
    }
}

/// Configuration as written: every key optional, so a file and command-line flags
/// can be combined before the result is checked as a whole.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub version: Option<u32>,
    pub mode: Option<Mode>,
    pub listen: Option<SocketAddr>,
    pub upstream: Option<String>,
    pub policy: Option<Policy>,
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
    pub dev_cert: Option<bool>,
    pub client_ca: Option<PathBuf>,
    pub admin_listen: Option<SocketAddr>,
    #[serde(default)]
    pub upstream_tls: UpstreamTlsSettings,
    #[serde(default)]
    pub limits: LimitSettings,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamTlsSettings {
    pub ca: Option<PathBuf>,
    pub pin: Option<String>,
    pub client_cert: Option<PathBuf>,
    pub client_key: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitSettings {
    pub max_connections: Option<usize>,
    pub handshake_timeout_secs: Option<u64>,
    pub header_timeout_secs: Option<u64>,
    pub upstream_timeout_secs: Option<u64>,
    pub max_header_bytes: Option<usize>,
    pub max_body_bytes: Option<u64>,
    pub shutdown_grace_secs: Option<u64>,
    pub idle_timeout_secs: Option<u64>,
    pub max_in_flight_requests: Option<usize>,
    pub tunnel_idle_timeout_secs: Option<u64>,
}

impl Settings {
    /// Parse a configuration file. The file must declare `version = 1`.
    pub fn from_toml(text: &str) -> Result<Settings, ConfigError> {
        let settings: Settings =
            toml::from_str(text).map_err(|error| invalid(error.to_string()))?;
        match settings.version {
            Some(CONFIG_VERSION) => Ok(settings),
            Some(other) => Err(invalid(format!(
                "version: this release reads version {CONFIG_VERSION} files, not version {other}"
            ))),
            None => Err(invalid(format!(
                "version: missing; the file must start with `version = {CONFIG_VERSION}`"
            ))),
        }
    }

    /// Combine two sets of settings; `over` wins wherever it says something.
    pub fn overlay(self, over: Settings) -> Settings {
        // Choosing one kind of certificate replaces the other kind entirely.
        let over_names_files = over.cert.is_some() || over.key.is_some();
        let over_wants_dev = over.dev_cert == Some(true);
        Settings {
            version: over.version.or(self.version),
            mode: over.mode.or(self.mode),
            listen: over.listen.or(self.listen),
            upstream: over.upstream.or(self.upstream),
            policy: over.policy.or(self.policy),
            cert: over.cert.or(if over_wants_dev { None } else { self.cert }),
            key: over.key.or(if over_wants_dev { None } else { self.key }),
            dev_cert: over.dev_cert.or(if over_names_files {
                None
            } else {
                self.dev_cert
            }),
            client_ca: over.client_ca.or(self.client_ca),
            admin_listen: over.admin_listen.or(self.admin_listen),
            upstream_tls: UpstreamTlsSettings {
                ca: over.upstream_tls.ca.or(self.upstream_tls.ca),
                pin: over.upstream_tls.pin.or(self.upstream_tls.pin),
                client_cert: over
                    .upstream_tls
                    .client_cert
                    .or(self.upstream_tls.client_cert),
                client_key: over
                    .upstream_tls
                    .client_key
                    .or(self.upstream_tls.client_key),
            },
            limits: LimitSettings {
                max_connections: over.limits.max_connections.or(self.limits.max_connections),
                handshake_timeout_secs: over
                    .limits
                    .handshake_timeout_secs
                    .or(self.limits.handshake_timeout_secs),
                header_timeout_secs: over
                    .limits
                    .header_timeout_secs
                    .or(self.limits.header_timeout_secs),
                upstream_timeout_secs: over
                    .limits
                    .upstream_timeout_secs
                    .or(self.limits.upstream_timeout_secs),
                max_header_bytes: over
                    .limits
                    .max_header_bytes
                    .or(self.limits.max_header_bytes),
                max_body_bytes: over.limits.max_body_bytes.or(self.limits.max_body_bytes),
                shutdown_grace_secs: over
                    .limits
                    .shutdown_grace_secs
                    .or(self.limits.shutdown_grace_secs),
                idle_timeout_secs: over
                    .limits
                    .idle_timeout_secs
                    .or(self.limits.idle_timeout_secs),
                max_in_flight_requests: over
                    .limits
                    .max_in_flight_requests
                    .or(self.limits.max_in_flight_requests),
                tunnel_idle_timeout_secs: over
                    .limits
                    .tunnel_idle_timeout_secs
                    .or(self.limits.tunnel_idle_timeout_secs),
            },
        }
    }

    /// Check the settings as a whole and fill in defaults.
    pub fn build(self) -> Result<ProxyConfig, ConfigError> {
        let upstream = self.upstream.as_deref().ok_or_else(|| {
            invalid("upstream: missing; give the address of the application to forward to, for example http://127.0.0.1:3000")
        })?;
        let upstream = Upstream::parse(upstream)?;

        let mode = self.mode.unwrap_or(Mode::Inbound);
        let cert = match (mode, self.cert, self.key, self.dev_cert.unwrap_or(false)) {
            (Mode::Outbound, None, None, false) => CertSource::None,
            (Mode::Outbound, ..) => {
                return Err(invalid(
                    "cert: outbound mode takes no certificate; the application connects to it in plain HTTP on this machine",
                ))
            }
            (Mode::Inbound, Some(cert), Some(key), false) => CertSource::Files { cert, key },
            (Mode::Inbound, None, None, true) => CertSource::Dev,
            (Mode::Inbound, Some(_), Some(_), true)
            | (Mode::Inbound, Some(_), None, true)
            | (Mode::Inbound, None, Some(_), true) => {
                return Err(invalid("dev_cert: cannot be combined with cert and key"))
            }
            (Mode::Inbound, Some(_), None, false) => {
                return Err(invalid("key: missing; `cert` needs the matching `key`"))
            }
            (Mode::Inbound, None, Some(_), false) => {
                return Err(invalid("cert: missing; `key` needs the matching `cert`"))
            }
            (Mode::Inbound, None, None, false) => {
                return Err(invalid(
                    "cert: missing; give `cert` and `key`, or set `dev_cert = true` for a local trial",
                ))
            }
        };
        let listen = self.listen.unwrap_or_else(|| match mode {
            Mode::Inbound => SocketAddr::from(([0, 0, 0, 0], 8443)),
            Mode::Outbound => SocketAddr::from(([127, 0, 0, 1], 8080)),
        });
        if mode == Mode::Outbound {
            if !listen.ip().is_loopback() {
                return Err(invalid(format!(
                    "listen: outbound mode accepts plain HTTP, so it must listen on a loopback address, not {listen}"
                )));
            }
            if upstream.scheme != Scheme::Https {
                return Err(invalid(
                    "upstream: outbound mode needs an https:// address; its purpose is the TLS connection out",
                ));
            }
            if self.client_ca.is_some() {
                return Err(invalid(
                    "client_ca: only applies to inbound mode; in outbound mode the application connects in plain HTTP on this machine. To present a certificate to the remote service, use upstream_tls.client_cert and client_key",
                ));
            }
        }

        let pin = match self.upstream_tls.pin {
            None => None,
            Some(pin) => Some(normalize_pin(&pin)?),
        };
        let client_identity =
            self.upstream_tls.client_cert.is_some() || self.upstream_tls.client_key.is_some();
        if upstream.scheme == Scheme::Http
            && (self.upstream_tls.ca.is_some() || pin.is_some() || client_identity)
        {
            return Err(invalid(
                "upstream_tls: only applies to an https:// upstream, and this one is http://",
            ));
        }
        match (
            &self.upstream_tls.client_cert,
            &self.upstream_tls.client_key,
        ) {
            (Some(_), None) => return Err(invalid(
                "upstream_tls.client_key: missing; `client_cert` needs the matching `client_key`",
            )),
            (None, Some(_)) => return Err(invalid(
                "upstream_tls.client_cert: missing; `client_key` needs the matching `client_cert`",
            )),
            _ => {}
        }

        if self.upstream_tls.ca.is_some() && pin.is_some() {
            return Err(invalid(
                "upstream_tls: give `ca` or `pin`, not both; a pin trusts one key and ignores every authority",
            ));
        }

        let defaults = Limits::default();
        let seconds = |name: &str, value: Option<u64>, default: Duration| match value {
            None => Ok(default),
            Some(0) => Err(invalid(format!("limits.{name} must be greater than zero"))),
            Some(seconds) if seconds > MAX_SECONDS => Err(invalid(format!(
                "limits.{name} must be at most {MAX_SECONDS} (one day)"
            ))),
            Some(seconds) => Ok(Duration::from_secs(seconds)),
        };
        let count = |name: &str, value: Option<usize>, default: usize| match value {
            None => Ok(default),
            Some(0) => Err(invalid(format!("limits.{name} must be greater than zero"))),
            Some(count) if count > MAX_COUNT => Err(invalid(format!(
                "limits.{name} must be at most {MAX_COUNT}"
            ))),
            Some(count) => Ok(count),
        };
        let limits = Limits {
            max_connections: count(
                "max_connections",
                self.limits.max_connections,
                defaults.max_connections,
            )?,
            handshake_timeout: seconds(
                "handshake_timeout_secs",
                self.limits.handshake_timeout_secs,
                defaults.handshake_timeout,
            )?,
            header_timeout: seconds(
                "header_timeout_secs",
                self.limits.header_timeout_secs,
                defaults.header_timeout,
            )?,
            upstream_timeout: seconds(
                "upstream_timeout_secs",
                self.limits.upstream_timeout_secs,
                defaults.upstream_timeout,
            )?,
            max_header_bytes: match self.limits.max_header_bytes {
                None => defaults.max_header_bytes,
                Some(bytes) if !(1024..=MAX_HEADER_BYTES).contains(&bytes) => {
                    return Err(invalid(format!(
                        "limits.max_header_bytes must be between 1024 and {MAX_HEADER_BYTES}"
                    )))
                }
                Some(bytes) => bytes,
            },
            max_body_bytes: match self.limits.max_body_bytes {
                None => defaults.max_body_bytes,
                Some(0) => return Err(invalid("limits.max_body_bytes must be greater than zero")),
                Some(bytes) => bytes,
            },
            shutdown_grace: seconds(
                "shutdown_grace_secs",
                self.limits.shutdown_grace_secs,
                defaults.shutdown_grace,
            )?,
            idle_timeout: seconds(
                "idle_timeout_secs",
                self.limits.idle_timeout_secs,
                defaults.idle_timeout,
            )?,
            max_in_flight: count(
                "max_in_flight_requests",
                self.limits.max_in_flight_requests,
                defaults.max_in_flight,
            )?,
            tunnel_idle_timeout: seconds(
                "tunnel_idle_timeout_secs",
                self.limits.tunnel_idle_timeout_secs,
                defaults.tunnel_idle_timeout,
            )?,
        };

        Ok(ProxyConfig {
            mode,
            listen,
            upstream,
            policy: self.policy.unwrap_or(Policy::Prefer),
            cert,
            client_ca: self.client_ca,
            admin_listen: self
                .admin_listen
                .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 9090))),
            upstream_tls: UpstreamTls {
                ca: self.upstream_tls.ca,
                pin,
                client_cert: self.upstream_tls.client_cert,
                client_key: self.upstream_tls.client_key,
            },
            limits,
        })
    }
}

/// Check a pin and lower-case it: `sha256:` followed by 64 hexadecimal digits.
fn normalize_pin(pin: &str) -> Result<String, ConfigError> {
    let digest = pin.strip_prefix("sha256:").unwrap_or_default();
    if digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(format!("sha256:{}", digest.to_ascii_lowercase()))
    } else {
        Err(invalid(
            "upstream_tls.pin: must be `sha256:` followed by 64 hexadecimal digits; `quantumkit doctor` prints the right value",
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::Duration;

    use super::*;

    const MINIMAL: &str = r#"
        version = 1
        upstream = "http://127.0.0.1:3000"
        dev_cert = true
    "#;

    fn error(text: &str) -> String {
        ProxyConfig::from_toml(text).unwrap_err().to_string()
    }

    #[test]
    fn minimal_file_gets_the_defaults() {
        let config = ProxyConfig::from_toml(MINIMAL).unwrap();
        assert_eq!(config.listen, "0.0.0.0:8443".parse().unwrap());
        assert_eq!(config.admin_listen, "127.0.0.1:9090".parse().unwrap());
        assert_eq!(config.policy, Policy::Prefer);
        assert_eq!(config.cert, CertSource::Dev);
        assert_eq!(config.upstream.scheme, Scheme::Http);
        assert_eq!(config.upstream.authority(), "127.0.0.1:3000");
        assert_eq!(config.limits.max_connections, 1024);
        assert_eq!(config.limits.handshake_timeout, Duration::from_secs(10));
        assert_eq!(config.limits.header_timeout, Duration::from_secs(10));
        assert_eq!(config.limits.upstream_timeout, Duration::from_secs(30));
        assert_eq!(config.limits.max_header_bytes, 64 * 1024);
        assert_eq!(config.limits.max_body_bytes, 100 * 1024 * 1024);
        assert_eq!(config.limits.shutdown_grace, Duration::from_secs(30));
        assert_eq!(config.limits.idle_timeout, Duration::from_secs(60));
        assert_eq!(config.limits.max_in_flight, 2048);
        assert_eq!(config.limits.tunnel_idle_timeout, Duration::from_secs(300));
        assert_eq!(config.upstream_tls, UpstreamTls::default());
    }

    #[test]
    fn every_key_is_read() {
        let config = ProxyConfig::from_toml(
            r#"
            version = 1
            listen = "127.0.0.1:9443"
            upstream = "https://app.internal:8443"
            policy = "require"
            cert = "fullchain.pem"
            key = "privkey.pem"
            admin_listen = "0.0.0.0:9091"

            [upstream_tls]
            pin = "sha256:AAAAaaaa00000000111111112222222233333333444444445555555566666666"

            [limits]
            max_connections = 7
            handshake_timeout_secs = 1
            header_timeout_secs = 2
            upstream_timeout_secs = 3
            max_header_bytes = 4096
            max_body_bytes = 5
            shutdown_grace_secs = 6
            idle_timeout_secs = 8
            max_in_flight_requests = 9
            "#,
        )
        .unwrap();
        assert_eq!(config.listen, "127.0.0.1:9443".parse().unwrap());
        assert_eq!(config.policy, Policy::Require);
        assert_eq!(
            config.cert,
            CertSource::Files {
                cert: PathBuf::from("fullchain.pem"),
                key: PathBuf::from("privkey.pem")
            }
        );
        assert_eq!(config.upstream.scheme, Scheme::Https);
        assert_eq!(config.upstream.host, "app.internal");
        assert_eq!(config.upstream.port, 8443);
        assert_eq!(config.admin_listen, "0.0.0.0:9091".parse().unwrap());
        assert_eq!(config.upstream_tls.ca, None);
        assert_eq!(
            config.upstream_tls.pin.as_deref(),
            Some("sha256:aaaaaaaa00000000111111112222222233333333444444445555555566666666")
        );
        assert_eq!(config.limits.max_connections, 7);
        assert_eq!(config.limits.handshake_timeout, Duration::from_secs(1));
        assert_eq!(config.limits.header_timeout, Duration::from_secs(2));
        assert_eq!(config.limits.upstream_timeout, Duration::from_secs(3));
        assert_eq!(config.limits.max_header_bytes, 4096);
        assert_eq!(config.limits.max_body_bytes, 5);
        assert_eq!(config.limits.shutdown_grace, Duration::from_secs(6));
        assert_eq!(config.limits.idle_timeout, Duration::from_secs(8));
        assert_eq!(config.limits.max_in_flight, 9);
    }

    #[test]
    fn a_private_authority_is_read() {
        let config = ProxyConfig::from_toml(
            "version = 1\nupstream = \"https://app.internal\"\ndev_cert = true\n[upstream_tls]\nca = \"ca.pem\"",
        )
        .unwrap();
        assert_eq!(config.upstream_tls.ca, Some(PathBuf::from("ca.pem")));
    }

    #[test]
    fn a_pin_and_an_authority_together_are_refused() {
        let text = "version = 1\nupstream = \"https://app.internal\"\ndev_cert = true\n[upstream_tls]\nca = \"ca.pem\"\npin = \"sha256:0000000000000000000000000000000000000000000000000000000000000000\"";
        let message = error(text);
        assert!(
            message.contains("upstream_tls") && message.contains("not both"),
            "{message}"
        );
    }

    #[test]
    fn limits_have_ceilings() {
        let with = |extra: &str| format!("{MINIMAL}\n[limits]\n{extra}");
        assert!(error(&with("max_connections = 9223372036854775807")).contains("max_connections"));
        assert!(error(&with("max_in_flight_requests = 0")).contains("max_in_flight_requests"));
        assert!(
            error(&with("max_in_flight_requests = 99999999")).contains("max_in_flight_requests")
        );
        assert!(error(&with("idle_timeout_secs = 0")).contains("idle_timeout_secs"));
        assert!(error(&with("upstream_timeout_secs = 999999")).contains("upstream_timeout_secs"));
        assert!(error(&with("max_header_bytes = 99999999")).contains("max_header_bytes"));
    }

    #[test]
    fn upstream_default_ports_follow_the_scheme() {
        assert_eq!(Upstream::parse("http://app.internal").unwrap().port, 80);
        assert_eq!(Upstream::parse("https://app.internal/").unwrap().port, 443);
        assert_eq!(
            Upstream::parse("http://[::1]:3000").unwrap().authority(),
            "[::1]:3000"
        );
    }

    #[test]
    fn loopback_is_recognised() {
        for url in [
            "http://127.0.0.1:3000",
            "http://localhost:3000",
            "http://[::1]:3000",
        ] {
            assert!(Upstream::parse(url).unwrap().is_loopback(), "{url}");
        }
        assert!(!Upstream::parse("http://10.0.0.5:3000")
            .unwrap()
            .is_loopback());
        assert!(!Upstream::parse("http://app.internal")
            .unwrap()
            .is_loopback());
    }

    #[test]
    fn mistakes_are_rejected_with_the_key_named() {
        let with = |extra: &str| format!("{MINIMAL}\n{extra}");
        assert!(error(&with("colour = \"blue\"")).contains("colour"));
        assert!(error("upstream = \"http://127.0.0.1:1\"\ndev_cert = true").contains("version"));
        assert!(
            error("version = 2\nupstream = \"http://127.0.0.1:1\"\ndev_cert = true")
                .contains("version")
        );
        assert!(error("version = 1\ndev_cert = true").contains("upstream"));
        assert!(error("version = 1\nupstream = \"http://127.0.0.1:1\"").contains("cert"));
        assert!(
            error("version = 1\nupstream = \"http://127.0.0.1:1\"\ncert = \"a.pem\"")
                .contains("key")
        );
        assert!(error(&with("cert = \"a.pem\"\nkey = \"b.pem\"")).contains("dev_cert"));
        for bad in [
            "http://127.0.0.1:3000/api",
            "ftp://127.0.0.1",
            "127.0.0.1:3000",
            "http://user:pw@127.0.0.1",
            "http://127.0.0.1:3000/?x=1",
            "http://",
        ] {
            let text = format!("version = 1\ndev_cert = true\nupstream = \"{bad}\"");
            assert!(error(&text).contains("upstream"), "{bad}");
        }
        assert!(error(&with("[upstream_tls]\npin = \"sha256:abc\"")).contains("pin"));
        assert!(error(&with("[upstream_tls]\npin = \"md5:00\"")).contains("pin"));
        assert!(error(&with("[limits]\nmax_connections = 0")).contains("max_connections"));
        assert!(
            error(&with("[limits]\nupstream_timeout_secs = 0")).contains("upstream_timeout_secs")
        );
        assert!(error(&with("[limits]\nsurprise = 1")).contains("surprise"));
        assert!(error(&with("policy = \"strict\"")).contains("policy"));
    }

    #[test]
    fn warnings_name_what_is_exposed() {
        let safe = ProxyConfig::from_toml(
            "version = 1\nupstream = \"http://127.0.0.1:3000\"\ncert = \"a.pem\"\nkey = \"b.pem\"",
        )
        .unwrap();
        assert!(safe.warnings().is_empty());

        let exposed = ProxyConfig::from_toml(
            "version = 1\nupstream = \"http://10.0.0.5:3000\"\ndev_cert = true\nadmin_listen = \"0.0.0.0:9090\"",
        )
        .unwrap();
        let warnings = exposed.warnings().join("\n");
        assert!(warnings.contains("not encrypted"));
        assert!(warnings.contains("admin"));
        assert!(warnings.contains("development certificate"));
    }

    #[test]
    fn flags_overlay_a_file() {
        let file = Settings::from_toml(MINIMAL).unwrap();
        let flags = Settings {
            policy: Some(Policy::Require),
            listen: Some("127.0.0.1:1234".parse().unwrap()),
            ..Settings::default()
        };
        let config = file.overlay(flags).build().unwrap();
        assert_eq!(config.policy, Policy::Require);
        assert_eq!(config.listen, "127.0.0.1:1234".parse().unwrap());
        assert_eq!(config.upstream.port, 3000);
    }

    #[test]
    fn flags_alone_need_no_version() {
        let flags = Settings {
            upstream: Some("http://127.0.0.1:3000".to_string()),
            dev_cert: Some(true),
            ..Settings::default()
        };
        assert!(flags.build().is_ok());
    }
}
