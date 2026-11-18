use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use qk_core::Protocol;

/// The ports scanned when a target does not name one.
const DEFAULT_TLS_PORT: u16 = 443;
const DEFAULT_SSH_PORT: u16 = 22;

/// One TLS endpoint to scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// Host name or IP literal, without brackets.
    pub host: String,
    pub port: u16,
    /// TLS unless the target was written `ssh://...`.
    pub protocol: Protocol,
}

/// Why a target could not be understood. The text is shown to the user as is.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum TargetError {
    #[error(
        "`{0}` is an http:// address, which has no encryption to scan. Use the https:// address."
    )]
    PlainHttp(String),
    #[error(
        "`{0}` looks like an address range. QuantumKit scans named hosts only; list each host."
    )]
    AddressRange(String),
    #[error("`{0}` is not a host name or host:port.")]
    Invalid(String),
}

impl Target {
    /// Parse a host name, `host:port`, IP literal, pasted `https://` URL, or
    /// `ssh://host[:port]` for an SSH server.
    pub fn parse(input: &str) -> Result<Target, TargetError> {
        let input = input.trim();
        // Error text is shown on a terminal: never echo control characters back.
        let shown: String = input
            .chars()
            .map(|c| if c.is_control() { '?' } else { c })
            .collect();
        let invalid = || TargetError::Invalid(shown.clone());

        let lower = input.to_ascii_lowercase();
        if lower.starts_with("http://") {
            return Err(TargetError::PlainHttp(shown));
        }
        let protocol = if lower.starts_with("ssh://") {
            Protocol::Ssh
        } else {
            Protocol::Tls
        };
        let had_scheme = lower.starts_with("https://") || protocol == Protocol::Ssh;
        let rest = if protocol == Protocol::Ssh {
            &input["ssh://".len()..]
        } else if had_scheme {
            &input["https://".len()..]
        } else if input.contains("://") {
            return Err(invalid());
        } else {
            input
        };

        if !had_scheme && is_address_range(rest) {
            return Err(TargetError::AddressRange(shown));
        }
        // Drop any path, query or fragment a pasted address carries.
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        // Drop credentials from a pasted URL; they are never used.
        let authority = authority.rsplit('@').next().unwrap_or_default();

        let (host, port) = split_host_port(authority).ok_or_else(invalid)?;
        let port = match port {
            None if protocol == Protocol::Ssh => DEFAULT_SSH_PORT,
            None => DEFAULT_TLS_PORT,
            Some(text) => match text.parse::<u16>() {
                Ok(port) if port != 0 => port,
                _ => return Err(invalid()),
            },
        };
        let host = normalize_host(host).ok_or_else(invalid)?;
        Ok(Target {
            host,
            port,
            protocol,
        })
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.protocol == Protocol::Ssh {
            f.write_str("ssh://")?;
        }
        if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

/// Parse a list file: one target per line, `#` starts a comment, blank lines are skipped.
/// On failure, returns the 1-based line number with the error.
pub fn parse_list(contents: &str) -> Result<Vec<Target>, (usize, TargetError)> {
    let mut targets = Vec::new();
    for (index, line) in contents.lines().enumerate() {
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        targets.push(Target::parse(line).map_err(|error| (index + 1, error))?);
    }
    Ok(targets)
}

/// `10.0.0.0/24` or `10.0.0.1-10.0.0.9`.
fn is_address_range(text: &str) -> bool {
    if let Some((address, prefix)) = text.split_once('/') {
        if address.parse::<IpAddr>().is_ok()
            && !prefix.is_empty()
            && prefix.bytes().all(|b| b.is_ascii_digit())
        {
            return true;
        }
    }
    if let Some((first, last)) = text.split_once('-') {
        // `10.0.0.1-10.0.0.9`, or the short form `10.0.0.1-9`.
        let short_form = !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit());
        return first.parse::<Ipv4Addr>().is_ok()
            && (last.parse::<Ipv4Addr>().is_ok() || short_form);
    }
    false
}

/// Split `host`, `host:port`, `[v6]`, `[v6]:port` or a bare IPv6 literal.
fn split_host_port(authority: &str) -> Option<(&str, Option<&str>)> {
    if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, after) = bracketed.split_once(']')?;
        return match after {
            "" => Some((host, None)),
            _ => Some((host, Some(after.strip_prefix(':')?))),
        };
    }
    if authority.parse::<Ipv6Addr>().is_ok() {
        return Some((authority, None));
    }
    match authority.rsplit_once(':') {
        None => Some((authority, None)),
        Some((host, _)) if host.contains(':') => None,
        Some((host, port)) => Some((host, Some(port))),
    }
}

/// Canonical form of a host: an IP literal, or a lower-case ASCII DNS name.
fn normalize_host(host: &str) -> Option<String> {
    if let Ok(address) = host.parse::<IpAddr>() {
        return Some(address.to_string());
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    let ascii = idna::domain_to_ascii(host).ok()?;
    let labels_ok = ascii.split('.').all(|label| {
        (1..=63).contains(&label.len())
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    });
    // The name must also be one TLS can put in a handshake.
    let usable = rustls::pki_types::ServerName::try_from(ascii.as_str()).is_ok();
    (labels_ok && usable && ascii.len() <= 253).then_some(ascii)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(input: &str) -> (String, u16) {
        let target = Target::parse(input).unwrap();
        (target.host, target.port)
    }

    #[test]
    fn accepts_host_forms() {
        assert_eq!(ok("example.com"), ("example.com".into(), 443));
        assert_eq!(ok("example.com:8443"), ("example.com".into(), 8443));
        assert_eq!(ok("  Example.COM.  "), ("example.com".into(), 443));
        assert_eq!(ok("192.0.2.7:9443"), ("192.0.2.7".into(), 9443));
        assert_eq!(ok("[2001:db8::1]:8443"), ("2001:db8::1".into(), 8443));
        assert_eq!(ok("2001:db8::1"), ("2001:db8::1".into(), 443));
        assert_eq!(ok("bücher.example"), ("xn--bcher-kva.example".into(), 443));
    }

    #[test]
    fn accepts_pasted_urls() {
        assert_eq!(
            ok("https://shop.example.com/login?next=/"),
            ("shop.example.com".into(), 443)
        );
        assert_eq!(
            ok("https://shop.example.com:8443/"),
            ("shop.example.com".into(), 8443)
        );
    }

    #[test]
    fn rejects_with_specific_errors() {
        assert_eq!(
            Target::parse("http://example.com"),
            Err(TargetError::PlainHttp("http://example.com".into()))
        );
        assert_eq!(
            Target::parse("10.0.0.0/24"),
            Err(TargetError::AddressRange("10.0.0.0/24".into()))
        );
        for bad in [
            "",
            "example.com:0",
            "example.com:70000",
            "exa mple.com",
            "ftp://example.com",
        ] {
            assert_eq!(Target::parse(bad), Err(TargetError::Invalid(bad.into())));
        }
    }

    #[test]
    fn list_skips_blanks_and_comments_and_reports_line() {
        let targets = parse_list("# prod\n\na.example\nb.example:8443 # api\n").unwrap();
        assert_eq!(targets.len(), 2);
        assert_eq!(parse_list("a.example\n10.0.0.0/8\n").unwrap_err().0, 2);
    }

    #[test]
    fn display_brackets_ipv6() {
        assert_eq!(
            Target::parse("2001:db8::1").unwrap().to_string(),
            "[2001:db8::1]:443"
        );
    }

    #[test]
    fn rejects_names_tls_cannot_use() {
        for bad in ["-lead.example", "a.b-.example", "443"] {
            assert_eq!(Target::parse(bad), Err(TargetError::Invalid(bad.into())));
        }
        assert_eq!(
            Target::parse("1.2.3.4-9"),
            Err(TargetError::AddressRange("1.2.3.4-9".into()))
        );
    }

    #[test]
    fn error_text_has_no_control_characters() {
        let error = Target::parse("bad\x1b[31m host\x07").unwrap_err();
        let text = error.to_string();
        assert!(!text.chars().any(char::is_control), "{text:?}");
        assert!(text.contains("bad?[31m host?"));
    }
}
