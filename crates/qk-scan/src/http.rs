//! Asks an HTTPS server what software it runs. The answer is a hint, never a fact:
//! it is whatever the server chooses to say, and many TLS services are not HTTP at all.

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Most bytes of a response that are read or examined.
const MAX_HEAD_BYTES: usize = 8 * 1024;
/// Longest `Server` value that is kept.
const MAX_VALUE_CHARS: usize = 100;

/// Send a `HEAD /` request and return the `Server` header, if one arrives in time.
/// Any error, timeout or non-HTTP reply is `None`.
pub(crate) async fn server_header<S>(
    stream: &mut S,
    host: &str,
    port: u16,
    limit: Duration,
) -> Option<String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let exchange = async {
        let mut host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.to_string()
        };
        if port != 443 {
            host = format!("{host}:{port}");
        }
        let request = format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await.ok()?;
        let mut head = Vec::new();
        let mut chunk = [0u8; 1024];
        while head.len() < MAX_HEAD_BYTES && !head.windows(4).any(|w| w == b"\r\n\r\n") {
            match stream.read(&mut chunk).await {
                Ok(read) if read > 0 => head.extend_from_slice(&chunk[..read]),
                _ => break,
            }
        }
        parse_server_header(&head)
    };
    tokio::time::timeout(limit, exchange).await.ok().flatten()
}

/// Extract the `Server` header value from the start of an HTTP response.
pub(crate) fn parse_server_header(response_head: &[u8]) -> Option<String> {
    let head = &response_head[..response_head.len().min(MAX_HEAD_BYTES)];
    if !head.starts_with(b"HTTP/") {
        return None;
    }
    let end = head
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(head.len());
    head[..end]
        .split(|&byte| byte == b'\n')
        .skip(1)
        .find_map(|line| {
            let colon = line.iter().position(|&byte| byte == b':')?;
            let (name, value) = line.split_at(colon);
            if !name.trim_ascii().eq_ignore_ascii_case(b"server") {
                return None;
            }
            let value: String = value[1..]
                .iter()
                .filter(|byte| (0x20..=0x7e).contains(*byte))
                .map(|&byte| char::from(byte))
                .collect();
            let value: String = value.trim().chars().take(MAX_VALUE_CHARS).collect();
            (!value.is_empty()).then_some(value)
        })
}

#[cfg(test)]
mod tests {
    use super::parse_server_header;

    #[test]
    fn parser_handles_hostile_input() {
        assert_eq!(
            parse_server_header(b"HTTP/1.1 200 OK\r\nserver:  Caddy \r\n\r\n").as_deref(),
            Some("Caddy")
        );
        assert_eq!(
            parse_server_header(b"HTTP/1.1 200 OK\r\nX: y\r\n\r\n"),
            None
        );
        assert_eq!(parse_server_header(b"\xff\xfe\x00garbage"), None);
        assert_eq!(parse_server_header(&[b'A'; 100_000]), None);
        let long = format!("HTTP/1.1 200 OK\r\nServer: {}\r\n\r\n", "x".repeat(500));
        assert_eq!(parse_server_header(long.as_bytes()).unwrap().len(), 100);
    }

    #[test]
    fn parser_ignores_a_body_that_looks_like_a_header() {
        let response = b"HTTP/1.1 200 OK\r\nX: y\r\n\r\nServer: fake\r\n";
        assert_eq!(parse_server_header(response), None);
    }

    #[test]
    fn parser_strips_control_characters() {
        let response = b"HTTP/1.1 200 OK\r\nServer: ng\x1b[31minx\r\n\r\n";
        assert_eq!(parse_server_header(response).as_deref(), Some("ng[31minx"));
    }

    async fn request_sent(host: &str, port: u16) -> String {
        use tokio::io::AsyncReadExt;
        let (mut ours, mut theirs) = tokio::io::duplex(4096);
        let reader = tokio::spawn(async move {
            let mut seen = vec![0u8; 4096];
            let read = theirs.read(&mut seen).await.unwrap();
            String::from_utf8_lossy(&seen[..read]).into_owned()
        });
        let limit = std::time::Duration::from_millis(100);
        let _ = super::server_header(&mut ours, host, port, limit).await;
        reader.await.unwrap()
    }

    #[tokio::test]
    async fn host_header_names_a_non_default_port() {
        assert!(request_sent("a.example", 8443)
            .await
            .contains("\r\nHost: a.example:8443\r\n"));
        assert!(request_sent("a.example", 443)
            .await
            .contains("\r\nHost: a.example\r\n"));
        assert!(request_sent("2001:db8::1", 8443)
            .await
            .contains("\r\nHost: [2001:db8::1]:8443\r\n"));
    }
}
