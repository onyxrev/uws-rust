//! The SSH-style identification banner (RFC-0001 §6.1).

use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Protocol version advertised in the banner.
pub const BANNER_VERSION: &str = "UWS/1.0";
/// Noise suite advertised in the banner.
pub const BANNER_SUITE: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";
/// Specification URL advertised in the banner.
pub const BANNER_SPEC_URL: &str = "https://github.com/onyxrev/uws/blob/main/RFC-0001.md";

/// The exact banner line a server sends after TCP connect, including the
/// terminating newline.
pub fn banner_line() -> String {
    format!("{BANNER_VERSION} {BANNER_SUITE} {BANNER_SPEC_URL}\n")
}

/// Send the identification banner.
pub async fn write_banner(stream: &mut (impl AsyncWriteExt + Unpin)) -> io::Result<()> {
    stream.write_all(banner_line().as_bytes()).await
}

/// Read and validate the identification banner (through the `\n`).
pub async fn read_banner(
    stream: &mut (impl AsyncReadExt + Unpin),
) -> Result<String, crate::error::NetError> {
    let mut line: Vec<u8> = Vec::new();
    loop {
        let mut byte = [0u8; 1];
        match stream.read(&mut byte).await {
            Ok(0) => return Err(crate::error::NetError::Closed),
            Ok(_) => {
                if byte[0] == b'\n' {
                    break;
                }
                line.push(byte[0]);
                if line.len() > 512 {
                    return Err(crate::error::NetError::Banner(
                        "banner exceeds 512 bytes".into(),
                    ));
                }
            }
            Err(e) => return Err(e.into()),
        }
    }
    let text = String::from_utf8(line)
        .map_err(|_| crate::error::NetError::Banner("banner is not UTF-8".into()))?;
    check_banner(&text)?;
    Ok(text)
}

/// Verify the banner advertises the expected protocol version and suite.
pub fn check_banner(line: &str) -> Result<(), crate::error::NetError> {
    let mut fields = line.split(' ');
    match (fields.next(), fields.next()) {
        (Some(BANNER_VERSION), Some(BANNER_SUITE)) => Ok(()),
        _ => Err(crate::error::NetError::Banner(format!(
            "unexpected banner: {line}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_line_is_exact() {
        assert_eq!(
            banner_line(),
            "UWS/1.0 Noise_XX_25519_ChaChaPoly_BLAKE2s https://github.com/onyxrev/uws/blob/main/RFC-0001.md\n"
        );
    }

    #[test]
    fn check_banner_accepts_only_the_reference_line() {
        let line = banner_line();
        assert!(check_banner(line.trim_end()).is_ok());
        // Wrong version, wrong suite, or garbage are all rejected.
        assert!(check_banner("UWS/0.9 Noise_XX_25519_ChaChaPoly_BLAKE2s https://x").is_err());
        assert!(check_banner("UWS/1.0 Noise_XX_25519_ChaChaPoly_SHA256 https://x").is_err());
        assert!(check_banner("").is_err());
        assert!(check_banner("SSH-2.0-OpenSSH_9.6").is_err());
    }
    #[tokio::test]
    async fn banner_round_trips_over_a_socket() {
        let (mut a, mut b) = tokio::io::duplex(1024);
        write_banner(&mut a).await.unwrap();
        let seen = read_banner(&mut b).await.unwrap();
        // The banner carries all three fields, newline-stripped.
        let expected = banner_line();
        assert_eq!(seen, expected.trim_end().to_string());
    }

    #[tokio::test]
    async fn bad_banner_is_rejected() {
        let (mut a, mut b) = tokio::io::duplex(1024);
        a.write_all(b"UWS/2.0 nonsense\n").await.unwrap();
        assert!(matches!(
            read_banner(&mut b).await,
            Err(crate::error::NetError::Banner(_))
        ));
    }

    #[tokio::test]
    async fn read_banner_failure_modes() {
        use crate::error::NetError;
        // EOF before the newline: peer closed.
        let (a, mut b) = tokio::io::duplex(64);
        drop(a);
        assert!(matches!(read_banner(&mut b).await, Err(NetError::Closed)));

        // Overlong banner with no newline.
        let (mut a, mut b) = tokio::io::duplex(2048);
        a.write_all(&[b'x'; 600]).await.unwrap();
        drop(a);
        assert!(matches!(
            read_banner(&mut b).await,
            Err(NetError::Banner(_))
        ));

        // Non-UTF-8 bytes before the newline.
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&[0xFF, 0xFE, b'\n']).await.unwrap();
        drop(a);
        assert!(matches!(
            read_banner(&mut b).await,
            Err(NetError::Banner(_))
        ));
    }
}
