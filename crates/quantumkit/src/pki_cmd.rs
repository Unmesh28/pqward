//! `pki init` and `pki issue`: a small private certificate authority whose
//! certificates use ML-DSA-65, a final post-quantum signature standard.
//!
//! This is for certificates between your own systems. Browsers and other public
//! clients do not trust a private authority and never will.
//!
//! What it does not do: revoke a certificate, or renew one automatically. A
//! certificate that must stop working before it expires means a new authority.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use aws_lc_rs::signature::{KeyPair as _, PqdsaKeyPair, ML_DSA_65_SIGNING};
use clap::{Args, Subcommand};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PublicKeyData, SignatureAlgorithm, SigningKey,
    PKCS_ML_DSA_65,
};
use time::{Duration, OffsetDateTime};
use x509_parser::prelude::{FromDer, X509Certificate};
use zeroize::Zeroizing;

use crate::sdk_cmd::{create_new, finish, unusable, Unusable};

/// ML-DSA-65 as a public key and signature algorithm (FIPS 204).
const ML_DSA_65_OID: &str = "2.16.840.1.101.3.4.3.18";
/// How long a new authority is valid.
const AUTHORITY_DAYS: i64 = 3650;
/// Certificates are dated a little in the past so that a machine whose clock runs
/// slightly behind does not see them as not yet valid.
const BACKDATE: Duration = Duration::minutes(5);
/// X.509 limits a common name to 64 characters.
const SUBJECT_LIMIT: usize = 64;

const AUTHORITY_CERT: &str = "ca.pem";
const AUTHORITY_KEY: &str = "ca.key";

#[derive(Subcommand)]
pub enum PkiCommand {
    /// Make a private certificate authority in a directory.
    ///
    /// Writes `ca.pem`, which everything that should trust your certificates
    /// needs, and `ca.key`, which must stay secret: whoever holds it can issue
    /// certificates your systems will trust. Never overwrites either.
    Init(InitArgs),

    /// Issue a post-quantum certificate from the authority in a directory.
    ///
    /// Writes `<OUT>.pem` and `<OUT>.key`. The certificate is for a server unless
    /// `--client` is given. There is no revocation: issue short-lived
    /// certificates, and replace the authority if its key is exposed.
    Issue(IssueArgs),
}

#[derive(Args)]
pub struct InitArgs {
    /// The directory to put the authority in. Created if it does not exist.
    #[arg(long, value_name = "DIR")]
    dir: PathBuf,
    /// A name for the authority, shown in the certificates it issues.
    #[arg(
        long,
        value_name = "TEXT",
        default_value = "QuantumKit private authority"
    )]
    name: String,
}

#[derive(Args)]
pub struct IssueArgs {
    /// The directory holding the authority made by `pki init`.
    #[arg(long, value_name = "DIR")]
    dir: PathBuf,
    /// A host name or IP address the certificate is for. Repeat for more. The
    /// first is also the certificate's subject, and what a proxy logs for a client.
    #[arg(long = "name", value_name = "NAME", required = true)]
    names: Vec<String>,
    /// Where to write the result: `<OUT>.pem` and `<OUT>.key`.
    #[arg(long, value_name = "PREFIX")]
    out: PathBuf,
    /// The certificate identifies a server. This is the default.
    #[arg(long)]
    server: bool,
    /// The certificate identifies a client. Add `--server` for both.
    #[arg(long)]
    client: bool,
    /// How many days the certificate is valid (1 to 825).
    #[arg(long, value_name = "N", default_value_t = 90, value_parser = clap::value_parser!(u32).range(1..=825))]
    days: u32,
}

pub fn pki(command: PkiCommand) -> ExitCode {
    finish(match command {
        PkiCommand::Init(args) => init(&args),
        PkiCommand::Issue(args) => issue(&args),
    })
}

/// `2036-11-15` from a certificate time.
fn date(moment: OffsetDateTime) -> String {
    qk_core::rfc3339_utc(moment.unix_timestamp())
        .chars()
        .take(10)
        .collect()
}

fn generating(error: rcgen::Error) -> Unusable {
    unusable(format!("could not make the certificate: {error}"))
}

/// Refuse before anything is generated, so that a refusal leaves nothing behind.
fn must_not_exist(paths: &[&Path]) -> Result<(), Unusable> {
    for path in paths {
        if path.exists() {
            return Err(unusable(format!(
                "{} already exists; it will not be overwritten",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Write a private key and its certificate, or neither.
fn write_pair(
    key_path: &Path,
    key: &KeyPair,
    cert_path: &Path,
    cert: &str,
) -> Result<(), Unusable> {
    let key_pem = Zeroizing::new(key.serialize_pem());
    create_new(key_path, key_pem.as_bytes(), true)?;
    if let Err(failure) = create_new(cert_path, cert.as_bytes(), false) {
        let _ = std::fs::remove_file(key_path);
        return Err(failure);
    }
    Ok(())
}

fn init(args: &InitArgs) -> Result<ExitCode, Unusable> {
    let name = args.name.trim();
    if name.is_empty() || name.chars().count() > SUBJECT_LIMIT || name.chars().any(char::is_control)
    {
        return Err(unusable(format!(
            "--name must be 1 to {SUBJECT_LIMIT} characters of ordinary text"
        )));
    }
    std::fs::create_dir_all(&args.dir)
        .map_err(|error| unusable(format!("cannot create {}: {error}", args.dir.display())))?;
    let cert_path = args.dir.join(AUTHORITY_CERT);
    let key_path = args.dir.join(AUTHORITY_KEY);
    must_not_exist(&[&cert_path, &key_path])?;

    let now = OffsetDateTime::now_utc();
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, name);
    params.not_before = now - BACKDATE;
    params.not_after = now + Duration::days(AUTHORITY_DAYS);
    // Path length 0: this authority signs certificates for servers and clients,
    // never another authority.
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];

    let key = KeyPair::generate_for(&PKCS_ML_DSA_65).map_err(generating)?;
    let cert = params.self_signed(&key).map_err(generating)?;
    write_pair(&key_path, &key, &cert_path, &cert.pem())?;

    println!(
        "Made a private certificate authority (ML-DSA-65, valid until {}).",
        date(params.not_after)
    );
    println!(
        "  certificate: {}   give this to everything that must trust your certificates",
        cert_path.display()
    );
    println!(
        "  private key: {}   keep this secret: whoever has it can issue certificates",
        key_path.display()
    );
    println!("There is no revocation. If the private key is exposed, make a new authority.");
    println!(
        "Next: quantumkit pki issue --dir {} --name <host name> --out <file prefix>",
        args.dir.display()
    );
    Ok(ExitCode::SUCCESS)
}

/// A host name, a wildcard for one level of host names, or an IP address.
fn check_name(name: &str) -> Result<(), String> {
    if name.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    let reject = |why: &str| Err(format!("--name {name:?} cannot go in a certificate: {why}"));
    if name.is_empty() || name.len() > 253 {
        return reject("a name is 1 to 253 characters");
    }
    let host = name.strip_prefix("*.").unwrap_or(name);
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return reject("each part between dots is 1 to 63 characters");
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return reject(
                "use letters, digits, hyphens and dots only (a `*.` may come first; \
                 write international names in their xn-- form)",
            );
        }
        if label.starts_with('-') || label.ends_with('-') {
            return reject("a part cannot start or end with a hyphen");
        }
    }
    Ok(())
}

/// The authority's private key, loaded from its file.
///
/// rcgen can make an ML-DSA key but cannot load one back, so the key is held by
/// aws-lc-rs directly and handed to rcgen through its trait for outside signers.
struct AuthorityKey(PqdsaKeyPair);

impl PublicKeyData for AuthorityKey {
    fn der_bytes(&self) -> &[u8] {
        self.0.public_key().as_ref()
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ML_DSA_65
    }
}

impl SigningKey for AuthorityKey {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let mut signature = vec![0; self.0.algorithm().signature_len()];
        let length = self
            .0
            .sign(message, &mut signature)
            .map_err(|_| rcgen::Error::RemoteKeyError)?;
        signature.truncate(length);
        Ok(signature)
    }
}

/// The authority in `dir`, checked: it is a certificate authority made with
/// ML-DSA-65, its key belongs to it, and it has not expired.
struct Authority {
    issuer: Issuer<'static, AuthorityKey>,
    not_after: OffsetDateTime,
}

fn load_authority(dir: &Path) -> Result<Authority, Unusable> {
    let cert_path = dir.join(AUTHORITY_CERT);
    let key_path = dir.join(AUTHORITY_KEY);
    let missing = |path: &Path, error: std::io::Error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            unusable(format!(
                "there is no authority in {} ({} is missing). Make one with: quantumkit pki init --dir {}",
                dir.display(),
                path.display(),
                dir.display()
            ))
        } else {
            unusable(format!("cannot read {}: {error}", path.display()))
        }
    };
    let cert_pem =
        std::fs::read_to_string(&cert_path).map_err(|error| missing(&cert_path, error))?;
    let key_pem = Zeroizing::new(
        std::fs::read_to_string(&key_path).map_err(|error| missing(&key_path, error))?,
    );

    let not_a_cert = || unusable(format!("{} is not a certificate", cert_path.display()));
    let (_, pem) =
        x509_parser::pem::parse_x509_pem(cert_pem.as_bytes()).map_err(|_| not_a_cert())?;
    let (_, cert) = X509Certificate::from_der(&pem.contents).map_err(|_| not_a_cert())?;
    if !cert.is_ca() {
        return Err(unusable(format!(
            "{} is not a certificate authority, so it cannot issue certificates",
            cert_path.display()
        )));
    }
    let spki = cert.public_key();
    if spki.algorithm.algorithm.to_id_string() != ML_DSA_65_OID {
        return Err(unusable(format!(
            "{} does not use ML-DSA-65; `pki issue` works with an authority made by `pki init`",
            cert_path.display()
        )));
    }
    let not_a_key = || {
        unusable(format!(
            "{} is not an ML-DSA-65 private key",
            key_path.display()
        ))
    };
    let (_, key_file) =
        x509_parser::pem::parse_x509_pem(key_pem.as_bytes()).map_err(|_| not_a_key())?;
    let key_der = Zeroizing::new(key_file.contents);
    if key_file.label != "PRIVATE KEY" {
        return Err(not_a_key());
    }
    let key = AuthorityKey(
        PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, &key_der).map_err(|_| not_a_key())?,
    );
    if key.der_bytes() != spki.subject_public_key.data.as_ref() {
        return Err(unusable(format!(
            "{} does not belong to {}",
            key_path.display(),
            cert_path.display()
        )));
    }
    let not_after = cert.validity().not_after.to_datetime();
    if not_after <= OffsetDateTime::now_utc() {
        return Err(unusable(format!(
            "the authority in {} expired on {}. Make a new one with `pki init` in another directory",
            dir.display(),
            date(not_after)
        )));
    }
    let issuer =
        Issuer::from_ca_cert_der(&pem.contents.as_slice().into(), key).map_err(|_| not_a_cert())?;
    Ok(Authority { issuer, not_after })
}

/// `<prefix><suffix>`, keeping any dots already in the prefix.
fn with_suffix(prefix: &Path, suffix: &str) -> PathBuf {
    let mut name = prefix.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

fn issue(args: &IssueArgs) -> Result<ExitCode, Unusable> {
    for name in &args.names {
        check_name(name).map_err(unusable)?;
    }
    let Some(subject) = args.names.first() else {
        return Err(unusable("give at least one --name"));
    };
    if subject.len() > SUBJECT_LIMIT {
        return Err(unusable(format!(
            "the first --name is also the certificate's subject, which holds at most \
             {SUBJECT_LIMIT} characters. Put a shorter name first"
        )));
    }
    let cert_path = with_suffix(&args.out, ".pem");
    let key_path = with_suffix(&args.out, ".key");
    must_not_exist(&[&cert_path, &key_path])?;

    let authority = load_authority(&args.dir)?;
    let now = OffsetDateTime::now_utc();
    let not_after = now + Duration::days(i64::from(args.days));
    if not_after > authority.not_after {
        return Err(unusable(format!(
            "the authority itself expires on {}, before this certificate would. \
             Ask for fewer --days, or make a new authority",
            date(authority.not_after)
        )));
    }

    let mut params = CertificateParams::new(args.names.clone()).map_err(generating)?;
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, subject.as_str());
    params.not_before = now - BACKDATE;
    params.not_after = not_after;
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.use_authority_key_identifier_extension = true;
    // Server use unless only --client was asked for.
    let for_server = args.server || !args.client;
    if for_server {
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
    }
    if args.client {
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ClientAuth);
    }

    let key = KeyPair::generate_for(&PKCS_ML_DSA_65).map_err(generating)?;
    let cert = params
        .signed_by(&key, &authority.issuer)
        .map_err(generating)?;
    write_pair(&key_path, &key, &cert_path, &cert.pem())?;

    let usage = match (for_server, args.client) {
        (true, true) => "server and client use",
        (true, false) => "server use",
        _ => "client use",
    };
    println!(
        "Issued a certificate for {} (ML-DSA-65, {usage}, valid until {}).",
        args.names.join(", "),
        date(not_after)
    );
    println!("  certificate: {}", cert_path.display());
    println!("  private key: {}   keep this secret", key_path.display());
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_that_can_go_in_a_certificate() {
        for name in [
            "app.internal",
            "billing",
            "*.apps.internal",
            "10.0.0.5",
            "::1",
            "xn--bcher-kva.example",
            "a-b.c",
        ] {
            assert!(check_name(name).is_ok(), "{name}");
        }
    }

    #[test]
    fn names_that_cannot() {
        for name in [
            "", "a b", "a_b", "-a", "a-", "a..b", "a.*.b", "*", "*.", ".a", "a.",
        ] {
            assert!(check_name(name).is_err(), "{name}");
        }
    }

    #[test]
    fn a_suffix_keeps_dots_in_the_prefix() {
        assert_eq!(
            with_suffix(Path::new("out/app.internal"), ".pem"),
            PathBuf::from("out/app.internal.pem")
        );
    }
}
