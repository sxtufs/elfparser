//! APK/zip reader: central-directory listing, stored and deflated entries,
//! ABI selection and hostile-input limits.

use elftrace::apk;
use std::io::Write;

struct ZipBuilder {
    body: Vec<u8>,
    central: Vec<u8>,
    count: u16,
}

impl ZipBuilder {
    fn new() -> Self {
        Self {
            body: Vec::new(),
            central: Vec::new(),
            count: 0,
        }
    }

    fn add(&mut self, name: &str, data: &[u8], deflate: bool) {
        let offset = self.body.len() as u32;
        let stored = if deflate {
            let mut encoder =
                flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
            encoder.write_all(data).unwrap();
            encoder.finish().unwrap()
        } else {
            data.to_vec()
        };
        let method: u16 = if deflate { 8 } else { 0 };
        let mut local = Vec::new();
        local.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
        local.extend_from_slice(&20u16.to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(&method.to_le_bytes());
        local.extend_from_slice(&0u32.to_le_bytes());
        local.extend_from_slice(&0u32.to_le_bytes());
        local.extend_from_slice(&(stored.len() as u32).to_le_bytes());
        local.extend_from_slice(&(data.len() as u32).to_le_bytes());
        local.extend_from_slice(&(name.len() as u16).to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(name.as_bytes());
        local.extend_from_slice(&stored);
        self.body.extend(local);

        self.central
            .extend_from_slice(&0x0201_4B50u32.to_le_bytes());
        self.central.extend_from_slice(&20u16.to_le_bytes());
        self.central.extend_from_slice(&20u16.to_le_bytes());
        self.central.extend_from_slice(&0u16.to_le_bytes());
        self.central.extend_from_slice(&method.to_le_bytes());
        self.central.extend_from_slice(&0u32.to_le_bytes());
        self.central.extend_from_slice(&0u32.to_le_bytes());
        self.central
            .extend_from_slice(&(stored.len() as u32).to_le_bytes());
        self.central
            .extend_from_slice(&(data.len() as u32).to_le_bytes());
        self.central
            .extend_from_slice(&(name.len() as u16).to_le_bytes());
        self.central.extend_from_slice(&0u16.to_le_bytes());
        self.central.extend_from_slice(&0u16.to_le_bytes());
        self.central.extend_from_slice(&0u16.to_le_bytes());
        self.central.extend_from_slice(&0u16.to_le_bytes());
        self.central.extend_from_slice(&0u32.to_le_bytes());
        self.central.extend_from_slice(&offset.to_le_bytes());
        self.central.extend_from_slice(name.as_bytes());
        self.count += 1;
    }

    fn finish(self) -> Vec<u8> {
        let start = self.body.len() as u32;
        let mut out = self.body;
        out.extend_from_slice(&self.central);
        out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&self.count.to_le_bytes());
        out.extend_from_slice(&self.count.to_le_bytes());
        out.extend_from_slice(&(self.central.len() as u32).to_le_bytes());
        out.extend_from_slice(&start.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }
}

fn sample() -> Vec<u8> {
    let mut zip = ZipBuilder::new();
    zip.add("lib/arm64-v8a/libnative.so", b"\x7fELF arm64 payload", true);
    zip.add("lib/armeabi-v7a/libnative.so", b"\x7fELF arm32", true);
    zip.add("classes.dex", b"dex\n035\0", false);
    zip.add("res/layout/main.xml", b"<xml/>", false);
    zip.finish()
}

#[test]
fn lists_native_libraries_and_dex_entries() {
    let bytes = sample();
    let package = apk::open("app.apk", &bytes).expect("zip parses");
    assert_eq!(package.libraries, 2);
    assert_eq!(package.dex_files, 1);
    assert_eq!(package.abis, vec!["arm64-v8a", "armeabi-v7a"]);
    assert_eq!(package.entries.len(), 4);
}

#[test]
fn extracts_stored_and_deflated_entries() {
    let bytes = sample();
    let package = apk::open("app.apk", &bytes).expect("zip parses");
    let native = apk::pick_library(&package, Some("armeabi-v7a"), None).expect("arm32 library");
    assert_eq!(native.name, "lib/armeabi-v7a/libnative.so");
    assert_eq!(apk::extract(&bytes, native).unwrap(), b"\x7fELF arm32");

    let dex = package
        .entries
        .iter()
        .find(|entry| entry.kind == "dex")
        .expect("dex entry");
    assert_eq!(apk::extract(&bytes, dex).unwrap(), b"dex\n035\0");
}

#[test]
fn picks_the_64_bit_library_by_default() {
    let bytes = sample();
    let package = apk::open("app.apk", &bytes).expect("zip parses");
    assert_eq!(package.abis[0], "arm64-v8a");
    let picked = apk::pick_library(&package, None, None).expect("a library");
    assert_eq!(picked.name, "lib/arm64-v8a/libnative.so");
}

#[test]
fn a_truncated_buffer_is_rejected_not_panicked() {
    let bytes = sample();
    assert!(apk::open("half.apk", &bytes[..bytes.len() / 2]).is_err());
    assert!(apk::open("empty.apk", &[]).is_err());
    assert!(apk::open("text.apk", b"not a zip at all, just some words").is_err());
}

#[test]
fn a_hostile_size_is_refused() {
    let bytes = sample();
    let package = apk::open("app.apk", &bytes).expect("zip parses");
    let mut entry = package.entries[0].clone();
    entry.size = apk::MAX_ENTRY + 1;
    let err = apk::extract(&bytes, &entry).expect_err("oversized entry must be refused");
    assert!(err.contains("limit"), "unexpected error: {err}");
}

/// Splice an APK Signing Block carrying one v2 signer before the central
/// directory, the way apksigner lays it out.
fn with_signing_block(zip: Vec<u8>, cert: &[u8]) -> Vec<u8> {
    let eocd = zip.len() - 22;
    let cd = u32::from_le_bytes(zip[eocd + 16..eocd + 20].try_into().unwrap()) as usize;

    let mut certificates = Vec::new();
    certificates.extend_from_slice(&(cert.len() as u32).to_le_bytes());
    certificates.extend_from_slice(cert);

    let mut signed_data = Vec::new();
    signed_data.extend_from_slice(&0u32.to_le_bytes()); // no digests
    signed_data.extend_from_slice(&(certificates.len() as u32).to_le_bytes());
    signed_data.extend_from_slice(&certificates);
    signed_data.extend_from_slice(&0u32.to_le_bytes()); // no attributes

    let mut signer = Vec::new();
    signer.extend_from_slice(&(signed_data.len() as u32).to_le_bytes());
    signer.extend_from_slice(&signed_data);
    signer.extend_from_slice(&0u32.to_le_bytes()); // signatures
    signer.extend_from_slice(&0u32.to_le_bytes()); // public key

    let mut signers = Vec::new();
    signers.extend_from_slice(&(signer.len() as u32).to_le_bytes());
    signers.extend_from_slice(&signer);

    let mut value = Vec::new();
    value.extend_from_slice(&(signers.len() as u32).to_le_bytes());
    value.extend_from_slice(&signers);

    let mut pair = Vec::new();
    pair.extend_from_slice(&((4 + value.len()) as u64).to_le_bytes());
    pair.extend_from_slice(&0x7109_871au32.to_le_bytes());
    pair.extend_from_slice(&value);

    // The trailing size counts the pairs plus its own 8 bytes and the magic.
    let size = (pair.len() + 8 + 16) as u64;
    let mut block = Vec::new();
    block.extend_from_slice(&size.to_le_bytes());
    block.extend_from_slice(&pair);
    block.extend_from_slice(&size.to_le_bytes());
    block.extend_from_slice(b"APK Sig Block 42");

    let new_cd = (cd + block.len()) as u32;
    let mut out = Vec::new();
    out.extend_from_slice(&zip[..cd]);
    out.extend_from_slice(&block);
    out.extend_from_slice(&zip[cd..]);
    let at = out.len() - 22 + 16;
    out[at..at + 4].copy_from_slice(&new_cd.to_le_bytes());
    out
}

#[test]
fn reads_the_v2_signer_certificate_digest() {
    let cert = b"FAKE CERT DER";
    let bytes = with_signing_block(sample(), cert);
    let package = apk::open("signed.apk", &bytes).expect("zip parses");
    let signing = apk::signing(&bytes, &package);
    assert_eq!(signing.schemes, vec!["v2"]);
    // SHA-256("FAKE CERT DER")
    assert_eq!(
        signing.signer_sha256.as_deref(),
        Some("87cb94b21a6d31739a9db16dc02f39f1720d7c90a664915afc2eb863b729b2ce")
    );
}

#[test]
fn an_unsigned_zip_reports_no_scheme() {
    let bytes = sample();
    let package = apk::open("app.apk", &bytes).expect("zip parses");
    let signing = apk::signing(&bytes, &package);
    assert!(signing.schemes.is_empty());
    assert!(signing.signer_sha256.is_none());
}

fn dex_header(version: &str, classes: u32, methods: u32, strings: u32) -> Vec<u8> {
    let mut out = vec![0u8; 0x70];
    out[..8].copy_from_slice(format!("dex\n{version}\0").as_bytes());
    out[0x38..0x3c].copy_from_slice(&strings.to_le_bytes());
    out[0x58..0x5c].copy_from_slice(&methods.to_le_bytes());
    out[0x60..0x64].copy_from_slice(&classes.to_le_bytes());
    out
}

#[test]
fn summarizes_the_dex_header_counts() {
    let mut zip = ZipBuilder::new();
    zip.add("classes.dex", &dex_header("035", 10, 200, 900), true);
    zip.add("classes2.dex", &dex_header("039", 5, 100, 400), true);
    zip.add("lib/arm64-v8a/libx.so", b"ELF", false);
    let bytes = zip.finish();
    let summary = apk::summarize("app.apk", &bytes).expect("summarizes");
    assert_eq!(summary.dex.len(), 2);
    assert_eq!(summary.dex[0].name, "classes.dex");
    assert_eq!(summary.dex[0].version.as_deref(), Some("035"));
    assert_eq!(summary.dex[0].classes, 10);
    assert_eq!(summary.dex[0].methods, 200);
    assert_eq!(summary.dex[0].strings, 900);
    assert_eq!(summary.dex[1].classes, 5);
    assert!(apk::dex_header(b"not a dex").is_none());
}

#[test]
fn a_dex_entry_that_is_not_a_dex_is_skipped() {
    let mut zip = ZipBuilder::new();
    zip.add("classes.dex", b"garbage in a dex name", false);
    let summary = apk::summarize("app.apk", &zip.finish()).expect("summarizes");
    assert!(summary.dex.is_empty());
    assert_eq!(summary.dex_files, vec!["classes.dex"]);
}

fn test_key() -> &'static rsa::RsaPrivateKey {
    static KEY: std::sync::OnceLock<rsa::RsaPrivateKey> = std::sync::OnceLock::new();
    KEY.get_or_init(|| rsa::RsaPrivateKey::new(&mut rand::thread_rng(), 2048).expect("test key"))
}

fn length_prefixed(bytes: &[u8]) -> Vec<u8> {
    let mut out = (bytes.len() as u32).to_le_bytes().to_vec();
    out.extend_from_slice(bytes);
    out
}

/// The content digest of an unsigned APK, built independently of the crate:
/// the signing block starts where the central directory starts, so the EOCD
/// needs no CD-offset rewrite.
fn apk_content_digest(zip: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    let eocd = zip.len() - 22;
    let cd = u32::from_le_bytes(zip[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
    let mut chunk_digests = Vec::new();
    for section in [&zip[..cd], &zip[cd..eocd], &zip[eocd..]] {
        for chunk in section.chunks(1024 * 1024) {
            let mut per_chunk = sha2::Sha256::new();
            per_chunk.update([0xa5]);
            per_chunk.update((chunk.len() as u32).to_le_bytes());
            per_chunk.update(chunk);
            chunk_digests.extend_from_slice(&per_chunk.finalize());
        }
    }
    let mut top = sha2::Sha256::new();
    top.update([0x5a]);
    top.update(((chunk_digests.len() / 32) as u32).to_le_bytes());
    top.update(&chunk_digests);
    top.finalize().to_vec()
}

/// Sign `zip` the way apksigner does for v2 with RSA PKCS#1 v1.5 / SHA-256
/// (algorithm 0x0103), using `cert` as the signer certificate.
fn signed_apk(zip: &[u8], key: &rsa::RsaPrivateKey, cert: &[u8]) -> Vec<u8> {
    use rsa::pkcs8::EncodePublicKey;
    use rsa::signature::{SignatureEncoding, Signer};

    let eocd = zip.len() - 22;
    let cd = u32::from_le_bytes(zip[eocd + 16..eocd + 20].try_into().unwrap()) as usize;

    let mut digest_record = 0x0103u32.to_le_bytes().to_vec();
    digest_record.extend_from_slice(&length_prefixed(&apk_content_digest(zip)));
    let mut signed_data = length_prefixed(&length_prefixed(&digest_record));
    signed_data.extend_from_slice(&length_prefixed(&length_prefixed(cert)));
    signed_data.extend_from_slice(&length_prefixed(&[]));

    let signing_key = rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(key.clone());
    let signature = signing_key.sign(&signed_data).to_vec();
    let mut signature_record = 0x0103u32.to_le_bytes().to_vec();
    signature_record.extend_from_slice(&length_prefixed(&signature));

    let public_key = key
        .to_public_key()
        .to_public_key_der()
        .expect("SPKI DER")
        .as_bytes()
        .to_vec();

    let mut signer = length_prefixed(&signed_data);
    signer.extend_from_slice(&length_prefixed(&length_prefixed(&signature_record)));
    signer.extend_from_slice(&length_prefixed(&public_key));

    let value = length_prefixed(&length_prefixed(&signer));

    let mut pair = (4 + value.len() as u64).to_le_bytes().to_vec();
    pair.extend_from_slice(&0x7109_871au32.to_le_bytes());
    pair.extend_from_slice(&value);

    let size = (pair.len() + 8 + 16) as u64;
    let mut block = size.to_le_bytes().to_vec();
    block.extend_from_slice(&pair);
    block.extend_from_slice(&size.to_le_bytes());
    block.extend_from_slice(b"APK Sig Block 42");

    let mut out = zip[..cd].to_vec();
    out.extend_from_slice(&block);
    out.extend_from_slice(&zip[cd..]);
    let at = out.len() - 22 + 16;
    out[at..at + 4].copy_from_slice(&((cd + block.len()) as u32).to_le_bytes());
    out
}

#[test]
fn verifies_a_v2_signature_against_the_content_digest() {
    let cert = b"FAKE CERT DER";
    let bytes = signed_apk(&sample(), test_key(), cert);
    let package = apk::open("signed.apk", &bytes).expect("zip parses");
    let signing = apk::signing(&bytes, &package);
    assert_eq!(signing.schemes, vec!["v2"]);
    assert!(signing.verified, "{:?}", signing.verification_error);
    assert_eq!(signing.verdict, "verified");
    assert!(signing.verification_error.is_none());
    assert!(signing.signer_sha256.is_some());
}

#[test]
fn a_byte_flipped_after_signing_fails_verification() {
    let cert = b"FAKE CERT DER";
    let mut bytes = signed_apk(&sample(), test_key(), cert);
    let at = bytes
        .windows(8)
        .position(|window| window == b"dex\n035\0")
        .expect("stored dex entry");
    bytes[at + 7] = 1;
    let package = apk::open("tampered.apk", &bytes).expect("zip still parses");
    let signing = apk::signing(&bytes, &package);
    assert_eq!(signing.schemes, vec!["v2"], "the block itself is intact");
    assert!(!signing.verified);
    assert_eq!(signing.verdict, "unverified");
    let error = signing.verification_error.expect("says why");
    assert!(error.contains("content digest"), "{error}");
}

#[test]
fn an_unsigned_apk_reports_unsigned() {
    let bytes = sample();
    let package = apk::open("app.apk", &bytes).expect("zip parses");
    let signing = apk::signing(&bytes, &package);
    assert!(!signing.verified);
    assert_eq!(signing.verdict, "unsigned");
}

fn apk_fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(path).expect("fixture is committed")
}

#[test]
fn lists_hermes_bundles_beside_dex_files() {
    let mut builder = ZipBuilder::new();
    builder.add("classes.dex", &dex_header("035", 1, 1, 1), true);
    builder.add(
        "assets/index.android.bundle",
        &apk_fixture("sample.hbc"),
        true,
    );
    builder.add("assets/unrelated.bin", b"nothing", true);
    let bytes = builder.finish();
    let package = apk::open("rn.apk", &bytes).expect("zip parses");
    assert_eq!(package.hermes_files, 1);
    let summary = apk::summarize("rn.apk", &bytes).expect("summarises");
    assert_eq!(summary.hermes.len(), 1);
    let bundle = &summary.hermes[0];
    assert_eq!(bundle.name, "assets/index.android.bundle");
    assert!(bundle.error.is_none(), "{:?}", bundle.error);
    let hermes = bundle.summary.as_ref().expect("summarised");
    assert_eq!(hermes.version, 84);
    assert_eq!(hermes.functions, 3);
    assert!(hermes.roundtrip_identical);
}

#[test]
fn a_bundle_that_is_not_hbc_reports_why() {
    let mut builder = ZipBuilder::new();
    builder.add("assets/index.android.bundle", b"plain javascript", true);
    let bytes = builder.finish();
    let summary = apk::summarize("rn.apk", &bytes).expect("summarises");
    assert_eq!(summary.hermes.len(), 1);
    assert!(summary.hermes[0].summary.is_none());
    assert!(summary.hermes[0].error.is_some());
}
