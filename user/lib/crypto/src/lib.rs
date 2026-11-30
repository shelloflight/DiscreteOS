//! D-OS cryptography for code signing, measured boot, remote attestation, TLS 1.3, and SSH-2.
//! See `docs/signing.md`, `docs/attestation.md`, and `docs/networking.md`.
//!
//! - [`sha2`], [`sha3`], [`hkdf`]: SHA-256/384/512, SHA-3/SHAKE, HKDF-SHA256/SHA384
//! - [`ct`]: constant-time primitives and volatile zeroing
//! - [`aes_gcm`], [`chacha20`], [`sym`]: zero-table bitsliced AES-128/256-GCM, ChaCha20-Poly1305,
//!   HMAC-SHA256, TPM KDFa, AES-128-CFB
//! - [`ed25519`], [`x25519`], [`mlkem`]: Ed25519 (RFC 8032), X25519 (RFC 7748), ML-KEM-768 (FIPS 203)
//! - [`p256`], [`p384`], [`rsa`]: ECDSA P-256/P-384, RSA PKCS #1 v1.5 / PSS / OAEP
//! - [`x509`]: X.509 v3 certificate parsing and chain verification (TLS 1.3 and TPM EK)
//! - [`tpm`]: TPM 2.0 quotes, EK/AK templates, credential binding (`make_credential`)
//! - [`testkeys`]: fixed TEST keys and certificates for the simulated TPM; never trusted
//! - [`dsig`]: the 256-byte `.dsig` detached signature format
//! - [`attest`]: remote attestation reports (built and signed by the kernel, checked by verifiers)
//!
//! Signing is constant-time with respect to the key, the nonce and the message (the kernel signs
//! attestation reports with a per-boot key). Verification handles only public data and is not.
#![no_std]

pub mod aes_gcm;
pub mod attest;
pub mod chacha20;
pub mod ct;
pub mod dsig;
pub mod ed25519;
pub mod hkdf;
pub mod mlkem;
pub mod p256;
pub mod p384;
pub mod rsa;
pub mod sha1;
pub mod sha2;
pub mod sha3;
pub mod sym;
pub mod testkeys;
pub mod tpm;
pub mod x25519;
pub mod x509;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_ek;
#[cfg(test)]
mod tests_hw;
#[cfg(test)]
mod tests_tls;
