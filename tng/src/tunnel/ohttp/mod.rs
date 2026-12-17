pub mod deferred_reader;
pub mod http_compat;
pub mod key_config;
pub mod protocol;

/// The AEADs TNG uses for OHTTP, most preferred first. Egresses offer them in this order, and
/// ingresses seal only with one of them. AES-128-GCM is offered temporarily, for compatibility,
/// and will be removed; TNG ingresses still use the first, ChaCha20-Poly1305.
pub const AEADS: [ohttp::hpke::Aead; 3] = [
    ohttp::hpke::Aead::ChaCha20Poly1305,
    ohttp::hpke::Aead::Aes256Gcm,
    ohttp::hpke::Aead::Aes128Gcm,
];
