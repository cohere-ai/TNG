pub mod deferred_reader;
pub mod http_compat;
pub mod key_config;
pub mod protocol;

/// The AEADs TNG uses for OHTTP, most preferred first, all with 256-bit keys. Egresses offer
/// them in this order, and ingresses seal only with one of them.
pub const AEADS: [ohttp::hpke::Aead; 2] = [
    ohttp::hpke::Aead::ChaCha20Poly1305,
    ohttp::hpke::Aead::Aes256Gcm,
];
