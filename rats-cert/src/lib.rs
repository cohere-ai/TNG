#![allow(incomplete_features)]
// To suppress warning messages appearing in recent nightly rust. See https://github.com/rust-lang/rust/issues/121315
#![allow(unused_imports)]

pub mod cert;
pub mod crypto;
pub mod errors;
#[cfg(feature = "__coco-builtin-as")]
pub mod policy_source;
#[cfg(feature = "provenance")]
pub mod release;
pub mod tee;

#[cfg(test)]
mod tests {

    #[cfg(test)]
    #[ctor::ctor]
    fn init() {
        use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

        let filter = tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| "debug".into());
        tracing_subscriber::registry()
            .with(filter)
            .with(tracing_subscriber::fmt::layer())
            .init();
    }
}

/// reqwest uses the process's default rustls provider, which TNG installs at startup.
#[cfg(test)]
#[ctor::ctor]
fn install_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}
