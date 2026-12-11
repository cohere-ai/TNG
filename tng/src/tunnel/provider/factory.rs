#[cfg(feature = "__coco-builtin-as")]
use std::path::Path;
#[cfg(feature = "__coco-builtin-as")]
use std::sync::Arc;

#[cfg(feature = "__coco-builtin-as")]
use anyhow::Context as _;
use anyhow::Result;
#[cfg(feature = "__coco-builtin-as")]
use rats_cert::policy_source::PolicySource;
#[cfg(unix)]
use rats_cert::tee::coco::attester::CocoAttester;
#[cfg(feature = "__coco-builtin-as")]
use rats_cert::tee::coco::converter::builtin::CocoBuiltinConverter;
use rats_cert::tee::coco::converter::grpc::CocoGrpcConverter;
use rats_cert::tee::coco::converter::restful::CocoRestfulConverter;
use rats_cert::tee::coco::converter::CocoConverter;
use rats_cert::tee::coco::verifier::remote::CocoRemoteVerifier;

#[cfg(feature = "__coco-builtin-as")]
use crate::config::ra::DEFAULT_POLICY_DIR;
#[cfg(unix)]
use crate::config::ra::{AttesterArgs, CocoAttesterArgs};
use crate::config::ra::{CocoConverterArgs, CocoVerifierArgs, ConverterArgs, VerifierArgs};

#[cfg(unix)]
use super::attester::TngAttester;
use super::converter::TngConverter;
use super::verifier::TngVerifier;
use crate::tunnel::utils::runtime::TokioRuntime;

/// Instantiate a `TngAttester` from config. Dispatches on provider, then sub-type.
#[cfg(unix)]
pub fn create_attester(config: &AttesterArgs) -> Result<TngAttester> {
    match config {
        AttesterArgs::Coco(coco) => match coco {
            CocoAttesterArgs::Uds { aa_addr } => Ok(TngAttester::Coco(CocoAttester::new(aa_addr)?)),
        },
        AttesterArgs::Ita(args) => Ok(TngAttester::Ita(args.to_attester()?)),
        AttesterArgs::CocoAsr(args) => Ok(TngAttester::CocoAsr(args.to_attester()?)),
        AttesterArgs::ItaAsr(args) => Ok(TngAttester::ItaAsr(args.to_attester()?)),
    }
}

/// Instantiate a `TngConverter` from config. Dispatches on provider, then sub-type.
#[cfg_attr(not(feature = "__coco-builtin-as"), allow(unused_variables))]
pub async fn create_converter(
    config: &ConverterArgs,
    runtime: &TokioRuntime,
) -> Result<TngConverter> {
    match config {
        #[cfg(feature = "__coco-builtin-as")]
        ConverterArgs::CocoBuiltin {
            policy_dir,
            policy_source,
            policy_ids,
            required_tee_classes,
            verifier_config,
            token_duration_minutes,
        } => {
            // Validation has already established that there is exactly one.
            let policy_id = policy_ids
                .first()
                .context("A 'coco_builtin' converter needs one policy id")?;

            // Read here rather than lazily: an ingress with no usable policy can verify nothing,
            // so failing now surfaces the problem at startup instead of on the first handshake.
            let (policies, source) = match policy_source {
                Some(args) => {
                    let source = PolicySource::new(args)?;
                    let (policies, current) = source.fetch_initial().await?;
                    (policies, Some((source, current)))
                }
                None => {
                    let policy_dir = policy_dir.as_deref().unwrap_or(DEFAULT_POLICY_DIR);
                    let policies = rats_cert::tee::coco::converter::builtin::policy::load_from_dir(
                        Path::new(policy_dir),
                        policy_id,
                    )
                    .await?;
                    (policies, None)
                }
            };

            let converter = Arc::new(
                CocoBuiltinConverter::new(
                    policy_id,
                    &policies,
                    verifier_config.clone(),
                    required_tee_classes,
                    *token_duration_minutes,
                )
                .await?,
            );
            if let Some(task) = source.and_then(|(source, current)| {
                source.keep_current(current, Arc::downgrade(&converter))
            }) {
                runtime.spawn_supervised_task_current_span(task);
            }
            Ok(TngConverter::CocoBuiltin(converter))
        }
        ConverterArgs::Coco(coco) => match coco {
            CocoConverterArgs::Restful {
                as_addr,
                policy_ids,
                as_headers,
                as_ca_certs,
            } => Ok(TngConverter::Coco(CocoConverter::Restful(
                CocoRestfulConverter::new(as_addr, policy_ids, as_headers, as_ca_certs)?,
            ))),
            CocoConverterArgs::Grpc {
                as_addr,
                policy_ids,
                as_headers,
            } => Ok(TngConverter::Coco(CocoConverter::Grpc(
                CocoGrpcConverter::new(as_addr, policy_ids, as_headers)?,
            ))),
        },
        ConverterArgs::Ita(args) => Ok(TngConverter::Ita(args.to_converter()?)),
    }
}

/// Instantiate a `TngVerifier` from config. Dispatches on provider, then sub-type.
pub async fn create_verifier(config: &VerifierArgs, runtime: &TokioRuntime) -> Result<TngVerifier> {
    match config {
        // Unreachable in a validated configuration: `VerifyContext::from_verify_args` handles this
        // variant before calling here, and passport mode is rejected at config validation. It
        // cannot be served from args in any case, because the variant carries no fields and the
        // ephemeral signing key and policy id a builtin verifier needs live in the converter.
        #[cfg(feature = "__coco-builtin-as")]
        VerifierArgs::CocoBuiltin => anyhow::bail!(
            "A `coco_builtin` verifier cannot be built from configuration alone; it is derived from the `coco_builtin` converter it is paired with in background_check mode"
        ),
        VerifierArgs::Coco(coco) => match coco {
            CocoVerifierArgs::Restful {
                as_addr,
                policy_ids,
                as_headers,
                trusted_certs_paths,
            } => {
                let as_addr_config = as_addr.as_ref().map(|addr| {
                    rats_cert::cert::verify::AttestationServiceAddrArgs {
                        as_addr: addr.clone(),
                        as_is_grpc: false,
                        as_headers: as_headers.clone(),
                    }
                });
                Ok(TngVerifier::Coco(
                    CocoRemoteVerifier::new(&as_addr_config, trusted_certs_paths, policy_ids)
                        .await?,
                ))
            }
            CocoVerifierArgs::Grpc {
                as_addr,
                policy_ids,
                as_headers,
                trusted_certs_paths,
            } => {
                let as_addr_config = as_addr.as_ref().map(|addr| {
                    rats_cert::cert::verify::AttestationServiceAddrArgs {
                        as_addr: addr.clone(),
                        as_is_grpc: true,
                        as_headers: as_headers.clone(),
                    }
                });
                Ok(TngVerifier::Coco(
                    CocoRemoteVerifier::new(&as_addr_config, trusted_certs_paths, policy_ids)
                        .await?,
                ))
            }
        },
        VerifierArgs::Ita(args) => {
            let verifier = args.to_verifier()?;
            verifier.load_jwks().await?;
            #[cfg(not(wasm))]
            if let Some(task) = verifier.keep_rp_policy_current().await? {
                runtime.spawn_supervised_task_current_span(task);
            }
            #[cfg(wasm)]
            let _ = runtime;
            Ok(TngVerifier::Ita(verifier))
        }
    }
}
