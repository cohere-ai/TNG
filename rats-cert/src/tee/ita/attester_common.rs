use std::collections::HashMap;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use kbs_types::Tee;
use sha2::{Digest, Sha512};
use x509_cert::Certificate;

use crate::errors::*;

use super::evidence::{ItaGpuDevice, ItaNonce, ItaNvgpuEvidence};

const NVSWITCH_ARCH: &str = "LS10";

/// GPU device evidence as returned by the CoCo AA / ASR `get_additional_evidence()`.
///
/// The response is a JSON map keyed by [`kbs_types::Tee`] variant, e.g.:
/// ```json
/// { "nvidia": { "device_evidence_list": [{ "evidence": "<b64>", "certificate": "<b64 pem>", "arch": "hopper" }] } }
/// ```
#[derive(serde::Deserialize)]
struct GpuDeviceList {
    device_evidence_list: Vec<GpuDevice>,
}

#[derive(serde::Deserialize)]
struct GpuDevice {
    evidence: String,
    certificate: String,
    arch: String,
}

/// Parse an additional_evidence blob into an [`ItaNvgpuEvidence`].
///
/// Returns `Ok(None)` when the blob contains no NVIDIA GPU device evidence.
pub(crate) fn parse_gpu_evidence(
    blob: &[u8],
    runtime_data_hash: [u8; 32],
) -> Result<Option<ItaNvgpuEvidence>> {
    let tee_map: HashMap<Tee, serde_json::Value> =
        serde_json::from_slice(blob).map_err(Error::ParseAdditionalEvidenceJsonFailed)?;

    let nvidia_value = match tee_map.get(&Tee::Nvidia) {
        Some(v) => v.clone(),
        None => {
            tracing::debug!("No Nvidia key in additional evidence; skipping GPU attestation");
            return Ok(None);
        }
    };

    let gpu_list: GpuDeviceList =
        serde_json::from_value(nvidia_value).map_err(Error::ParseAdditionalEvidenceJsonFailed)?;

    // NVSwitch (LS10) evidence is skipped: ITA only appraises GPUs. Hopper
    // multi-GPU PPCIe routes plaintext NVLink through the switches, so that
    // topology needs switch attestation and is not supported on this path.
    let (gpus, switches): (Vec<_>, Vec<_>) = gpu_list
        .device_evidence_list
        .into_iter()
        .partition(|d| !d.arch.eq_ignore_ascii_case(NVSWITCH_ARCH));
    if !switches.is_empty() {
        tracing::warn!(
            count = switches.len(),
            "Skipping NVSwitch evidence; ITA appraises GPUs only"
        );
    }

    let arch = match gpus.first() {
        Some(d) => d.arch.clone(),
        None => {
            tracing::warn!("nvidia device_evidence_list has no GPUs; skipping GPU attestation");
            return Ok(None);
        }
    };

    let devices = gpus
        .into_iter()
        .map(|d| {
            // Reject malformed evidence here rather than at ITA.
            BASE64
                .decode(&d.evidence)
                .map_err(Error::Base64DecodeFailed)?;
            Ok(ItaGpuDevice {
                evidence: d.evidence,
                certificate: d.certificate,
            })
        })
        .collect::<Result<Vec<_>>>()?;

    Ok(Some(ItaNvgpuEvidence {
        devices,
        arch,
        runtime_data_hash,
    }))
}

/// Each GPU's `ueid`, as NRAS reports it in the ITA token: the serial number of the first
/// certificate in the GPU's chain, in decimal.
pub(crate) fn gpu_ueids(gpu: Option<&ItaNvgpuEvidence>) -> Result<Vec<String>> {
    gpu.map_or(&[][..], |gpu| &gpu.devices)
        .iter()
        .map(|device| {
            let pem = BASE64
                .decode(&device.certificate)
                .map_err(Error::Base64DecodeFailed)?;
            let chain = Certificate::load_pem_chain(&pem).map_err(Error::ParseDerCertError)?;
            let leaf = chain
                .first()
                .ok_or_else(|| Error::ItaError("GPU certificate chain is empty".to_string()))?;
            Ok(to_decimal(leaf.tbs_certificate.serial_number.as_bytes()))
        })
        .collect()
}

/// Big-endian unsigned bytes as a decimal string.
fn to_decimal(bytes: &[u8]) -> String {
    // Little-endian decimal digits, multiplied by 256 and added to, one byte at a time.
    let mut digits: Vec<u8> = vec![];
    for &byte in bytes {
        let mut carry = u32::from(byte);
        for digit in &mut digits {
            let value = u32::from(*digit) * 256 + carry;
            *digit = (value % 10) as u8;
            carry = value / 10;
        }
        while carry > 0 {
            digits.push((carry % 10) as u8);
            carry /= 10;
        }
    }
    if digits.is_empty() {
        return "0".to_string();
    }
    digits.iter().rev().map(|d| char::from(b'0' + d)).collect()
}

/// Derive runtime data hash according to ITA expectations.
/// With nonce: `SHA-512(decode(nonce.val) || decode(nonce.iat) || runtime_data_bytes)`
/// Without nonce (RA-TLS): `SHA-512(runtime_data_bytes)`
pub(crate) fn derive_runtime_data_hash(
    nonce: Option<&ItaNonce>,
    runtime_data_bytes: &[u8],
) -> Result<Vec<u8>> {
    let mut hasher = Sha512::new();
    if let Some(nonce) = nonce {
        let val_bytes = BASE64
            .decode(&nonce.val)
            .map_err(Error::Base64DecodeFailed)?;
        let iat_bytes = BASE64
            .decode(&nonce.iat)
            .map_err(Error::Base64DecodeFailed)?;
        hasher.update(&val_bytes);
        hasher.update(&iat_bytes);
    }
    hasher.update(runtime_data_bytes);
    Ok(hasher.finalize().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_RUNTIME_DATA: &[u8] = br#"{"a":"12","b":"34","c":"56"}"#;

    fn sample_nonce() -> ItaNonce {
        ItaNonce {
            val: "aGVsbG8=".into(), // base64("hello")
            iat: "d29ybGQ=".into(), // base64("world")
            signature: "dGVzdC1zaWc=".into(),
        }
    }

    fn bad_nonce() -> ItaNonce {
        ItaNonce {
            val: "!!!not-base64!!!".into(),
            iat: "d29ybGQ=".into(),
            signature: "sig".into(),
        }
    }

    // -- parse_gpu_evidence --

    #[test]
    fn parse_gpu_evidence_keeps_gpus_and_skips_nvswitch() {
        let blob = serde_json::json!({
            "nvidia": {
                "device_evidence_list": [
                    {"evidence": BASE64.encode([0]), "certificate": "cert-0", "arch": "HOPPER"},
                    {"evidence": BASE64.encode([9]), "certificate": "cert-sw", "arch": "LS10"},
                    {"evidence": BASE64.encode([1]), "certificate": "cert-1", "arch": "HOPPER"}
                ]
            }
        });
        let hash = [0xABu8; 32];
        let gpu = parse_gpu_evidence(serde_json::to_vec(&blob).unwrap().as_slice(), hash)
            .unwrap()
            .expect("should return Some for valid nvidia blob");

        assert_eq!(gpu.arch, "HOPPER");
        assert_eq!(gpu.runtime_data_hash, hash);
        assert_eq!(
            gpu.devices,
            vec![
                ItaGpuDevice {
                    evidence: BASE64.encode([0]),
                    certificate: "cert-0".into(),
                },
                ItaGpuDevice {
                    evidence: BASE64.encode([1]),
                    certificate: "cert-1".into(),
                },
            ]
        );
    }

    #[test]
    fn parse_gpu_evidence_invalid_base64() {
        let blob = serde_json::json!({
            "nvidia": {"device_evidence_list": [{
                "evidence": "!!!not-base64!!!",
                "certificate": "c",
                "arch": "BLACKWELL"
            }]}
        });
        assert!(
            parse_gpu_evidence(serde_json::to_vec(&blob).unwrap().as_slice(), [0u8; 32]).is_err()
        );
    }

    #[test]
    fn parse_gpu_evidence_no_nvidia_key() {
        let blob = serde_json::json!({"sample": {}});
        let result =
            parse_gpu_evidence(serde_json::to_vec(&blob).unwrap().as_slice(), [0u8; 32]).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn parse_gpu_evidence_empty_device_list() {
        let blob = serde_json::json!({
            "nvidia": {"device_evidence_list": []}
        });
        let result =
            parse_gpu_evidence(serde_json::to_vec(&blob).unwrap().as_slice(), [0u8; 32]).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn parse_gpu_evidence_invalid_json() {
        assert!(parse_gpu_evidence(b"not json", [0u8; 32]).is_err());
    }

    // -- derive_runtime_data_hash --

    #[test]
    fn runtime_data_hash_with_nonce_known_answer() {
        let nonce = sample_nonce();
        let hash = derive_runtime_data_hash(Some(&nonce), SAMPLE_RUNTIME_DATA).unwrap();
        // SHA-512("hello" || "world" || SAMPLE_RUNTIME_DATA)
        assert_eq!(
            hex::encode(&hash),
            "c2bd195b9104a139a2aa82584870446c7efb0fa6d4f4fb0c5db668382bde9710\
             e874010639b54b49adfd56f2f98e687f04dbcff7bf32f7f8fa7c1001c846e05c"
        );
    }

    #[test]
    fn runtime_data_hash_without_nonce_known_answer() {
        let hash = derive_runtime_data_hash(None, SAMPLE_RUNTIME_DATA).unwrap();
        // SHA-512(SAMPLE_RUNTIME_DATA)
        assert_eq!(
            hex::encode(&hash),
            "e01416f798823156a9241bfd0d9da76b3f8dd3c2313cd91bcf4021e4b7519ecc\
             f68e454bf1198d71ddfcedfc6ad153dd697f1fa740e2ef78629cff3e3fd4d43c"
        );
    }

    #[test]
    fn runtime_data_hash_nonce_participates() {
        let nonce = sample_nonce();
        let with = derive_runtime_data_hash(Some(&nonce), SAMPLE_RUNTIME_DATA).unwrap();
        let without = derive_runtime_data_hash(None, SAMPLE_RUNTIME_DATA).unwrap();
        assert_ne!(with, without);
    }

    #[test]
    fn runtime_data_hash_invalid_base64_nonce() {
        assert!(derive_runtime_data_hash(Some(&bad_nonce()), SAMPLE_RUNTIME_DATA).is_err());
    }

    // -- gpu_ueids --

    #[test]
    fn gpu_ueids_reads_the_first_certificate_serial() {
        // Leaf serial 4ABFCAF8…220699A, as on an H100 whose token ueid is the decimal below,
        // followed by a certificate with another serial.
        let chain = include_str!("test_cases/gpu_cert_chain.pem");
        let gpu = ItaNvgpuEvidence {
            devices: vec![ItaGpuDevice {
                evidence: String::new(),
                certificate: BASE64.encode(chain),
            }],
            arch: "HOPPER".into(),
            runtime_data_hash: [0; 32],
        };
        assert_eq!(
            gpu_ueids(Some(&gpu)).unwrap(),
            ["426742440763672368864520930710313134034702592410"]
        );
        assert!(gpu_ueids(None).unwrap().is_empty());
    }

    #[test]
    fn gpu_ueids_rejects_a_bad_certificate() {
        for certificate in ["!!!not-base64!!!".to_string(), BASE64.encode("not a pem")] {
            let gpu = ItaNvgpuEvidence {
                devices: vec![ItaGpuDevice {
                    evidence: String::new(),
                    certificate,
                }],
                arch: "HOPPER".into(),
                runtime_data_hash: [0; 32],
            };
            assert!(gpu_ueids(Some(&gpu)).is_err());
        }
    }

    #[test]
    fn to_decimal_known_answers() {
        // Leaf serials and ueids of two H100s, from real ITA tokens.
        let cases = [
            (
                "4ABFCAF8EF3D4814E10FC12AD15B5CBDE220699A",
                "426742440763672368864520930710313134034702592410",
            ),
            (
                "6B7415A31B938E6FC301EFC119197133702F13D3",
                "613450783781866068936752685774901656144420213715",
            ),
            ("00FF", "255"),
            ("", "0"),
        ];
        for (serial, decimal) in cases {
            assert_eq!(to_decimal(&hex::decode(serial).unwrap()), decimal);
        }
    }
}
