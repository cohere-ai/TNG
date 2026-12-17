use anyhow::bail;
use cidr::Ipv4Cidr;
use serde::{Deserialize, Serialize};
use serde_with::{formats::PreferMany, serde_as, OneOrMany};

use super::{ra::RaArgsUnchecked, DirectForwardRules, Endpoint};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddIngressArgs {
    #[serde(flatten)]
    pub ingress_mode: IngressMode,

    #[serde(flatten)]
    pub common: CommonArgs,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommonArgs {
    #[serde(default = "Option::default")]
    #[serde(alias = "encap_in_http")]
    pub ohttp: Option<OHttpArgs>,

    #[serde(default = "bool::default")]
    pub web_page_inject: bool,

    #[serde(flatten)]
    pub ra_args: RaArgsUnchecked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum IngressMode {
    #[serde(rename = "mapping")]
    Mapping(IngressMappingArgs),

    #[serde(rename = "http_proxy")]
    HttpProxy(IngressHttpProxyArgs),

    #[serde(rename = "netfilter")]
    Netfilter(IngressNetfilterArgs),

    #[serde(rename = "socks5")]
    Socks5(IngressSocks5Args),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngressMappingArgs {
    #[serde(rename = "in")]
    pub r#in: Endpoint,
    pub out: Endpoint,
}

#[serde_as]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngressHttpProxyArgs {
    pub proxy_listen: Endpoint,

    #[serde_as(as = "OneOrMany<_, PreferMany>")]
    #[serde(default = "Vec::new")]
    // In TNG version <= 1.0.1, this field is named as `dst_filter`
    #[serde(alias = "dst_filter")]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dst_filters: Vec<EndpointFilter>,
}

#[serde_as]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngressNetfilterArgs {
    #[serde_as(as = "OneOrMany<_, PreferMany>")]
    #[serde(default = "Vec::new")]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub capture_dst: Vec<IngressNetfilterCaptureDstArgs>,

    #[serde(default = "Vec::new")]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub capture_cgroup: Vec<String>,

    #[serde(default = "Vec::new")]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub nocapture_cgroup: Vec<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub so_mark: Option<u32>,
}

/// Instead of using the IngressNetfilterCaptureDst directly, here we define a common struct for json parsing to get better deserialization error message.
/// See https://github.com/serde-rs/serde/issues/2157
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngressNetfilterCaptureDstArgs {
    host: Option<Ipv4Cidr>,
    ipset: Option<String>,
    port: Option<u16>,
}

impl TryFrom<IngressNetfilterCaptureDstArgs> for IngressNetfilterCaptureDst {
    type Error = anyhow::Error;

    fn try_from(value: IngressNetfilterCaptureDstArgs) -> Result<Self, Self::Error> {
        Ok(match (value.host, value.ipset, value.port) {
            (None, None, None) => bail!("one of host, ipset, port must be specified"),
            (None, None, Some(port)) => IngressNetfilterCaptureDst::PortOnly { port },
            (None, Some(ipset), None) => IngressNetfilterCaptureDst::IpSetOnly { ipset },
            (None, Some(ipset), Some(port)) => {
                IngressNetfilterCaptureDst::IpSetAndPort { ipset, port }
            }
            (Some(host), None, None) => IngressNetfilterCaptureDst::HostOnly { host },
            (Some(host), None, Some(port)) => {
                IngressNetfilterCaptureDst::HostAndPort { host, port }
            }
            (Some(_), Some(_), _) => bail!("Only one of host or ipset can be specified"),
        })
    }
}

pub enum IngressNetfilterCaptureDst {
    HostOnly { host: Ipv4Cidr },
    IpSetOnly { ipset: String },
    PortOnly { port: u16 },
    HostAndPort { host: Ipv4Cidr, port: u16 },
    IpSetAndPort { ipset: String, port: u16 },
}

#[serde_as]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngressSocks5Args {
    pub proxy_listen: Endpoint,

    #[serde(default = "Vec::new")]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dst_filters: Vec<EndpointFilter>,

    pub auth: Option<Socks5AuthArgs>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Socks5AuthArgs {
    pub username: String,

    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct BodyFieldHeader {
    pub field_name: String,
    pub header_name: String,
}

/// One `forward_headers` entry. A plain header name is forwarded on every outer
/// request of its OHTTP client, including key-config requests, and its value
/// selects the client. With `tunnel_only`, the header is copied only onto the
/// tunnel request of the inner request it came from: it is never sent on
/// key-config requests and does not select the client, so it suits values that
/// change per request, such as a request ID or trace context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "ForwardHeaderRepr", into = "ForwardHeaderRepr")]
pub struct ForwardHeader {
    pub name: String,
    pub tunnel_only: bool,
}

impl From<&str> for ForwardHeader {
    fn from(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            tunnel_only: false,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(
    untagged,
    expecting = "a header name or an object { \"name\", \"tunnel_only\" }"
)]
enum ForwardHeaderRepr {
    Name(String),
    Entry(ForwardHeaderEntry),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ForwardHeaderEntry {
    name: String,
    #[serde(default)]
    tunnel_only: bool,
}

impl From<ForwardHeaderRepr> for ForwardHeader {
    fn from(repr: ForwardHeaderRepr) -> Self {
        match repr {
            ForwardHeaderRepr::Name(name) => Self {
                name,
                tunnel_only: false,
            },
            ForwardHeaderRepr::Entry(ForwardHeaderEntry { name, tunnel_only }) => {
                Self { name, tunnel_only }
            }
        }
    }
}

impl From<ForwardHeader> for ForwardHeaderRepr {
    // A default entry serializes back to a plain name, as existing configs write it.
    fn from(header: ForwardHeader) -> Self {
        if header.tunnel_only {
            Self::Entry(ForwardHeaderEntry {
                name: header.name,
                tunnel_only: true,
            })
        } else {
            Self::Name(header.name)
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct OHttpArgs {
    #[serde(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direct_forward: Option<DirectForwardRules>,

    #[serde(default)]
    pub path_rewrites: Vec<PathRewrite>,

    /// Inner-request headers copied in the clear onto the outer OHTTP request.
    /// Each entry is a header name, or `{ "name": ..., "tunnel_only": true }`.
    #[serde(default)]
    pub forward_headers: Vec<ForwardHeader>,

    /// Seconds before key expiry to trigger a background refresh. Prevents the
    /// race where the ingress uses a key that the egress has already evicted.
    /// Defaults to 0 (disabled) when not specified.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_refresh_before_expiry_seconds: Option<u64>,

    #[serde(default)]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tls_ca_certs: Vec<String>,

    #[serde(default)]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub body_field_headers: Vec<BodyFieldHeader>,

    /// Upstream error statuses the ingress passes on to its client, with the
    /// chosen response headers.
    #[serde(default)]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub relay_upstream_errors: Vec<RelayUpstreamError>,
}

/// An error status from an upstream that isn't a TNG peer, such as a gateway,
/// that the ingress passes on to its client instead of its own error.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayUpstreamError {
    /// A 4xx or 5xx status, except 422.
    pub status: u16,
    /// Upstream response headers to copy.
    #[serde(default)]
    pub headers: Vec<String>,
    #[serde(default)]
    pub body: RelayBody,
}

/// How the body of a relayed upstream error reaches the client.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayBody {
    /// In TNG's error body, as `upstream_body`.
    #[default]
    Wrapped,
    /// Unchanged.
    Raw,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct PathRewrite {
    pub match_regex: String,
    pub substitution: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointFilter {
    /// Host name to match.
    ///
    /// Only some of the wildcards types are supported. See "domains" field in https://www.envoyproxy.io/docs/envoy/latest/api-v3/config/route/v3/route_components.proto#config-route-v3-virtualhost
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain_regex: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use serde_json::json;

    use crate::config::TngConfig;

    use super::{IngressNetfilterCaptureDst, IngressNetfilterCaptureDstArgs};

    fn test_deserialize_netfilter_common(value: serde_json::Value) -> Result<()> {
        // Check deserialize
        let config: TngConfig = serde_json::from_value(value)?;

        let config_json = serde_json::to_string_pretty(&config)?;

        // Check deserialize
        let config2: TngConfig = serde_json::from_str(&config_json)?;

        assert_eq!(
            serde_json::to_value(config)?,
            serde_json::to_value(config2)?
        );
        Ok(())
    }

    #[test]
    fn test_deserialize_netfilter() -> Result<()> {
        test_deserialize_netfilter_common(json!(
            {
                "add_ingress": [
                    {
                        "netfilter": {
                            "capture_dst": [
                                {
                                    "port": 30001
                                },
                                {
                                    "host": "127.0.0.1"
                                },
                                {
                                    "host": "127.0.0.1",
                                    "port": 30002
                                },
                                {
                                    "host": "10.1.1.0/24",
                                    "port": 30002
                                },
                                {
                                    "host": "127.0.0.1/32",
                                    "port": 30002
                                },
                            ],
                            "listen_port": 50000
                        },
                        "verify": {
                            "as_addr": "http://192.168.1.254:8080/",
                            "policy_ids": [
                                "default"
                            ]
                        }
                    }
                ]
            }
        ))?;

        assert!(test_deserialize_netfilter_common(json!(
            {
                "add_ingress": [
                    {
                        "netfilter": {
                            "capture_dst": [
                                {
                                    "host": "10.1.1.1/24", // Invalid CIDR
                                    "port": 30002
                                },
                            ],
                            "listen_port": 50000
                        },
                        "verify": {
                            "as_addr": "http://192.168.1.254:8080/",
                            "policy_ids": [
                                "default"
                            ]
                        }
                    }
                ]
            }
        ))
        .is_err());

        Ok(())
    }

    fn test_deserialize_netfilter_capture_dst_common(value: serde_json::Value) -> Result<()> {
        IngressNetfilterCaptureDst::try_from(serde_json::from_value::<
            IngressNetfilterCaptureDstArgs,
        >(value)?)?;
        Ok(())
    }

    #[test]
    fn test_deserialize_netfilter_capture_dst() -> Result<()> {
        test_deserialize_netfilter_capture_dst_common(serde_json::json!(
        {
            "host": "10.1.1.0/24",
            "port": 30002
        }))?;

        test_deserialize_netfilter_capture_dst_common(serde_json::json!(
        {
            "ipset": "ipset_name",
            "port": 30002
        }))?;

        test_deserialize_netfilter_capture_dst_common(serde_json::json!(
        {
            "port": 30002
        }))?;

        assert!(
            test_deserialize_netfilter_capture_dst_common(serde_json::json!(
            {
                "host": "10.1.1.0/24",
                "ipset": "ipset_name",
                "port": 30002
            }))
            .is_err()
        );

        assert!(
            test_deserialize_netfilter_capture_dst_common(serde_json::json!(
            {
                "host": "10.1.1.0/24",
                "ipset": "ipset_name",
            }))
            .is_err()
        );

        assert!(test_deserialize_netfilter_capture_dst_common(serde_json::json!({})).is_err());

        Ok(())
    }

    #[test]
    fn test_ohttp_args_deserialize_with_refresh_seconds() -> Result<()> {
        let args: super::OHttpArgs = serde_json::from_value(json!({
            "key_refresh_before_expiry_seconds": 30
        }))?;
        assert_eq!(args.key_refresh_before_expiry_seconds, Some(30));
        Ok(())
    }

    #[test]
    fn test_ohttp_args_deserialize_without_refresh_seconds() -> Result<()> {
        let args: super::OHttpArgs = serde_json::from_value(json!({}))?;
        assert_eq!(args.key_refresh_before_expiry_seconds, None);
        Ok(())
    }

    #[test]
    fn test_ohttp_args_tls_ca_certs() -> Result<()> {
        let args: super::OHttpArgs = serde_json::from_value(json!({
            "tls_ca_certs": ["/path/to/ca.pem"]
        }))?;
        assert_eq!(args.tls_ca_certs, vec!["/path/to/ca.pem"]);

        let args2: super::OHttpArgs = serde_json::from_value(json!({}))?;
        assert!(args2.tls_ca_certs.is_empty());
        Ok(())
    }

    #[test]
    fn test_ohttp_args_body_field_headers_roundtrip() -> Result<()> {
        let input = json!({
            "body_field_headers": [
                { "field_name": "model", "header_name": "x-gateway-model-name" }
            ]
        });
        let args: super::OHttpArgs = serde_json::from_value(input)?;
        assert_eq!(args.body_field_headers.len(), 1);
        assert_eq!(args.body_field_headers[0].field_name, "model");
        assert_eq!(
            args.body_field_headers[0].header_name,
            "x-gateway-model-name"
        );

        let roundtripped: super::OHttpArgs = serde_json::from_value(serde_json::to_value(&args)?)?;
        assert_eq!(roundtripped.body_field_headers.len(), 1);
        assert_eq!(roundtripped.body_field_headers[0].field_name, "model");

        let empty: super::OHttpArgs = serde_json::from_value(json!({}))?;
        assert!(empty.body_field_headers.is_empty());
        Ok(())
    }

    #[test]
    fn test_ohttp_args_direct_forward() -> Result<()> {
        let args: super::OHttpArgs = serde_json::from_value(json!({
            "direct_forward": [
                {"http_path": "^/v1/models$"},
                {"http_path": "/health"}
            ]
        }))?;
        let rules = args.direct_forward.unwrap();
        assert_eq!(rules.0.len(), 2);
        assert_eq!(rules.0[0].http_path, "^/v1/models$");
        assert_eq!(rules.0[1].http_path, "/health");
        Ok(())
    }

    #[test]
    fn test_ohttp_args_direct_forward_absent() -> Result<()> {
        let args: super::OHttpArgs = serde_json::from_value(json!({}))?;
        assert!(args.direct_forward.is_none());
        Ok(())
    }

    #[test]
    fn test_ohttp_args_direct_forward_roundtrip() -> Result<()> {
        let input = json!({
            "direct_forward": [{"http_path": "/public/.*"}]
        });
        let args: super::OHttpArgs = serde_json::from_value(input)?;
        let roundtripped: super::OHttpArgs = serde_json::from_value(serde_json::to_value(&args)?)?;
        let rules = roundtripped.direct_forward.unwrap();
        assert_eq!(rules.0.len(), 1);
        assert_eq!(rules.0[0].http_path, "/public/.*");
        Ok(())
    }

    #[test]
    fn test_ohttp_args_forward_headers_string_or_entry() -> Result<()> {
        let input = json!({
            "forward_headers": [
                "x-model",
                { "name": "x-request-id", "tunnel_only": true },
                { "name": "x-route" }
            ]
        });
        let args: super::OHttpArgs = serde_json::from_value(input)?;
        assert_eq!(
            args.forward_headers,
            vec![
                super::ForwardHeader::from("x-model"),
                super::ForwardHeader {
                    name: "x-request-id".to_owned(),
                    tunnel_only: true,
                },
                super::ForwardHeader::from("x-route"),
            ]
        );

        // Default entries round-trip as plain names.
        assert_eq!(
            serde_json::to_value(&args)?["forward_headers"],
            json!([
                "x-model",
                { "name": "x-request-id", "tunnel_only": true },
                "x-route"
            ])
        );

        for entry in [
            json!({ "name": "x-request-id", "per_request": true }),
            json!({ "name": "x-request-id", "tunnel_onyl": true }),
            json!({ "name": "x-request-id", "tunnel_only": "yes" }),
        ] {
            let error = serde_json::from_value::<super::OHttpArgs>(json!({
                "forward_headers": [entry]
            }))
            .expect_err("a malformed entry should be rejected")
            .to_string();
            assert!(
                error.contains(r#"a header name or an object { "name", "tunnel_only" }"#),
                "{error}"
            );
        }
        Ok(())
    }
}
