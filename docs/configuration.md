# Parameter Manual

## Top-Level Configuration Object

- **`control_interface`** (ControlInterface): The configuration of the control plane for the TNG instance.
- **`metrics`** (Metrics): Specifies the configuration for Metrics, which is disabled by default.
- **`add_ingress`** (array [Ingress]): Add ingress endpoints of the tng tunnel in the `add_ingress` array. Depending on the client-side user scenario, you can choose the appropriate inbound traffic method.
- **`add_egress`** (array [Egress]): Add egress endpoints of the tng tunnel in the `add_egress` array. Depending on the server-side user scenario, you can choose the appropriate outbound traffic method.
- (Deprecated) **`admin_bind`** (AdminBind): Configuration for the Admin Interface of the Envoy instance. If this option is not specified, the Admin Interface feature will not be enabled.

## Ingress

The `Ingress` object is used to configure the ingress endpoints of the tng tunnel and control how traffic enters the tng tunnel. It supports multiple inbound traffic methods.

### Field Descriptions

- **`ingress_mode`** (IngressMode): Specifies the method for inbound traffic, which can be `mapping`, `http_proxy`, or `netfilter`.
- (Deprecated) **`encap_in_http`** (EncapInHttp, optional): HTTP encapsulation configuration. This configuration has been deprecated since version 2.2.5, please use the `ohttp` field instead.
- **`ohttp`** (OHttp, optional): OHTTP configuration.
- **`no_ra`** (boolean, optional, default is `false`): Whether to disable remote attestation. Setting this option to `true` indicates that the tng uses a standard X.509 certificate for communication at this tunnel endpoint without triggering the remote attestation process. Please note that this certificate is a self-signed ML-DSA-65 X.509 certificate that tng generates without any attestation, so it proves nothing about the peer, hence **this option is for debugging purposes only and should not be used in production environments**. This option cannot coexist with `attest` or `verify`. `NoRa` endpoints still exchange post-handshake role declarations with `rats_tls` peers.
- **`attest`** (Attest, optional): If this field is specified, it indicates that the tng acts as an Attester at this tunnel endpoint.
- **`verify`** (Verify or array [Verify], optional): If this field is specified, it indicates that the tng acts as a Verifier at this tunnel endpoint. See [Multiple Verifiers](#multiple-verifiers) for the array form.

## IngressMode

### mapping: Port Mapping Mode

In this scenario, tng listens on a local TCP port (`in.host`, `in.port`) and encrypts all TCP requests before sending them to a specified TCP endpoint (`out.host`, `out.port`). Therefore, the user's client program needs to change its TCP request target to (`in.host`, `in.port`).

#### Field Descriptions

- **`in`** (Endpoint):
    - **`host`** (string, optional, default is `0.0.0.0`): The host address to listen on.
    - **`port`** (integer): The port number to listen on.
- **`out`** (Endpoint):
    - **`host`** (string): The target host address.
    - **`port`** (integer): The target port number.

Example:

```json
{
    "add_ingress": [
        {
            "mapping": {
                "in": {
                    "host": "0.0.0.0",
                    "port": 10001
                },
                "out": {
                    "host": "127.0.0.1",
                    "port": 20001
                }
            },
            "verify": {
                "as_addr": "http://127.0.0.1:8080/",
                "policy_ids": [
                    "default"
                ]
            }
        }
    ]
}
```

### http_proxy: HTTP Proxy Mode

In this scenario, tng listens on a local HTTP proxy port. User containers can route traffic through the proxy to the tng client's listening port by setting the `http_proxy` environment variable (or explicitly setting the `http_proxy` proxy when sending requests in the application code). The tng client then encrypts all user TCP requests and sends them to the original target address. Therefore, the user's client program does not need to modify its TCP request targets.

#### Field Descriptions

- **`proxy_listen`** (Endpoint): Specifies the listening address (`host`) and port (`port`) values for the `http_proxy` protocol exposed by tng.
    - **`host`** (string, optional, default is `0.0.0.0`): The local address to listen on.
    - **`port`** (integer): The port number to listen on.
- **`dst_filters`** (array [EndpointFilter], optional, default is an empty array): This specifies a filtering rule indicating the combination of target domain (or IP) and port that needs to be protected by the tng tunnel. Traffic not matched by this filtering rule will not enter the tng tunnel and will be forwarded in plaintext (ensuring that regular traffic requests that do not need protection are sent out normally). If this field is not specified or is an empty array, all traffic will enter the tng tunnel.
    - **`domain`** (string, optional, default is `*`): The target domain to match. This field does not support regular expressions but does support certain types of wildcards (*). For specific syntax, please refer to the [description document](https://www.envoyproxy.io/docs/envoy/latest/api-v3/config/route/v3/route_components.proto#config-route-v3-virtualhost) for the `domains` field of the `config.route.v3.VirtualHost` type in the envoy documentation.
    - **`domain_regex`** (string, optional, default is `.*`): This field specifies a regular expression for matching target domains. It supports full regular expression syntax. The `domain_regex` field and the `domain` field are mutually exclusive; only one of them can be specified simultaneously.
    - **`port`** (integer, optional, default is `80`): The target port to match. If not specified, the default is port 80.
- (Deprecated) **`dst_filter`** (EndpointFilter): Used in TNG version 1.0.1 and earlier as a required parameter, now replaced by `dst_filters`. This is retained for compatibility with older configurations.

Example:

```json
{
    "add_ingress": [
        {
            "http_proxy": {
                "proxy_listen": {
                    "host": "0.0.0.0",
                    "port": 41000
                },
                "dst_filters": [
                    {
                        "domain": "*.pai-eas.aliyuncs.com",
                        "port": 80
                    }
                ]
            },
            "verify": {
                "as_addr": "http://127.0.0.1:8080/",
                "policy_ids": [
                    "default"
                ]
            }
        }
    ]
}
```

### socks5: Socks5 Proxy Mode

In this scenario, TNG creates a local SOCKS5 proxy server port. User applications can connect to this SOCKS5 proxy server, thereby proxying requests to TNG, which is responsible for encrypting all user TCP requests and sending them to the original destination address. In this process, the user's client program only needs to configure a SOCKS5 proxy option and does not need to modify the target of its TCP requests.

#### Field Descriptions

- **`proxy_listen`** (Endpoint): Specifies the listening address (`host`) and port (`port`) values for the `socks5` protocol port exposed by TNG.
  - **`host`** (string, optional, default is `0.0.0.0`): The local address to listen on.
  - **`port`** (integer): The port number to listen on.
- **`auth`** (Socks5Auth, optional): Specifies the authentication method required for accessing the locally listened SOCKS5 port. You can use this option to restrict access to the SOCKS5 proxy port to only those programs that know the password.
  - **`username`** (string): The username required for SOCKS5 proxy authentication.
  - **`password`** (string): The password required for SOCKS5 proxy authentication.
- **`dst_filters`** (array [EndpointFilter], optional, default is an empty array): This specifies a filtering rule indicating the combination of target domain (or IP) and port that needs to be protected by the tng tunnel. Traffic not matched by this filtering rule will not enter the tng tunnel and will be forwarded in plaintext (ensuring that regular traffic requests that do not need protection are sent out normally). If this field is not specified or is an empty array, all traffic will enter the tng tunnel.
    - **`domain`** (string, optional, default is `*`): The target domain to match. This field does not support regular expressions but does support certain types of wildcards (*). For specific syntax, please refer to the [description document](https://www.envoyproxy.io/docs/envoy/latest/api-v3/config/route/v3/route_components.proto#config-route-v3-virtualhost) for the `domains` field of the `config.route.v3.VirtualHost` type in the envoy documentation.
    - **`domain_regex`** (string, optional, default is `.*`): This field specifies a regular expression for matching target domains. It supports full regular expression syntax. The `domain_regex` field and the `domain` field are mutually exclusive; only one of them can be specified simultaneously.
    - **`port`** (integer, optional, default is `80`): The target port to match. If not specified, the default is port 80.

> [!NOTE]
> There are two versions of the SOCKS5 protocol, which are referred to as:
> - `socks5`: SOCKS5 protocol where domain name resolution is performed on the client side.
> - `socks5h`: SOCKS5 protocol where domain name resolution is performed on the proxy server side.
> If your client uses `socks5` instead of `socks5h`, the SOCKS5 proxy server in tng will not be able to obtain the original domain name of the client request, but only the destination IP address. This may cause your `dst_filters` rules to be ineffective. Fortunately, most modern clients implement the `socks5h` version, or provide both options (e.g., curl). If your client does not support `socks5h`, please add matching rules based on IP addresses, or switch to another type of ingress such as `http_proxy`.

Examples:

```json
{
    "add_ingress": [
        {
            "socks5": {
                "proxy_listen": {
                    "host": "0.0.0.0",
                    "port": 1080
                }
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
```

```json
{
    "add_ingress": [
        {
            "socks5": {
                "proxy_listen": {
                    "host": "0.0.0.0",
                    "port": 1080
                },
                "auth": {
                    "username": "user",
                    "password": "ppppppwd"
                }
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
```

```json
{
    "add_ingress": [
        {
            "socks5": {
                "proxy_listen": {
                    "host": "0.0.0.0",
                    "port": 1080
                },
                "dst_filters": [
                    {
                        "domain": "*.example.com",
                        "port": 30001
                    }
                ]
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
```

### netfilter: Transparent Proxy Mode

In this mode, tng will listen on a local TCP port and forward user traffic to the port listened to by the tng client by configuring iptables rules. The latter is responsible for encrypting all user TCP requests and sending them to the original destination address. Therefore, the user's client program does not need to modify its TCP request target.

Precise control over the traffic to be captured can be achieved by configuring options such as the target TCP port and the cgroup where the program resides.

#### Field Descriptions

- **`capture_dst`** (array, optional, default is an empty array): Specifies the destination address and port of the traffic that needs to be captured by the tng tunnel. If this field is not specified or is set to an empty array, all traffic will be captured by the tng tunnel.

  This field contains multiple objects in the form of an array, each representing a matching rule used to match the destination address and port information of outbound TCP requests. The specific rule fields are as follows:

  - **Destination IP Address**: Can be specified in one of the following two ways. If not specified, it indicates a match for all destination IP addresses:
    - Specify a target IP address or CIDR block:
      - **`host`** (string): The target IP address or CIDR block to match. CIDR notation is supported. Examples include: `192.168.1.1`, `192.168.1.1/32`, `192.168.1.0/24`.
    - Specify an ipset group containing the target IPs:
      - **`ipset`** (string): The name of the ipset group to match.

  - **Destination Port** (optional): If not specified, it indicates a match for all destination port numbers.
    - **`port`** (integer): The target port number.
- **`capture_cgroup`** (array [string], optional, default is an empty array): Specifies the cgroup of the traffic that needs to be captured by the tng tunnel. If this field is not specified or is set to an empty array, the `capture_cgroup` rules will be ignored.
- **`nocapture_cgroup`** (array [string], optional, default is an empty array): Specifies the cgroup of the traffic that does not need to be captured by the tng tunnel.

> [!NOTE]
> - The `capture_cgroup` and `nocapture_cgroup` fields are only supported when your system uses **cgroup v2**.
> - **Relation to cgroup namespace**: Due to netfilter implementation limitations [\[[1\]](https://github.com/torvalds/linux/blob/ec7714e4947909190ffb3041a03311a975350fe0/net/netfilter/xt_cgroup.c#L105) [\[[2\]](https://github.com/torvalds/linux/blob/ec7714e4947909190ffb3041a03311a975350fe0/kernel/cgroup/cgroup.c#L6995-L6996), the cgroup path specified here is interpreted from the perspective of the cgroup namespace in which the TNG process itself resides. Therefore, if you run TNG separately in a container and need to configure the `capture_cgroup` and `nocapture_cgroup` fields, please use Docker's `--cgroupns=host` option accordingly.

- **`listen_port`** (integer, optional): Specifies the port number that tng listens on to receive captured requests, usually no manual specification is required. If this field is not specified, tng will randomly assign a port number.
- **`so_mark`** (integer, optional, default value is 565): The SO_MARK value of the socket corresponding to the TCP request carrying the cyphertext traffic after encryption by the tng, used to prevent the encrypted traffic from being redirected to this ingress again by netfilter.

Traffic capture follows the rules below:

```mermaid
flowchart TD
    A[Start] --> G{capture_cgroup is empty?}
    G --Yes--> D
    G --No--> B{Does it match any capture_cgroup rule?}
    B --No--> C[Ignore traffic]
    B --Yes--> D{Does it match any nocapture_cgroup rule?}
    D --Yes--> C
    D --No--> E{Does it match any capture_dst rule?}
    E --Yes--> F[Capture traffic]
    E --No--> C
```

> **Note**：This mode can only capture TCP traffic and will not capture traffic destined for address owned by any interfaces on the local machine.

Example:

```json
{
    "add_ingress": [
        {
            "netfilter": {
                "capture_dst": [
                    {
                        "host": "127.0.0.1",
                        "port": 30001
                    }
                ],
                "capture_cgroup": ["/tng_capture.slice"],
                "nocapture_cgroup": ["/tng_nocapture.slice"],
                "listen_port": 50000
            },
            "verify": {
                "as_addr": "http://127.0.0.1:8080/",
                "policy_ids": [
                    "default"
                ]
            }
        }
    ]
}
```

```json
{
    "add_ingress": [
        {
            "netfilter": {
                "capture_dst": [
                    {
                        "host": "192.168.1.0/24",
                        "port": 30001
                    }
                ],
                "capture_cgroup": ["/tng_capture.slice"],
                "nocapture_cgroup": ["/tng_nocapture.slice"],
                "listen_port": 50000
            },
            "verify": {
                "as_addr": "http://127.0.0.1:8080/",
                "policy_ids": [
                    "default"
                ]
            }
        }
    ]
}
```

```json
{
    "add_ingress": [
        {
            "netfilter": {
                "capture_dst": [
                    {
                        "ipset": "myset1",
                        "port": 30001
                    },
                    {
                        "ipset": "myset2",
                        "port": 30001
                    }
                ],
                "capture_cgroup": ["/tng_capture.slice"],
                "nocapture_cgroup": ["/tng_nocapture.slice"],
                "listen_port": 50000
            },
            "verify": {
                "as_addr": "http://127.0.0.1:8080/",
                "policy_ids": [
                    "default"
                ]
            }
        }
    ]
}
```

## Egress

Add egress endpoints of the tng tunnel in the `add_egress` array. Depending on the server-side user scenario, you can choose the appropriate outbound traffic method.

### Field Descriptions

- **`egress_mode`** (EgressMode): Specifies the outbound traffic method, which can be `mapping` or `netfilter`.
- **`direct_forward`** (array [DirectForwardRule], optional): Specifies matching rules for traffic that needs to be forwarded directly (without decryption).
- (Deprecated) **`decap_from_http`** (DecapFromHttp, optional): HTTP decapsulation configuration. This configuration has been deprecated since version 2.2.5, please use the `ohttp` field instead.
- **`ohttp`** (OHttp, optional): OHTTP configuration.
- **`no_ra`** (boolean, optional, default is `false`): Whether to disable remote attestation. Setting this option to `true` indicates that the tng uses a standard X.509 certificate for communication at this tunnel endpoint without triggering the remote attestation process. Please note that this certificate is a self-signed ML-DSA-65 X.509 certificate that tng generates without any attestation, so it proves nothing about the peer, hence **this option is for debugging purposes only and should not be used in production environments**. This option cannot coexist with `attest` or `verify`.
- **`attest`** (Attest, optional): If this field is specified, it indicates that the tng acts as an Attester at this tunnel endpoint.
- **`verify`** (Verify or array [Verify], optional): If this field is specified, it indicates that the tng acts as a Verifier at this tunnel endpoint. See [Multiple Verifiers](#multiple-verifiers) for the array form.


### DirectForwardRule

In certain scenarios, you may want a protected listening port to allow both encrypted traffic and some regular traffic (e.g., health check traffic).

You can use the `direct_forward` field to specify a set of matching rules. If any rule matches successfully, the traffic will be directly forwarded as regular traffic without decryption.

When `ohttp` is enabled on an egress, `direct_forward` is evaluated per HTTP request inside the OHTTP server (matching ingress behavior) rather than once per TCP connection. Requests with an `x-tng-ohttp-api` header always go through OHTTP. Direct-forwarded requests pass through the OHTTP HTTP server layers (`Server` header, compression, and configured `ohttp.cors`), strip hop-by-hop headers (so `Upgrade`/WebSocket is not supported on direct-forward paths), and open a fresh HTTP/1.1 connection to the upstream per request. Without `ohttp` (`rats_tls` egress), `direct_forward` is still evaluated once per TCP connection, so a keep-alive HTTP connection whose first request matches a `direct_forward` rule is forwarded raw for the lifetime of that connection.

Currently supported matching rules include:
- **`http_path`** (string): Parses the traffic as an HTTP request and matches the [Path](https://developer.mozilla.org/en-US/docs/Web/API/URL/pathname) in the HTTP request URI using a regular expression.

Example:

```json
{
    "add_egress": [
        {
            "netfilter": {
                "capture_dst": {
                    "port": 30001
                }
            },
            "direct_forward": [
                {
                    "http_path": "/public/.*"
                }
            ],
            "attest": {
                "aa_addr": "unix:///run/confidential-containers/attestation-agent/attestation-agent.sock"
            }
        }
    ]
}
```

The example configuration sets up a `netfilter` type egress that allows encrypted traffic to access port 30001 while also permitting unencrypted HTTP requests whose path matches the regular expression `/public/.*`.

## EgressMode

### mapping: Port Mapping Mode

In this scenario, tng listens on a local TCP port (`in.host`, `in.port`) and decrypts all TCP requests before sending them to a specified TCP endpoint (`out.host`, `out.port`). The user's server program needs to change its TCP listening port to listen on (`out.host`, `out.port`).

#### Field Descriptions

- **`in`** (Endpoint): Specifies the local TCP port that tng listens on.
    - **`host`** (string, optional, default is `0.0.0.0`): The local address to listen on.
    - **`port`** (integer): The port number to listen on.
- **`out`** (Endpoint): Specifies the target endpoint where decrypted TCP requests are sent.
    - **`host`** (string): The target address.
    - **`port`** (integer): The target port number.

Example:

```json
{
    "add_egress": [
        {
            "mapping": {
                "in": {
                    "host": "127.0.0.1",
                    "port": 20001
                },
                "out": {
                    "host": "127.0.0.1",
                    "port": 30001
                }
            },
            "attest": {
                "aa_addr": "unix:///run/confidential-containers/attestation-agent/attestation-agent.sock"
            }
        }
    ]
}
```

### netfilter: Port Hijacking Mode

In this scenario, the user's server program is already listening on a certain port on the local machine, and due to business reasons, it is inconvenient to change the port number or add new open ports for the tng. To allow the tng to decrypt TCP traffic sent to the server program's port (`capture_dst.host`, `capture_dst.port`), it is necessary to use the capabilities provided by the kernel's netfilter to redirect the traffic to the `listen_port` on which the tng is listening. After decrypting the traffic, the tng sends the TCP traffic to the original target (`capture_dst.host`, `capture_dst.port`).

#### Field Descriptions

- **`capture_dst`** (Endpoint): Specifies the target endpoint that needs to be captured by the tng.
    - **`host`** (string, optional, defaults to matching all local IP addresses on all ports): The target address. If not specified, it defaults to matching all local IP addresses on all ports on the machine (see the iptables option `-m addrtype --dst-type LOCAL`: [iptables-extensions.man.html](https://ipset.netfilter.org/iptables-extensions.man.html)).
    - **`port`** (integer): The target port number.
- **`capture_local_traffic`** (boolean, optional, default is `false`): If set to `false`, requests with a source IP that is the local machine's IP will be ignored during capture and not redirected to `listen_port`. If set to `true`, requests with a source IP that is the local machine's IP will also be captured.
- **`listen_port`** (integer, optional, default starts incrementing from port 40000): The port number on which the tng listens to receive traffic redirected by netfilter.
- **`so_mark`** (integer, optional, default value is 565): The SO_MARK value of the socket corresponding to the TCP request carrying the plaintext traffic after decryption by the tng, used to prevent the decrypted traffic from being redirected to this egress again by netfilter.

Example:

```json
{
    "add_egress": [
        {
            "netfilter": {
                "capture_dst": {
                    "host": "127.0.0.1",
                    "port": 30001
                },
                "capture_local_traffic": false,
                "listen_port": 40000,
                "so_mark": 565
            },
            "attest": {
                "aa_addr": "unix:///run/confidential-containers/attestation-agent/attestation-agent.sock"
            }
        }
    ]
}
```

<a name="remote-attestation"></a>
## Remote Attestation

Remote attestation is one of the core security mechanisms of trusted computing, used to verify the runtime integrity and trusted state of remote systems (such as virtual machines, containers, or edge devices). Through cryptographic means, a system (**Attester**) can generate "evidence" describing its hardware and software configuration, and another system (**Verifier**) can verify this evidence to ensure it comes from a legitimate, untampered trusted execution environment (TEE, such as Intel TDX, AMD SEV-SNP, etc.).

In the TNG architecture, we have integrated a standardized remote attestation process that supports flexibly configuring TNG endpoints as either **Attester** or **Verifier** roles, thus achieving bidirectional trusted authentication and establishing secure communication links.

> [!NOTE]
> **Provider selection**: The Attestation Agent stack and the Attestation Service stack are selected with **`aa_provider`** and **`as_provider`** respectively. If `aa_provider` or `as_provider` is omitted, it defaults to **`"coco"`** (Confidential Containers). Currently supported providers are:
> - **`"coco"`** — [Confidential Containers](https://github.com/confidential-containers) (default). Interfaces with the CoCo Attestation Agent (AA) and CoCo Attestation Service.
> - **`"ita"`** — [Intel Trust Authority](https://www.intel.com/content/www/us/en/security/trust-authority.html). Interfaces with the CoCo Attestation Agent (AA) for evidence collection and the Intel Trust Authority cloud service for attestation and token verification.
> - **`"coco_builtin"`** (`as_provider` only) — Runs the upstream CoCo Attestation Service in the TNG process, so evidence is appraised locally with no attestation service to reach. Only available in builds that enable the corresponding feature, and only in the Background Check model. See [Using the Builtin Attestation Service Provider](#using-the-builtin-attestation-service-provider).
> - **`"coco_asr"`** (`aa_provider` only) — Same as `"coco"` but collects evidence via the CoCo [API Server Rest](https://github.com/confidential-containers/guest-components/tree/main/api-server-rest) (ASR) HTTP proxy instead of connecting directly to the AA. Useful when TNG runs in a container without direct access to the AA Unix socket.
> - **`"ita_asr"`** (`aa_provider` only) — Same as `"ita"` but collects evidence via the CoCo API Server Rest (ASR) HTTP proxy instead of connecting directly to the AA.

<a name="attest"></a>
### Attester: The Initiator Proving Its Trustworthiness

**Attester** refers to the party being verified, responsible for collecting trusted state information of the local platform and generating cryptographic evidence. This evidence contains measurements, signatures, timestamps, and attestation materials from the TEE (such as reports and certificates), which can be used to prove its integrity and security to remote parties.

In TNG, you can configure any endpoint as an Attester role, enabling it to respond to remote verification requests and provide trusted evidence.

> [!NOTE]
> **Current Implementation Notes**:  
> Currently, TNG supports obtaining Evidence through the [Attestation Agent](https://github.com/confidential-containers/guest-components/tree/main/attestation-agent) (AA) either directly (`"coco"` / `"ita"` providers) or indirectly via the [API Server Rest](https://github.com/confidential-containers/guest-components/tree/main/api-server-rest) (ASR) HTTP proxy (`"coco_asr"` / `"ita_asr"` providers).  
> The ASR providers are useful when TNG runs in a container that does not have direct access to the AA Unix socket.
> Both the **CoCo** and **ITA** providers use the same Attestation Agent for evidence collection, but differ in how the runtime data is processed and injected into the evidence (according to the requirements of the respective attestation services).  
> The Attestation Agent must be built against `kbs-types` 0.13 or newer, which is the release that renamed the Azure vTPM TEE identifiers to `az-snp-vtpm` and `az-tdx-vtpm`. An older agent reports `azsnpvtpm` and TNG rejects its evidence with an unknown TEE type error. No other TEE identifier changed in that release, so this only affects Azure confidential VMs.

<a name="verify"></a>
### Verifier: The Decision Maker Verifying Peer Trustworthiness

**Verifier** is the verifying party, responsible for receiving Evidence from the Attester and performing integrity verification, policy comparison, and trust assessment. Only when the evidence complies with preset trust policies (such as specific PCR values, firmware versions, or signing keys) will the Verifier recognize the Attester as trusted and allow subsequent security operations (such as key release or connection establishment).

In the TNG architecture, the Verifier can be part of the control plane or service gateway, actively or passively verifying the identity and trust level of accessing nodes.

> **Current Implementation Notes**:  
> For the **CoCo** provider, the Verifier relies on the [CoCo Attestation Service](https://github.com/confidential-containers/trustee/tree/main/attestation-service) to verify received Evidence. It provides a unified interface for parsing and verifying attestation data of different TEE types, and supports integration with the Trustee Server to achieve centralized policy management and root of trust distribution.  
> For the **ITA** provider, the Verifier relies on the Intel Trust Authority attestation service (https://www.intel.com/content/www/us/en/security/trust-authority.html) to verify received Evidence. It can parse and verify attestation data for TDX Confidential VMs and Nvidia GPUs, and supports policy management and enforcement. All GPUs reported by the attestation agent are sent to ITA in one request (ITA accepts up to 8). NVSwitch evidence is not appraised on the ITA path.

#### Multiple Verifiers

`verify` also accepts a list of verifier objects, so one endpoint can accept peers that attest in different ways. The verifier sends one attest proposal per configured `(model, provider)` pair. A proposal names that scheme and, for background check, carries a fresh nonce. The peer answers the one proposal that matches its own `attest` configuration, and that answer is checked by that entry only, so it must satisfy that entry's policies:

```json
"verify": [
    {
        "model": "background_check",
        "as_provider": "coco_builtin",
        "policy_ids": ["default"]
    },
    {
        "model": "passport",
        "as_provider": "ita",
        "ita_jwks_addr": "https://portal.trustauthority.intel.com",
        "policy_ids": ["<ita-policy-id>"]
    }
]
```

- Each `(model, provider)` pair may appear at most once, where `coco_builtin` counts as `coco`. An empty list is rejected.
- A peer is accepted if it satisfies **any** entry, so the endpoint is only as strict as its weakest entry.
- A peer with no matching entry fails with `no compatible attestation proposal`, and the peer's configuration is not disclosed.


## Attester and Verifier Combinations and Bidirectional Remote Attestation

By configuring different combinations of `attest` and `verify` properties at both ends of the tunnel (including ingress and egress), a flexible trust model can be achieved.

| Remote Attestation Scenario | TNG Client Configuration | TNG Server Configuration | Description |
|---|---|---|---|
| Unidirectional | `verify` | `attest` | Most common scenario, where the TNG server is in a TEE, and the TNG client is in a normal environment. |
| Bidirectional | `attest`, `verify` | `attest`, `verify` | The TNG server and TNG client are in two different TEEs. |
| (Reverse) Unidirectional | `attest` | `verify` | The TNG server is in a normal environment, and the TNG client is in a TEE. In this case, only the client certificate is verified. During the TLS handshake, the TNG server will use a self-signed ML-DSA-65 X.509 certificate that it generates without attestation. |
| No TEE (For Debugging Purposes Only) | `no_ra` | `no_ra` | Both the TNG server and TNG client are in non-TEE environments. In this case, a normal TLS session is established between the TNG client and TNG server through unidirectional verification. |

## Remote Attestation Models

### Background Check Model

[Background Check](https://datatracker.ietf.org/doc/html/rfc9334#name-background-check-model) is TNG's default remote attestation model, which conforms to the standard model defined in the [RATS RFC 9334 document](https://datatracker.ietf.org/doc/html/rfc9334). In this model, the Attester obtains evidence through the Attestation Agent, and the Verifier directly verifies this evidence. The verification process requires the Verifier to be able to access the Attestation Service to verify the validity of the evidence.

> [!NOTE]
> When the `"model"` field is not specified in the configuration, TNG automatically uses the Background Check model.

#### Attest (Background Check Model)

In the Background Check model, the [Attest](#attest) configuration should include the following fields. The fields below apply to the default CoCo provider (`aa_provider` = `"coco"` or omitted):

- **`model`** (string, optional): Set to "background_check" to enable the Background Check model
- **`aa_type`** (string, optional, defaults to "uds"): Attestation Agent type. Possible values: "uds"
- **`aa_addr`** (string, required for "uds"): Attestation Agent unix socket address (e.g., "unix:///run/confidential-containers/attestation-agent/attestation-agent.sock")
- **`refresh_interval`** (int, optional, default value is 600): Specifies how often TNG rotates its own TLS key-carrier certificate on the `rats_tls` path (in seconds). If set to 0, a fresh certificate is generated for each new TLS config. This is key hygiene, not evidence freshness: evidence is produced during the post-handshake exchange. In Background Check mode this option has no effect when communicating using the OHTTP protocol.
- **`max_retries`** (int, optional, default value is 3): Maximum number of attestation retry attempts. In Background Check mode this controls how many times evidence generation is retried on failure before giving up. Set to 0 to disable retries.

Alternatively, to collect evidence via the CoCo [API Server Rest](https://github.com/confidential-containers/guest-components/tree/main/api-server-rest) (ASR) HTTP proxy instead of connecting directly to the AA (useful when TNG runs in a container), set `aa_provider` to `"coco_asr"` and provide **`asr_addr`** (the ASR HTTP address, e.g. `"http://127.0.0.1:8006"`) instead of `aa_addr`.

Example:

```json
"attest": {
    // When model is not specified, Background Check mode is used by default
    "aa_type": "uds",
    "aa_addr": "unix:///run/confidential-containers/attestation-agent/attestation-agent.sock"
}
```

```json
"attest": {
    "model": "background_check",
    "aa_type": "uds",
    "aa_addr": "unix:///run/confidential-containers/attestation-agent/attestation-agent.sock"
}
```

```json
"attest": {
    "model": "background_check",
    "aa_type": "uds",
    "aa_addr": "unix:///run/confidential-containers/attestation-agent/attestation-agent.sock",
    "refresh_interval": 3600
}
```

Example using the ASR proxy:

```json
"attest": {
    "aa_provider": "coco_asr",
    "asr_addr": "http://127.0.0.1:8006"
}
```

##### Using the ITA Provider

When `aa_provider` is set to `"ita"`, the Attest configuration uses the following fields:

- **`aa_provider`** (string): Set to `"ita"`
- **`aa_addr`** (string, required): Attestation Agent Unix socket address (e.g., `"unix:///run/confidential-containers/attestation-agent/attestation-agent.sock"`)
- **`refresh_interval`** (int, optional, default value is 600): Same behavior as described above for the CoCo provider.
- **`max_retries`** (int, optional, default value is 3): Same behavior as described above for the CoCo provider.

Alternatively, set `aa_provider` to `"ita_asr"` and provide **`asr_addr`** instead of `aa_addr` to collect ITA evidence via the ASR HTTP proxy.

Example:

```json
"attest": {
    "aa_provider": "ita",
    "aa_addr": "unix:///run/confidential-containers/attestation-agent/attestation-agent.sock"
}
```

Example using the ASR proxy:

```json
"attest": {
    "aa_provider": "ita_asr",
    "asr_addr": "http://127.0.0.1:8006"
}
```

#### Verify (Background Check Model)

In the Background Check model, the [Verify](#verify) configuration should include the following fields. The fields below apply to the default CoCo provider (`as_provider` = `"coco"` or omitted):

- **`model`** (string, optional): Set to "background_check" to enable the Background Check model
- **`as_type`** (string, optional, defaults to "restful"): Attestation Service type. Possible values: "restful", "grpc"
- **`as_addr`** (string, required for "restful" and "grpc"): Address of the Attestation Service
- **`as_headers`** (object, optional, default is {}): Custom headers to be sent with attestation service requests. This is useful when the attestation service is deployed behind an authentication mechanism that requires additional Authorization headers or other custom headers.
- **`policy_ids`** (array [string]): List of policy IDs
- **`trusted_certs_paths`** (array [string], optional, default is empty): Specifies the paths to root CA certificates used to verify the signature and certificate chain in the Attestation Token. If multiple root CA certificates are specified, verification succeeds if any one of them verifies successfully.

Example: Connecting to a Restful HTTP type AS service

```json
"verify": {
    // When model is not specified, Background Check mode is used by default
    "as_addr": "http://127.0.0.1:8080/",
    "as_headers": {
        "Authorization": "Bearer your-token-here",
        "X-Custom-Header": "custom-value"
    },
    "policy_ids": [
        "default"
    ]
}
```

Example: Connecting to a gRPC type AS service

```json
"verify": {
    "as_type": "grpc",
    "as_addr": "http://127.0.0.1:5000/",
    "as_headers": {
        "Authorization": "Bearer your-grpc-token"
    },
    "policy_ids": [
        "default"
    ]
}
```

Example: Specifying Root Certificate Paths for Attestation Token Verification

```json
"verify": {
    "as_addr": "http://127.0.0.1:8080/",
    "policy_ids": [
        "default"
    ],
    "trusted_certs_paths": [
        "/tmp/as-ca.pem"
    ]
}
```

##### Using the ITA Provider

When `as_provider` is set to `"ita"`, the Verify configuration uses the following fields:

- **`as_provider`** (string): Set to `"ita"`
- **`as_addr`** (string, optional, default is `"https://api.trustauthority.intel.com"`): Intel Trust Authority API base URL
- **`api_key`** (string, optional): Intel Trust Authority API key. Can be set directly in the config or via the **`ITA_API_KEY`** environment variable. If both are set, the config value takes precedence.
- **`ita_jwks_addr`** (string, optional, default is `"https://portal.trustauthority.intel.com"`): Intel Trust Authority portal URL used to fetch JWKS signing keys for token verification. TNG fetches them at startup and fails to start if that fails, and again when a token is signed with a key it hasn't seen.
- **`policy_ids`** (array [string], optional, default is empty): List of ITA policy IDs that must match for attestation to succeed
- **`policy_id_source`** (object, optional): Fetch the policy ID from a published release instead of `policy_ids`; the two are mutually exclusive. See [ITA policy ID from a published release](#ita-policy-id-from-a-published-release).

Example:

```json
"verify": {
    "as_provider": "ita",
    "api_key": "your-ita-api-key",
    "policy_ids": ["my-policy"]
}
```

> [!NOTE]
> The `api_key` can be omitted from the config JSON if the `ITA_API_KEY` environment variable is set. TNG automatically reads it from the environment at startup. This is the recommended approach for API key provisioning.

###### ITA policy ID from a published release

With `policy_id_source`, TNG requests a JSON file with a `policy_id` string field when an attestation needs it, and asks ITA to appraise the evidence against that policy. Attestations within 5 seconds of the last request reuse its result, and those that start while a request runs wait for it. Each request times out after 5 seconds. If the fetch fails, the last ID TNG fetched is used, and with `fallback_for` only until it is that many seconds old, after which attestation fails until a request succeeds again. With `provenance`, the file is verified as for [Policies from a published release](#policies-from-a-published-release): it must match the bundle's subject of the same name or, if no subject has that name, be the predicate of the signed statement itself. A release signed no later than the one in use is rejected; that signing time is kept in memory only, so after a restart any signed release is accepted. As there, TNG trusts the endpoint to serve the current release, and `fallback_for` limits how long failed requests are tolerated, not how old the ID can be.

- **`base_url`**, **`provenance`**: As for [Policies from a published release](#policies-from-a-published-release).
- **`file`** (string, required): The file carrying the policy ID, as a name under `base_url` or a full URL.
- **`fallback_for`** (integer, optional): Seconds the last fetched ID is used for while requests fail. Unset or `0` means no limit.

```json
"policy_id_source": {
    "base_url": "https://github.com/cohere-ai/integritee/releases/latest/download",
    "file": "predicate.json",
    "provenance": {
        "bundle": "attestation-bundle.sigstore.json",
        "repo": "cohere-ai/integritee",
        "signer_workflow": ".github/workflows/release-policy.yaml",
        "source_ref": "refs/heads/main",
        "predicate_type": "https://cohere.com/attestation-policy/v1"
    }
}
```

<a name="using-the-builtin-attestation-service-provider"></a>
##### Using the Builtin Attestation Service Provider

When `as_provider` is set to `"coco_builtin"`, TNG appraises evidence itself using the upstream [CoCo Attestation Service](https://github.com/confidential-containers/trustee/tree/main/attestation-service) linked into the process. No attestation service has to be deployed or reachable, and the token TNG appraises is minted and consumed within the same process, signed by an ephemeral key that never leaves it.

- **`as_provider`** (string): Set to `"coco_builtin"`. The same value covers both the converter and the verifier; pairing it with a different provider on either side is rejected at startup.
- **`policy_dir`** (string, optional, default is `"/etc/tng/policies"`): Directory the Rego policies are read from. No policy is compiled into the binary, so this directory must exist and contain a CPU policy when TNG starts, otherwise startup fails.
- **`policy_source`** (object, optional): Fetch the policies from a published release instead of `policy_dir`; the two are mutually exclusive. See [Policies from a published release](#policies-from-a-published-release).
- **`policy_ids`** (array [string], required): Names the policy set in `policy_dir` to enforce. Exactly one entry is accepted, because the attestation service's EAR token broker honours only the first and ignores the rest. A list rather than a single string to match the field the attestation service itself takes, and the `policy_ids` of the other providers here.
- **`required_tee_classes`** (array [string], optional, default is `["cpu"]`): TEE classes the peer must attest. A peer that does not present a required class is rejected. This cannot be expressed in a policy, because a policy is only evaluated against the evidence that actually arrived: a peer that never offers its GPU is appraised on its CPU alone and the GPU policy is never consulted, however strict it is. The default requires a CPU because the class of a peer's primary evidence is whatever its agent reports, so without it a peer presenting only device evidence would be appraised on that device alone. Set it to `["cpu", "gpu"]` to require a GPU as well, or to `[]` to accept whatever the peer presents.
- **`verifier_config`** (object, optional): Passed through to the attestation service's per-TEE verifier configuration. For example, `{"nvidia_verifier": {"type": "remote"}}` appraises GPU evidence with NVIDIA's remote attestation service (NRAS) instead of the default local verifier, which is required for GPU architectures the local verifier does not support.
- **`token_duration_minutes`** (integer, optional, default is `5`, the attestation service's own default): Minutes each EAR token minted by the builtin attestation service stays valid. Must be greater than `0`. A peer stays trusted until its token expires, so this is the longest a peer that stops meeting the policy can go unnoticed.

The remaining fields of the remote CoCo provider do not apply: there is no `as_addr` or `as_headers` because there is no service to reach, and no `trusted_certs_paths` because the signing key is local.

Example: appraising CPU evidence with a locally provided policy

```json
"verify": {
    "as_provider": "coco_builtin",
    "policy_dir": "/etc/tng/policies",
    "policy_ids": ["myorg"]
}
```

Example: requiring a GPU alongside the CPU, and appraising it via NRAS

```json
"verify": {
    "as_provider": "coco_builtin",
    "policy_dir": "/etc/tng/policies",
    "policy_ids": ["myorg"],
    "required_tee_classes": ["cpu", "gpu"],
    "verifier_config": {
        "nvidia_verifier": {
            "type": "remote"
        }
    }
}
```

**Policy files.** A policy is read from `{policy_id}_{tee_class}.rego` in `policy_dir`, which is how the attestation service names a policy in its own storage. So the configuration above reads `myorg_cpu.rego` and `myorg_gpu.rego`, and one directory can hold several policy sets side by side; nothing outside the configured id is read. The TEE class is one of `cpu`, `gpu`, `switch` or `ppcie`, and a file naming anything else is never read, so a misspelled name is equivalent to not installing the policy at all.

The CPU policy is mandatory, since every attestation produces a CPU appraisal. The rest are optional, because a policy is only consulted for a class the evidence actually carries. If a device does arrive with no policy installed for its class, the attestation service fails the whole appraisal with a policy-not-found error, so the omission fails closed rather than admitting the device.

Each policy declares `package policy` and defines a `trust_claims` rule whose result carries all eight [AR4SI](https://datatracker.ietf.org/doc/html/draft-ietf-rats-ar4si) trustworthiness claims — `configuration`, `executables`, `file-system`, `hardware`, `instance-identity`, `runtime-opaque`, `sourced-data` and `storage-opaque`. Values from 2 to 31 are affirming; anything else is not. TNG compiles both policies and checks the claim set at startup, so a malformed or incomplete policy is a startup error rather than a failed handshake later. Which measurements a policy should pin is deployment-specific and is not defined by this repository.

###### Policies from a published release

With `policy_source`, TNG downloads the policy file of each TEE class listed in `files` and installs it under the configured policy id. A class a release adds is ignored until `files` lists it. With `provenance`, it also downloads the Sigstore bundle and verifies it the way `gh attestation verify` does, against Sigstore's trusted root fetched through TUF. The policies are only installed if the bundle was signed by the configured GitHub Actions workflow and lists each file as a subject with the file's name and SHA-256 digest. If the first fetch or verification fails, startup fails. Afterwards TNG checks for a new release every `refresh_interval` seconds; with `provenance` it only installs one signed later than the installed one. That signing time is kept in memory only, so after a restart any signed release is accepted. TNG trusts the endpoint to serve the current release: a `latest` URL follows new releases, and a versioned URL stays on that version. `fallback_for` limits how long failed checks are tolerated, not how old the policies can be. On any failure the installed policies stay in force. A release cannot drop a policy class that is installed; restart TNG to apply such a release.

- **`base_url`** (string, optional): http(s) URL that file names are resolved against. Without it, every file and the bundle must be a full http(s) URL. Over plain http, only `provenance` protects the files in transit, and TNG refuses redirects from https to http. If the first file fetched (the bundle with `provenance`) redirects to the same name elsewhere on the same host, as GitHub's `releases/latest/download` does, the remaining names are resolved against that target, so all files come from one release.
- **`files`** (object, required): Policy file per TEE class, as a name under `base_url` or a full URL. `cpu` is required.
- **`refresh_interval`** (integer, optional, default is `300`): Seconds between checks for a new release. `0` means fetch once at startup and never refresh.
- **`fallback_for`** (integer, optional): Seconds after the last successful check, one that found the release unchanged or installed a newer one, from which every appraisal is refused until a check succeeds again. A newer release that fails to install, for example because a policy doesn't compile, is not a successful check. Unset or `0` means no limit. Must be greater than a non-zero `refresh_interval`.
- **`provenance`** (object, optional): The signer. Releases from self-hosted runners are rejected. Without it, the files are used as fetched, without a signature check, and TNG logs a warning at startup.
  - **`bundle`** (string, required): The Sigstore bundle, as a name under `base_url` or a full URL.
  - **`repo`** (string, required): `owner/name` of the repository the release is built from.
  - **`signer_workflow`** (string, required): Path of the signing workflow in `repo`.
  - **`source_ref`** (string, required): Git ref the workflow ran on, e.g. `refs/heads/main`.
  - **`predicate_type`** (string, required): in-toto predicate type of the signed statement.
  - **`predicate_claims`** (object, optional): Top-level string fields the predicate must declare with exactly these values, e.g. `{"version": "v0.0.1a74"}` to pin one Integritee release.
  - **`environment`** (string, optional): GitHub deployment environment of the signing job.

```json
"verify": {
    "as_provider": "coco_builtin",
    "policy_ids": ["trustee_policy"],
    "policy_source": {
        "base_url": "https://github.com/cohere-ai/integritee/releases/latest/download",
        "files": {
            "cpu": "trustee_policy_cpu.rego",
            "gpu": "trustee_policy_gpu.rego"
        },
        "provenance": {
            "bundle": "attestation-bundle.sigstore.json",
            "repo": "cohere-ai/integritee",
            "signer_workflow": ".github/workflows/release-policy.yaml",
            "source_ref": "refs/heads/main",
            "predicate_type": "https://cohere.com/attestation-policy/v1",
            "environment": "release"
        }
    }
}
```

**Build requirements.** The verifier for each TEE is a build-time choice, and a binary can only appraise evidence from the TEEs it was built for:

| Feature | Appraises |
|---|---|
| `coco-builtin-as-tdx` | Intel TDX (compiles Intel's DCAP quote verification library from source; needs `git` and libclang at build time) |
| `coco-builtin-as-azsnp` | AMD SEV-SNP on Azure confidential VMs, including vTOM mode |
| `coco-builtin-as-nvidia` | NVIDIA GPUs |
| `coco-builtin-as-all` | All of the above |

> [!NOTE]
> This provider is only valid in the Background Check model. In the Passport model the token is minted on the attester side and verified elsewhere, which an in-process service signing with an ephemeral key cannot support, so the combination is rejected.

### Passport Model

In addition to the Background Check model, TNG also supports remote attestation that conforms to the [Passport model](https://datatracker.ietf.org/doc/html/rfc9334#name-passport-model) defined in the [RATS RFC 9334 document](https://datatracker.ietf.org/doc/html/rfc9334). In the Passport model, the Attester obtains evidence through the Attestation Agent and submits it to the Attestation Service to obtain a Token (i.e., Passport). The Verifier only needs to verify the validity of this Token without directly interacting with the Attestation Service.

The Passport model is suitable for scenarios with network isolation or high performance requirements, as it reduces the interaction between the Verifier and the Attestation Service.

#### Attest (Passport Model)

In the Passport model, the [Attest](#attest) configuration should include the following fields. The fields below apply to the default CoCo provider (`aa_provider` = `"coco"` or omitted, `as_provider` = `"coco"` or omitted):

- **`model`** (string): Set to "passport" to enable the Passport model
- **`aa_type`** (string, optional, defaults to "uds"): Attestation Agent type. Possible values: "uds"
- **`aa_addr`** (string, required for "uds"): Attestation Agent unix socket address (e.g., "unix:///run/confidential-containers/attestation-agent/attestation-agent.sock")
- **`refresh_interval`** (int, optional, default value is 600): Specifies the frequency of obtaining attestation credentials (Attestation Token) from the Attestation Agent and Attestation Service (in seconds). If set to 0, it requests the latest Attestation Token each time a secure session is established. On the `rats_tls` path this option sets the TLS key-carrier certificate rotation frequency, and a new Attestation Token is minted with each certificate. With OHTTP, it sets how often the cached Attestation Token is refreshed but not the OHTTP key rotation frequency; the token is also re-minted whenever a new OHTTP key becomes active. A cached token is always refreshed 30 seconds before it expires, even if this interval is longer. If minting fails, the key is published without a token and minting is retried with a backoff from 1 second up to this interval; until it succeeds, peers that verify are refused.
- **`max_retries`** (int, optional, default value is 3): Maximum number of attestation retry attempts. In Passport mode this controls how many times the full attestation flow (evidence generation and passport conversion) is retried on failure before giving up. Set to 0 to disable retries.
- **`as_type`** (string, optional, defaults to "restful"): Attestation Service type. Possible values: "restful", "grpc"
- **`as_addr`** (string): Address of the Attestation Service
- **`as_headers`** (object, optional, default is {}): Custom headers to be sent with attestation service requests. This is useful when the attestation service is deployed behind an authentication mechanism that requires additional Authorization headers or other custom headers.
- **`as_ca_certs`** (array [string], optional, default is empty): PEM CA bundle paths used to authenticate an HTTPS Attestation Service.
- **`policy_ids`** (array [string]): List of policy IDs

As with Background Check mode, you can use `aa_provider` = `"coco_asr"` with `asr_addr` instead of `aa_addr` to collect evidence via the ASR HTTP proxy.

Example:

```json
"attest": {
    "model": "passport",
    "aa_type": "uds",
    "aa_addr": "unix:///run/confidential-containers/attestation-agent/attestation-agent.sock",
    "refresh_interval": 3600,
    "as_type": "restful",
    "as_addr": "http://127.0.0.1:8080/",
    "as_headers": {
        "Authorization": "Bearer your-token-here",
        "X-Custom-Header": "custom-value"
    },
    "policy_ids": [
        "default"
    ]
}
```

##### Using the ITA Provider

When `aa_provider` and `as_provider` are set to `"ita"`, the Attest configuration uses the following fields:

- **`model`** (string): Set to `"passport"`
- **`aa_provider`** (string): Set to `"ita"`
- **`aa_addr`** (string, required): Attestation Agent Unix socket address
- **`as_provider`** (string): Set to `"ita"`
- **`as_addr`** (string, optional, default is `"https://api.trustauthority.intel.com"`): Intel Trust Authority API base URL
- **`api_key`** (string, optional): Intel Trust Authority API key. Can also be set via the **`ITA_API_KEY`** environment variable.
- **`policy_ids`** (array [string], optional, default is empty): List of ITA policy IDs that must match for attestation to succeed
- **`policy_id_source`** (object, optional): See [ITA policy ID from a published release](#ita-policy-id-from-a-published-release).
- **`max_retries`** (int, optional, default value is 3): Same behavior as described above for the CoCo provider.
- **`ita_max_retries`** (int, optional, default value is 4): Maximum number of retries for individual ITA API calls (nonce and attest endpoints). These retries only apply to transient server errors (5xx), rate limiting (429), and GPU evidence verification failures; non-retryable errors such as attestation policy denials are not retried.
- **`ita_retry_initial_delay_ms`** (int, optional, default value is 500): Initial delay in milliseconds between ITA API retries. The delay increases exponentially on subsequent retries.
- **`ita_retry_max_delay_ms`** (int, optional, default value is 1000): Maximum delay in milliseconds between ITA API retries.

As with Background Check mode, you can use `aa_provider` = `"ita_asr"` with `asr_addr` instead of `aa_addr` to collect evidence via the ASR HTTP proxy.

Example:

```json
"attest": {
    "model": "passport",
    "aa_provider": "ita",
    "aa_addr": "unix:///run/confidential-containers/attestation-agent/attestation-agent.sock",
    "as_provider": "ita",
    "api_key": "your-ita-api-key",
    "policy_ids": ["my-policy"]
}
```

#### Verify (Passport Model)

In the Passport model, the [Verify](#verify) configuration should include the following fields. The fields below apply to the default CoCo provider (`as_provider` = `"coco"` or omitted):

- **`model`** (string): Set to "passport" to enable the Passport model
- **`as_type`** (string, optional, defaults to "restful"): Attestation Service type. Possible values: "restful", "grpc"
- **`as_addr`** (string, optional): Attestation service address, used for fetching attestation service certificate, optional. At least one of `as_addr` (or the combination of `as_type`, `as_addr`, `as_headers` fields) or `trusted_certs_paths` must be specified.
- **`as_headers`** (object, optional, default is {}): Custom headers to be sent with attestation service requests. This is useful when the attestation service is deployed behind an authentication mechanism that requires additional Authorization headers or other custom headers.
- **`policy_ids`** (array [string]): List of policy IDs
- **`trusted_certs_paths`** (array [string], optional, default is empty): Specifies the paths to root CA certificates used to verify the signature and certificate chain in the Attestation Token. If multiple root CA certificates are specified, verification succeeds if any one of them verifies successfully.

Example:

```json
"verify": {
    "model": "passport",
    "as_addr": "http://127.0.0.1:8080/",
    "policy_ids": [
        "default"
    ],
    "trusted_certs_paths": [
        "/tmp/as-ca.pem"
    ]
}
```

##### Using the ITA Provider

When `as_provider` is set to `"ita"`, the Verify configuration uses the following fields:

- **`model`** (string): Set to `"passport"`
- **`as_provider`** (string): Set to `"ita"`
- **`ita_jwks_addr`** (string, optional, default is `"https://portal.trustauthority.intel.com"`): Intel Trust Authority portal URL used to fetch JWKS signing keys for token verification. TNG fetches them at startup and fails to start if that fails, and again when a token is signed with a key it hasn't seen.
- **`policy_ids`** (array [string], optional, default is empty): List of ITA policy IDs. The verifier checks that all specified policy IDs appear in the token's `policy_ids_matched` claim.
- **`policy_hashes`** (array [string], optional, default is empty): List of ITA policy hashes, checked against the `hash` of the token's `policy_ids_matched` entries the same way. With both `policy_ids` and `policy_hashes`, only entries whose ID and hash are both listed count.
- **`rp_policy_source`** (object, optional): A relying-party policy, fetched from a published release, that must allow the token's claims. See [ITA RP policy from a published release](#ita-rp-policy-from-a-published-release).

Each configured check must pass.

Example:

```json
"verify": {
    "model": "passport",
    "as_provider": "ita",
    "policy_ids": ["my-policy"]
}
```

###### ITA RP policy from a published release

With `rp_policy_source`, TNG accepts a verified ITA token only if the `allow` rule of a published Rego policy is `true` for its claims. With `provenance`, a release signed no later than the newest accepted one is rejected; that signing time is kept in memory only, so after a restart any signed release is accepted. As for [Policies from a published release](#policies-from-a-published-release), TNG trusts the endpoint to serve the current release.

TNG fetches the latest release at startup, and fails to start if that fetch fails, then every `refresh_interval`. Fetched releases stay accepted for `valid_for`, which covers peers still on an older release and outages. A superseded release therefore stays accepted until its `valid_for` runs out, so a release that tightens the policy takes full effect up to `valid_for` later. A denied token also triggers a fetch, unless one finished in the last 5 seconds; tokens denied while a fetch runs wait for it and are evaluated again. Each request times out after 5 seconds, and a failed fetch is not retried. Not available in the wasm build.

- **`base_url`**, **`provenance`**: As for [Policies from a published release](#policies-from-a-published-release).
- **`policy`** (string, required): The Rego policy, as a name under `base_url` or a full URL.
- **`data`** (array [string], optional, default is empty): JSON files loaded as data documents that are imported by the policy. A release whose files give the same key different values is rejected.
- **`refresh_interval`** (integer, optional, default is `300`): Seconds between background fetches. `0` means no background fetches.
- **`valid_for`** (integer, optional, default is `21600`): Seconds a fetched release stays accepted after it was last fetched. Must be greater than `refresh_interval`.

```json
"verify": {
    "model": "passport",
    "as_provider": "ita",
    "rp_policy_source": {
        "base_url": "https://github.com/cohere-ai/integritee/releases/latest/download",
        "policy": "ita_rp_policy.rego",
        "data": ["ita_rims.json"],
        "provenance": {
            "bundle": "attestation-bundle.sigstore.json",
            "repo": "cohere-ai/integritee",
            "signer_workflow": ".github/workflows/release-policy.yaml",
            "source_ref": "refs/heads/main",
            "predicate_type": "https://cohere.com/attestation-policy/v1"
        }
    }
}
```

## OHTTP

Oblivious HTTP (OHTTP) is a network protocol extension designed to enhance privacy protection by encrypting HTTP requests to provide end-to-end privacy protection and anonymity enhancement. TNG can use OHTTP to provide secure communication while maintaining compatibility with existing HTTP infrastructure.

By default, TNG uses the rats-tls protocol to provide TCP stream-level encryption protection, which is suitable for most situations. If you need to enable this feature, you can switch to the OHTTP protocol by configuring `ohttp` in Ingress and `ohttp` in Egress respectively.

> [!WARNING]  
> If the OHTTP feature is enabled, the inner protected business must be HTTP traffic, not ordinary TCP traffic.

> [!NOTE]
> **OHTTP attestation is one way.** With `ohttp`, the ingress can `verify` the egress, and the egress can `attest`. An ingress `attest` or an egress `verify` is refused at startup. There is no client-attestation exchange on this protocol. Use `rats_tls` when the server must verify its clients. The `attest` and `verify` fields of `peer_shared` key distribution are unaffected.

### OHttp: Ingress Configuration

The OHTTP capability can be enabled by specifying the `ohttp` field in the `add_ingress` object. If `ohttp` is not specified, the OHTTP capability will not be enabled.

#### Field Descriptions

- **`path_rewrites`** (array [PathRewrite], optional, default is an empty array): This field specifies a list of parameters for rewriting traffic paths using regular expressions. All rewrites will be applied in the order they appear in the path_rewrites list, and only one match will be performed per request. If an HTTP request does not match any valid member of the `path_rewrites` list, the default path for OHTTP traffic will be set to `/`.

    - **`match_regex`** (string): A regular expression used to match the path of the inner protected HTTP request. The value of this field will be used to match the entire path string, not just a part of it.

    - **`substitution`** (string): When the original path of an HTTP request matches `match_regex`, the path of the OHTTP traffic will be replaced entirely with the value of `substitution`.

- **`key_refresh_before_expiry_seconds`** (integer, optional, default `0`): If an OHTTP public key stored in the ingress cache is about to expire, this field allows us to trigger a background refresh earlier than the actual expiration time. A non-zero value mitigates a race condition where the ingress sends a request encrypted with a public key whose private key may have already been evicted on the egress by the time the request reaches it. When set to `0` (the default), the refresh asynchronously occurs once the key expires.

- **`forward_headers`** (array [string | ForwardHeader], optional, default is an empty array): A list of HTTP headers that should be copied from the inner (plaintext) HTTP request and forwarded in the clear on the outer OHTTP request. This allows L7 gateways to inspect these headers for routing and load balancing without decrypting the request body. Each entry is either a header name or an object:

    - **`name`** (string): The header name. Names are matched case-insensitively.
    - **`tunnel_only`** (boolean, optional, default `false`): Copy the header only onto the tunnel request of the inner request it came from, never onto key-config requests.

    Example: `["authorization", "x-custom-routing", { "name": "x-request-id", "tunnel_only": true }]`.

    A plain header name is also sent on the key-config requests that fetch the OHTTP key, and the ingress keeps a separate OHTTP client, with its own key fetch and attestation, for each distinct combination of its values. Use plain names only for headers with few distinct values, such as routing headers.

    A `tunnel_only` header is sent only on tunnel requests and does not select a client, so it suits per-request values such as a request ID or `traceparent`. All values of a repeated header are copied. Do not route on it: key-config requests do not carry it.

    A `tunnel_only` name cannot also be listed without `tunnel_only`, be a `body_field_headers` header, be a hop-by-hop header, or be one TNG sets on the outer request (`content-type`, `content-length`, `host`, `x-tng-ohttp-api`).

> [!WARNING]
> Headers listed in `forward_headers` are sent unencrypted and are visible to every hop between the ingress and the egress. List only headers that carry no confidential data.

- **`body_field_headers`** (array [BodyFieldHeader], optional, default is an empty array): A list of rules for promoting top-level fields from a JSON request body into HTTP headers. This is useful when a routing-relevant field (such as `model`) is inside the encrypted request body and needs to be visible to L7 gateways. Each entry specifies a JSON field name and the corresponding header name to set. Promoted headers are automatically added to the `forward_headers` list internally as plain (not `tunnel_only`) entries, so they do not need to be listed separately.

    - **`field_name`** (string): The name of the top-level JSON field to extract (e.g. `"model"`).
    - **`header_name`** (string): The HTTP header name to set with the extracted value (e.g. `"x-gateway-model-name"`).

    Body field promotion has the following behavior:
    - If all target headers are already present on the request, body parsing is skipped entirely.
    - Only applies when the request `Content-Type` starts with `application/json` or is `multipart/form-data`. For multipart, only form fields before the first file part within the first 64 KiB are read, and the rest of the upload streams through unbuffered. Other requests are passed through without inspection.
    - If the JSON body exceeds 64 MB, the request is rejected with an error. This limit is only enforced after confirming the content type is JSON.
    - If the JSON field is missing, not a string, or the body cannot be parsed as JSON, promotion is silently skipped and the request continues normally.
    - Existing headers are never overwritten.

- **`tls_ca_certs`** (array [string], optional, default is an empty array): A list of file paths to PEM-encoded CA certificates. These certificates are added to the trust store used for TLS connections from the ingress to the egress. This is useful when the egress is behind a TLS gateway using a certificate signed by a private CA.

- **`direct_forward`** (array [DirectForwardRule], optional): Specifies matching rules for requests that should bypass OHTTP encryption and be forwarded directly as plain HTTP/HTTPS. This is useful when certain paths (e.g., health checks, info listings) are consumed by intermediate services before reaching the TNG egress. Each rule uses the same format as the egress-side `direct_forward` field:

    - **`http_path`** (string): A regular expression matched against the HTTP request path. If any rule matches, the request is forwarded directly to the `out` endpoint without OHTTP encryption. The regex uses partial matching by default; use `^` and `$` anchors for exact path matching.

    TLS is supported for direct-forwarded requests: if `out.scheme` is set to `"https"`, the forwarded request will use HTTPS. Custom CA certificates from `tls_ca_certs` are also respected.

- **`relay_upstream_errors`** (array [RelayUpstreamError], optional, default is an empty array): Error statuses from an upstream that isn't a TNG peer, such as a gateway, that the ingress passes on to its client instead of its own error. Without a rule, such an upstream's 4xx (other than `422`) reaches the client with its status and its body wrapped in TNG's error body, but without its headers, and any other status becomes TNG's own `500` or `502`. A listed status keeps its status, the chosen headers and its body. Relayed responses carry `x-tng-upstream-relay: 1` and never carry `x-tng-attestation-token`. This applies to responses the ingress serves, not to the Python and JavaScript SDKs.

    - **`status`** (integer): A 4xx or 5xx status, other than `422`, which tells TNG to fetch a new key config. Each status can be listed once.
    - **`headers`** (array [string], optional, default is an empty array): Upstream response headers to copy. `x-tng-*` headers, hop-by-hop headers, `set-cookie`, `location`, `content-length` and `content-type` can't be listed.
    - **`body`** (string, optional, default `"wrapped"`): `"wrapped"` puts the body in TNG's error body as `upstream_body`. `"raw"` sends it unchanged, keeping its `content-type` only for JSON. Either way it's cut to 4096 characters.

    Example: `[{"status": 503, "headers": ["retry-after"], "body": "raw"}]` passes on a gateway's `503 Service Unavailable` and its `Retry-After`, so the client knows when to retry.

> [!WARNING]
> A `"raw"` body comes from the infrastructure between the ingress and the egress, not from the attested egress, and can look exactly like an error from the service behind the egress. Only `x-tng-upstream-relay` and the missing `x-tng-attestation-token` tell them apart. Use `"raw"` only for statuses whose body you control.

> [!NOTE]
> For syntax information about regular expressions, please refer to the <a href="#regex">Regular Expressions</a> section.

> [!NOTE]
> - Prior to version 2.0.0, the `substitution` field supported referencing captured groups using `\integer` (where `integer` starts from 1). For example, `\1` would be replaced by the content of the first captured group. Refer to the corresponding `substitution` field description in Envoy [here](https://www.envoyproxy.io/docs/envoy/latest/api-v3/type/matcher/v3/regex.proto#type-matcher-v3-regexmatchandsubstitute).
> - Starting from version 2.0.0, the above referencing rule has been deprecated. Instead, `$ref` syntax is supported to reference captured groups, where `ref` can be an integer (index of the capturing group) or a name (for named groups). Refer to [this documentation](https://docs.rs/regex/1.11.1/regex/struct.Regex.html#method.replace). Additionally, the `\integer` referencing rule is still supported for backward compatibility.

Example:

In this example, we add a PathRewrite rule that matches all user HTTP requests with paths that can be matched by `^/foo/bar/([^/]+)([/]?.*)$`. The path of the TNG tunnel's OHTTP traffic will be rewritten to `/foo/bar/$1` (note that `$1` is a regular expression replacement rule).

```json
{
    "add_ingress": [
        {
            "mapping": {
                "in": {
                    "host": "0.0.0.0",
                    "port": 10001
                },
                "out": {
                    "host": "127.0.0.1",
                    "port": 20001
                }
            },
            "ohttp": {
                "path_rewrites": [
                    {
                        "match_regex": "^/foo/bar/([^/]+)([/]?.*)$",
                        "substitution": "/foo/bar/$1"
                    }
                ]
            },
            "verify": {
                "as_addr": "http://127.0.0.1:8080/",
                "policy_ids": [
                    "default"
                ]
            }
        }
    ]
}
```

#### Direct Forward (Bypass OHTTP)

In some deployments, certain HTTP paths should not be encrypted because they will be consumed by intermediate services (e.g., L7 gateways, health-check endpoints) before reaching the TNG egress. The `direct_forward` field allows you to specify which request paths should bypass OHTTP encryption and be forwarded as plain HTTP/HTTPS.

```json
{
    "add_ingress": [
        {
            "mapping": {
                "in": {
                    "host": "0.0.0.0",
                    "port": 8080
                },
                "out": {
                    "host": "gateway.example.com",
                    "port": 443,
                    "scheme": "https"
                }
            },
            "ohttp": {
                "direct_forward": [
                    {"http_path": "^/v1/info$"},
                    {"http_path": "/health"}
                ],
                "forward_headers": ["authorization"],
                "tls_ca_certs": ["/path/to/ca.pem"]
            },
            "verify": {
                "as_addr": "http://127.0.0.1:8080/",
                "policy_ids": ["default"]
            }
        }
    ]
}
```

In this example, requests to `/v1/info` (exact match) and any path containing `/health` are forwarded directly as HTTPS to `gateway.example.com:443` without OHTTP encryption. All other requests go through OHTTP as normal. This uses the same `http_path` rule format as the egress-side [`direct_forward`](#directforwardrule) feature.

#### Fetching the Verified Key Config

An OHTTP ingress answers `GET /.well-known/ohttp-gateway` ([RFC 9540](https://www.rfc-editor.org/rfc/rfc9540)) itself, for clients that encrypt and send requests on their own and only need the egress's verified public keys. No configuration is needed.

The ingress fetches the key config from the egress, verifies its attestation as it does for proxied requests, and returns it. Nothing is cached, so every call attests the egress afresh, which costs the egress new evidence and the ingress a full verification. Callers should cache the keys for `max-age`, and an ingress reachable by untrusted callers should rate-limit this path in front of it.

The key config is fetched from the upstream URL that a request to `/` would use, so the upstream is chosen by headers, not by path. The request's `forward_headers` are sent with it, except `tunnel_only` ones. Headers that `body_field_headers` would promote from a request body must be sent as request headers, since a `GET` has no body. The endpoint takes precedence over `direct_forward` rules. Requests with other methods on this path are tunnelled as usual.

A successful response has status `200` and the key config list as its body, in the `application/ohttp-keys` encoding of [RFC 9458](https://www.rfc-editor.org/rfc/rfc9458). Its headers are:

- **`x-tng-attestation-token`**: the verified attestation token, as on proxied responses. It's absent when the ingress has no `verify` configured, so callers that need attestation must require it.
- **`Cache-Control: private, max-age=<seconds>`**: how long the keys can be used, until the earlier of the key's expiry and the token's. Use this as the cache lifetime.
- **`Vary`**: the names of the headers sent with the key config fetch, since the keys depend on them.
- **`x-tng-key-expires-in`**: seconds until the key itself expires. This can be later than `max-age`, when the token expires first.

Errors use the same status codes and error body as proxied requests, with `Cache-Control: no-store`. A failed verification is always an error, never keys.

#### L7 Gateway Compatibility

In many Layer 7 gateway scenarios, after TNG protects traffic using the OHTTP protocol, it usually needs to retain some fields of the original traffic so that functions such as routing and load balancing can work properly. However, for data confidentiality, the fields in the encrypted HTTP request should not contain sensitive information. Therefore, TNG provides some rules to configure the fields of the encrypted HTTP request:
1. The request method of the encrypted HTTP request is uniformly `POST`
2. The request path of the encrypted HTTP request defaults to `/`, but it can also be rewritten according to the path of the inner protected business HTTP request using regular expressions by specifying the `path_rewrites` field.
3. The Host (or `:authority`) of the encrypted HTTP request is consistent with the inner protected business HTTP request.
4. The encrypted HTTP request and response will use `Content-Type: message/ohttp-chunked-req` and `Content-Type: message/ohttp-chunked-res` as `Content-Type` respectively.
5. The encrypted HTTP request and response will not contain the request headers and response headers in the encrypted HTTP request.
6. Specific headers from the inner request can be forwarded in the clear using `forward_headers`, and fields from JSON request bodies can be promoted to headers using `body_field_headers`.

### OHttp: Egress Configuration

Corresponding to the ingress configuration, the egress side can enable OHTTP support by specifying the `ohttp` field in the `add_egress` object. If the `ohttp` field is not specified, the OHTTP protocol will not be used.

> [NOTE]  
> The `allow_non_tng_traffic_regexes` field has been deprecated since version 2.2.4. Please use the `direct_forward` field instead.

Additionally, by configuring the `allow_non_tng_traffic_regexes` sub-item, you can allow non-encrypted HTTP request traffic to enter the endpoint in addition to the encrypted TNG traffic. This can meet scenarios where both types of traffic are needed (such as health checks). The value of this sub-item is a JSON string list, where each item is a regular expression match statement. Only non-encrypted HTTP request traffic whose HTTP request PATH completely matches these regular expression statements will be allowed by TNG. The default value of the sub-item is `[]`, which means any non-encrypted HTTP requests are denied.

#### Field Descriptions

- (Deprecated) **`allow_non_tng_traffic_regexes`** (array [string], optional, default is an empty array): This field specifies a list of regular expressions that allow non-encrypted HTTP request traffic to enter. Each element is a regular expression string, and only when the HTTP request path matches these regular expressions will non-encrypted HTTP request traffic be allowed.
- **`cors`** (CorsConfig, optional): CORS configuration for the OHTTP server. This field allows you to configure Cross-Origin Resource Sharing (CORS) headers to enable browser-based access to the OHTTP endpoints.

    - **`allow_origins`** (array [string], optional, default is empty): A list of origins that are allowed to access the OHTTP endpoints. Use `["*"]` to allow all origins.
    
    - **`allow_methods`** (array [string], optional, default is empty): A list of HTTP methods that are allowed for cross-origin requests (e.g., `["GET", "POST", "OPTIONS"]`). Use `["*"]` to allow all methods.
    
    - **`allow_headers`** (array [string], optional, default is empty): A list of headers that are allowed in cross-origin requests (e.g., `["Content-Type", "Authorization"]`). Use `["*"]` to allow all headers.
    
    - **`expose_headers`** (array [string], optional, default is empty): A list of headers that browsers are allowed to access from the response. Use `["*"]` to allow all headers.
    
    - **`allow_credentials`** (boolean, optional, default is false): Whether to allow credentials (cookies, authorization headers, etc.) to be included in cross-origin requests.

- **`key`** (KeyArgs, optional): Key configuration for the OHTTP server. Refer to the following sections for detailed configuration fields.

> [!NOTE]
> For syntax information about regular expressions, please refer to the <a href="#regex">Regular Expressions</a> section.

Example:

```json
{
    "add_egress": [
        {
            "mapping": {
                "in": {
                    "host": "127.0.0.1",
                    "port": 20001
                },
                "out": {
                    "host": "127.0.0.1",
                    "port": 30001
                }
            },
            "ohttp": {
                "cors": {
                    "allow_origins": ["https://example.com"],
                    "allow_methods": ["GET", "POST"],
                    "allow_headers": ["Content-Type", "Authorization"],
                    "allow_credentials": true
                }
            },
            "direct_forward": [
                {
                    "http_path": "/api/builtin/.*"
                }
            ],
            "attest": {
                "aa_addr": "unix:///run/confidential-containers/attestation-agent/attestation-agent.sock"
            }
        }
    ]
}
```

<a name="ohttp-key-configuration-self_generated-mode"></a>
#### OHTTP Key Configuration: `self_generated` Mode

TNG supports multiple OHTTP key management strategies. When keys are not provided via external mechanisms, TNG defaults to the **`self_generated` mode**, where each TNG instance independently generates its own HPKE key pair and automatically rotates it.

In this mode, TNG will:
- Automatically generate two key pairs at startup, one X25519 and one X-Wing (ML-KEM-768 combined with X25519, which stays secure as long as either holds). Both are advertised, X-Wing first. TNG's ingress uses X-Wing when it is offered, and clients that only support X25519, including TNG ingresses up to 1.10.0, use the X25519 key.
- Periodically generate new keys while retaining old keys for a certain period (to handle delayed requests)
- Ensure that at least one active key is always available to decrypt client requests

If you wish to configure this explicitly, simply set `key.source = "self_generated"` in the `ohttp` configuration:

```json
"ohttp": {
    "key": {
        "source": "self_generated",
        "rotation_interval": 300
    }
}
```

##### Field Descriptions

- **`key`** (KeyConfig): Configuration for OHTTP key management.
    - **`source`** (`string`): The source type of the key. Set to `"self_generated"` to enable automatic key generation.
    - **`rotation_interval`** (`integer`, optional, default `300`): Key rotation interval in seconds.

Example configuration:

```json
{
    "add_egress": [
        {
            "netfilter": {
                "capture_dst": {
                    "port": 8080
                }
            },
            "ohttp": {
                "key": {
                    "source": "self_generated",
                    "rotation_interval": 300
                }
            },
            "attest": {
                "aa_addr": "unix:///run/confidential-containers/attestation-agent/attestation-agent.sock"
            }
        }
    ]
}
```


#### OHTTP Key Configuration: `file` Mode

TNG supports loading the OHTTP HPKE keys from an external file, suitable for production environments that need to integrate with external key management systems (such as Confidential Data Hub, Hashicorp Vault, Kubernetes Secrets, or custom rotation scripts). This mode is enabled by setting `key.source = "file"`.

In this mode, TNG will:
- Read the key file from the specified path at startup, and derive one key pair from each seed in it
- Automatically monitor the file for changes, including content modifications and atomic replacements
- Automatically reload the keys when the file is updated and trigger key change events
- Atomically replace the current keys, ensuring that subsequent requests use the public key configurations corresponding to the new keys. The replaced keys still decrypt for 60 seconds.

If a reload fails, for example because the file is invalid or has been deleted, TNG logs an error and keeps the current keys.

This mode allows operations systems to rotate keys without restarting the TNG instance, improving both security and availability.

To use file-based key loading, simply set `key.source = "file"` in the `ohttp` configuration and provide the file path:

```json
"ohttp": {
    "key": {
        "source": "file",
        "path": "/etc/tng/ohttp-keys.json"
    }
}
```

##### Field Description

- **`key`** (KeyConfig): OHTTP key management configuration.
  - **`source`** (`string`): Type of key source. Set to `"file"` to indicate that the keys should be loaded from a local file.
  - **`path`** (`string`): Absolute path to the key file.

##### File Format Requirements

The file is JSON with a `keys` list. Each entry gives a KEM and a seed: 32 random bytes, hex-encoded (64 characters). For example:

```json
{
    "keys": [
        { "kem": "x25519_sha256", "seed": "<64 hex characters>" }
    ]
}
```

- **`kem`** (`string`): The key's KEM: `x25519_sha256` (X25519) or `x_wing` (X-Wing). TNG's ingress uses X-Wing when it is offered. Clients that only support X25519, including TNG ingresses up to 1.10.0, need an `x25519_sha256` key, so keep one listed while they remain.
- **`seed`** (`string`): The seed TNG derives the key pair from, with HPKE's `DeriveKeyPair` (RFC 9180). It is as secret as the private key.

Each key's ID is its position in the list, starting at 0. The list must not be empty. Every seed must be different: RFC 9180 forbids deriving two keys from the same seed, and TNG rejects a file that repeats one.

Generate a seed with OpenSSL:
```bash
openssl rand -hex 32
```

Before TNG moved to upstream `ohttp`, this file held a PEM-encoded PKCS#8 private key. Such files no longer load; replace them with a key file in the format above.

TNG uses operating system-level file change notification mechanisms (e.g., inotify on Linux) to detect file modifications and trigger key reloading.

##### Example Configuration

```json
{
    "add_egress": [
        {
            "netfilter": {
                "capture_dst": {
                    "port": 8080
                }
            },
            "ohttp": {
                "key": {
                    "source": "file",
                    "path": "/etc/tng/ohttp-keys.json"
                }
            },
            "attest": {
                "model": "background_check",
                "aa_addr": "unix:///run/confidential-containers/attestation-agent/attestation-agent.sock"
            }
        }
    ]
}
```

#### OHTTP Key Configuration: `peer_shared` Mode

TNG supports a decentralized key management mode for sharing OHTTP private keys among multiple TNG instances. Building upon the [self_generated](#ohttp-key-configuration-self_generated-mode) mode, this approach adds the capability for multiple TNG instances to share OHTTP private keys. This capability relies on the serf distributed protocol (Gossip), where each TNG instance joins a serf cluster by specifying the IP or domain name of any peer in the cluster. Cluster members broadcast their private keys to each other. Therefore, even in stateless service scenarios with TNG, and even with an HTTP-based LoadBalancer in front, any node in the cluster can decrypt traffic.

In this mode, TNG will:
- Each node independently generates its own key pair
- Exchange keys with other nodes through the secure serf protocol based on remote attestation
- Maintain a local "key ring" containing valid private keys from all nodes
- Allow any node to decrypt requests encrypted with other nodes' public keys

If you wish to enable this mode, simply specify `key.source = "peer_shared"` in the `ohttp` configuration, with the `peers` or `peers_file` field:

```json
"ohttp": {
    "key": {
        "source": "peer_shared",
        "rotation_interval": 300,
        "activation_delay": 15,
        "push_pull_interval": 5,
        "host": "0.0.0.0",
        "port": 8301,
        "peers": [
            "192.168.10.1:8301",
            "tng-service.default.svc.cluster.local:8301"
        ],
        "peers_file": "/etc/tng/peers.json",
        "join_max_attempts": 0,
        "join_retry_interval": 2
    }
}
```

##### Field Descriptions

- **`key`** (KeyConfig): OHTTP key management configuration.
    - **`source`** (`string`): The source type of the key. Set to `"peer_shared"` to enable the decentralized key sharing mode.
    - **`rotation_interval`** (`integer`, optional, default `300`): Key rotation interval in seconds. Each node independently rotates its own key.
    - **`activation_delay`** (`integer`, optional, default `0`): Delay in seconds before a newly generated key becomes active for client advertisement. After generating a new key, the node broadcasts it to peers via Serf but waits this long before advertising it in key-config responses. This gives the gossip protocol time to propagate the key to all peers, preventing clients from encrypting with a key that peers don't have yet. Must be strictly less than `rotation_interval`. A value of `0` disables the delay. Not applicable to the first key generated (i.e. initial key activates instantly).
    - **`push_pull_interval`** (`integer`, optional, default `5`): Interval in seconds between Serf TCP push-pull synchronizations. During each push-pull cycle, nodes perform a full state exchange over TCP (including OHTTP key exchange). Lower values mean faster key propagation to peers but more network traffic. Key propagation is expected to take log2(number_of_members_in_cluster) * push_pull_interval seconds.
    - **`host`** (`string`, optional, default `0.0.0.0`): Local listening address for inter-node secure communication.
    - **`port`** (`integer`, optional, default `8301`): Local listening port for inter-node secure communication.
    - **`peers`** (`array of strings`): List of initial node addresses (IP or DNS name:port) to connect to. At least one node must be accessible to join the cluster. When a node address is specified as a domain name, TNG will attempt to resolve that domain name and try all returned IP addresses as peer nodes in sequence (rather than just trying the first IP), which improves connection success rate in complex network environments.
    - **`peers_file`** (`string`, optional): Path to a JSON file containing an array of peer addresses. This allows dynamic updates to the peer list without restarting the service. The file should contain a JSON array of strings representing peer addresses in IP:port or DNS name:port format. TNG will monitor this file for changes and automatically join new peers when the file is updated.
    - **`join_max_attempts`** (`integer`, optional, default `1`): Maximum number of join attempts including the initial attempt. `1` means try once with no retries (default). `0` means unlimited retries (similar to serf-cli). Any value greater than 1 means try up to that many times total (initial + retries). When set to `1`, the `join_retry_interval` field is ignored. When retries are enabled, TNG keeps re-resolving `peers` every `join_retry_interval` for its whole lifetime and joins any address that is neither itself nor an alive cluster member, so separately formed sub-clusters merge. Only rounds in which the node has no alive peers count towards this limit.
    - **`join_retry_interval`** (`integer`, optional, default `5`): Fixed interval in seconds between retry-join attempts. Only used when `join_max_attempts` is not `1`. Must be greater than `0` when retries are enabled.
    - **`rats_tls_pool_ttl`** (`integer`, optional, default `600`): How long a pooled rats-tls session to a serf peer may be reused, in seconds. `0` disables reuse.
    - **`self_check`** (`boolean`, optional, default `false`): Before starting serf, attest this node and check the result with its own `verify` configuration, as a peer with the same configuration would. TNG fails to start if the check fails, so a node that its peers would reject never joins or becomes ready. Requires both `attest` and `verify`.
    - **`attest`** (object, optional): Defines how this node proves its identity when connecting to other nodes. See [Attest Configuration](#attest) section for detailed configuration.
    - **`verify`** (object or array, optional): Defines how this node verifies the identity of remote peer nodes. See [Verify Configuration](#verify) section for detailed configuration.
    - **`no_ra`** (boolean, optional, default `false`): Whether to disable remote attestation functionality. When set to `true`, inter-node communication will not perform remote attestation verification.

Example configuration:

```json
{
    "add_egress": [
        {
            "netfilter": {
                "capture_dst": {
                    "port": 8080
                }
            },
            "ohttp": {
                "key": {
                    "source": "peer_shared",
                    "rotation_interval": 300,
                    "activation_delay": 15,
                    "push_pull_interval": 5,
                    "host": "0.0.0.0",
                    "port": 8301,
                    "peers": [
                        "192.168.10.1:8301",
                        "tng-service.default.svc.cluster.local:8301"
                    ],
                    "peers_file": "/etc/tng/peers.json",
                    "join_max_attempts": 0,
                    "join_retry_interval": 2,
                    "attest": {
                        "aa_addr": "unix:///run/confidential-containers/attestation-agent/attestation-agent.sock"
                    },
                    "verify": {
                        "as_addr": "http://as.example.com:8080/",
                        "policy_ids": ["default"]
                    }
                }
            },
            "attest": {
                "aa_addr": "unix:///run/confidential-containers/attestation-agent/attestation-agent.sock"
            }
        }
    ]
}
```

## Control Interface

> [!NOTE]
> This interface is distinct from the <a href="#envoy_admin_interface">Envoy Admin Interface</a> below. The latter is Envoy's built-in management interface, which we plan to remove in future versions.

### Field Description
- **`control_interface`** (ControlInterface, optional, default is empty): This field specifies the listening address and port for the control interface.
    - **`restful`** (Endpoint, optional, default is empty): This field specifies the configuration for the RESTful API. It includes the following subfields:
        - **`host`** (string, optional, default is `0.0.0.0`): The local address to listen on.
        - **`port`** (integer): The port number to listen on, required.

Example:

```json
                "control_interface": {
                    "restful": {
                        "host": "0.0.0.0",
                        "port": 50000
                    }
                }
```

In this example, tng will enable the Control Interface, and its RESTful API will listen on port `50000` at `0.0.0.0`.

### RESTful API

Exposes RESTful API endpoints, supporting the following operations:
- **`/livez`**: This endpoint returns the liveness status of the tng instance. If it returns `200 OK`, it indicates that the instance is running.
- **`/readyz`**: This endpoint returns the readiness status of the tng instance. If it returns `200 OK`, it indicates that the instance is running and ready to handle traffic.

## Envoy Admin Interface
<span id = "envoy_admin_interface"></span>

> [!WARNING]
> Due to the removal of Envoy, this option has been deprecated. Configuring this option will have no effect.

The `admin_bind` option can be used to enable the [Admin Interface](https://www.envoyproxy.io/docs/envoy/latest/operations/admin) capability of the Envoy instance.

> [!WARNING]  
> As this port does not use authentication, do not use this option in a production environment.

#### Field Descriptions

- **`admin_bind`** (Endpoint, optional, default is empty): This field specifies the listening address and port for the Envoy admin interface. It includes the following sub-fields:
    - **`host`** (string, optional, default is `0.0.0.0`): The local address to listen on.
    - **`port`** (integer): The port number to listen on, required.

Example:

In this example, the `admin_bind` field specifies that the Envoy admin interface listens on the address `0.0.0.0` and port `9901`.

```json
{
    "admin_bind": {
        "host": "0.0.0.0",
        "port": 9901
    }
}
```

## Observability

Observability refers to the monitoring of the system's operational status to help operations personnel understand the system's running conditions and take appropriate measures. The concept of observability includes three aspects: Log, Metric, and Trace.

### Log

The current version of TNG defaults to enabling the capability of outputting logs to standard output. Users can control the log level of tng by setting the value of the `RUST_LOG` environment variable. Supported levels include `error`, `warn`, `info`, `debug`, `trace`, and a special level `off`.

By default, the log level is set to `info`, and logging from all third-party libraries is disabled.

> [!NOTE]
> In addition to simple log levels, complex configurations are also supported. Please refer to the documentation for the [tracing-subscriber](https://docs.rs/tracing-subscriber/0.3.19/tracing_subscriber/filter/struct.EnvFilter.html#directives) crate.

### Metric

Observability refers to the monitoring of system runtime status to help operations personnel understand the system's operating conditions and take appropriate measures. The concept of observability includes three levels: Log, Metric, and Tracing. TNG currently includes support for Metrics.

In TNG, we provide the following Metrics:

<table>
    <tr>
        <th>Scope</th>
        <th>Name</th>
        <th>Type</th>
        <th>Labels</th>
        <th>Description</th>
    </tr>
    <tr>
        <td>Instance</td>
        <td><code>tng_live</code></td>
        <td>Gauge</td>
        <td>None</td>
        <td><code>1</code> to indicates the server is alive, or <code>0</code> otherwise</td>
    </tr>
    <tr>
        <td rowspan="6">ingress/egress</td>
        <td><code>tng_tx_bytes_total</code></td>
        <td>Counter</td>
        <td rowspan="6"><a href="#metric_labels">See below table</a></td>
        <td>The total number of bytes sent</td>
    </tr>
    <tr>
        <td><code>tng_rx_bytes_total</code></td>
        <td>Counter</td>
        <td>The total number of bytes received</td>
    </tr>
    <tr>
        <td><code>tng_cx_active</code></td>
        <td>Gauge</td>
        <td>The number of active connections</td>
    </tr>
    <tr>
        <td><code>tng_cx_total</code></td>
        <td>Counter</td>
        <td>Total number of connections handled since the instance started</td>
    </tr>
    <tr>
        <td><code>tng_cx_failed</code></td>
        <td>Counter</td>
        <td>Total number of failed connections since the instance started</td>
    </tr>
    <tr>
        <td>ingress/egress</td>
        <td><code>tng_startup_attestation_failed</code></td>
        <td>Gauge</td>
        <td><a href="#metric_labels">Service labels</a></td>
        <td>Startup attestation self-check failed (1) or passed (0). Not recorded when the check is disabled.</td>
    </tr>
</table>

<span id="metric_labels">Export labels for ingress/egress</span> are as follows:

| Scope | Type | Labels | 
| --- | --- | --- |
| ingress | `mapping` | `ingress_type=mapping,ingress_id={id},ingress_in={in.host}:{in.port},ingress_out={out.host}:{out.port}` |
| ingress | `http_proxy` | `ingress_type=http_proxy,ingress_id={id},ingress_proxy_listen={proxy_listen.host}:{proxy_listen.port}` |
| egress | `mapping` | `egress_type=netfilter,egress_id={id},egress_in={in.host}:{in.port},egress_out={out.host}:{out.port}` |
| egress | `netfilter` | `egress_type=netfilter,egress_id={id},egress_listen_port={listen_port}` |

On egress, the five connection and byte metrics (`tng_tx_bytes_total`, `tng_rx_bytes_total`, `tng_cx_active`, `tng_cx_total`, `tng_cx_failed`) additionally carry `traffic=encrypted` for tunnelled traffic and `traffic=direct` for direct-forwarded traffic.

Currently, TNG supports the following types of exporters:

- **`otlp`**: Exports to endpoints compatible with the OpenTelemetry Protocol (OTLP), such as Prometheus and Jaeger.
- **`falcon`**: Exports to the open-falcon service.
- **`stdout`**: Prints to log output.

You can enable Metric support by specifying the `metric` field.

### Field Description

- **`metric`** (Metric, optional, default is empty): This field specifies the configuration of Metric. It includes the following subfields:
    - **`exporters`** (array [MetricExporter], optional, default is an empty array): This field specifies the list of Metric exporters. It includes the following subfields:
        - **`type`** (string): This field specifies the type of the Metric exporter.

- For the OTLP exporter (`type="otlp"`), it includes the following sub-fields:
    - **`protocol`** (string): This field specifies the data format type of the OTLP protocol, with the following optional values:
        - `grpc`: Reports using gRPC.
        - `http/protobuf`: Reports using HTTP, with content serialized in protobuf format.
        - `http/json`: Reports using HTTP, with content serialized in JSON format.
    - **`endpoint`** (string): This field specifies the URL of the OTLP endpoint.
    - **`headers`** (Map, optional): A list of HTTP Headers to be attached in the export request. For example, you can add an `Authorization` header to meet the authentication requirements of the OTLP endpoint. Additionally, regardless of whether this field is filled or not, headers can also be added via [environment variables](https://opentelemetry.io/docs/languages/sdk-configuration/otlp-exporter/#header-configuration).
    - **`step`** (integer, optional, default is 60): This field specifies the interval time step value for metric collection and reporting, in seconds.

- For the open-falcon exporter (`type="falcon"`), it includes the following subfields:
    - **`server_url`** (string): This field specifies the address of the open-falcon server.
    - **`endpoint`** (string): This field specifies the endpoint value bound to each metric.
    - **`tags`** (map [string], optional, default is empty): This field specifies additional tags for each metric. These tags will be sent to the open-falcon server along with the labels generated by TNG.
    - **`step`** (integer, optional, default is 60): This field specifies the interval time step value for metric collection and reporting, in seconds.

- For the `stdout` exporter (`type="stdout"`), it includes the following subfields:
    - **`step`** (integer, optional, default is 60): This field specifies the interval time step value for metric collection and printing, in seconds.

Example:

```json
{
    "metric": {
        "exporters": [
            {
                "type": "oltp",
                "protocol": "http/protobuf",
                "endpoint": "https://oltp.example.com/example/url",
                "headers": {
                    "Authorization": "XXXXXXXXX",
                },
                "step": 2
            }
        ]
    }
}
```

```json
{
    "metric": {
        "exporters": [
            {
                "type": "falcon",
                "server_url": "http://127.0.0.1:1988",
                "endpoint": "master-node",
                "tags": {
                    "namespace": "ns1",
                    "app": "tng"
                },
                "step": 60
            }
        ]
    }
}
```

```json
{
    "metric": {
        "exporters": [
            {
                "type": "stdout",
                "step": 60
            }
        ]
    }
}
```

### Trace

TNG supports the export of tracing events under the OpenTelemetry standard semantics, including Trace, Span, and Events information for each request.

The following types of exporters are supported:

- **`otlp`**: Export to an endpoint compatible with the OpenTelemetry Protocol (OTLP).  
- **`stdout`**: Print to standard output. Note that this exporter outputs Trace information synchronously (not asynchronously), which can significantly impact performance in high-concurrency scenarios, so it should only be used for debugging purposes.

You can enable support for Trace by specifying the `trace` field.


#### Field Description

- **`trace`** (Trace, optional, default is empty): This field specifies the configuration for Trace. It includes the following subfields:
    - **`exporters`** (array [TraceExporter], optional, default is an empty array): This field specifies the list of Trace exporters. It includes the following subfields:
        - **`type`** (string): This field specifies the type of the Trace exporter.

- For the OTLP exporter (`type="otlp"`), it includes the following subfields:
    - **`protocol`** (string): This field specifies the data format type of the OTLP protocol, with the following optional values:
        - `grpc`: Use gRPC for reporting.
        - `http/protobuf`: Use HTTP for reporting, with content serialized using protobuf.
        - `http/json`: Use HTTP for reporting, with content serialized using JSON.
    - **`endpoint`** (string): This field specifies the URL of the OTLP endpoint.
    - **`headers`** (Map, optional): This is a list of HTTP Headers to be attached to the export request. For example, you can add an `Authorization` header to meet the authentication requirements of the OTLP endpoint. Additionally, regardless of whether this field is filled or not, headers can also be added via [environment variables](https://opentelemetry.io/docs/languages/sdk-configuration/otlp-exporter/#header-configuration).

- For the stdout exporter (`type="stdout"`), no additional fields need to be configured.

Examples:

```json
{
    "trace": {
        "exporters": [
            {
                "type": "oltp",
                "protocol": "http/protobuf",
                "endpoint": "https://oltp.example.com/example/url"
            }
        ]
    }
}
```

```json
{
    "trace": {
        "exporters": [
            {
                "type": "stdout"
            }
        ]
    }
}
```


## Regular Expressions
<span id="regex"></span>

Some fields in the TNG configuration file allow the specification of regular expressions. During the evolution of TNG, the syntax rules for regular expressions have been updated. The following provides an explanation:

- In versions prior to 2.0.0, only RE2 syntax was supported. RE2 is Google's regular expression engine. Its syntax format can be found [here](https://github.com/google/re2/wiki/Syntax). If you need to test the correctness of your syntax online, you can use tools available [here](https://re2js.leopard.in.ua/).
- Starting from version 2.0.0 and onwards, common regular expression syntax is supported instead of RE2 syntax. As a result, features such as look-around assertions and backreferences are not supported. Complete syntax rules can be found [here](https://docs.rs/regex/1.11.1/regex/index.html#syntax).
