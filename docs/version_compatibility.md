# Version Compatibility

1.0.0 cannot complete a `rats_tls` connection with 0.7.0 or earlier. There is no transitional mode. Upgrade ingress and egress together.

| Compatible Version Range | Description |
| --- | --- |
| >= 1.9.0 | OHTTP supports the post-quantum `xwing` KEM, off by default. Ingresses older than 1.9.0 skip `xwing` keys and keep using X25519. Egresses older than 1.9.0 drop `xwing` keys shared by `peer_shared` peers, so enable `xwing` (egress `kems`) only once every peer runs 1.9.0 or later. |
| >= 1.0.0 | RATS-TLS no longer carries evidence in the X.509 certificate. Attestation is a post-handshake JSON exchange, and TLS session resumption and 0-RTT are disabled. `verify` accepts a list of verifiers. A peer that still embeds DICE tagged evidence in the certificate, or that speaks the previous exchange, cannot connect. |
