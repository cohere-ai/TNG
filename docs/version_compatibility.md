# Version Compatibility

1.0.0 cannot complete a `rats_tls` connection with 0.7.0 or earlier. There is no transitional mode. Upgrade ingress and egress together.

Egress nodes after 1.10.0 cannot share OHTTP keys with 1.10.0 or earlier in `peer_shared` mode: `rats_tls`, which carries the key sharing, now uses only post-quantum algorithms, so the two versions cannot connect, and they also send key seeds where older nodes sent PEM private keys. During a one-at-a-time rollout, a request encrypted to one version's key that reaches a node of the other version fails with 422, and the ingress fetches new keys for the next request. The failures stop once every node runs the new version. OHTTP ingresses and egresses of any version remain compatible; `rats_tls` tunnels between 1.10.0 or earlier and later versions do not (see the table).

| Compatible Version Range | Description |
| --- | --- |
| >= 1.0.0 | RATS-TLS no longer carries evidence in the X.509 certificate. Attestation is a post-handshake JSON exchange, and TLS session resumption and 0-RTT are disabled. `verify` accepts a list of verifiers. A peer that still embeds DICE tagged evidence in the certificate, or that speaks the previous exchange, cannot connect. |
| > 1.10.0 | `peer_shared` egress nodes exchange key seeds instead of PEM private keys, so they cannot share keys with 1.10.0 or earlier. `file` mode reads a JSON file of seeds instead of a PEM private key. |
| > 1.10.0 | `rats_tls` connections, including `peer_shared` key sharing, use only the X25519MLKEM768 key exchange and ML-DSA-65 certificates, so they cannot connect to 1.10.0 or earlier. |
| > 1.10.0 | OHTTP keys no longer offer AES-128-GCM, only ChaCha20-Poly1305 and AES-256-GCM. TNG ingresses of any version use ChaCha20-Poly1305 and are unaffected; other OHTTP clients that chose AES-128-GCM must switch. |
