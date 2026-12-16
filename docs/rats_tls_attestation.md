# RATS-TLS Attestation Exchange

Every `rats_tls` connection starts with a normal TLS 1.3 handshake using self-signed certificates that only carry keys. It uses only post-quantum algorithms: the X25519MLKEM768 key exchange, a hybrid of ML-KEM-768 and X25519, and ML-DSA-65 certificates and handshake signatures. Peers without them, such as TNG 1.10.0 and earlier, can't connect. Release images build with the `fips` feature, which runs TLS through the AWS-LC-FIPS module. Before any application data, both ends then run a short exchange over the TLS stream. First, each end sends a request with one attest proposal per configured verifier. Each proposal names a `(model, provider)` scheme and, for background check, a nonce from that provider's attestation service. An end that verifies nothing sends an empty list. Then each end answers the one proposal that matches its own `attest` configuration with evidence or a token. An empty list is answered with `{"Ok":null}`. A list this side cannot answer is `{"Err":"..."}`. The response is then checked against the matching configured verifier. The two directions are independent, so one-way and mutual attestation use the same exchange.

Evidence and tokens carry the hash of the attester's certificate public key, so they are tied to the key used in the handshake. Background-check evidence also carries the verifier's nonce and a binder derived from the TLS exporter, which ties it to this specific connection. Passport tokens are not bound to the connection and may be reused until they expire. The connection proceeds only if the verifier gets back the response its proposal requires, and that response verifies against the claims the verifier expects.

The exchange adds latency when a new connection is set up: one extra round trip between the peers for the exchange itself, plus the attestation calls for the chosen mode (for background check, a nonce fetch and a verify call to the verifier's attestation service and a quote from the attester's attestation agent).

Each message is a 4-byte big-endian length followed by one JSON object, capped at 256 KiB. A request is an `AttestRequest`, `{"proposals":[...]}`. A response is an `AttestResponse`: `{"Ok":null}` answers an empty request, `{"Ok":{"background_check":{"provider":"...","evidence":{...}}}}` or `{"Ok":{"passport":{"provider":"...","token":"..."}}}` is the evidence or token, and `{"Err":"missing_nonce"}` or `{"Err":{"duplicate_proposal":{"model":"...","provider":"..."}}}` is an `AttestError` the peer matches. The OHTTP key-config request nests the same `AttestRequest` under `attest_request`. A success is HTTP 200 with `hpke_key_config` and `attest_response`. An unacceptable request is HTTP 400 and a failure to produce attestation is HTTP 500.

```mermaid
sequenceDiagram
    participant C as Ingress (client)
    participant S as Egress (server)
    participant AS as Attestation Service

    C->>S: TLS 1.3 handshake (certs are plain key carriers)
    C->>AS: get nonce
    S->>AS: get nonce
    par requests
        C->>S: Request (background check, nonce)
        S->>C: Request (background check, nonce)
    end
    par responses
        C->>S: Evidence over {pubkey hash, nonce, TLS binder}
        S->>C: Evidence over {pubkey hash, nonce, TLS binder}
    end
    C->>AS: verify S's evidence
    S->>AS: verify C's evidence
    C->>S: application data (HTTP/2 CONNECT)
```
