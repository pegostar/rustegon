# KMS test fixtures (PD-762)

`test-only-rsa2048.pem` is a throw-away RSA key generated for the GCP KMS tests: it protects
nothing and must never be used elsewhere. `test-only-rsa2048.sig-rustegon.jwt.test.b64` is
`openssl dgst -sha256 -sign test-only-rsa2048.pem` of the bytes `rustegon.jwt.test`
(RSASSA-PKCS1-v1_5 is deterministic, so the RS256 signer must produce exactly it).
