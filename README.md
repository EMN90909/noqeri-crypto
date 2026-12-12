# noqeri-crypto

A Noqeri crypto library for Noqeri edition 2026. The source stays portable; host-dependent operations are exposed only through explicit, validated extern boundaries.

## Layout

- `package.noqeri`: canonical package manifest.
- `src/crypto.noqeri`: exported library source.
- `tests/release_smoke.noqeri`: deterministic source-level smoke fixture.
- `API_REFERENCE.md`: public API and host-boundary notes.

Run the smoke fixture with the Noqeri compiler available in the SDK:

```sh
noqeri check src/crypto.noqeri
noqeri test tests
```

The canonical distribution archive is a deterministic `.ndl` tar.gz containing this manifest, source, docs, and tests.

## Security contract

HMAC-SHA256 processes arbitrary input lengths within SHA-256's length limit without copying the complete message into a fixed scratch buffer. Empty keys are accepted for algorithm interoperability, but applications should enforce a strong key policy. `CryptoPrng` and `cryptoRandomFill` are deterministic and must never generate keys, nonces or tokens. No claim of audited constant-time execution or guaranteed compiler-resistant zeroization is made. Use an audited provider and OS-backed randomness for security-sensitive production applications.
