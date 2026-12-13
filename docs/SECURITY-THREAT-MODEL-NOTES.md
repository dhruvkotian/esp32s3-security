# Threat-model notes

These notes record the trust boundaries and properties that the security
components rely on. The full production design is in `M4-PROVISIONING.md`.

## Assets

- The model package plaintext and the package DEK
- `D_ROOT` and the keys derived from it
- The `D_UNWRAP` private key
- The `D_SIGN` key and the device identity
- The version floor and the provisioning state
- The release authorisation chain

## Adversaries considered

- An attacker with the package bytes and no device key
- An attacker who can modify flash contents between boots
- An attacker who can replay an older authenticated record
- A compromised application that can call the provider ABI
- A lab or factory operator making a mistake during provisioning

## Properties

| Property | Mechanism | Owner |
| --- | --- | --- |
| Confidentiality at rest | AES-256-CTR with a per-package key | Consumer package path |
| Bounded residency | Tile pipeline and exposure counters | Consumer loader path |
| Integrity | AAD, per-tile HMAC and hierarchical roots | Consumer package path |
| Authenticity | Publisher RSA-3072 signature | Consumer package path |
| Device binding | RSA-OAEP envelope unwrapped with `D_UNWRAP` | Security provider |
| Version enforcement | Signed version, authenticated NVS floor and eFuse epoch | Security generation |
| Measurement report | RSA DS signature over measured fields | Security identity |

The provider ABI is the boundary between the consumer package path and the
security-owned device key path. A consumer that does not enforce the package
properties cannot claim them from the provider alone.

## Boundaries that are not claims

- Protecting a key at rest is not the same as protecting its use after
  firmware compromise.
- A host result with a test backend is not a hardware result.
- A valid publisher signature proves who signed the bytes, not that the running
  firmware executes them correctly.
- The device can sign measured fields. It does not provide general hardware
  attestation beyond what the ESP32-S3 DS peripheral and the measured fields
  support.
- Replay of an authenticated older NVS snapshot is bounded by the eFuse epoch,
  not eliminated by HMAC alone.

## Out of scope

- Arbitrary code execution in the application
- Physical bus probing, decapsulation and unrestricted fault injection
- Per-device confidentiality under the baseline shared-DEK model
- Firmware-signing key compromise inside the signer
