# Security policy

## Reporting a vulnerability

Report suspected vulnerabilities privately. Do not open a public issue, pull
request or discussion for a suspected vulnerability.

Send a private report to the repository owner through GitHub's private
vulnerability reporting for this repository. Include:

- the affected component or document
- the revision you tested
- a description of the impact and the trust boundary that is crossed
- reproduction steps or a proof of concept
- whether any hardware, key or irreversible state is involved

Do not include live device keys, private keys, passphrases or unredacted board
identifiers. If a proof of concept needs key material, generate fresh test
material and say so.

## What to expect

- Acknowledgement of the report and an initial assessment.
- A private fix and a coordinated disclosure date when the report is valid.
- Credit in the release notes if you want it.

## Scope

In scope:

- the provider ABI and its key lifetime
- provisioning, generation, state and OTA logic
- `D_UNWRAP`, `D_SIGN` and identity logic
- host gates and qualification tooling
- documentation that makes a security claim the code does not support

Out of scope by design:

- runtime confidentiality after firmware compromise
- physical bus probing, decapsulation or unrestricted fault injection
- per-device confidentiality under a shared-DEK model
- attacks that require an already compromised application or signing key

## Hardware operations

No report should ask a maintainer to burn an eFuse, enrol Secure Boot, activate
flash encryption or otherwise change irreversible device state without a
separate, explicit authorisation and a witnessed procedure.
