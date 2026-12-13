# Provider contract

`include/esp32s3_security_provider.h` is the canonical ABI between the security
library and an application consumer. The canonical copy lives here, in this
repository, which also implements the interface. A consumer links the header
and supplies its side of the contract.

The pinned digest is in `include/esp32s3_security_provider.sha256`. The ABI
gate recomputes the digest, compiles the header standalone, compiles each
provider, links both providers to prove the duplicate-symbol failure and runs
the behaviour tests.

## Version

- `ESP32S3_SEC_PROVIDER_ABI_VERSION` is 1.
- A change to a structure layout, an enum value, a function signature or the
  meaning of a status code is an ABI change and requires a version increment
  here plus a matching update in the consumer.

## One implementation only

Exactly one provider implementation may be linked into a program:

- `src/provider/esp32s3_sec_provider_real.c` with
  `ESP32S3_SEC_PROVIDER_REAL`
- `src/provider/esp32s3_sec_provider_stub.c` with
  `ESP32S3_SEC_PROVIDER_STUB`

`src/provider/esp32s3_sec_provider_select.h` is included by both. It fails the
compile when neither selector is set and when both are set. The two providers
define the same symbols, so linking both is a duplicate-symbol error by
design. `tests/provider_link_main.c` and `host/check_provider_abi.sh` prove
that failure on the host.

The stub provider is test-only and fails closed. `esp32s3_sec_provider_init()`
returns `ESP32S3_SEC_OK`, but every data operation returns
`ESP32S3_SEC_ERR_NOT_PROVISIONED` or `ESP32S3_SEC_ERR_UNSUPPORTED` and writes no
plaintext. It must never ship in a production image.

The real provider copies the platform backend table by value on
`esp32s3_sec_provider_install_backend()`. It does not retain the caller's
pointer. Without an installed backend, `esp32s3_sec_provider_init()` returns
`ESP32S3_SEC_ERR_NOT_PROVISIONED`.

## model_key ownership and lifetime

`esp32s3_sec_model_key()` is the only call that returns plaintext key bytes.
The contract is part of the header and is repeated here:

- The caller owns `out`. The provider never retains `out`, `request` or
  `request->wrapped_key`, and it returns no provider-owned pointer.
- The plaintext exists only for the duration of the call. Any internal scratch
  buffer is zeroised before return.
- The key is valid for one authenticated tile operation only. Retrieve it
  immediately before that tile, consume it for that tile, and zero it
  immediately after. Do not carry it into a second tile, a later phase or a
  longer-lived structure.
- Immediate caller-side zeroisation is mandatory. The provider cannot clear
  caller memory after it returns. `tests/provider_consumer_test.c` is the
  executable reference: it retrieves the key before one tile, uses it for that
  tile, and zeroises the buffer at the call site before any other work.
- The provider caches nothing. A second call re-derives or re-unwraps.
- The provider never logs key material.
- `out_cap` must be at least `ESP32S3_SEC_MODEL_KEY_MAX`, which is 32 bytes. A
  smaller buffer returns `ESP32S3_SEC_ERR_BUFFER_TOO_SMALL` and writes no
  plaintext.
- On success, `*out_len` is in 1 to `ESP32S3_SEC_MODEL_KEY_MAX` and exactly that
  many bytes at `out` are valid. Bytes beyond `*out_len` are not touched.
- On any error, `out[0..min(out_cap, ESP32S3_SEC_MODEL_KEY_MAX))` is zeroed.
- The caller must zero its own copy as soon as it is done. The provider cannot
  do that for the caller.

`tests/provider_real_test.c` exercises the maximum length, the short-buffer
refusal, the error-path zeroisation, the write bound, the no-cache behaviour
and the absence of a retained backend pointer. `tests/provider_consumer_test.c`
exercises the one-tile lifetime and the immediate caller-side zeroisation.
`tests/provider_stub_test.c` proves the stub fails closed.

`host/check_provider_abi.sh` runs the two proof groups and prints a named PASS
line for each claim. CI runs `make check-provider-exclusion` and
`make check-provider-model-key` as separate steps, so the mutual-exclusion and
model_key lifetime results are identifiable in the log.

## Status mapping

- `ESP32S3_SEC_OK`: success
- `ESP32S3_SEC_ERR_ARGUMENT`: a null or out-of-range argument
- `ESP32S3_SEC_ERR_BUFFER_TOO_SMALL`: the output buffer is shorter than the
  contract requires; no plaintext is written
- `ESP32S3_SEC_ERR_NOT_PROVISIONED`: the device has no usable provisioning
  record or no backend is installed
- `ESP32S3_SEC_ERR_VERIFY`: a signature, tag or digest check failed
- `ESP32S3_SEC_ERR_REPLAY`: a challenge nonce was already used
- `ESP32S3_SEC_ERR_BLOCKED`: the trust state forbids the operation
- `ESP32S3_SEC_ERR_UNSUPPORTED`: the operation is not implemented, for example
  every data call in the stub
- `ESP32S3_SEC_ERR_STATE`: the provisioning state does not allow the operation

## Backend contract

The platform backend supplies identity, challenge verification, provisioning
record, generation, trust state and model key unwrap. The consumer supplies
package authentication, model package verification and secure loader
execution. The split is deliberate:

- The security backend answers who the device is, what it is provisioned with
  and whether the trust state allows an operation.
- The consumer answers whether a package is authentic and whether its
  plaintext may be released.

This repository's standalone gates never read a consumer tree, and a consumer
build never reads this repository's partition tables at build time.

## Build selector

Host gates compile the provider directly and pass `-DESP32S3_SEC_PROVIDER_REAL`
or `-DESP32S3_SEC_PROVIDER_STUB`. A platform integration must define exactly
one. A build that defines neither or both fails at compile time with a message
from the selector header. There is no runtime fallback from the real provider
to the stub.
