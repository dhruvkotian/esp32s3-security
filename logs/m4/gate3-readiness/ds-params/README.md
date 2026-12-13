# DS parameter test vectors

The DS parameter conversion is checked against material generated on every run.
No RSA private key, no DS record and no fixed HMAC key is committed.

## What is committed

| File | Purpose |
|---|---|
| `boundary4096.json` | A synthetic 4096-bit odd modulus with `d = 3`. It is not an RSA key. It forces the full-width carry branch of the modular doubling. |
| `boundary4096.dsrec` | The 1604-byte `esp_ds_data_t` record for the synthetic boundary modulus. It carries no real key. |
| `README.md` | This note. |

There is no `rsa3072.json`, no `rsa3072.dsrec`, no `record.json` and no
`reference-run.json`. Those files held a published RSA-3072 private exponent
and a fixed all-`0x11` test HMAC key. They were excluded from this repository
and must not be reintroduced. `tests/no_legacy_ds_material.sh` fails if any of
them returns by name or by digest.

## Fresh material

`tools/m4_ds_params_fresh.py` generates a new RSA-3072 key and a new AES-256
key on every run, writes a vector header under `build/`, and records only
public digests in `build/fresh/meta.json`. The private exponent is held in
memory and scrubbed on a best-effort basis. It is never written into the tree.

`host/check_m4_ds_params.sh` runs the generator twice and proves that the two
RSA moduli differ. It also proves that the generated header differs from the
old published vector digest.

## Conversion

The formulas and the operand encoding are taken from Espressif's own host
provisioning tool:

- repo: `espressif/esp_secure_cert_mgr`
- commit: `59cb5cce6c63424735393fbbe867b978a69d8cad`
- path: `tools/esp_secure_cert/configure_ds.py`
- function: `calculate_rsa_ds_params`

They match ESP-IDF's DS test generator at ESP-IDF 5.4.4.

```
Y       = d
M       = n
Rb      = 2^(2 * key_bits) mod n
M_prime = (-n^-1) mod 2^32
length  = key_bits / 32 - 1
```

Y, M and Rb are little-endian and zero padded to the target operand width. On
the ESP32-S3 that width is 4096 bits, so a 3072-bit key still uses 512 bytes per
operand. `length` names the key width, 95 for 3072 bits.

## Record format

`esp_ds_sign()` consumes the encrypted `esp_ds_data_t` record that
`esp_ds_encrypt_params()` produces:

```
offset 0    uint32 rsa_length   (length, little endian)
offset 4    uint8  iv[16]
offset 20   uint8  c[1584]      AES-256-CBC ciphertext
```

The record is 1604 bytes. `c` is 1584 bytes because the ESP32-S3 operand width
is 4096 bits, so the plaintext is `512 + 512 + 512 + 32 + 8 + 8` bytes. The
device adapter asserts `sizeof(esp_ds_data_t) == 1604` at compile time.

`tools/m4_ds_record_ref.py --fresh` builds a fresh record with a random AES key,
encrypts it with OpenSSL, decrypts it, recomputes the internal digest, verifies
`Rb` against the modulus and `M_prime` against the low 32 bits of `n`, and
proves that a single flipped ciphertext byte is rejected. See
`host/check_m4_ds_record.sh`.

## Reference re-run

`tools/m4_ds_params_reference_run.py` fetches the pinned reference source and
executes its own `calculate_rsa_ds_params` and `number_as_bytes` against fresh
material generated in the same process. It needs network access, so it is a
separate target and is not part of the offline gate.

```
python3 tools/m4_ds_params_reference_run.py --record build/fresh/reference-run.json
make check-m4-ds-params-reference
```

The record path is a build path. Nothing is written under `logs/`.

## Regenerate

```
make check-m4-ds-params
make check-m4-ds-record
```

Both gates generate their own material. There is no committed header to
regenerate and no fixture digest to update.
