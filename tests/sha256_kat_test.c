// SPDX-License-Identifier: GPL-3.0-only
// NIST and RFC known-answer vectors for the vendored SHA-256 and HMAC-SHA256.

#include "sha256.h"

#include <stdio.h>
#include <string.h>

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);  \
            return 1;                                                        \
        }                                                                    \
    } while (0)

static int hex_eq(const uint8_t *got, const char *want)
{
    char text[65];
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < 32u; i++) {
        text[i * 2u] = digits[got[i] >> 4];
        text[i * 2u + 1u] = digits[got[i] & 0x0fu];
    }
    text[64] = '\0';
    return strcmp(text, want) == 0;
}

int main(void)
{
    uint8_t out[32];

    fake_sha256((const uint8_t *)"", 0, out);
    CHECK(hex_eq(out, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));

    fake_sha256((const uint8_t *)"abc", 3, out);
    CHECK(hex_eq(out, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));

    const char *v448 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    fake_sha256((const uint8_t *)v448, strlen(v448), out);
    CHECK(hex_eq(out, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));

    const char *v896 =
        "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
        "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    fake_sha256((const uint8_t *)v896, strlen(v896), out);
    CHECK(hex_eq(out, "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"));

    uint8_t key1[20];
    memset(key1, 0x0b, sizeof(key1));
    fake_hmac_sha256(key1, sizeof(key1), (const uint8_t *)"Hi There", 8, out);
    CHECK(hex_eq(out, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"));

    fake_hmac_sha256((const uint8_t *)"Jefe", 4,
                     (const uint8_t *)"what do ya want for nothing?", 28, out);
    CHECK(hex_eq(out, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));

    printf("PASS SHA-256 and HMAC NIST vectors\n");
    return 0;
}
