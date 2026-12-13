// SPDX-License-Identifier: GPL-3.0-only
// Minimal main used by the duplicate-symbol link test.

#include "esp32s3_security_provider.h"

int main(void)
{
    (void)esp32s3_sec_provider_init();
    return 0;
}
