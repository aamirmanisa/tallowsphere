/* Call a Tallow-built shared library from C.
 *
 * Every declaration used here comes from the GENERATED header (`shop.h`) - this
 * file exists to show that the generator's output is enough for a C programmer
 * who knows nothing about Tallow.
 *
 * Build and run (from this directory, with a `tallow` binary available):
 *
 *     tallow build shop.tl --emit=cdylib --out-dir .
 *     tallow build shop.tl --emit=header --out-dir .
 *     cc host.c -o host -L. -ltallow_shop -I../../crates/tallow-abi/include/tallow
 *     LD_LIBRARY_PATH=. ./host
 */
#include <stdio.h>
#include <string.h>

#include "tallow_abi.h"
#include "shop.h"

static int failures;

static void expect_long(const char *what, long got, long want) {
    if (got != want) {
        printf("FAIL %s: got %ld, want %ld\n", what, got, want);
        failures++;
    } else {
        printf("ok   %s = %ld\n", what, got);
    }
}

int main(void) {
    /* 1. The ONE check a host must do before touching any other symbol: refuse
     *    a library whose ABI major differs from what this header was written
     *    against. Every Tallow cdylib exports it. */
    uint32_t v = tallow_abi_version();
    printf("tallow ABI %u.%u\n", TALLOW_ABI_MAJOR(v), TALLOW_ABI_MINOR(v));
    if (TALLOW_ABI_MAJOR(v) != TALLOW_ABI_MAJOR_EXPECTED) {
        printf("FAIL abi major mismatch - refusing the library\n");
        return 2;
    }

    /* 2. Integers, in both directions. */
    expect_long("tallow_shop_price()", tallow_shop_price(), 4200);
    expect_long("add(20, 22)", add(20, 22), 42);
    expect_long("tallow_shop_double(21)", tallow_shop_double(21), 42);

    /* 3. A bool arrives as 0/1 in a uint8_t - never as a C++ `bool`, which is
     *    why the header uses uint8_t. */
    expect_long("tallow_shop_in_stock()", tallow_shop_in_stock(), 1);

    /* 4. A borrowed C string. The library owns it; the host must not free it
     *    and must not keep it past the next call to the same function. */
    const char *ver = tallow_shop_version();
    if (ver && strcmp(ver, "shop/1") == 0) {
        printf("ok   version = %s\n", ver);
    } else {
        printf("FAIL version = %s\n", ver ? ver : "(null)");
        failures++;
    }

    printf(failures ? "\n%d failure(s)\n" : "\nall checks passed\n", failures);
    return failures ? 1 : 0;
}
