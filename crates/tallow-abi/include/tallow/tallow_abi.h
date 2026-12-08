/* tallow_abi.h — stable C ABI for Tallow-produced libraries (ABI v1.0)
 *
 * Include this header with <tallow/tallow_abi.h> and link the library that a
 * `tallow build --emit=cdylib` produced, plus its generated header:
 *
 *     #include "tallow/abi.h"          // this file
 *     #include "tallow/mylib.h"        // generated next to the cdylib
 *
 * Ownership rules:
 *   - A pointer a tallow_* function RETURNS is owned by the caller: free a
 *     `tallow_buf` with `tallow_buf_own`, a `tallow_handle` with the release
 *     function named in the generated header, a returned C string with
 *     `tallow_buf_own`.
 *   - A pointer you PASS IN is borrowed for the call only.
 *   - A `tallow_handle` is a token. Never dereference it.
 *
 * Versioning: call `tallow_abi_version()` first; refuse the library unless
 * `TALLOW_ABI_MAJOR(v) == TALLOW_ABI_EXPECTED_MAJOR`.
 */
#ifndef TALLOW_ABI_H
#define TALLOW_ABI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TALLOW_ABI_MAJOR_EXPECTED 1
#define TALLOW_ABI_MINOR_EXPECTED 0
#define TALLOW_ABI_PACK(major, minor) ((uint32_t)(((uint32_t)(major) << 16) | (uint32_t)(minor)))
#define TALLOW_ABI_MAJOR(v) ((uint16_t)(((uint32_t)(v)) >> 16))
#define TALLOW_ABI_MINOR(v) ((uint16_t)(((uint32_t)(v)) & 0xFFFFu))

/* ---- value types ---------------------------------------------------- */

typedef struct tallow_buf {
    const uint8_t *ptr; /* NULL iff len == 0 */
    size_t len;         /* bytes */
} tallow_buf;

typedef struct tallow_status { int32_t code; } tallow_status;

typedef struct tallow_option {
    uint8_t present;  /* 1 = value is meaningful, 0 = absent */
    uint8_t _pad[7];  /* zero-filled */
    int64_t value;
} tallow_option;

typedef void *tallow_handle;

/* Status codes: 0 = ok, every other value is negative. */
#define TALLOW_OK                 0
#define TALLOW_E_INVALID_ARGUMENT (-1)
#define TALLOW_E_INVALID_UTF8     (-2)
#define TALLOW_E_PRIVACY_QUALIFIED (-3)
#define TALLOW_E_INVALID_HANDLE   (-4)
#define TALLOW_E_INTERNAL         (-5)
#define TALLOW_E_UNIMPLEMENTED    (-6)
#define TALLOW_E_ABI_MISMATCH     (-7)

/* ---- version -------------------------------------------------------- */

/* Packed major<<16|minor. Must be resolved before any other symbol is used. */
uint32_t tallow_abi_version(void);

/* Optional: NUL-terminated "<abi>-<compiler-version>-<git-sha>". May be absent. */
const char *tallow_abi_build_info(void);

/* ---- shims (supplied by the runtime archive or libtallow_abi) ------- */

/* Copy a NUL-terminated UTF-8 string into a tallow-owned buffer. */
tallow_buf tallow_str_to_buf(const char *s, tallow_status *out_status);

/* Free a buffer returned by any tallow_* function. */
void tallow_buf_own(tallow_buf buf);

/* There is deliberately NO tallow_str_own: a `const char *` a Tallow
 * @export function returns is BORROWED (it points into the library's own
 * storage) and the host must not free it. Only a `tallow_buf` is owned by the
 * caller. Declaring a free function here that nothing implements would be a
 * promise the library cannot keep. */

/* Static description of a status code. Never NULL. */
const char *tallow_status_str(int32_t code);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* TALLOW_ABI_H */
