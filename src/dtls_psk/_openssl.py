"""cffi bindings to OpenSSL's DTLS and PSK functions."""

from __future__ import annotations

import ctypes.util
import os
import re
import sys
from typing import Any, cast

import cffi

ffi = cffi.FFI()

# ABI mode: no compiler checks these declarations, so each must match the
# OpenSSL 3 prototype exactly (a wrong type crashes the process, it does not
# raise). Declare only what server.py calls; tests resolve every name.
_CDEF = """
    /* Opaque types */
    typedef ... SSL_METHOD;
    typedef ... SSL_CTX;
    typedef ... SSL;
    typedef ... BIO;
    typedef ... BIO_METHOD;
    typedef ... BIO_ADDR;

    /* Error handling */
    unsigned long ERR_get_error(void);
    void ERR_error_string_n(unsigned long e, char *buf, size_t len);
    unsigned long ERR_peek_error(void);
    void ERR_clear_error(void);

    /* SSL method */
    const SSL_METHOD *DTLS_server_method(void);

    /* SSL context */
    SSL_CTX *SSL_CTX_new(const SSL_METHOD *method);
    void SSL_CTX_free(SSL_CTX *ctx);
    int SSL_CTX_set_cipher_list(SSL_CTX *ctx, const char *str);

    /* PSK server callback type */
    typedef unsigned int (*psk_server_cb_t)(
        SSL *ssl, const char *identity,
        unsigned char *psk, unsigned int max_psk_len
    );
    void SSL_CTX_set_psk_server_callback(SSL_CTX *ctx, psk_server_cb_t cb);

    /* Cookie callback types */
    typedef int (*cookie_generate_cb_t)(
        SSL *ssl, unsigned char *cookie, unsigned int *cookie_len
    );
    typedef int (*cookie_verify_cb_t)(
        SSL *ssl, const unsigned char *cookie, unsigned int cookie_len
    );
    void SSL_CTX_set_cookie_generate_cb(SSL_CTX *ctx, cookie_generate_cb_t cb);
    void SSL_CTX_set_cookie_verify_cb(SSL_CTX *ctx, cookie_verify_cb_t cb);

    /* SSL object */
    SSL *SSL_new(SSL_CTX *ctx);
    void SSL_free(SSL *ssl);
    int SSL_get_error(const SSL *ssl, int ret);

    uint64_t SSL_set_options(SSL *s, uint64_t op);

    /* BIO: two memory BIOs per SSL, one it reads from, one it writes to */
    const BIO_METHOD *BIO_s_mem(void);
    BIO *BIO_new(const BIO_METHOD *type);
    int BIO_free(BIO *a);
    int BIO_write(BIO *b, const void *data, int dlen);
    int BIO_read(BIO *b, void *data, int dlen);
    size_t BIO_ctrl_pending(BIO *b);
    long BIO_ctrl(BIO *bp, int cmd, long larg, void *parg);
    void SSL_set_bio(SSL *ssl, BIO *rbio, BIO *wbio);

    /* BIO_ADDR: DTLSv1_listen needs one to write into, and learns nothing
       from a memory BIO; the client's address comes from the socket */
    BIO_ADDR *BIO_ADDR_new(void);
    void BIO_ADDR_free(BIO_ADDR *addr);

    /* DTLS */
    int DTLSv1_listen(SSL *ssl, BIO_ADDR *client_addr);
    int SSL_do_handshake(SSL *ssl);
    int SSL_read(SSL *ssl, void *buf, int num);
    int SSL_shutdown(SSL *ssl);
    long SSL_ctrl(SSL *ssl, int cmd, long larg, void *parg);

    /* SSL_ERROR_* are macros, defined as Python constants below */

    /* BIO_reset and BIO_set_mem_eof_return are macros over BIO_ctrl;
       DTLSv1_handle_timeout and SSL_set_mtu are macros over SSL_ctrl */
"""
ffi.cdef(_CDEF)

# Every function declared above (typedefs and comments skipped).
DECLARED_FUNCTIONS: tuple[str, ...] = tuple(
    m.group(1)
    for line in _CDEF.splitlines()
    if not line.lstrip().startswith(("typedef", "/*")) and (m := re.search(r"\b(\w+)\s*\(", line))
)


def _find_lib(name: str) -> str:
    """Find the OpenSSL shared library path."""
    # Through a str variable: mypy narrows a direct sys.platform comparison to
    # the platform it runs on and reports the other branches as unreachable.
    platform: str = sys.platform
    if platform == "linux":
        return f"lib{name}.so.3"
    path = ctypes.util.find_library(name)
    if path:
        return path
    if platform == "darwin":
        return f"lib{name}.3.dylib"
    return f"lib{name}.so.3"


def _is_macos_system_library(path: str) -> bool:
    """Whether ``path`` is a library that ships with macOS.

    The libssl of macOS is LibreSSL, and macOS aborts a process that loads
    it by its unversioned name instead of returning an error, so it has to be
    recognised before dlopen. Only an absolute path can be told apart; a bare
    name is left to the loader, which has no system ``libssl.3.dylib`` to find.
    """
    platform: str = sys.platform  # see _find_lib
    if platform != "darwin" or not os.path.isabs(path):
        return False
    return os.path.realpath(path).startswith(("/usr/lib/", "/System/"))


class OpenSSLUnavailable(RuntimeError):
    """libssl (OpenSSL 3) is missing or lacks a function this module declares."""


_libssl: Any = None


def load_libssl() -> Any:
    """Return the libssl handle, loading it on first use.

    Loading at import time would turn a missing library into an import error
    for the whole application; deferring it lets the caller report it cleanly.
    Every declared function is resolved up front, so a libssl without one
    (LibreSSL, OpenSSL 1.1) fails here rather than mid-handshake.

    One handle only: libcrypto's ERR_* functions resolve through libssl's
    handle (a handle lookup searches its dependencies), so they always come
    from the libcrypto that libssl itself uses. A separate libcrypto dlopen
    could load a second copy with its own error queue.

    Raises OpenSSLUnavailable. Blocking (dlopen): call from an executor.
    """
    global _libssl
    if _libssl is None:
        name = _find_lib("ssl")
        if _is_macos_system_library(name):
            raise OpenSSLUnavailable(
                f"{name} is the macOS system libssl (LibreSSL), not OpenSSL 3; "
                "put an OpenSSL 3 libssl on the dynamic loader's path"
            )
        try:
            lib = ffi.dlopen(name)
        except OSError as err:
            raise OpenSSLUnavailable(f"cannot load {name}: {err}") from err
        missing = [func for func in DECLARED_FUNCTIONS if not hasattr(lib, func)]
        if missing:
            raise OpenSSLUnavailable(f"{name} lacks {', '.join(missing)}")
        _libssl = lib
    return _libssl


# Macro constants, not available as runtime symbols in ABI mode. Nothing checks
# them against the library: each is copied from the OpenSSL header named
# beside it (compared with the 3.5 and 3.6 headers; these numbers are part of
# OpenSSL's binary interface and do not change within a major version).
BIO_CTRL_RESET = 1  # openssl/bio.h; BIO_reset()
BIO_C_SET_BUF_MEM_EOF_RETURN = 130  # openssl/bio.h; BIO_set_mem_eof_return()
DTLS_CTRL_HANDLE_TIMEOUT = 74  # openssl/ssl.h; DTLSv1_handle_timeout()
SSL_CTRL_SET_MTU = 17  # openssl/ssl.h; SSL_set_mtu()
SSL_OP_NO_QUERY_MTU = 1 << 12  # openssl/ssl.h; SSL_OP_BIT(12)
SSL_OP_NO_RENEGOTIATION = 1 << 30  # openssl/ssl.h; SSL_OP_BIT(30)
SSL_ERROR_NONE = 0  # openssl/ssl.h, as are the SSL_ERROR_* below
SSL_ERROR_SSL = 1
SSL_ERROR_WANT_READ = 2
SSL_ERROR_WANT_WRITE = 3
SSL_ERROR_SYSCALL = 5
SSL_ERROR_ZERO_RETURN = 6


def get_error_string() -> str:
    """Get the most recent OpenSSL error as a string."""
    libssl = load_libssl()
    err = libssl.ERR_get_error()
    if err == 0:
        return "no error"
    buf = ffi.new("char[256]")
    libssl.ERR_error_string_n(err, buf, 256)
    return cast("bytes", ffi.string(buf)).decode()
