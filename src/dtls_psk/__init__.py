"""Asyncio-facing DTLS 1.2 pre-shared-key (PSK) server on the system OpenSSL 3.

The public interface is what ``__all__`` lists:

- ``DTLSPSKServer``: the server.
- ``OpenSSLUnavailable``: raised when OpenSSL 3's libssl is missing or unusable.
- ``load_libssl()``: load libssl ahead of time, to find out whether it is usable
  (it raises ``OpenSSLUnavailable``) without building a server. It blocks while
  the library loads, so call it from an executor. Treat its return value as
  opaque.

Everything else, including the ``_openssl`` and ``server`` modules' other
names, is internal and may change in any release.
"""

from ._openssl import OpenSSLUnavailable, load_libssl
from .server import DTLSPSKServer

__all__ = ["DTLSPSKServer", "OpenSSLUnavailable", "load_libssl"]
