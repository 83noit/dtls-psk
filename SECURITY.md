# Security policy

## Supported versions

Only the latest release on [PyPI](https://pypi.org/project/dtls-psk/) gets fixes.

## Reporting a vulnerability

Please tell me privately through GitHub:
[Report a vulnerability](https://github.com/83noit/dtls-psk/security/advisories/new).
Please don't open a public issue. You should hear back within a week.

This library accepts datagrams from the network and authenticates the sender with a
pre-shared key, so on top of the usual kinds of security bug, these count too:

- anything that lets a client complete a handshake, or get data delivered to
  `frame_callback`, without knowing a key that `psk_callback` returned
- anything that leaks a pre-shared key, in logs or otherwise
- a datagram, or a flood of them, from an unauthenticated sender that crashes the process or
  stops the server from serving its clients for good
- a dependency problem that makes an installed release run code it shouldn't

The cryptography itself is OpenSSL's: the library loads the `libssl` installed on the system
and does not bundle one. A flaw in OpenSSL should go to the
[OpenSSL project](https://openssl-library.org/policies/general/security-policy/); keeping the
system's OpenSSL up to date is up to whoever runs it.

Handshakes that fail, clients that are not supported and platforms where `libssl` cannot be
loaded are ordinary bugs: [open an issue here](https://github.com/83noit/dtls-psk/issues).
