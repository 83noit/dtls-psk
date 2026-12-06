# Changelog

Notable changes, newest first. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
[Semantic Versioning](https://semver.org/). Before 1.0, a minor release (0.1 to 0.2) may break
the API or change defaults; a patch release only fixes bugs.

## [Unreleased]

## [0.1.0] - Unreleased

First release. The DTLS-PSK server of
[ha-hue-entertainment](https://github.com/83noit/ha-hue-entertainment), until now bundled
inside that integration, extracted into its own package.

### Added

- `DTLSPSKServer`: a DTLS 1.2 pre-shared-key server on the system OpenSSL 3 (cffi, ABI mode),
  with cookie exchange, `async_start()`, `async_stop()`, `abort_session()` and `in_session`.
- `OpenSSLUnavailable` and `load_libssl()`.
- Type information (`py.typed`).

### Changed

Compared with the copy bundled in the integration:

- `DTLSPSKServer` no longer takes a `loop` argument. Callbacks are delivered on the event loop
  that ran `async_start()`.
- Every argument after `port` is keyword-only.
- `async_start()` binds the UDP port itself and raises `OSError` if it cannot. Before, the
  failure was only logged and the server stayed silent.
- A failed `async_start()` leaves the server stopped, so it can be started again.
- The logger is `dtls_psk` (it was under the integration's name).

[Unreleased]: https://github.com/83noit/dtls-psk/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/83noit/dtls-psk/releases/tag/v0.1.0
