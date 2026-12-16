# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).


## [Unreleased]


## [2.3.0] - 2026-12-16

### Added

- Added tests for the activation rename endpoint for protocol versions 3 and 4 ([#966](https://github.com/wultra/powerauth-tests/issues/966))
- Added tests verifying that device public keys are returned by the activation APIs only on request, for protocol versions 3 and 4 ([#975](https://github.com/wultra/powerauth-tests/issues/975))
- Added tests verifying vault unlock max failed attempts and repeated wrong PIN handling for protocol version 4 ([#980](https://github.com/wultra/powerauth-tests/issues/980))


### Changed

- Changed backend integration tests to run against the vanilla `enrollment-server` instead of the Wultra fork; tests requiring a custom activation provider for onboarding are enabled by the new `powerauth.test.onboarding.custom-activation.enabled` property ([#993](https://github.com/wultra/powerauth-tests/issues/993))
- Replaced the `powerauth.test.includeCustomTests` property with `powerauth.test.onboarding.enabled` (default `true`) gating only onboarding and identity verification tests; activation code tests now always run ([#995](https://github.com/wultra/powerauth-tests/issues/995))


### Fixed

- Set Hibernate DDL auto to `none` in `powerauth-test-server`, removing the `POWERAUTH_TEST_SERVER_JPA_DDL_AUTO` env variable override ([#917](https://github.com/wultra/powerauth-tests/issues/917))
- Fixed FIDO2 JSON serialization after the WebAuthn4J update ([#944](https://github.com/wultra/powerauth-tests/issues/944))


## [2.2.0] - 2026-07-23

### Added

- Added tests for secure configuration ([#916](https://github.com/wultra/powerauth-tests/issues/916))


### Changed

- Updated Spring Boot to version 4 ([#896](https://github.com/wultra/powerauth-tests/issues/896))
- Updated Spring Boot version ([#925](https://github.com/wultra/powerauth-tests/issues/925))
- Upgraded Docker base image to `ibm-semeru-runtimes:open-jdk-25.0.3.0-jre-noble` (OpenJDK 25) ([#913](https://github.com/wultra/powerauth-tests/issues/913))

### Fixed

- Fixed missing column `subject_id` in `audit_log` ([#906](https://github.com/wultra/powerauth-tests/issues/906))
- Fixed `consentRequired` flag for reactivation tests ([#888](https://github.com/wultra/powerauth-tests/issues/888))
- Fixed failing test for server status in protocol v4 ([#899](https://github.com/wultra/powerauth-tests/issues/899))
- Fixed `CryptoProviderException` handling in `ResultStatusService` ([#890](https://github.com/wultra/powerauth-tests/issues/890))
- Fixed formatting in JSON body for user creation request ([#931](https://github.com/wultra/powerauth-tests/pull/931))

[unreleased]: https://github.com/wultra/powerauth-tests/compare/2.3.0...HEAD
[2.3.0]: https://github.com/wultra/powerauth-tests/compare/2.2.0...2.3.0
[2.2.0]: https://github.com/wultra/powerauth-tests/compare/2.1.0...2.2.0
