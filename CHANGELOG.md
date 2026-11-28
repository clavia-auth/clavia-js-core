# Changelog

All notable changes to `@clavia-auth/core` are written here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the package follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) with a version of its own. Each release states
the Clavia release it is generated from and tested against.

## [Unreleased]

### Added

- `@clavia-auth/core/management`: a typed client for the Management API of Clavia 0.6.1, one method per
  operation (`users.create`, `clients.rotateSecret`), generated from its OpenAPI document by
  `openapi-typescript` and `openapi-fetch`.
- The client's own access token, by the client credentials grant: kept until a minute before it expires,
  fetched once at a time, and renewed once when the API answers `401`.
- `ManagementError`, the API's RFC 9457 problem document (`status`, `type`, `title`, `detail`, `errors[]`),
  with `Retry-After` on a `429`; `ClaviaError`, the union of the SDK's errors.
