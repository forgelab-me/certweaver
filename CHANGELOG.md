# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.6.1] - 2026-12-06

### Fixed

- The certificates file says how many certificates it holds (`certificates declared count=N`, once at the start and
  again whenever the number changes), and warns when it holds none. An empty file, or a directory Docker created
  in place of a missing bind-mounted file, used to read as "nothing to do": no error and no line in the logs.

## [0.6.0] - 2026-12-05

### Added

- **Certificates file** (`CERTIFICATES_PATH`): the certificates to keep issued and renewed are declared in a
  YAML file, or a directory of `.yaml` files, in the manner of Kubernetes objects (`apiVersion: certweaver/v1`,
  `kind: Certificate`, `metadata.name`, `spec.commonName`, `dnsNames`, `ipAddresses`, `template`, `application`,
  `keyType`). The file is the whole policy, so it needs no Docker access, no Git client and no SSH key, and it
  can ship with the stack that runs certweaver. A certificate may carry several names. Unknown fields are
  refused, a wrong document is reported and skipped without stopping the others, and a change to the file runs
  a pass within `CERTIFICATES_POLL_INTERVAL` (30 seconds by default). `DOMAINS` does not filter declared names.
  See [docs/certificates-file.md](docs/certificates-file.md) and [examples/file-source](examples/file-source/).
- `CERTIFICATES_PATH` alone is a valid setup (with `DOCKER_ENABLED=false`).

## [0.5.0] - 2026-12-04

### Added

- **API** (`API_ENABLED=true`): `POST /v1/certificates/ensure` makes sure Cert Manager holds a valid certificate
  for a name, issuing it if needed, so that a caller such as Wharf can ask for a certificate when a deployment
  needs it, instead of certweaver reading containers or Git repositories to find the names. It reuses the
  existing look-up, enrollment and import, stays stateless, answers `ready`, `pending` (issuance in progress,
  ask again), `failed` or `refused`, and issues only for names within `DOMAINS` and applications within
  `API_APPLICATIONS`. Bearer token required (`API_TOKEN`), optional HTTPS. See [docs/api.md](docs/api.md).
- With the API, `DOCKER_ENABLED=false` and no `GIT_REPOS` is a valid setup: no Docker socket, no SSH key, no
  clone.

## [0.4.1] - 2026-12-04

### Security

- Require Go 1.26.11, which fixes GO-2026-6859 in `net/http` (found by the new `govulncheck` CI step).

## [0.4.0] - 2026-12-03

### Changed

- **No more state file.** Cert Manager is the only record: at each pass certweaver searches it for the
  certificate of every wanted name, uses the valid one it finds (private key present, all wanted names
  covered, more than `RENEW_BEFORE` left) and issues one only when there is none. A pass is idempotent: a
  restart, a lost volume or a certificate imported by hand changes nothing. A search result is remembered in
  memory until the certificate must be renewed, so a busy Docker host does not query Infisical on every event.
- The Infisical identity **must be able to read certificates**. Without it certweaver issues nothing and
  reports the error (it would otherwise create a certificate at every pass).
- `DELETE_REPLACED=true` now deletes every other active certificate with the same common name in the same
  application as the one in use, and only while a valid certificate is in use. A failed deletion is retried at
  the next pass because the certificate is found again.
- A change of template or key type alone no longer reissues a valid certificate (Cert Manager does not tell
  where it came from): delete the certificate to force a new one. A missing name still does.

### Removed

- `STATE_PATH` and `ADOPT_EXISTING` (adoption is now how everything works). They are ignored, with a warning
  in the log. `/data` only holds the Git checkouts now; `/data/state.json` can be deleted.

## [0.3.0] - 2026-12-03

### Security

- Build with Go 1.26 (`go 1.26.10` minimum) and upgrade `go-git` to 5.19.4, `go-billy` to 5.9.2,
  `golang.org/x/crypto` to 0.59.0 and `golang.org/x/net` to 0.63.0, which fixes the HIGH vulnerabilities
  reported by the container scan (Go standard library, `x/crypto/ssh`, `x/net`, `go-git`, `go-billy`).

### Added

- `DELETE_REPLACED=true` deletes the certificate a renewal replaces from Cert Manager, which keeps the
  inventory clean with short-lived templates. Off by default. Only certificates certweaver issued or adopted
  are deleted; failures are retried on the next passes, and a deletion held by an approval policy is not asked
  twice. Needs the permission to delete certificates.

### Changed

- A request refused by the CA now reports the CA's own disposition message (request number and reason)
  instead of the first 300 characters of the page, with a hint for the usual causes: template not published
  on the CA (`0x80094800`) and missing Enroll permission (`0x80094811`).

## [0.2.0] - 2026-12-03

### Added

- A certificate unknown to the state file is no longer issued blindly: certweaver first looks in Cert
  Manager for a valid one with the same common name (covering the wanted names, with its private key and
  more than `RENEW_BEFORE` left) and adopts it. This avoids duplicates after a lost state volume or a manual
  import. If the search fails for another reason than a missing permission, the certificate is skipped and
  retried instead of risking a duplicate. `ADOPT_EXISTING=false` turns it off; `DRY_RUN` reports what would
  be adopted when Infisical credentials are set. Needs certificate read access for the identity.

## [0.1.1] - 2026-12-03

### Fixed

- Git source: cloning failed with `invalid reset option: object not found` on servers that cannot serve a
  shallow clone. Clones still start shallow (small and fast) and now fall back to a full clone by
  themselves; when both attempts fail, both errors are reported.
- Git source: Azure DevOps is supported. It is recognised by its host name, go-git's `multi_ack`
  capabilities, which it requires, are enabled for it, and its checkout is replaced instead of fetched.
- Git source: a new clone only replaces the existing checkout once complete, and a failed update keeps the
  previous checkout, so a Git outage never removes certificates.

### Changed

- Git source: the remote is only fetched when the branch moved (one cheap request tells), and a failed
  incremental update is retried as a clean clone.

## [0.1.0] - 2026-12-03

### Added

- Two sources of certificates, usable together or alone (`DOCKER_ENABLED=false` for Git only):
  - **Docker**: running containers (events + periodic resync). Labels `certweaver.enable`, `certweaver.cn`,
    `certweaver.san`, `certweaver.template`, `certweaver.application`, `certweaver.key`. With
    `certweaver.cn`, one certificate carries the CN and the SANs. Without it, the Traefik `Host(...)` /
    `HostSNI(...)` rules give one certificate per name, and a rule on a name under `DOMAINS` is enough
    without any certweaver label.
  - **Git**: certweaver clones repositories holding compose files (read-only SSH deploy key or public HTTPS,
    pure Go, no `git` binary) and issues the certificates before the stacks are deployed, one per name.
    Several repositories, each with its own `key=`, `branch=` and `path=`; compose files selected by
    `GIT_COMPOSE_FILES`; SSH host keys always verified (`GIT_KNOWN_HOSTS_FILE`).
- `DOMAINS` restricts the names deduced from Traefik rules, so your internal CA is never asked for public
  names. Empty: nothing is deduced without `certweaver.enable`.
- Enrollment against Microsoft AD CS Web Enrollment (`/certsrv`) with NTLMv2 and channel binding through the
  [`ntlmcbt`](https://pkg.go.dev/github.com/forgelab-me/ntlmcbt) module (compatible with IIS Extended
  Protection, Windows Server 2025), or Basic over HTTPS as a fallback.
- Import of certificate, private key and chain into Infisical Cert Manager (Universal Auth), with a default
  application overridable per container or service.
- Renewal before expiry (`RENEW_BEFORE`), reissue when the parameters change, retry pause (`RETRY_AFTER`);
  a failing source never blocks the others.
- Each secret (`ADCS_PASSWORD`, `INFISICAL_CLIENT_SECRET`, `GIT_SSH_KEY`) can be given as a plain variable or
  with the Docker `*_FILE` convention. An existing file wins; a missing file falls back to the variable with a
  warning. `compose.yaml` uses plain variables from `.env`; `compose.secrets.yaml` switches to Docker secrets.
- `-check` (with `-v`), `-once`, `-version` flags and `DRY_RUN` mode.
- Multi-arch container image (`linux/amd64`, `linux/arm64`) and compose file with a read-only Docker API
  proxy.

[Unreleased]: https://github.com/forgelab-me/certweaver/compare/v0.6.1...HEAD
[0.6.1]: https://github.com/forgelab-me/certweaver/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/forgelab-me/certweaver/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/forgelab-me/certweaver/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/forgelab-me/certweaver/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/forgelab-me/certweaver/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/forgelab-me/certweaver/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/forgelab-me/certweaver/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/forgelab-me/certweaver/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/forgelab-me/certweaver/releases/tag/v0.1.0
