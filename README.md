# certweaver

[![Tests](https://github.com/forgelab-me/certweaver/actions/workflows/tests.yml/badge.svg)](https://github.com/forgelab-me/certweaver/actions/workflows/tests.yml)
[![Docker](https://github.com/forgelab-me/certweaver/actions/workflows/docker.yml/badge.svg)](https://github.com/forgelab-me/certweaver/actions/workflows/docker.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

🇬🇧 English · 🇫🇷 [Français](README.fr.md)

**Automatic certificates for your Docker stacks, issued by your own Microsoft CA and stored in Infisical.**

certweaver finds out which certificates your stacks need, either from the labels of your **running
containers** or from the **compose files in your Git repositories** (so a certificate can exist before a
stack is deployed). It requests each one from your **Active Directory Certificate Services** (through the
Web Enrollment pages), then imports the certificate, its private key and its chain into **Infisical Cert
Manager**. It renews them before they expire. Think *cert-manager for Kubernetes*, for a homelab with
Docker and a Windows CA.

```
 Docker labels (running containers) ──┐
                                      ├──► certweaver ──► AD CS Web Enrollment (/certsrv)
 Compose files in Git (before deploy) ┘         │
                                                └──────► Infisical Cert Manager (certificate + key + chain)
```

Everything else in your lab (reverse proxies, appliances, scripts) then pulls the certificate from
Infisical, as a PEM pair or a PFX, whenever it needs one.

## Features

- Three sources, usable together or alone:
  - **A file of certificates you write**, in the manner of Kubernetes objects (`kind: Certificate`): the list is the policy, reviewed in Git, and certweaver needs no Docker access and no Git client. See [Certificates file](docs/certificates-file.md).
  - **Docker labels** on running containers: `certweaver.enable`, `certweaver.cn`, `certweaver.san`, or simply a Traefik `Host(...)` rule for the domains you list in `DOMAINS`.
  - **Compose files in Git** (read-only deploy key): the certificate exists *before* the stack is deployed, which matters for a container that needs its certificate to start. One certificate per name, deduced from Traefik `Host(...)` rules. See [Git source](docs/git-source.md).
- Works with the **free Infisical plan**: the paid AD CS connector is not needed, certweaver does the
  enrollment itself and uses Infisical's *import certificate* API.
- Works with **Windows Server 2025 / IIS Extended Protection**: NTLMv2 client with channel
  binding (no `Basic` authentication required).
- Renews before expiry (`RENEW_BEFORE`, 30 days by default) and re-issues when a wanted name is missing from
  the certificate. **No state file**: Cert Manager is the only record, every pass starts from what it holds,
  so running it twice changes nothing and losing a volume loses nothing.
- Event-driven (Docker events) and Git polling, plus a periodic resync; retries failed issuances with a pause.
- Safe by design: reads the Docker API through a read-only proxy (or needs no Docker access in Git mode),
  verifies SSH host keys, keeps private keys in memory only (never on disk), supports Docker secrets (`*_FILE`),
  runs as non-root in a distroless image.
- `-check` mode tests authentication and template visibility **without issuing anything**.
- `DRY_RUN` mode lists what would be issued.
- Multi-arch image (`linux/amd64`, `linux/arm64`) on `ghcr.io`.

## Quick start

1. **Prepare the CA and Infisical** (one time): [AD CS setup](docs/setup-adcs.md) and
   [Infisical setup](docs/setup-infisical.md).
2. Get the compose file and configure it:

   ```sh
   git clone https://github.com/forgelab-me/certweaver.git && cd certweaver
   cp .env.example .env              # edit: URLs, user name, template, application ID, and the two secrets
   cp /path/to/your-ca-root.crt ca.crt   # PEM, so certweaver trusts https://<ca>/certsrv
   echo "CA_CERT_FILE=./ca.crt" >> .env   # without it, compose mounts the placeholder example
   # (examples/ca.example.crt is a self-signed placeholder showing the expected PEM format)
   ```

   **Secrets.** `ADCS_PASSWORD` and `INFISICAL_CLIENT_SECRET` can be set either way:
   - in `.env` (simple, nothing else to do), or
   - as files, with the Docker `*_FILE` convention (recommended, nothing sensitive in `.env`):

     ```sh
     mkdir -p secrets
     printf '%s' 'the-ca-account-password' > secrets/adcs_password
     printf '%s' 'the-infisical-client-secret' > secrets/infisical_client_secret
     # leave ADCS_PASSWORD and INFISICAL_CLIENT_SECRET empty in .env, then use every docker compose command with:
     #   -f compose.yaml -f compose.secrets.yaml
     ```

   The file always wins when it exists. If a `*_FILE` is set but its file is missing and the plain variable
   is set, certweaver uses the variable and logs a warning.

3. **Test the connection to your CA** (issues nothing):

   ```sh
   docker compose run --rm certweaver -check -v
   ```

4. Start it, then label a container:

   ```sh
   docker compose up -d
   docker compose --profile example up -d whoami   # sample container, see compose.yaml
   ```

   ```yaml
   services:
     myapp:
       image: myapp
       labels:
         certweaver.enable: "true"
         certweaver.cn: "myapp.example.lan"
         certweaver.san: "myapp.example.lan,myapp"
   ```

certweaver logs the issuance and the certificate shows up in Infisical Cert Manager.

### From a file you write

The most direct way to have a certificate before the application exists: list the certificates in a file.

```yaml
apiVersion: certweaver/v1
kind: Certificate
metadata:
  name: blog
spec:
  commonName: blog.lab.local
  dnsNames: [www.blog.lab.local]
```

```sh
# .env
CERTIFICATES_PATH=/etc/certweaver/certificates.yaml   # mount the file there
DOCKER_ENABLED=false                                     # nothing else to watch
```

No Docker socket, no Git access, no SSH key. A complete stack is in [examples/file-source](examples/file-source/);
the format is in [docs/certificates-file.md](docs/certificates-file.md).

### From Git instead (before the containers exist)

To get the certificates before a stack is deployed, point certweaver at the repositories holding your
compose files. Names are taken from the Traefik `Host(...)` rules, one certificate per name:

```sh
# .env
GIT_REPOS=git@github.com:org/stacks.git
DOMAINS=lab.local                      # only names under these domains are requested
GIT_KNOWN_HOSTS_FILE=/etc/certweaver/known_hosts
DOCKER_ENABLED=false                       # optional: Git only, no Docker socket or proxy
```

Several repositories can be listed (one per line or comma-separated, each with its own `key=`, `branch=`, `path=`). The read-only SSH deploy key goes in `secrets/git_deploy_key` (`GIT_SSH_KEY_FILE`). The full procedure
(key, `known_hosts`, compose changes, per-repository keys) is in [docs/git-source.md](docs/git-source.md).
Check what would be issued without issuing anything:

```sh
docker compose run --rm -e DRY_RUN=true certweaver -once
```

### Zero label: just Traefik

With `DOMAINS=lab.local`, a container (or a compose service in Git) that only has a router rule gets its
certificate with no certweaver label at all:

```yaml
labels:
  traefik.http.routers.app.rule: Host(`app.lab.local`)   # certificate for app.lab.local
```

Names outside `DOMAINS` (your public names, handled by Let's Encrypt for instance) are never requested from
your CA. Opt a service out with `certweaver.enable: "false"` or `traefik.enable: "false"`.

## Labels

These labels work on running containers, and in the compose files read from Git (where `certweaver.cn`
and each `certweaver.san` entry become **separate** certificates, see [Git source](docs/git-source.md)).

| Label | Required | Description |
|---|---|---|
| `certweaver.enable` | no | `true` forces a certificate for this container (any domain); `false` opts out. Without it, only Traefik hosts under `DOMAINS` are used. |
| `certweaver.cn` | no | Common name, always added to the SANs. **Optional when the container has Traefik `Host(...)` rules**: each host then gets its own certificate. Required otherwise. |
| `certweaver.san` | no | Comma-separated extra SANs: DNS names (wildcards allowed) and IP addresses. |
| `certweaver.template` | no | AD CS template for this container. Default: `ADCS_TEMPLATE`. |
| `certweaver.application` | no | Infisical Cert Manager application (UUID). Default: `INFISICAL_APPLICATION_ID`. |
| `certweaver.key` | no | `rsa2048` (default), `rsa3072` or `ecdsa-p256`. Check that your template allows it. |

With `certweaver.cn`, one certificate is managed per CN, carrying the CN and the SANs. Without it (names read
from Traefik rules), every name has its own certificate. Changing the SANs,
template, application or key type issues a new certificate. From Git, every name has its own certificate.

## Configuration

All settings are environment variables. Each secret (`ADCS_PASSWORD`, `INFISICAL_CLIENT_SECRET`, `GIT_SSH_KEY`) can
be given directly **or** as a file with the Docker secrets convention (`*_FILE`). The file wins when it exists;
if it is missing and the variable is set, the variable is used (with a warning).

| Variable | Default | Description |
|---|---|---|
| `ADCS_URL` | – | Web Enrollment URL, e.g. `https://ca.example.lan/certsrv`. |
| `ADCS_USERNAME` | – | Service account, `DOMAIN\user`. |
| `ADCS_PASSWORD` / `ADCS_PASSWORD_FILE` | – | Its password (**secret**). |
| `ADCS_TEMPLATE` | – | Default template, e.g. `WebServer`. |
| `ADCS_CA_BUNDLE` | system store | PEM file with the certificate(s) to trust for `ADCS_URL`. |
| `ADCS_AUTH` | `ntlm` | `ntlm` (NTLMv2 + channel binding) or `basic` (HTTPS only, must be enabled in IIS). |
| `INFISICAL_URL` | `https://app.infisical.com` | Your Infisical instance. |
| `INFISICAL_CLIENT_ID` | – | Universal Auth client ID. |
| `INFISICAL_CLIENT_SECRET` / `INFISICAL_CLIENT_SECRET_FILE` | – | Universal Auth client secret (**secret**). |
| `INFISICAL_APPLICATION_ID` | – | Default Cert Manager application (UUID). |
| `DOCKER_HOST` | `unix:///var/run/docker.sock` | Docker API (use the socket proxy: `tcp://socket-proxy:2375`). |
| `DOCKER_ENABLED` | `true` | `false` to work from Git only, without any Docker access. |
| `CERTIFICATES_PATH` | – | A file, or a directory of `.yaml` files, declaring the certificates to keep issued, see [Certificates file](docs/certificates-file.md). |
| `CERTIFICATES_POLL_INTERVAL` | `30s` | How often the declaration files are checked for a change (a change runs a pass at once). |
| `GIT_REPOS` | – | Repositories holding compose files, see [Git source](docs/git-source.md). |
| `GIT_SSH_KEY` / `GIT_SSH_KEY_FILE` | – | Read-only SSH deploy key (**secret**). |
| `GIT_KNOWN_HOSTS_FILE` | – | `known_hosts` for SSH remotes (required). |
| `DOMAINS` | – | Containers and compose services **without** `certweaver.enable` get certificates for their Traefik `Host(...)` names that end with one of these domains. Empty: no automatic deduction. (`GIT_DOMAINS` is still read.) |
| `GIT_COMPOSE_FILES` | `compose*` / `docker-compose*` names | Glob patterns for the compose files to read (e.g. `stack.yml`). |
| `GIT_POLL_INTERVAL` | `1m` | How often the repositories are fetched. |
| `GIT_DIR` | `/data/git` | Where the repositories are checked out (keep it on the `/data` volume). |
| `RENEW_BEFORE` | `30d` | Renew when less than this remains before expiry (`d`, `h`, `m` suffixes). |
| `RESYNC_INTERVAL` | `1h` | Full check, on top of the Docker events. |
| `RETRY_AFTER` | `10m` | Pause before retrying a failed issuance. |
| `API_ENABLED` | `false` | Serve the [API](docs/api.md): another program asks for a certificate by name, instead of certweaver finding the names in containers or Git. Needs `API_TOKEN`, `DOMAINS` and `ADCS_TEMPLATE`. |
| `API_TOKEN` / `API_TOKEN_FILE` | | Bearer token every API call must carry (24 characters or more). Secret: prefer the `_FILE` form. |
| `API_LISTEN` | `:8088` | Address the API listens on. |
| `API_TLS_CERT_FILE`, `API_TLS_KEY_FILE` | | Serve the API over HTTPS. Without them it is plain HTTP: keep it on a private network. |
| `API_APPLICATIONS` | `INFISICAL_APPLICATION_ID` | Cert Manager applications the API may import into (comma separated). |
| `API_WAIT` | `2s` | How long an API call waits for an issuance before answering `pending`. |
| `DELETE_REPLACED` | `false` | Delete from Cert Manager every other active certificate with the same name in the same application as the one in use (old renewals, duplicates). Their private keys go with them; they are not revoked. Needs delete permission, see [Infisical setup](docs/setup-infisical.md). |
| `DRY_RUN` | `false` | Log what would be issued without calling the CA. With Infisical credentials it also reads Cert Manager, to tell what already exists. |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error`. |

### Command-line flags

| Flag | Description |
|---|---|
| `-check` | Test authentication and the template on the CA, issue nothing. Add `-v` to see the authentication exchange (no secrets). |
| `-once` | Run a single pass and exit (exit code 1 on failure). |
| `-version` | Print the version. |

## Security notes

- **Do not mount `/var/run/docker.sock` directly.** `:ro` does not make the Docker API read-only: it only
  prevents the socket file from being replaced. The provided `compose.yaml` goes through
  [`tecnativa/docker-socket-proxy`](https://github.com/Tecnativa/docker-socket-proxy) with only
  `CONTAINERS` and `EVENTS` enabled and every write blocked, on an internal network.
- For Git, use a **read-only deploy key** and a `known_hosts` file: host keys are always verified, and
  nothing from the repositories is executed (only compose files are parsed).
- Use a **dedicated service account** with `Read` + `Enroll` on a single template and nothing else.
- Prefer Docker secrets (`./secrets/*`, git-ignored, see `compose.secrets.yaml`) to plain values in `.env` for passwords and the deploy key; `.env` is git-ignored too, but keep it out of backups and screenshots.
- Private keys are generated in memory by certweaver, sent to Infisical and never written to disk.
- Keep `ADCS_URL` on HTTPS and give certweaver your CA certificate through `ADCS_CA_BUNDLE`.

See [SECURITY.md](SECURITY.md) to report a vulnerability.

## Limitations

- Microsoft AD CS **Web Enrollment** only (`/certsrv`), with templates that issue immediately (no manager
  approval). Templates must allow the subject to be supplied in the request.
- Previous certificates are not revoked or deleted from Infisical on renewal.
- Certificate issuance is per CN; there is no ACME endpoint.
- The Git source is polled (no webhook yet) and cannot resolve variables that only exist in your deployment tool.

## Documentation

- [AD CS setup](docs/setup-adcs.md): template, service account, Web Enrollment, Extended Protection.
- [Infisical setup](docs/setup-infisical.md): machine identity, permissions, application.
- [Certificates file](docs/certificates-file.md): declare the certificates in a YAML file, like Kubernetes objects.
- [Git source](docs/git-source.md): issue certificates before the containers exist, from compose files in Git.
- [Troubleshooting](docs/troubleshooting.md): 401 errors, IIS log codes, networking.
- [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md)

## Building from source

```sh
docker build -t certweaver:dev .            # or: docker compose build (uses compose.override.yaml)
go test -race ./...                          # Go 1.26.11+
```

## License

[MIT](LICENSE) © 2026 ForgeLab
