# Reading stacks from Git

By default certweaver looks at **running containers**. That is too late for a container that needs its
certificate to start: the deployment fails before the container exists, and certweaver never sees its
labels.

The Git source solves this. (The same Traefik reading and the `DOMAINS` filter also apply to running
containers, see the README.) certweaver clones the repositories that hold your compose files (read-only),
reads the labels and Traefik rules of every service, and issues the certificates **before** the stack is
deployed. It works without Docker access at all (`DOCKER_ENABLED=false`), and both sources can run together.

```
 Git repo (compose files) ──► certweaver ──► AD CS ──► Infisical Cert Manager ──► your deployment tool
        push                    poll ≤ 1 min             certificate is waiting when the stack deploys
```

## Consuming the certificates

certweaver only *writes* to Cert Manager. A deployment tool that polls Infisical for a newer certificate
(the way it polls for newer images) needs no call into certweaver: if the certificate is not there yet, the
next poll finds it once certweaver has imported it. Two things to know on the reading side:

- The certificate is imported with `friendlyName` set to its name (the CN), and a renewal imports a **new**
  certificate under the same name. Pick the one with the latest `notAfter`.
- Previous certificates are not deleted from Infisical on renewal (the old ID is logged).

## Rules

**One certificate per name.** Every name gets its own certificate (no multi-name certificates). This avoids
the surprises of HTTP/2 connection coalescing, where a browser reuses a connection opened for one name of a
certificate to reach another name.

For each service of each compose file (by default `compose.y*ml`, `docker-compose.y*ml` and their variants such
as `compose.prod.yaml` or `docker-compose.override.yml`, anywhere in the repository; see `GIT_COMPOSE_FILES` to
change that):

| Service labels | Names that get a certificate |
|---|---|
| `certweaver.enable: "false"` | none |
| `traefik.enable: "false"` (and no `certweaver.enable`) | none |
| none of the above | the `Host(...)` / `HostSNI(...)` names of its Traefik rules that match `DOMAINS` |
| `certweaver.enable: "true"` | all its Traefik hosts (the `DOMAINS` filter is bypassed), plus `certweaver.cn` and each entry of `certweaver.san` |

`certweaver.template`, `certweaver.application` and `certweaver.key` apply to every name of the service, as
with Docker labels. `HostRegexp(...)` is ignored.

Running containers follow the same rules (a Traefik rule under `DOMAINS` is enough, `certweaver.enable: "true"`
without `certweaver.cn` uses the Traefik hosts). One difference: a container that gives `certweaver.cn` keeps
one certificate carrying the CN and the SANs, whereas in Git every name has its own certificate.

### Why `DOMAINS`

Traefik often routes public names whose certificates come from Let's Encrypt. Without a filter, certweaver
would ask your internal CA for them. **Automatic deduction is therefore off until you set `DOMAINS`**,
for example `DOMAINS=lab.local,example.lan`. A name matches a domain if it equals it or ends with `.` +
the domain. Until then only services with `certweaver.enable: "true"` are used.

### Variables

Compose interpolation is resolved only where Git alone decides the value: `${DOMAIN:-lab.local}` and
`${DOMAIN-lab.local}` use their default, `$$` becomes `$`. A host that depends on a variable defined in your
deployment tool (`app.${DOMAIN}`) cannot be known from Git: it is skipped with a warning. Name it
explicitly with `certweaver.cn`.

## Configuration

| Variable | Default | Description |
|---|---|---|
| `GIT_REPOS` | – | Repositories to read, separated by commas or whitespace. Options after `;`: `key=` (SSH key file for this repository), `branch=`, `path=` (only read this directory). |
| `GIT_SSH_KEY` / `GIT_SSH_KEY_FILE` | – | Default SSH deploy key, content or Docker secret file (**secret**). |
| `GIT_KNOWN_HOSTS_FILE` | – | `known_hosts` file. **Required for SSH**: host keys are always verified. |
| `DOMAINS` | – | Suffixes for names deduced from Traefik rules (Git and Docker). `GIT_DOMAINS` is still read. |
| `GIT_COMPOSE_FILES` | `compose` and `docker-compose` names | Glob patterns selecting the compose files, replacing the default (see below). |
| `GIT_POLL_INTERVAL` | `1m` | How often the repositories are fetched. |
| `GIT_DIR` | `/data/git` | Where checkouts live. Keep it on the `/data` volume. |
| `DOCKER_ENABLED` | `true` | `false` to run on Git only (no Docker socket or proxy needed). |

Example:

```sh
GIT_REPOS="git@github.com:org/stacks.git;branch=main;path=prod"
DOMAINS="lab.local"
```

## Access: deploy key

certweaver only needs **read** access. Create a read-only deploy key on the repository:

```sh
ssh-keygen -t ed25519 -N "" -C certweaver -f secrets/git_deploy_key   # add the .pub as a read-only deploy key
ssh-keyscan github.com > git_known_hosts                              # then check the fingerprints you trust
```

Mount the key as a Docker secret (or, if you prefer, put its content in `GIT_SSH_KEY`) and `known_hosts` as a
read-only file:

```yaml
services:
  certweaver:
    environment:
      DOCKER_ENABLED: "false"                        # Git only
      GIT_REPOS: git@github.com:org/stacks.git
      DOMAINS: lab.local
      GIT_SSH_KEY_FILE: /run/secrets/git_deploy_key
      GIT_KNOWN_HOSTS_FILE: /etc/certweaver/known_hosts
    secrets: [git_deploy_key]
    volumes:
      - ./git_known_hosts:/etc/certweaver/known_hosts:ro
secrets:
  git_deploy_key:
    file: ./secrets/git_deploy_key
```

`compose.secrets.yaml` already contains the commented lines for this key.

Some hosts (GitHub) require a different deploy key per repository. Give each repository its own file:

```sh
GIT_REPOS="git@github.com:org/stacks-a.git;key=/run/secrets/key_a git@github.com:org/stacks-b.git;key=/run/secrets/key_b"
```

### Which files are read

By default: `compose.yaml`, `compose.yml`, `docker-compose.yaml`, `docker-compose.yml` and variants with a
suffix (`compose.prod.yaml`, `docker-compose.override.yml`...), in any directory. If your stacks use other
names, list glob patterns, separated by commas, spaces or new lines. They **replace** the default:

```sh
GIT_COMPOSE_FILES="stack.yml, docker-stack.yml"      # by file name, in any directory
GIT_COMPOSE_FILES="stacks/*/stack.yml"                # by path from the repository root
GIT_COMPOSE_FILES="*.yml *.yaml"                      # every YAML file (parsed, ignored if not compose)
```

A pattern without `/` is matched against the file name; one with `/` against the path from the root of the
repository (`*` does not cross a `/`, and there is no `**`). Use the repository's `path=` option to narrow the
search to a directory. Files that are not valid compose files, or have no `services`, are skipped with a
warning; each file is limited to 2 MiB. Matching is case-sensitive.

### Several repositories

One certweaver reads as many repositories as you list. Separate them with commas, spaces or new lines; each
one can have its own key, branch and sub-directory. In a compose file, a YAML block keeps it readable:

```yaml
    environment:
      GIT_REPOS: |
        git@github.com:org/stacks-prod.git;key=/run/secrets/key_prod;branch=main
        git@github.com:org/stacks-media.git;key=/run/secrets/key_media;path=stacks
        https://git.example.lan/lab/network.git
    secrets: [key_prod, key_media]
```

Repositories are fetched and read independently, each in its own checkout under `GIT_DIR`. If one is
unreachable, its last checkout is still used, the error is logged, and the others are not affected. Names
are merged across repositories: asked twice, a name is issued once (the first declaration wins, in the order
of `GIT_REPOS`). A repository that does not give `key=` uses the default `GIT_SSH_KEY` / `GIT_SSH_KEY_FILE`
(handy with one machine user that can read everything).

Public repositories can use `https://` URLs without any key. certweaver uses no `git` or `ssh` binary
(go-git, pure Go): the image stays distroless.

## Behaviour

- A Git outage never removes certificates: the last checkout is still read and the error is logged. New
  content is cloned next to the checkout and only replaces it once complete.
- Each fetch first asks the server for the branch's current commit (one cheap request) and does nothing if it
  has not moved. If an incremental update fails, a clean clone replaces the checkout; clones start shallow
  and fall back to a full clone when a server cannot serve a shallow one.
- Azure DevOps is recognised by its host name: go-git's `multi_ack` capabilities, which it requires, are
  enabled for it, and its checkout is replaced rather than fetched (go-git documents incremental fetches on
  Azure DevOps as unreliable).
- Fetches are throttled to one per 15 seconds, even when Docker events trigger many passes.
- The same name asked by Git and by a container, or by two files, is issued once (first declaration wins; a
  warning is logged if their parameters differ).
- Only the compose files are read; nothing from the repository is executed.

## Test it

Nothing is issued in dry-run mode:

```sh
docker compose run --rm -e DRY_RUN=true certweaver -once
```

The log shows one line per name with its origin (`git <repo>:<file>#<service>`), the template and the
application.

## Limitations

- Triggered by polling (`GIT_POLL_INTERVAL`), not by a webhook.
- Variables defined outside Git cannot be resolved (see above).
- Local `file://` repositories need a `git` binary, which the image does not have; use SSH or HTTPS.
