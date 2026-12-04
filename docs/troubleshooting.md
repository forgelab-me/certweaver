# Troubleshooting

Start with the connection test; it issues nothing:

```sh
docker compose run --rm certweaver -check -v
```

## `ADCS_PASSWORD_FILE: read /run/secrets/...: is a directory`

The secret file does not exist on the host, so Docker created an **empty directory** with that name in
`./secrets/` and mounted it. Two ways out:

- Use plain variables: set `ADCS_PASSWORD` and `INFISICAL_CLIENT_SECRET` in `.env` and start with
  `compose.yaml` alone (without `compose.secrets.yaml`). Even with the `*_FILE` variables still set, certweaver
  falls back to the plain variable when the file is missing, and logs a warning.
- Or use the files: remove the directories, create the files, then recreate the container:

```sh
rmdir secrets/adcs_password secrets/infisical_client_secret     # only if they are directories
printf '%s' 'the-password' > secrets/adcs_password
printf '%s' 'the-client-secret' > secrets/infisical_client_secret
docker compose -f compose.yaml -f compose.secrets.yaml up -d --force-recreate
```

## `HTTP 401` from /certsrv

| Cause | How to recognise it | Fix |
|---|---|---|
| Wrong account or password | IIS log: `sc-status 401`, `sc-win32-status 1326` (logon failure) | Check `ADCS_USERNAME` (`DOMAIN\user`) and `secrets/adcs_password`. No trailing spaces or newline issues: the file is trimmed of line endings only. |
| **Extended Protection (channel binding) not satisfied** | IIS log: `401 2 3221226331` (`0xC000035B`, `STATUS_BAD_BINDINGS`), even with a correct password | Use `ADCS_AUTH=ntlm` (default): certweaver sends the channel binding. Connect with the **same host name as on the HTTPS certificate** in `ADCS_URL`; an IP address or a different alias breaks it. |
| NTLM provider disabled | `-v` shows the server offering only `Negotiate` or `Basic` | Enable the NTLM provider on the CertSrv application (*Windows Authentication → Providers*), or use `ADCS_AUTH=basic` over HTTPS. |
| Basic not enabled | With `ADCS_AUTH=basic`, `-v` shows no `Basic` offer | Enable *Basic Authentication* on CertSrv, over HTTPS. |
| Account locked / disabled | Windows security log | Unlock or re-enable the account. |

Tools such as `curl --ntlm` or PowerShell's `Invoke-WebRequest -UseDefaultCredentials` do **not** send
the channel binding, so they get a 401 against an EPA-protected CertSrv even when certweaver works. Do
not use them to judge the credentials.

## `-check` says the template is not offered

- The service account lacks **Read** or **Enroll** on the template.
- The template is not **published** on the CA (`certsrv.msc` → *Certificate Templates*).
- The template name differs: use the *template name* (no spaces, e.g. `WebServer`), not the display name,
  although certweaver also matches the display name on the `/certsrv` page.

## `the CA refused the request`

If the message mentions `0x80094800`, the CA does not offer the template you asked for: it is not published
on this CA (`certsrv.msc` > *Certificate Templates* > *New* > *Certificate Template to Issue*), or the name is
wrong. Use the template's *name* (no spaces, e.g. `WebServer30Days`), not its display name. `-check` lists the
templates the account can request. `0x80094811` means the account has no *Enroll* permission on the template.

The message includes the text of the CA's answer. Common causes:

- *The request is not allowed by the template*: key size or algorithm not permitted (try `certweaver.key`
  `rsa2048`), or the subject is not supplied in the request.
- *Denied by Policy Module*: the requested name or SAN does not match your CA's policy.
- *Certificate Pending*: the template requires manager approval. certweaver needs templates that issue
  immediately.

## TLS errors (`x509: certificate signed by unknown authority`)

certweaver does not trust the HTTPS certificate of `/certsrv`. Provide your CA root with `ADCS_CA_BUNDLE`
(PEM, mounted read-only). The host name in `ADCS_URL` must be in the certificate's SANs.

## Infisical `403 You are not allowed to import on certificates`

Login works but the identity has no import permission on the target **application**. See
[Infisical setup](setup-infisical.md#3-give-the-identity-the-right-to-import). Also check
`INFISICAL_APPLICATION_ID` / the `certweaver.application` label points to the application you configured.

## `cannot search Cert Manager, existing certificates will not be adopted`

The identity may not read certificates, so certweaver cannot check what Cert Manager already holds. Grant it
certificate read access on the application ([Infisical setup](setup-infisical.md#3-give-the-identity-the-right-to-import)),
or set `ADOPT_EXISTING=false` to silence the warning. Until then a name missing from `/data/state.json` is
issued again, which creates a second certificate under the same name.

## A certificate is not issued although it is missing from `state.json`

That is the adoption at work: a valid certificate with the same common name, covering the wanted names, with
its private key and more than `RENEW_BEFORE` left, already exists in Cert Manager. certweaver records it
(`certificate already in Cert Manager, adopted`) and issues nothing. To force a new one, delete the old
certificate in Cert Manager, or set `ADOPT_EXISTING=false`.

## `could not delete the replaced certificate`

Only with `DELETE_REPLACED=true`. The identity probably lacks the permission to delete certificates on the
application (`403`); grant it ([Infisical setup](setup-infisical.md#deleting-replaced-certificates-optional)).
The new certificate is already in use, and the deletion is retried on every pass until it succeeds.

## Nothing happens for a container

- For Docker, the container needs either `certweaver.enable: "true"` plus `certweaver.cn` or a Traefik
  `Host(...)` rule (labels are strings: quote `"true"`), or just a Traefik rule on a name under `DOMAINS`.
  For Git, see the section above.
- Run `docker compose run --rm -e DRY_RUN=true certweaver -once` to see what would be issued, with
  `LOG_LEVEL=debug` for details.
- A failed issuance is retried after `RETRY_AFTER` (10 minutes by default); restart the container to retry
  immediately.

## Git source

| Symptom | Cause and fix |
|---|---|
| `SSH repository without a deploy key` | Set `GIT_SSH_KEY_FILE` (Docker secret) or `;key=/path` on the repository in `GIT_REPOS`. |
| `SSH repository without GIT_KNOWN_HOSTS_FILE` | Host keys are always verified. Create the file with `ssh-keyscan <host> > git_known_hosts`, check the fingerprints, mount it and set `GIT_KNOWN_HOSTS_FILE`. |
| `ssh: handshake failed` / `knownhosts: key mismatch` | The host key changed or is not in `known_hosts`. Re-scan after checking the new fingerprint. |
| `authentication required` / `repository not found` | The deploy key is not added to this repository (GitHub needs one key per repository: use `;key=` per repository). |
| Names found in Git but nothing is issued | With an empty `DOMAINS`, names are not deduced from Traefik rules: set it, or add `certweaver.enable: "true"` to the service. |
| `host "app.${DOMAIN}" has an unresolved variable` | The value lives in your deployment tool, not in Git. Name the host with `certweaver.cn`, or give the variable a default (`${DOMAIN:-lab.local}`). |
| `clone: invalid reset option: object not found` | The server answered a shallow (`depth 1`) clone with an incomplete pack. certweaver now retries with a full clone by itself and reports both attempts if both fail. Azure DevOps (`dev.azure.com`, `*.visualstudio.com`) is recognised: it needs go-git's `multi_ack` capabilities, enabled for it, and it is updated by replacing the checkout instead of fetching. |
| `update: ...; fresh clone: ...` | The incremental update failed, and so did a clean clone. The previous checkout is kept and still used; the second error is the real one (network, credentials). |
| `file://` repository fails in the image | The image has no `git` binary; use an SSH or HTTPS URL. |

See [Git source](git-source.md). Run `docker compose run --rm -e DRY_RUN=true -e LOG_LEVEL=debug certweaver -once`
to see every name read, with its origin (`git <repo>:<file>#<service>`).

## Container cannot reach the CA or Infisical (timeouts)

Connection timeouts from a container to a LAN host, while the host itself reaches it, are almost always
networking:

- A **VPN client on the Docker host** (for example NordVPN with *LAN discovery* off) or Docker Desktop's
  WSL2 networking routing container traffic into the tunnel. Allow the LAN subnet in the VPN client or
  disconnect it, and restart Docker.
- Overlapping subnets between a Docker network and your LAN. Check `docker network inspect` and set a
  non-overlapping `default-address-pools` in `daemon.json`.

## `permission denied` on `/data/state.json`

The image runs as user `65532`. A named volume is initialised with the right owner; a **bind mount** must be
writable by that user (`chown 65532:65532 ./data`).

## Docker events not received

certweaver needs `CONTAINERS=1` and `EVENTS=1` on the socket proxy and `DOCKER_HOST` pointing at it. When the
event stream drops, certweaver reconnects with a growing delay and resynchronises fully.
