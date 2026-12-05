# API

By default certweaver finds the names it must certify by reading Docker labels or compose files in Git. The API
is the other way round: a program that knows which certificate it needs (a deployment tool, for example) **asks
certweaver for it by name**. certweaver then needs neither the Docker socket nor access to any repository.

The API issues exactly like a pass does: it looks into Cert Manager first, reuses a valid certificate, and
enrolls on the AD CS and imports the result only when there is none. It keeps no state of its own. The
certificate never travels through the API: the caller reads it from Cert Manager.

## Enabling it

```yaml
environment:
  API_ENABLED: "true"
  API_TOKEN_FILE: /run/secrets/certweaver_api_token   # 24 characters or more
  DOMAINS: example.lan                                # the names it may issue for (required)
  ADCS_TEMPLATE: WebServer                            # the template it uses (required)
  INFISICAL_APPLICATION_ID: <uuid>                    # default application, and the only one allowed
  DOCKER_ENABLED: "false"                             # nothing to watch but the API
```

Generate a token with `openssl rand -hex 32`. The API listens on `:8088` (`API_LISTEN`). It speaks plain HTTP
unless `API_TLS_CERT_FILE` and `API_TLS_KEY_FILE` are set: do not publish a port, keep it on a private network
shared with the caller.

## What it will not do

- A name outside `DOMAINS` (or below none of them) is refused. With an empty `DOMAINS` the API does not start.
- IP addresses are refused. The certificate carries the requested name as its CN and its only SAN.
- An application outside `API_APPLICATIONS` (by default: `INFISICAL_APPLICATION_ID` only) is refused.
- The template, the key type and the validity are certweaver's own (`ADCS_TEMPLATE`, RSA 2048): the caller
  chooses none of them.
- Every call but `/v1/health` needs `Authorization: Bearer <API_TOKEN>`.

## `GET /v1/health`

No token. `200 {"status":"ok","version":"..."}`.

## `POST /v1/certificates/ensure`

```http
POST /v1/certificates/ensure
Authorization: Bearer <token>
Content-Type: application/json

{"application_id": "863bc017-be9f-4325-9674-f5c180094d29", "common_name": "login.example.lan"}
```

`application_id` may be left out: the default application is used. Unknown fields are rejected.

Calling it again and again is the intended use. Calls for the same name share one issuance.

| Status | `state` | Meaning |
|---|---|---|
| 200 | `ready` | A valid certificate is in Cert Manager (`not_after`). Read it there. |
| 202 | `pending` | Being issued. Ask again after `retry_after` seconds (also in `Retry-After`). |
| 403 | `refused` | The request is not allowed (`reason`). Nothing was done. |
| 422 | `failed` | The issuance failed (`reason`). It is not tried again before `RETRY_AFTER` (10 minutes by default); calls in the meantime answer `failed` with the same reason, without contacting the AD CS. |
| 401 | `unauthorized` | Missing or wrong token. |
| 400 | `invalid` | Body is not the JSON above. |

A call waits up to `API_WAIT` (2 seconds by default) for the issuance to finish before answering `pending`, so a
certificate that already exists, or an issuance that is quick, is answered `ready` at once. The issuance goes on
in the background when the caller has left or timed out.

## Renewal

`ready` means a valid certificate exists: more than `RENEW_BEFORE` left, private key present. Called with the
name of a certificate that is closer to its end, `ensure` issues a new one (`pending`, then `ready`), and
`DELETE_REPLACED` applies as usual. certweaver does not renew by itself in this mode: it only knows the names
it is asked for, so the caller asks again from time to time (once an hour is plenty).
