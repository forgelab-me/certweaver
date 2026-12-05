# Declaring certificates in a file

certweaver can take the list of certificates from a **file you write**, in the manner of Kubernetes objects,
instead of finding the names in Docker labels or in compose files in Git. The file is the whole policy: what
is in it gets issued and renewed, nothing else does.

```
 certificates.yaml ──► certweaver ──► AD CS ──► Infisical Cert Manager ──► your deployment tool
   (reviewed, in Git)    reads it           the certificate is there before the stack that reads it is deployed
```

It needs no Docker access, no Git client and no SSH key. The usual way to ship the file is the repository of
the stack that runs certweaver: the deployment tool deploys that stack, and the file arrives with it.

## The format

```yaml
apiVersion: certweaver/v1
kind: Certificate
metadata:
  name: blog
spec:
  commonName: blog.example.lan
  dnsNames: [www.blog.example.lan]   # optional, the common name is always included
  ipAddresses: ["10.0.0.5"]          # optional
  template: WebServer                # optional, default ADCS_TEMPLATE
  application: <Cert Manager application UUID>   # optional, default INFISICAL_APPLICATION_ID
  keyType: rsa2048                   # optional: rsa2048 (default), rsa3072, ecdsa-p256
---
apiVersion: certweaver/v1
kind: Certificate
metadata:
  name: shop
spec:
  commonName: shop.example.lan
```

Several documents go in one file separated by `---`, or in several files. `CERTIFICATES_PATH` can name one
file or a directory: every `.yaml` and `.yml` file under it is read (subdirectories included, hidden ones
skipped).

| Field | Required | |
|---|---|---|
| `apiVersion` | yes | `certweaver/v1`. |
| `kind` | yes | `Certificate`. |
| `metadata.name` | yes | Unique, no spaces. Shown in the logs next to the file. |
| `spec.commonName` | yes | The certificate's name (CN). It is also the name under which the certificate is found in Cert Manager. Unique. |
| `spec.dnsNames` | no | More names the certificate must carry (Subject Alternative Names). |
| `spec.ipAddresses` | no | IP addresses the certificate must carry. |
| `spec.template` | no | AD CS template. |
| `spec.application` | no | Cert Manager application the certificate is imported into. |
| `spec.keyType` | no | `rsa2048`, `rsa3072` or `ecdsa-p256`. |

Unknown fields are **refused**, not ignored: `commonname:` would otherwise do nothing and nobody would know.

Unlike the other sources, a declared certificate may carry several names. As with Docker labels with
`certweaver.cn`, it is a single certificate with the common name and the extra names, and it is re-issued when
a name is added to the list.

## Turning it on

```yaml
environment:
  CERTIFICATES_PATH: /etc/certweaver/certificates.yaml
  DOCKER_ENABLED: "false"             # nothing else to watch
volumes:
  - ./certificates.yaml:/etc/certweaver/certificates.yaml:ro
```

A complete stack (certweaver with the AD CS and Infisical settings, and its file) is in
[examples/file-source](../examples/file-source/).

The file is read on every pass. A change is noticed within `CERTIFICATES_POLL_INTERVAL` (30 seconds): the
pass runs at once, no restart is needed. When the file arrives with a redeployment of the stack, certweaver
restarts and starts with a pass anyway.

## What happens to a mistake

A document that is wrong is **reported and skipped**; the valid ones are still read, issued and renewed. The
error is logged on every pass until it is fixed, for example:

```
level=ERROR msg="source unavailable" source=file err="/etc/certweaver/certificates.yaml (document 2): shop: invalid CN or SAN \"not a name\""
```

A duplicate `metadata.name` or `commonName` is refused: the first declaration wins.

Removing a document does **not** delete the certificate from Cert Manager, and certweaver stops renewing it.
Delete it in Cert Manager if it should go.

## How it relates to `DOMAINS`

`DOMAINS` exists to tame names *deduced* from Traefik rules. A name written in the file was chosen on purpose,
so it is not filtered. With the [API](api.md) enabled as well, `DOMAINS` still limits what the API may issue.

## Reading the certificate from a deployment tool

The certificate is imported with its common name as `friendlyName`. In Wharf, a stack reads it with
`ref+infisicalcert://<application id>/<common name>#/cert` (and `#/key`, `#/chain`). The certificate has to
exist when the stack deploys: declare it, and wait until certweaver has issued it (a few seconds, see its
logs), before the first deployment of a stack that reads it. After that, renewals are certweaver's: it
renews `RENEW_BEFORE` (30 days) before expiry, and the deployment tool picks up the new certificate the way it picks up any newer one.
