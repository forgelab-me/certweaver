# AD CS setup

certweaver talks to the **Certification Authority Web Enrollment** pages (`https://<ca>/certsrv`). This
page covers what to prepare on the Windows side. You need the *Certification Authority Web Enrollment*
role service installed (it is what serves `/certsrv`).

## 1. Choose or create a template

The built-in **Web Server** template works out of the box:

- subject is **supplied in the request** (certweaver sends a CSR with the CN and SANs from your labels);
- *Server Authentication* EKU;
- issues immediately (no manager approval).

Its validity is fixed at 2 years (v1 template). To control the validity, key size or key type, duplicate
it with a v2 or later template (*Certification Authority* compatibility Windows Server 2012 R2 or newer):

1. `certtmpl.msc` → right-click *Web Server* → **Duplicate Template**.
2. *General*: name, validity period, renewal period.
3. *Request Handling* / *Cryptography*: allow the key sizes you need (`rsa2048`, `rsa3072`, or ECDSA P-256
   if you use `certweaver.key: ecdsa-p256`).
4. *Subject Name*: **Supply in the request**.
5. *Issuance Requirements*: leave *CA certificate manager approval* **unchecked**.
6. *Extensions*: *Server Authentication* (add *Client Authentication* only if your apps need it).

Then publish it: `certsrv.msc` → *Certificate Templates* → right-click → **New** → **Certificate Template to
Issue**.

## 2. Create a service account

Create a dedicated, low-privilege account, for example `svc-certweaver` (a normal user, not an admin,
*password never expires* if that fits your policy).

Grant it on the template (`certtmpl.msc` → template → *Properties* → *Security*):

| Permission | Why |
|---|---|
| **Read** | The template is listed on the `/certsrv` page. |
| **Enroll** | Submit a request with this template. |

Nothing else is required: no permission on the CA itself beyond the default *Request Certificates* that
*Authenticated Users* already have.

## 3. Trust the CA's HTTPS certificate

certweaver validates the certificate of `/certsrv`. Export your CA root certificate (base64 / PEM) and
give it to the container. With the provided `compose.yaml`, put the file anywhere (it is git-ignored in
`secrets/`, for example) and point `CA_CERT_FILE` at it in `.env`:

```sh
CA_CERT_FILE=./secrets/my-ca.crt
```

It is mounted read-only as `/etc/certweaver/ca.crt` and `ADCS_CA_BUNDLE` is set for you. Without
`CA_CERT_FILE`, compose mounts a self-signed placeholder (`examples/ca.example.crt`) and the connection fails
with `certificate signed by unknown authority`. If your CA has two levels, put the root and the intermediate
in the same PEM file.

If IIS still presents a self-signed or expired certificate for `/certsrv`, fix that first (bind a
certificate issued by your CA to the *Default Web Site* HTTPS binding). The host name in `ADCS_URL` must
match a name on that certificate.

## 4. Authentication: NTLM and Extended Protection

Recent Windows Server versions (Windows Server 2025 in particular) enable **Extended Protection for
Authentication (EPA)** on IIS. With EPA set to *Required*, NTLM authentication must include a **channel
binding token** that proves the client talks to the very TLS certificate it sees. Most NTLM clients do not
send it, and IIS answers `401` even with a correct password.

certweaver's NTLMv2 client ([`ntlmcbt`](https://pkg.go.dev/github.com/forgelab-me/ntlmcbt), a separate Go module by the same author) **sends the channel binding token** (`tls-server-end-point`, RFC 5929)
and the `HTTP/<host>` service name, so it works with EPA left on. This is the default (`ADCS_AUTH=ntlm`).

Requirements:

- In IIS, the **CertSrv** application has *Windows Authentication* enabled with the **NTLM** provider
  (*Providers…* → NTLM present; *Negotiate* alone also works if it falls back to NTLM, which it does for a
  container outside the domain).
- `ADCS_URL` uses the host name found on the HTTPS certificate (the channel binding and the SPN depend on it).

**Fallback:** `ADCS_AUTH=basic` sends the credentials with HTTP Basic over HTTPS. Enable *Basic
Authentication* on the CertSrv application in IIS and keep HTTPS mandatory. Prefer NTLM when possible.

## 5. Test

```sh
docker compose run --rm certweaver -check -v
```

A healthy run ends with `OK  authentication accepted by /certsrv` and `OK  template "WebServer" is
available`. The `-v` flag prints every HTTP step of the authentication (scheme names and status codes only,
never tokens or passwords). If it fails, see [troubleshooting](troubleshooting.md).
