# Infisical setup

certweaver imports each issued certificate (certificate + private key + chain) into **Infisical Cert
Manager** with the API `POST /api/v1/cert-manager/certificates/import-certificate`. This works on the
**free plan**: certweaver does the enrollment itself, so the paid AD CS connector is not used.

> Plan limits change over time. In practice the free plan limits the number of *certificates issued by an
> internal CA* in Infisical, not the number of imported ones. Check your instance's current limits.

## 1. Create an application in Cert Manager

In Cert Manager, create an **application** (it is the unit of segregation: access rules are per
application). Copy its UUID: it becomes `INFISICAL_APPLICATION_ID` (the default) or the
`certweaver.application` label for a given container.

## 2. Create a machine identity with Universal Auth

1. *Access Control* → *Machine Identities* → **Create**.
2. Authentication method: **Universal Auth**. Create a client secret.
3. Note the **client ID** (`INFISICAL_CLIENT_ID`) and put the **client secret** in
   `./secrets/infisical_client_secret`.

## 3. Give the identity the right to import

The identity must be allowed to **import certificates on each application** it targets. A missing
permission is the most common failure: the API answers `403 You are not allowed to import on certificates`
even though login works. Add the identity to the application with a role that includes certificate import
(or a custom role with that permission).

The identity should also be allowed to **read certificates** on that application. certweaver uses it
(`POST /api/v1/cert-manager/certificates/search`) to adopt a certificate that already exists in Cert Manager
under the same name, instead of issuing a duplicate when its state file does not know it (state volume lost,
certificate imported by hand). Without that permission the search is skipped with a warning and certweaver
behaves as before; `ADOPT_EXISTING=false` turns the search off.

## Deleting replaced certificates (optional)

Every renewal imports a new certificate, and the old one stays in Cert Manager. With short-lived templates
(30 days, for example) they pile up. `DELETE_REPLACED=true` deletes the replaced certificate right after
the new one is imported and recorded (`DELETE /api/v1/cert-manager/certificates/{id}`).

- The identity needs the permission to **delete certificates** on the application.
- Only certificates that certweaver issued or adopted, and then replaced, are deleted: never one it does not
  track, and never the one in use.
- Infisical deletes the certificate **and its private key**; the entry stays in the inventory with a
  *deleted* status. The certificate is **not revoked**.
- If a deletion approval policy covers the certificate, Infisical answers that it is waiting for approval:
  certweaver logs it and does not ask again.
- A failed deletion is logged and retried on the next passes (the list lives in `/data/state.json`); it never
  prevents the new certificate from being used.
- Anything that still serves the old certificate (an application that does not reload, a deployment that
  has not picked up the new one yet) keeps working until it is replaced, but can no longer fetch the old
  one from Cert Manager. Leave the option off if consumers pin a certificate ID.

## 4. Test

The helper script imports a throwaway self-signed certificate and prints the HTTP result (Windows
PowerShell 5.1 or 7):

```powershell
.\scripts\test-infisical-import.ps1 -InfisicalUrl https://infisical.example.lan `
    -ClientId <client-id> -ApplicationId <application-uuid>
```

Delete the `certweaver-import-test` certificate afterwards.

## 5. Consuming the certificates

Once imported, certificates can be exported from Infisical (PEM, or PFX through your own automation) by
whatever needs them. certweaver only writes to Cert Manager; it does not distribute the certificates.
