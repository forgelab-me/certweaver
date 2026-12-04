# Security policy

## Supported versions

Only the latest release receives security fixes.

## Reporting a vulnerability

Please **do not open a public issue** for a security problem. Use GitHub's private vulnerability
reporting: *Security* tab → *Report a vulnerability* on
[forgelab-me/certweaver](https://github.com/forgelab-me/certweaver/security/advisories/new).

Include the version, a description of the impact and steps to reproduce. You will get an answer as soon as
possible, and credit in the release notes if you wish.

## Scope and design notes

certweaver handles sensitive material, so please keep these points in mind when reporting or deploying:

- It holds credentials for your CA (`ADCS_PASSWORD`), for Infisical (`INFISICAL_CLIENT_SECRET`) and optionally a Git deploy key (`GIT_SSH_KEY`). Provide
  them as Docker secrets (`*_FILE`) and use a dedicated, least-privilege account.
- For the Git source, use a **read-only deploy key** and a `known_hosts` file (host keys are always
  verified). certweaver only clones and fetches; it only parses the compose files, nothing is executed.
- Private keys are generated in memory and sent to Infisical over HTTPS; they are never written to disk
  (certweaver keeps no state file).
- The Docker API must be reached through a read-only proxy (see `compose.yaml`), never through a writable
  socket.
- Never include credentials, tokens or private keys in an issue or a log excerpt. The `-v` trace of `-check`
  prints authentication scheme names and status codes only.
