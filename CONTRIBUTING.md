# Contributing

Thanks for your interest in certweaver! Issues and pull requests are welcome.

## Development

Go 1.26.11 or newer is required. Without a local Go toolchain, use Docker:

```sh
docker run --rm -v "$PWD:/src" -w /src golang:1.26 sh -c 'gofmt -l . && go vet ./... && go test -race ./...'
```

With Go installed:

```sh
gofmt -l .          # must print nothing
go vet ./...
go test -race ./...
```

Build the image locally with `docker compose build` (`compose.override.yaml` builds from the Dockerfile).

## Guidelines

- Keep pull requests focused and add tests for behaviour changes. The CA and Infisical are faked with
  `httptest` servers: no real infrastructure is needed to run the tests. The Git tests use a local
  repository and need the `git` binary (they are skipped without it).
- Never commit credentials, certificates or keys (`.env`, `secrets/`, `*.pem`, `*.crt`, `*.key` are
  git-ignored). Use neutral names (`example.lan`) in tests and docs.
- Update `CHANGELOG.md` under *Unreleased* and the documentation when behaviour or configuration changes.
- Commit messages: short imperative summary (`Add X`, `Fix Y`).

## Reporting bugs

Include the certweaver version (`-version`), the relevant log lines and the output of
`-check -v` with secrets removed. For security issues, see [SECURITY.md](SECURITY.md).
