# Contributing

Report security vulnerabilities privately as described in
[SECURITY.md](SECURITY.md).

For a substantial API or wire-protocol change, open an issue before investing in
an implementation.

## Development setup

Use Unix, Go 1.27.5 or newer, and Make. Keep the Go install directory on your
`PATH` so Make can find the development tools.

```sh
make deps
make test
```

## Making changes

- Keep changes focused, format Go code with `make fmt`, and add tests for
  behavior changes.
- Protocol changes should identify the affected RFC or draft, transport, and
  signature scheme. Keep strict mode aligned with RFC 10049 and preserve
  interoperability in flex mode.
- Parser and verifier fixes should include a regression case or fuzz seed when
  practical.
- Do not edit `vendor/` by hand. After changing dependencies, run `go mod tidy`
  and `go mod vendor`. Commit `go.mod`, `go.sum`, and the generated files.
- For `ecosystem.json` changes, provide a working endpoint and an
  operator-published root public key in the pull request description.

## Before submitting

Run `make check` to format files in place, verify dependencies, lint, scan for
vulnerabilities, build the commands, and run tests with the race detector. For
changes that handle untrusted input, also run the fuzz targets.

```sh
make fuzz FUZZ_TIME=1m
```

In the pull request, explain the behavior being changed, the protocol versions
affected, and the tests performed. Avoid unrelated cleanup in the same change.
