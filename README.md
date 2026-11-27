# oama (Rust port)

Rust port of [oama](https://github.com/pdobsan/oama) 0.22.0 (including the local `authorize --open` patch).
Same CLI, config file, and storage layout (gpg `~/.local/state/oama/<email>.oama` or keyring item
`service=oama account=<email>`), so it is a drop-in replacement and records stay readable by the Haskell build.

```sh
cargo build --release   # -> target/release/oama
cargo test
```

## Fixes vs. the Haskell version

- `authorize` no longer hangs forever when the callback fails (state mismatch, `?error=access_denied`,
  auth-page generation error): `exitFailure` in Warp's forked thread only killed that thread.
- Local callback socket is bound once and kept (no free-port race); `redirect_uri` without a port works.
- Google auth with `QueryString` params is a plain browser redirect instead of proxying Google's HTML page.
- Rotated refresh tokens are saved; `scope` is kept when the renew response omits it.
- Per-email `flock` so concurrent `oama access` calls do a single refresh.
- Missing or garbage `exp_date` counts as expired instead of crashing.
- OAuth errors keep the server's `error_description`; `invalid_grant` says to re-authorize.
- `expires_in` accepted as number or string; Google's `verification_url` accepted in device flow;
  device flow honours `expires_in` and RFC 8628 `slow_down` (+5s).
- `gpg --batch --yes` so a leftover `.tmp` file can't block encryption.
- Errors go to stderr (stdout of `oama access` is only the token); failures exit 1.
- `client_*_cmd` runs only for the service in use; `template` needs no config;
  `-c other.yaml` no longer requires the default config to exist.

## Known caveat (same as Haskell)

On macOS the keyring backend passes the record to `security add-generic-password -w <secret>`, which
is briefly visible in the process list. Use `encryption: GPG` to avoid that.
