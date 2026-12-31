# AGENTS.md

- Go: standard library plus `pgx` (Postgres) and `x/crypto/blake2b` (museum's
  hash). No JavaScript at all; one stylesheet and one template, embedded.
- `internal/auth` the OpenID Connect sign-in, `internal/codes` the hash and
  the `otts` query, `internal/server` the page, `internal/config` the
  `ENTE_CODE_*` variables. The README explains the security model: keep it
  true.

## Check

```sh
devenv shell -- bash -c 'gofumpt -l . && go vet ./... && go test -race ./...'
```

## Rules

- This page is the only thing standing between strangers and someone else's
  Ente address. Every check in `auth.Callback`/`verify` has a test in
  `TestCallbackRejects`: add one with any new check, never remove one.
- Codes only ever for the signed-in person's own verified email. Never accept
  an email from a query string, a form or a cookie.
- Hand-offs to Ente's web app (`/login?next=login|switch|signup|verify&s=<token>`): the
  target is one of the fixed pages of `ENTE_CODE_ENTE_WEB_URL`, chosen from an allowlist;
  kind and the web app's trip token ride in the encrypted login cookie and the token goes
  back as `#rpcu-s=`. No valid token, no hand-off. Never redirect to an address from the
  request. Values go in the URL fragment only. atlas' `ente/web/script.js` is the other
  half: change both together.
- Never log or put in an error: codes, emails, tokens, the client secret,
  the hash key, the database URL. Log the Zitadel `sub` instead.
- No session, no storage, `Cache-Control: no-store` on everything.
- The CSP allows no script and no inline style. Keep it that way.
- The database role reads `otts` only; this app never writes to Ente.
- `internal/codes` mirrors museum (`NormalizeEmail`, `crypto.GetHash`,
  `otts`). When Ente changes them, change this and the vectors in its test
  (compute them with museum's own code).
- The palette is the RPCU homepage's. Check dark, light and mobile.
- Pushing to `main` builds `zot.rpcu.io/public/ente-code:<8-char SHA>`
  (tests run first). atlas pins the tag in `clusters/production/ente`.
