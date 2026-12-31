# ente-code

The page where people get their Ente sign-in code, for RPCU's self-hosted
[Ente Photos](https://github.com/ente/ente).

Ente checks an email address by sending it a 6-digit code. RPCU's Ente has no
mail server: museum stores the code in its `otts` table and sends nothing.
This page signs people in with RPCU's Zitadel (OpenID Connect) and shows the
codes waiting for **the email of their Zitadel account, and no other**.

So only people with an RPCU account can create an Ente account, and only for
their own address. Daily sign-ins in the Ente apps are email + password and
need no code (unless someone turns on email two-factor in Ente: the code is
here too).

## How it decides

1. `/login` sends the browser to Zitadel (authorization code + PKCE S256,
   `state`, `nonce`, `max_age=600`). The three values travel in one
   AES-GCM-encrypted, 10-minute, `HttpOnly`, `Secure`, `SameSite=Lax` cookie
   limited to `/callback`. Its key is random and only in memory.
2. `/callback` checks `state` (constant time), exchanges the code, then checks
   the ID token's RS256 signature against Zitadel's JWKS, `iss`, `aud`/`azp`,
   `exp`, `nonce` and `auth_time` (at most 10 minutes old).
3. It requires `email_verified: true`, from the ID token or else from
   userinfo (both values from the same place, `sub` must match).
4. The email is normalized and hashed exactly like museum does (lowercase,
   trimmed, keyed BLAKE2b-256 with `key.hash`, standard base64) and the
   unexpired codes for that hash are shown. Nothing is kept: no session, no
   cache (`Cache-Control: no-store`).

Logs never contain codes, emails, tokens or the database address: only the
Zitadel subject ID and how many codes were shown.

## Settings

| Variable                       | Meaning                                                                                       |
| ------------------------------ | --------------------------------------------------------------------------------------------- |
| `ENTE_CODE_LISTEN_PORT`        | Port, default `8080`.                                                                         |
| `ENTE_CODE_PUBLIC_URL`         | The page's https address, e.g. `https://photos-code.rpcu.io`. The redirect URI is `<it>/callback`. |
| `ENTE_CODE_OIDC_ISSUER`        | Default `https://rpcu-gabeck.eu1.zitadel.cloud`.                                              |
| `ENTE_CODE_OIDC_CLIENT_ID`     | The Zitadel app's client ID (web app, code flow, basic auth).                                 |
| `ENTE_CODE_OIDC_CLIENT_SECRET` | Its secret.                                                                                   |
| `ENTE_CODE_DATABASE_URL`       | Ente's Postgres, as a role that can only read `otts` (see below).                             |
| `ENTE_CODE_HASH_KEY`           | museum's `key.hash`, as in its config (standard base64).                                      |
| `ENTE_CODE_ENTE_WEB_URL`       | Ente's web app (default `https://photos.rpcu.io`): the only place `?next=` sends people back to. |

`GET /healthz` answers 200 without touching the database or Zitadel.

### Database role

```sql
CREATE ROLE ente_code LOGIN PASSWORD '…';
GRANT CONNECT ON DATABASE ente TO ente_code;
GRANT USAGE ON SCHEMA public TO ente_code;
GRANT SELECT (ott, app, expiration_time, creation_time, email_hash) ON otts TO ente_code;
```

It reads `ott`, `app` and `expiration_time`, filters on `email_hash` and
sorts on `creation_time`; nothing else.

## Upgrading Ente

This depends on museum internals: the `otts` table (`email_hash`, `ott`,
`app`, `creation_time`, `expiration_time` in microseconds), `NormalizeEmail`
and `crypto.GetHash`. After an Ente upgrade, check that a new sign-up still
finds its code. `internal/codes/codes_test.go` holds hashes computed with
museum's own code.

## Develop

```sh
devenv shell -- bash -c 'gofumpt -l . && go vet ./... && go test -race ./...'
```

Pushing to `main` builds `zot.rpcu.io/public/ente-code:<8-char SHA>`; atlas
pins it in `clusters/production/ente`.

## Hand-off to Ente's web app

Ente's web app (atlas, `ente/web/script.js`) makes its login and sign-up start here.
Each trip carries a random token from the web app (`?s=`, 16-64 of `A-Za-z0-9_-`);
without one, no hand-off (the normal page).

- `/login?next=login|switch|signup&s=<token>`: after the sign-in, back to `<web>/login` or
  `<web>/signup` `#rpcu-email=<verified email>&rpcu-s=<token>`; the web app fills the email
  in and locks it. `switch` first shows Zitadel's account picker.
- `/login?next=verify&s=<token>`: back to
  `<web>/verify#rpcu-code=<newest photos code>&rpcu-email=<verified email>&rpcu-s=<token>`;
  the web app types the code in only if the email is the one it is confirming. No code
  waiting: the normal page.

`next` and the token are checked here, kept in the encrypted login cookie, and the
address is fixed by configuration. The web app accepts a fragment only with the token of
a trip it started in the last two minutes, so neither a crafted link nor another site
racing a popup can plant an email or a code. The fragment never reaches a server and
`Referrer-Policy: no-referrer` keeps it off other sites; the web app removes it from the
address at once (the browser's history list may still show it: the code is single use and
already spent by then). Same rule as the page: only the signed-in person's own verified
email.
