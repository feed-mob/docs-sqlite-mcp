# scraped-docs-mcp

Streamable HTTP MCP server for searching scraped markdown docs from a prebuilt SQLite FTS5 database.

## Build the database

```powershell
python scripts/build_db.py
```

The script reads local `scraped/*.md` files recursively and writes `data/db/docs.sqlite`.
The `scraped/` directory is intentionally ignored and not committed.

## Run locally

```powershell
npm ci
npm run build
$env:DOCS_DB_PATH = "$PWD\data\db\docs.sqlite"
npm start
```

Health check:

```powershell
curl http://localhost:3000/health
```

MCP endpoint:

```text
http://localhost:3000/mcp
```

## Auth modes

The server keeps the existing unauthenticated behavior by default:

```env
AUTH_MODE=none
```

Set `AUTH_MODE=oauth` to enable the built-in authorization server and protect
`/mcp` with bearer tokens or the optional compatibility cookie.

Required OAuth environment:

```env
AUTH_MODE=oauth
BASE_URL=https://docs-sqlite-mcp.3.15.29.33.sslip.io
GOOGLE_CLIENT_ID=<google web client id>
GOOGLE_CLIENT_SECRET=<google web client secret>
ALLOWED_DOMAIN=feedmob.com
TOKEN_SECRET=<fixed high-entropy random value>
```

`TOKEN_SECRET` must be stable across restarts and redeploys. Do not generate it
at boot and do not commit it. Access tokens are valid for about one day; refresh
tokens are returned by `/token` and can be used for silent renewal.

Discovery:

```text
/.well-known/oauth-authorization-server
/.well-known/openid-configuration
```

Supported client flows:

- Authorization Code with PKCE (`S256`) for clients that can open a browser and
  receive a redirect callback.
- Device Code for headless clients such as remote servers, CI, and SSH
  terminals.
- Dynamic Client Registration at `/register` for third-party clients using
  RFC 7591 style registration.

Login entry:

```text
/login
```

Token endpoint grants:

```text
authorization_code
refresh_token
urn:ietf:params:oauth:grant-type:device_code
```

The Google upstream login is restricted to `@feedmob.com` by checking the
Google ID token email domain or hosted-domain claim.
