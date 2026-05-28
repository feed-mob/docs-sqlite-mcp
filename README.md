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

