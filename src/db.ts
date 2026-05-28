import { DatabaseSync } from "node:sqlite";
import { existsSync } from "node:fs";

export type DocSearchResult = {
  id: number;
  path: string;
  title: string;
  snippet: string;
};

export type DocPage = {
  id: number;
  path: string;
  title: string;
  content: string;
};

const DEFAULT_DB_PATH = "/app/data/db/docs.sqlite";

function dbPath(): string {
  return process.env.DOCS_DB_PATH ?? DEFAULT_DB_PATH;
}

let db: DatabaseSync | undefined;

function getDb(): DatabaseSync {
  if (!db) {
    const path = dbPath();
    if (!existsSync(path)) {
      throw new Error(`Docs database not found at ${path}`);
    }
    db = new DatabaseSync(path, { readOnly: true });
  }
  return db;
}

function ftsQuery(query: string): string {
  return query
    .trim()
    .split(/\s+/)
    .filter(Boolean)
    .map((term) => `"${term.replace(/"/g, '""')}"`)
    .join(" ");
}

export function searchDocs(query: string, limit = 10): DocSearchResult[] {
  const normalized = ftsQuery(query);
  if (!normalized) {
    return [];
  }

  try {
    const stmt = getDb().prepare(`
      SELECT
        pages.id,
        pages.path,
        pages.title,
        snippet(pages_fts, 1, '[', ']', ' ... ', 32) AS snippet
      FROM pages_fts
      JOIN pages ON pages.id = pages_fts.rowid
      WHERE pages_fts MATCH ?
      ORDER BY bm25(pages_fts)
      LIMIT ?
    `);

    return stmt.all(normalized, Math.max(1, Math.min(limit, 50))) as DocSearchResult[];
  } catch (error) {
    const message = error instanceof Error ? error.message : "";
    if (!message.includes("fts5")) {
      throw error;
    }

    const like = `%${query.trim()}%`;
    const stmt = getDb().prepare(`
      SELECT id, path, title, substr(content, 1, 400) AS snippet
      FROM pages
      WHERE title LIKE ? OR content LIKE ?
      ORDER BY id
      LIMIT ?
    `);
    return stmt.all(like, like, Math.max(1, Math.min(limit, 50))) as DocSearchResult[];
  }
}

export function getPage(identifier: string | number): DocPage | null {
  const database = getDb();
  if (typeof identifier === "number") {
    const stmt = database.prepare("SELECT id, path, title, content FROM pages WHERE id = ?");
    return (stmt.get(identifier) as DocPage | undefined) ?? null;
  }

  const stmt = database.prepare("SELECT id, path, title, content FROM pages WHERE path = ? OR title = ?");
  return (stmt.get(identifier, identifier) as DocPage | undefined) ?? null;
}
