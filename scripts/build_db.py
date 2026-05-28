from pathlib import Path
import re
import sqlite3

ROOT = Path(__file__).resolve().parents[1]
SCRAPED_DIR = ROOT / "scraped"
DB_PATH = ROOT / "data" / "db" / "docs.sqlite"


def title_from(path: Path, body: str) -> str:
    match = re.search(r"^#\s+(.+)$", body, re.MULTILINE)
    if match:
        return match.group(1).strip()
    stem = re.sub(r"^\d+[-_ ]*", "", path.stem)
    return stem.replace("-", " ").strip() or path.stem


def main() -> None:
    if not SCRAPED_DIR.exists():
        raise SystemExit(f"Missing scraped directory: {SCRAPED_DIR}")

    markdown_files = sorted(SCRAPED_DIR.rglob("*.md"))
    if not markdown_files:
        raise SystemExit(f"No markdown files found under {SCRAPED_DIR}")

    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    if DB_PATH.exists():
        DB_PATH.unlink()

    conn = sqlite3.connect(DB_PATH)
    conn.execute("PRAGMA journal_mode=DELETE")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.executescript(
        """
        CREATE TABLE pages (
          id INTEGER PRIMARY KEY,
          path TEXT NOT NULL UNIQUE,
          title TEXT NOT NULL,
          content TEXT NOT NULL
        );

        CREATE VIRTUAL TABLE pages_fts USING fts5(
          title,
          content,
          path UNINDEXED,
          content='pages',
          content_rowid='id'
        );

        CREATE TRIGGER pages_ai AFTER INSERT ON pages BEGIN
          INSERT INTO pages_fts(rowid, title, content, path)
          VALUES (new.id, new.title, new.content, new.path);
        END;
        """
    )

    for file_path in markdown_files:
        body = file_path.read_text(encoding="utf-8", errors="replace")
        rel_path = file_path.relative_to(SCRAPED_DIR).as_posix()
        conn.execute(
            "INSERT INTO pages(path, title, content) VALUES (?, ?, ?)",
            (rel_path, title_from(file_path, body), body),
        )

    conn.commit()
    conn.execute("INSERT INTO pages_fts(pages_fts) VALUES('optimize')")
    conn.close()
    print(f"Built {DB_PATH} from {len(markdown_files)} markdown files")


if __name__ == "__main__":
    main()
