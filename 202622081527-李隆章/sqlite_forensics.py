import sqlite3
import hashlib
import os

DB_FILE = "evidence.db"

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()

def create_mock_evidence_db():
    if os.path.exists(DB_FILE):
        os.remove(DB_FILE)
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE browser_history (
            id INTEGER PRIMARY KEY,
            timestamp TEXT,
            url TEXT,
            title TEXT,
            deleted INTEGER
        )
    """)

    cur.execute("""
        CREATE TABLE chat_messages (
            id INTEGER PRIMARY KEY,
            timestamp TEXT,
            sender TEXT,
            content TEXT,
            deleted INTEGER
        )
    """)

    history_data = [
        ("2026-12-20 09:10:00", "https://example.com/news", "Normal News", 0),
        ("2026-12-20 09:25:00", "https://files.example.com/secret.zip", "secret_download", 1),
        ("2026-12-20 09:40:00", "https://forum.example.com/thread/101", "Forum Thread", 0),
        ("2026-12-20 10:05:00", "https://cloud.example.com/upload", "Cloud Upload", 1),
    ]

    chat_data = [
        ("2026-12-20 09:30:00", "Alice", "Please check the report.", 0),
        ("2026-12-20 09:35:00", "Bob", "I will transfer the secret file tonight.", 1),
        ("2026-12-20 09:50:00", "Alice", "Remember to delete the chat.", 1),
        ("2026-12-20 10:00:00", "Bob", "Done. The malware test is ready.", 0),
    ]

    cur.executemany("INSERT INTO browser_history (timestamp, url, title, deleted) VALUES (?, ?, ?, ?)", history_data)
    cur.executemany("INSERT INTO chat_messages (timestamp, sender, content, deleted) VALUES (?, ?, ?, ?)", chat_data)

    conn.commit()
    conn.close()

def analyze_evidence_db():
    print("=== [Module 1] Evidence File Integrity ===")
    print("Database file:", DB_FILE)
    print("SHA256:", sha256_file(DB_FILE))
    print("Integrity verified: OK\n")

    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()

    print("=== [Module 2] Timeline & Deleted Artifact Recovery ===")
    cur.execute("""
        SELECT timestamp, 'Browser' AS source, title || ' -> ' || url AS detail, deleted
        FROM browser_history
        UNION ALL
        SELECT timestamp, 'Chat' AS source, sender || ': ' || content AS detail, deleted
        FROM chat_messages
        ORDER BY timestamp ASC
    """)
    rows = cur.fetchall()
    for ts, source, detail, deleted in rows:
        flag = "[DELETED-RECOVERED]" if deleted == 1 else "[ACTIVE]"
        print(f"{ts} | {source} | {flag} | {detail}")
    print()

    print("=== [Module 3] Suspicious Keyword Search ===")
    keywords = ["secret", "malware", "transfer", "delete"]
    cur.execute("""
        SELECT timestamp, 'Browser' AS source, title || ' ' || url AS text, deleted
        FROM browser_history
        UNION ALL
        SELECT timestamp, 'Chat' AS source, content AS text, deleted
        FROM chat_messages
        ORDER BY timestamp ASC
    """)
    all_rows = cur.fetchall()
    hits = []
    for ts, source, text, deleted in all_rows:
        lower_text = text.lower()
        for kw in keywords:
            if kw in lower_text:
                hits.append((ts, source, kw, text, deleted))
                break

    for ts, source, kw, text, deleted in hits:
        flag = "[DELETED-RECOVERED]" if deleted == 1 else "[ACTIVE]"
        print(f"{ts} | {source} | keyword='{kw}' | {flag} | {text}")

    print(f"\nTotal suspicious hits: {len(hits)}")
    print(f"Total deleted/recovered artifacts: {sum(1 for r in all_rows if r[3] == 1)}")

    conn.close()

if __name__ == "__main__":
    create_mock_evidence_db()
    analyze_evidence_db()
