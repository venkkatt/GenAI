"""
Standalone SQLite builder for the Agentic RAG / GraphRAG notebook (v4).

Creates `aml.db` with two tables -- accounts and transactions -- for Aurora Trust Bank's AML case study.
Run it directly (`python sql-data-creator.py`) or let the notebook invoke it; either way it (re)builds a
clean aml.db in the current directory. Keeping the data here (out of the notebook) makes both tidy.
"""
import sqlite3

DB_PATH = "aml.db"

SCHEMA = """
CREATE TABLE accounts (
    account_id   TEXT PRIMARY KEY,
    owner_name   TEXT,
    owner_type   TEXT,     -- 'company' | 'person'
    country      TEXT,
    risk_rating  TEXT,     -- low | medium | high
    opened_date  TEXT
);
CREATE TABLE transactions (
    txn_id           TEXT PRIMARY KEY,
    txn_date         TEXT,
    amount           REAL,
    currency         TEXT,
    sender_account   TEXT,
    receiver_account TEXT,
    channel          TEXT
);
"""

# (account_id, owner_name, owner_type, country, risk_rating, opened_date)
ACCOUNTS = [
    ("ACC-1001", "Aurora Imports LLC",       "company", "CY", "high",   "2025-09-02"),
    ("ACC-1002", "Meridian Shell Holdings",  "company", "CY", "high",   "2025-09-20"),
    ("ACC-1003", "RedStar Petroleum",        "company", "RU", "high",   "2024-03-11"),
    ("ACC-1004", "Caspian Freight Co",       "company", "AE", "medium", "2025-01-15"),
    ("ACC-1005", "Blue Harbor Trading",      "company", "US", "low",    "2019-06-30"),
    ("ACC-1006", "Onyx Capital Partners",    "company", "KY", "medium", "2025-08-01"),
    ("ACC-1007", "Zenith Holdings",          "company", "CY", "high",   "2025-09-21"),
    ("ACC-1008", "Maria Garcia",             "person",  "US", "low",    "2021-02-14"),
    ("ACC-1009", "Nordic Timber AS",         "company", "NO", "low",    "2018-11-05"),
]

# (txn_id, txn_date, amount, currency, sender_account, receiver_account, channel)
TRANSACTIONS = [
    # Structuring round 1: Aurora -> Meridian, amounts kept just under the $10k report threshold
    ("T001","2026-01-06", 9200,"USD","ACC-1001","ACC-1002","wire"),
    ("T002","2026-01-07", 9450,"USD","ACC-1001","ACC-1002","wire"),
    ("T003","2026-01-08", 9800,"USD","ACC-1001","ACC-1002","wire"),
    ("T004","2026-01-09", 9100,"USD","ACC-1001","ACC-1002","wire"),
    ("T005","2026-01-10", 9650,"USD","ACC-1001","ACC-1002","wire"),
    # Layering: Meridian -> Onyx -> Zenith -> back to Aurora (a circular flow / ring)
    ("T006","2026-01-15",46000,"USD","ACC-1002","ACC-1006","wire"),
    ("T007","2026-01-16",45000,"USD","ACC-1006","ACC-1007","wire"),
    ("T008","2026-01-20",44000,"USD","ACC-1007","ACC-1001","wire"),
    # Trade flows through Caspian, ultimately reaching the sanctioned RedStar
    ("T009","2026-01-22",120000,"USD","ACC-1001","ACC-1004","wire"),
    ("T010","2026-02-02", 98000,"USD","ACC-1004","ACC-1002","wire"),
    ("T011","2026-02-05",200000,"USD","ACC-1002","ACC-1003","wire"),  # -> RedStar (sanctioned)
    # Clean, boring activity (our control group)
    ("T012","2026-01-05",  3200,"USD","ACC-1005","ACC-1009","ach"),
    ("T013","2026-01-12",  4100,"USD","ACC-1005","ACC-1009","ach"),
    ("T014","2026-01-19",  2800,"USD","ACC-1005","ACC-1009","ach"),
    ("T015","2026-01-25", 50000,"USD","ACC-1009","ACC-1005","wire"),
    ("T016","2026-01-03",   250,"USD","ACC-1008","ACC-1005","card"),
    ("T017","2026-01-18",    80,"USD","ACC-1008","ACC-1005","card"),
    ("T018","2026-02-01",  4500,"USD","ACC-1005","ACC-1008","ach"),   # payroll
    # Structuring round 2
    ("T019","2026-02-09", 9300,"USD","ACC-1001","ACC-1002","wire"),
    ("T020","2026-02-10", 9700,"USD","ACC-1001","ACC-1002","wire"),
    ("T021","2026-02-11", 9550,"USD","ACC-1001","ACC-1002","wire"),
    # Big trade-based flow ending at RedStar via Onyx
    ("T022","2026-02-14",300000,"USD","ACC-1001","ACC-1004","wire"),
    ("T023","2026-02-15",295000,"USD","ACC-1004","ACC-1006","wire"),
    ("T024","2026-02-20",290000,"USD","ACC-1006","ACC-1003","wire"),  # -> RedStar (sanctioned)
]


def build(db_path: str = DB_PATH) -> str:
    """(Re)build a clean SQLite database at db_path and return its path."""
    conn = sqlite3.connect(db_path)
    conn.executescript("DROP TABLE IF EXISTS accounts; DROP TABLE IF EXISTS transactions;")
    conn.executescript(SCHEMA)
    conn.executemany("INSERT INTO accounts VALUES (?,?,?,?,?,?)", ACCOUNTS)
    conn.executemany("INSERT INTO transactions VALUES (?,?,?,?,?,?,?)", TRANSACTIONS)
    conn.commit()
    conn.close()
    return db_path


if __name__ == "__main__":
    build()
    print(f"Built {DB_PATH}: {len(ACCOUNTS)} accounts, {len(TRANSACTIONS)} transactions.")
