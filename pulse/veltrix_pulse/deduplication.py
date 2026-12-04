from __future__ import annotations

from .store import Store, utc_now


class DedupeIndex:
    def __init__(self, store: Store):
        self.store = store

    def seen(self, key: str) -> bool:
        return self.store.execute_one("SELECT dedupe_key FROM pulse_dedupe WHERE dedupe_key=?", (key,)) is not None

    def remember(self, key: str, message_id: str) -> None:
        with self.store.tx() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO pulse_dedupe(dedupe_key, message_id, seen_at) VALUES (?,?,?)",
                (key, message_id, utc_now()),
            )
