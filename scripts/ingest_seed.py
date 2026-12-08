"""
One-time (or re-run anytime) ingestion of seed_data/playbooks into the
'playbooks' RAG collection. Re-running is safe - upsert by filename.

Usage: python scripts/ingest_seed.py
"""

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))


from rag.knowledge_base import KnowledgeBase  # noqa: E402

PLAYBOOK_DIR = REPO_ROOT / "seed_data" / "playbooks"


def main():
    kb = KnowledgeBase()
    for path in sorted(PLAYBOOK_DIR.glob("*.md")):
        text = path.read_text()
        kb.add("playbooks", text, {"source": path.name}, doc_id=path.stem)
        print(f"ingested playbook: {path.name}")
    print("\ncollection counts:", kb.counts())


if __name__ == "__main__":
    main()
