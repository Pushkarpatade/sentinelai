"""Index reviewed project Markdown/runbook documents into Qdrant Cloud."""

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

from core.vector_store import upsert_documents  # noqa: E402


def chunks(text: str, max_words: int = 420, overlap: int = 60) -> list[str]:
    words = text.split()
    if not words:
        return []
    result = []
    start = 0
    while start < len(words):
        end = min(start + max_words, len(words))
        result.append(" ".join(words[start:end]))
        if end == len(words):
            break
        start = end - overlap
    return result


def main() -> None:
    paths = [
        PROJECT_ROOT / "Implementation_Plan.md",
        *sorted((PROJECT_ROOT / "docs").glob("*.md")),
    ]
    documents = []
    for path in paths:
        if not path.is_file():
            continue
        relative = path.relative_to(PROJECT_ROOT).as_posix()
        for index, content in enumerate(chunks(path.read_text(encoding="utf-8"))):
            documents.append({
                "text": content,
                "source": f"{relative}#chunk-{index + 1}",
                "kind": "approved_project_knowledge",
            })
    indexed = upsert_documents(documents)
    print(f"Indexed {indexed} knowledge chunks into the configured Qdrant collection.")


if __name__ == "__main__":
    main()
