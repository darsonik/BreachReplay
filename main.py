from __future__ import annotations

import uvicorn


def main() -> None:
    print("\n[BreachReplay] Starting Zero-RAG Full-Incident Attack Chain Reconstructor...")
    print("  -> SOC Command UI & API: http://127.0.0.1:8000\n")
    uvicorn.run("backend.app:app", host="127.0.0.1", port=8000, reload=False)


if __name__ == "__main__":
    main()
