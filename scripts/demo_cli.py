"""Safe CLI for seeding or resetting OfferTrust's synthetic demo environment."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.core.migrations import run_migrations
from app.services.seed_demo import reset_demo_data, seed_demo_data


def main() -> None:
    parser = argparse.ArgumentParser(description="OfferTrust Demo Environment CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("seed", help="Run migrations and seed synthetic demo data (idempotent).")

    reset_p = sub.add_parser("reset", help="Delete ONLY synthetic demo records (is_demo=1) and re-seed.")
    reset_p.add_argument("--yes", action="store_true", help="Confirm resetting synthetic demo records.")

    args = parser.parse_args()
    run_migrations()

    if args.command == "seed":
        print("Demo seed result:", seed_demo_data())
    elif args.command == "reset":
        if not args.yes:
            print("WARNING: This will delete all synthetic demo records (is_demo=1) and re-seed them.")
            print("Non-demo user records (is_demo=0) are preserved.")
            print("Re-run with --yes to proceed: python scripts/demo_cli.py reset --yes")
            sys.exit(1)
        print("Demo reset result:", reset_demo_data(confirm=True))


if __name__ == "__main__":
    main()
