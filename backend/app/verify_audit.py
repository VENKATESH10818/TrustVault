"""Independent CLI command to verify the integrity of the TrustVault audit hash chain."""

import argparse
import json
import sys

from app.core.database import SessionLocal
from app.repositories.audit_repo import AuditRepository
from app.services.audit_service import AuditService


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Independently verify the TrustVault HMAC-SHA256 audit log chain."
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output verification result as JSON.",
    )
    args = parser.parse_args(argv)

    with SessionLocal() as db:
        result = AuditService(db).verify_chain()
        head = AuditRepository(db).get_latest_chain_head()

    payload = {
        "valid": result.valid,
        "checked_count": result.checked_count,
        "latest_sequence": head[0] if head else 0,
        "latest_hash": head[1] if head else None,
        "first_invalid_id": str(result.first_invalid_id) if result.first_invalid_id else None,
        "first_invalid_sequence": result.first_invalid_sequence,
        "reason": result.reason,
    }

    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        status = "VALID" if result.valid else "INVALID"
        print(f"Audit Chain Status: {status}")
        print(f"Checked Entries   : {result.checked_count}")
        if head:
            print(f"Latest Sequence   : {head[0]}")
            print(f"Latest Chain Hash : {head[1]}")
        if not result.valid:
            print(f"First Invalid Seq : {result.first_invalid_sequence}")
            print(f"First Invalid ID  : {result.first_invalid_id}")
            print(f"Reason            : {result.reason}")

    return 0 if result.valid else 1


if __name__ == "__main__":
    sys.exit(main())
