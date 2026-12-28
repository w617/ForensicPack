"""Headless recipient verifier. No desktop GUI or sender history required."""
import argparse
import getpass
import json
from pathlib import Path


def main(argv=None):
    parser = argparse.ArgumentParser(description="ForensicPack offline recipient verification")
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--archive-dir", type=Path, required=True)
    parser.add_argument("--manifest-sha256")
    parser.add_argument("--trusted-public-key", type=Path)
    parser.add_argument("--signature", type=Path)
    parser.add_argument("--ask-password", action="store_true")
    args = parser.parse_args(argv)
    if (args.trusted_public_key is None) != (args.signature is None):
        parser.error("Supply both --trusted-public-key and --signature")
    if not args.manifest_sha256 and args.trusted_public_key is None:
        parser.error("Supply independently trusted manifest digest or public key and signature")
    from case_workflow import verify_delivery
    try:
        result = verify_delivery(args.manifest, args.archive_dir, args.manifest_sha256,
                                 getpass.getpass("Archive password: ") if args.ask_password else None,
                                 trusted_public_key=args.trusted_public_key, signature=args.signature)
        print(json.dumps(result, indent=2))
        return 0
    except (OSError, ValueError, RuntimeError, KeyError, TypeError) as exc:
        print(f"[REVIEW REQUIRED] {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
