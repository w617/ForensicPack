"""Headless recipient verifier. No desktop GUI or sender history required."""
import argparse
import getpass
import json
import sys
from pathlib import Path


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "lab-verify-snapshot":
        import sqlite3
        from lab_snapshot import arguments, check
        parser = argparse.ArgumentParser(description="Verify an offline lab policy and audit snapshot")
        arguments(parser)
        try:
            print(json.dumps(check(parser.parse_args(argv[1:])), indent=2))
            return 0
        except (ValueError, TypeError, KeyError, AttributeError, OSError, RuntimeError, sqlite3.Error) as exc:
            print(f"[REVIEW REQUIRED] {exc}")
            return 1
    if argv and argv[0] == "check-release":
        from release_integrity import arguments, release
        parser = argparse.ArgumentParser(description="Authenticate a bundle and its signed checksum")
        arguments(parser)
        args = parser.parse_args(argv[1:])
        try:
            print(json.dumps(release(args.archive, args.trusted_public_key), indent=2))
            return 0
        except (OSError, RuntimeError, ValueError, TypeError) as exc:
            print(f"[REVIEW REQUIRED] {exc}")
            return 1
    if argv and argv[0] == "chunk-recover":
        from chunk_recovery import recovery_arguments, recover_args
        parser = argparse.ArgumentParser(description="Recover archive volumes using a pinned index")
        recovery_arguments(parser)
        args = parser.parse_args(argv[1:])
        try:
            print(json.dumps(recover_args(args, lambda: getpass.getpass("Archive password: ")), indent=2))
            return 0
        except (OSError, ValueError, RuntimeError, TypeError, KeyError, AttributeError, EOFError, RecursionError) as exc:
            print(f"[REVIEW REQUIRED] {exc}")
            return 1
    parser = argparse.ArgumentParser(description="ForensicPack offline recipient verification",
                                     epilog="Use chunk-recover --help, check-release --help or lab-verify-snapshot --help for other commands")
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--archive-dir", type=Path, required=True)
    parser.add_argument("--manifest-sha256")
    parser.add_argument("--trusted-public-key", type=Path)
    parser.add_argument("--signer-chain", type=Path, help="PEM signing certificate followed by intermediates")
    parser.add_argument("--trust-roots", type=Path, help="Independent PEM trust anchors")
    parser.add_argument("--crls", type=Path, help="Require offline CRLs for the chain")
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
                                 trusted_public_key=args.trusted_public_key, signature=args.signature,
                                 signer_chain=args.signer_chain, trust_roots=args.trust_roots, crls=args.crls)
        print(json.dumps(result, indent=2))
        return 0
    except (OSError, ValueError, RuntimeError, KeyError, TypeError) as exc:
        print(f"[REVIEW REQUIRED] {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
