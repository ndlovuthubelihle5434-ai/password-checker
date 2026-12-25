"""Command-line interface."""
import argparse
import getpass
import sys

from .breach import BreachCheckError, check_breach
from .generator import generate_password
from .strength import check_strength


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="passcheck",
        description="Check password strength, look for breaches, and generate passwords.")
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="Check a password (typed hidden, never stored)")
    check.add_argument("--breach", action="store_true",
                       help="Also check Have I Been Pwned (sends only a 5-char hash prefix)")

    gen = sub.add_parser("generate", help="Generate secure random passwords")
    gen.add_argument("-l", "--length", type=int, default=16)
    gen.add_argument("-n", "--count", type=int, default=1)
    gen.add_argument("--no-symbols", action="store_true")
    return parser


def run_check(use_breach: bool) -> int:
    # getpass hides the input and keeps it out of your shell history.
    password = getpass.getpass("Enter password (hidden): ")
    result = check_strength(password)
    print(f"\nStrength: {result.label} ({result.score}/4)")
    for tip in result.feedback:
        print(f"  - {tip}")

    if use_breach:
        try:
            count = check_breach(password)
        except BreachCheckError as exc:
            print(f"\nBreach check failed: {exc}", file=sys.stderr)
            return 1
        if count:
            print(f"\nFound in {count:,} known data breaches. Do not use this password.")
        else:
            print("\nNot found in known data breaches.")
    return 0


def run_generate(length: int, count: int, no_symbols: bool) -> int:
    try:
        for _ in range(count):
            print(generate_password(length, use_symbols=not no_symbols))
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    return 0


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "check":
        return run_check(args.breach)
    return run_generate(args.length, args.count, args.no_symbols)


if __name__ == "__main__":
    sys.exit(main())
