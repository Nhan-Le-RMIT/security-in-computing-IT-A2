"""verify_defenses.py - prove every defense in the SECURE app (:5001) holds.

Runs all five attacks against http://127.0.0.1:5001 only, and checks two things for each:
  1. the attack is BLOCKED, and
  2. it was stopped by the defense we expect (a block for some other reason would hide a
     broken defense, so it is reported as a failure too).

Expected mechanisms:
  SQL injection    parameterized queries
  Shell injection  IP validation (no shell, argument list, timeout)
  Stored XSS       auto-escaping (plus CSP and HttpOnly as extra layers)
  CSRF             CSRF token check (SameSite does not apply: same site)
  IDOR             ownership check (HTTP 404)

Exit code 0 = all five blocked by the expected defense, 1 = a defense failed,
2 = refused by the scope guardrails, 3 = something could not run.
There are no options: the target is fixed to the secure app.
"""

import argparse
import sys

import attacks
from cli import BLOCKED
from cli import EXIT_MATCHED
from cli import EXIT_MISMATCH
from cli import EXIT_REFUSED
from cli import EXIT_UNREACHABLE
from cli import TargetError
from cli import preflight
from scope import TARGETS
from scope import ScopedSession
from scope import ScopeError

EXPECTED_MECHANISM = {
    "SQL injection": "parameterized query",
    "Shell injection": "IP validation",
    "Stored XSS": "auto-escaping",
    "CSRF": "CSRF token",
    "IDOR": "ownership check",
}


def judge(result):
    """Return (passed, status text) for one attack result on the secure app."""
    if result.exploited:
        return False, "NOT BLOCKED (the attack worked: this defense is broken)"
    expected = EXPECTED_MECHANISM.get(result.attack)
    if expected and expected not in result.defense:
        return False, f"BLOCKED, BUT NOT BY THE EXPECTED DEFENSE ({expected})"
    return True, BLOCKED


def verify():
    """Run everything and return the exit code."""
    print(
        f"verify_defenses.py: scope is 127.0.0.1 only; testing the SECURE app on port {TARGETS['secure']}"
    )
    try:
        preflight(ScopedSession(), "secure")
    except TargetError as error:
        print(f"TARGET PROBLEM: {error}")
        return EXIT_UNREACHABLE

    modules = attacks.ATTACKS
    passed, failed, not_run = 0, 0, 0
    for number, module in enumerate(modules, start=1):
        result, problem = attacks.run_attack(module, "secure")
        if result is None:
            not_run += 1
            print(
                f"\n[{number}/{len(modules)}] {module.NAME}: NOT RUN\n      reason: {problem}"
            )
            continue
        ok, status = judge(result)
        passed, failed = passed + ok, failed + (not ok)
        print(f"\n[{number}/{len(modules)}] {result.attack}: {status}")
        print(f"      stopped by: {result.defense or 'nothing'}")
        for line in result.evidence:
            print(f"      - {line}")

    print(
        f"\nSUMMARY: {passed} of {len(modules)} attacks blocked by the expected defense"
        + (f", {failed} FAILED" if failed else "")
        + (f", {not_run} NOT RUN" if not_run else "")
    )
    if failed:
        return EXIT_MISMATCH
    return EXIT_UNREACHABLE if not_run else EXIT_MATCHED


def main():
    argparse.ArgumentParser(
        prog="verify_defenses.py", description=__doc__.splitlines()[0]
    ).parse_args()
    try:
        return verify()
    except ScopeError as error:
        print(f"REFUSED by scope guardrails: {error}")
        return EXIT_REFUSED


if __name__ == "__main__":
    sys.exit(main())
