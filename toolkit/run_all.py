"""run_all.py - run all five attacks against BOTH demo apps and print one table.

    | Attack | vulnerable:5000 | secure:5001 |

EXPLOITED  = the attack worked.   BLOCKED = the attack failed.   NOT RUN = could not run.
The lesson is: EXPLOITED on vulnerable, BLOCKED on secure. Anything else is listed under
the table as UNEXPECTED. For the reason behind each BLOCKED, run verify_defenses.py.

Exit code 0 = every result matched the lesson, 1 = a result did not match, 2 = refused by
the scope guardrails, 3 = an attack could not run. There are no options.
Needs the containers running, plus Playwright and Chromium for the XSS and CSRF rows.
"""

import argparse
import sys

import attacks
from cli import EXIT_MATCHED
from cli import EXIT_MISMATCH
from cli import EXIT_REFUSED
from cli import EXIT_UNREACHABLE
from scope import TARGETS
from scope import ScopeError

MODES = ("vulnerable", "secure")
NOT_RUN = "NOT RUN"


def format_table(headers, rows):
    widths = [
        max(len(str(r[i])) for r in [headers] + rows)
        for i in range(len(headers))
    ]
    line = lambda cells: (
        "| " + " | ".join(str(c).ljust(w) for c, w in zip(cells, widths)) + " |"
    )
    divider = "|" + "|".join("-" * (w + 2) for w in widths) + "|"
    return "\n".join([line(headers), divider] + [line(r) for r in rows])


def run_everything():
    rows, unexpected, not_run = [], [], []
    for module in attacks.ATTACKS:
        print(f"running {module.NAME} ...", flush=True)
        cells = [module.NAME]
        for mode in MODES:
            result, problem = attacks.run_attack(module, mode)
            if result is None:
                cells.append(NOT_RUN)
                not_run.append(f"{module.NAME} on {mode}: {problem[:140]}")
            else:
                cells.append(result.label)
                if not result.matches_lesson:
                    unexpected.append(
                        f"{module.NAME} on {mode} was {result.label}"
                    )
        rows.append(cells)

    print(
        "\n"
        + format_table(["Attack"] + [f"{m}:{TARGETS[m]}" for m in MODES], rows)
    )
    print("\nLesson: EXPLOITED on vulnerable, BLOCKED on secure.")
    for text in unexpected:
        print(f"UNEXPECTED: {text}")
    for text in not_run:
        print(f"NOT RUN: {text}")
    total = len(rows) * len(MODES)
    good = total - len(unexpected) - len(not_run)
    print(f"SUMMARY: {good} of {total} results matched the lesson")
    if unexpected:
        return EXIT_MISMATCH
    return EXIT_UNREACHABLE if not_run else EXIT_MATCHED


def main():
    argparse.ArgumentParser(
        prog="run_all.py", description=__doc__.splitlines()[0]
    ).parse_args()
    print(
        "run_all.py: scope is 127.0.0.1 only, demo ports 5000 and 5001 (plus 5002 for the CSRF page)"
    )
    try:
        return run_everything()
    except ScopeError as error:
        print(f"REFUSED by scope guardrails: {error}")
        return EXIT_REFUSED


if __name__ == "__main__":
    sys.exit(main())
