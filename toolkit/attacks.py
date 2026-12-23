"""The five attacks in one place, so run_all.py and verify_defenses.py share one copy of each.

Every attack module exposes NAME and run(mode) -> cli.Result.
"""

import attack_csrf
import attack_idor
import attack_shell_injection
import attack_sqli
import attack_xss
from cli import TargetError

ATTACKS = (
    attack_sqli,
    attack_shell_injection,
    attack_xss,
    attack_csrf,
    attack_idor,
)


def run_attack(module, mode):
    """Return (result, None), or (None, reason) if the attack could not run.

    "Could not run" means the app, the attacker page, Playwright or Chromium is missing.
    A ScopeError is deliberately NOT caught here: it must stop the whole run.
    """
    try:
        return module.run(mode), None
    except TargetError as error:
        return None, str(error)
