"""attack_shell_injection.py - command injection through the admin partner ping tool.

Demonstrates (vulnerable, :5000): the ping tool builds a shell command from the typed IP
  address with shell=True, so  127.0.0.1; echo ATTACK-$((6*7))  runs a second command.
  The marker is harmless: only the shell can turn $((6*7)) into 42, so seeing ATTACK-42
  in the output proves the extra command really ran (the page also echoes the typed
  text, which still contains the literal $((6*7))).
Defense (secure, :5001): input must be a plain IPv4 address (ipaddress module), then the
  command runs from an argument list without a shell, with a timeout. The first check
  already rejects the payload, so no command is ever built.

Runs as the hardcoded demo admin. The injected command only prints a text marker.
"""

from cli import Result
from cli import TargetError
from cli import demo_login
from cli import form_post
from cli import main_guard
from cli import pre_text
from cli import preflight
from scope import ScopedSession

NAME = "Shell injection"
MARKER_OUTPUT = "ATTACK-42"
PAYLOAD = "127.0.0.1; echo ATTACK-$((6*7))"


def run(mode):
    preflight(ScopedSession(), mode)
    session = ScopedSession()
    if not demo_login(session, mode, "admin"):
        raise TargetError(
            "cannot log in as demo user admin; restart the containers to reset the data"
        )

    control = pre_text(
        form_post(
            session, mode, "/admin/ping", page="/admin/ping", target="127.0.0.1"
        ).text
    )
    reply = form_post(
        session, mode, "/admin/ping", page="/admin/ping", target=PAYLOAD
    )
    output = pre_text(reply.text)

    evidence = [
        f"control ping of 127.0.0.1 was accepted: {'Rejected' not in control}"
    ]
    if MARKER_OUTPUT in output:
        evidence.append(
            f"injected command ran: output contains {MARKER_OUTPUT!r}"
        )
        return Result(NAME, mode, True, evidence)
    if "Rejected" in output:
        evidence.append(f"payload {PAYLOAD!r} was rejected: {output.strip()!r}")
        return Result(
            NAME,
            mode,
            False,
            evidence,
            "blocked by IP validation (input is not a plain IPv4 address, no command was built)",
        )
    evidence.append(f"marker not found in output (HTTP {reply.status_code})")
    return Result(
        NAME, mode, False, evidence, "blocked, but the reason is not recognised"
    )


if __name__ == "__main__":
    main_guard(
        "attack_shell_injection.py",
        "Shell injection demo (admin partner ping)",
        run,
    )
