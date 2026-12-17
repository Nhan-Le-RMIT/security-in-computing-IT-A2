"""Pick the security functions for the current mode.

vulnerable.py and secure.py expose the same function names.
"""

from . import secure
from . import vulnerable


def get_security(mode):
    return vulnerable if mode == "vulnerable" else secure
