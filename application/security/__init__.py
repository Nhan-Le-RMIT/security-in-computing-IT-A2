from . import secure
from . import vulnerable


def get_security(mode):
    return vulnerable if mode == "vulnerable" else secure
