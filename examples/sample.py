# Sample Python file showing governed and problematic suppressions.

import os  # noqa: F401 -- re-exported for backwards compatibility

# Blanket noqa (triggers warning):
value = os.getcwd()  # noqa

# Security suppression missing expiry and reason (triggers warnings):
assert value is not None  # nosec B101

# Governed security suppression:
# nosec B603 -- static command only (exp:2027-03-15, SEC-204, @bob)
STATUS = "ok"
