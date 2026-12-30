import os
import sys

# Ensure offline deterministic test defaults BEFORE any backend module imports.
# These only apply when the caller has not explicitly overridden them.
os.environ.setdefault("DATABASE_URL", "sqlite:///:memory:")
os.environ.setdefault("JWT_SECRET_KEY", "t9K4mR8wQ2vX6zB1nL5cF3jH7pY0dG8sA2eU9iO4kM")
os.environ.setdefault("SIEM_ENCRYPTION_KEY", "z7Q4wN8bV2xC5mK1pD6fS9gT3hJ0rL4yU8vE2aM6qP")
os.environ.setdefault("ORG_CREATION_SECRET", "OrgAdminSecret_9xP4mQ7vR2kL8nW5")

BACKEND_DIR = os.path.join(os.path.dirname(__file__), "backend")
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)
