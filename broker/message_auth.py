"""Per-recipient HMAC for POST /message. Run once before Compose startup."""
import hmac
import os
import re
import secrets
from pathlib import Path

AGENTS = ("intake", "flight", "hotel", "summary")


def load(agent, directory=None):
    if agent not in AGENTS:
        raise ValueError("Unknown recipient")
    root = Path(directory or os.getenv("HMAC_DIR", "/run/secrets"))
    try:
        key = (root / ("hmac_" + agent)).read_bytes()
    except OSError:
        raise RuntimeError(f"Missing HMAC key for {agent}. Run python broker/message_auth.py") from None
    if len(key) != 32:
        raise RuntimeError(f"Invalid HMAC key for {agent}")
    return key


def load_all(directory=None):
    keys = {agent: load(agent, directory) for agent in AGENTS}
    if len(set(keys.values())) != len(keys):
        raise RuntimeError("Duplicate HMAC keys")
    return keys


def initialize(root):
    root.mkdir(mode=0o700, exist_ok=True)
    for agent in AGENTS:
        try:
            fd = os.open(root / ("hmac_" + agent), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            continue
        with os.fdopen(fd, "wb") as out:
            out.write(secrets.token_bytes(32))
    load_all(root)


def sign(key, agent, msg_id, body):
    mac = hmac.new(key, b"v1 POST /message", "sha256")
    for part in (agent.encode("ascii"), msg_id.encode("ascii"), body):
        mac.update(len(part).to_bytes(8, "big"))
        mac.update(part)
    return mac.hexdigest()


def verify(key, agent, msg_id, body, tag):
    if not msg_id or not msg_id.isascii() or not re.fullmatch("[0-9a-f]{64}", tag):
        return False
    return hmac.compare_digest(tag, sign(key, agent, msg_id, body))


if __name__ == "__main__":
    initialize(Path(__file__).resolve().parents[1] / ".hmac-keys")
