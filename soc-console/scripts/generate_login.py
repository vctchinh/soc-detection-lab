"""Prompt for the Console password and generate the login settings."""

from getpass import getpass
from pathlib import Path
import secrets
import sys
from tempfile import NamedTemporaryFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.passwords import password_hash


def main():
    env = Path.home() / "soc-console/env"
    try:
        lines = env.read_text(encoding="utf-8").splitlines()
    except OSError:
        sys.exit("Hãy tạo ~/soc-console/env từ env.example trước.")
    password = getpass("Mật khẩu SOC Console: ")
    if not 12 <= len(password) <= 512 or password != getpass("Nhập lại mật khẩu: "):
        sys.exit("Mật khẩu phải dài 12–512 ký tự và hai lần nhập cần trùng nhau.")
    updates = {"SOC_CONSOLE_PASSWORD_HASH": password_hash(password), "SOC_SESSION_SECRET": secrets.token_urlsafe(32)}
    content = [line for line in lines if line.split("=", 1)[0] not in updates]
    content.extend(f"{key}={value}" for key, value in updates.items())
    with NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n", dir=env.parent, delete=False) as stream:
        temp = Path(stream.name)
        stream.write("\n".join(content) + "\n")
    try:
        temp.chmod(0o600)
        temp.replace(env)
    finally:
        temp.unlink(missing_ok=True)
    print("Đã lưu hash mật khẩu và khóa phiên vào ~/soc-console/env.")


if __name__ == "__main__":
    main()
