#!/usr/bin/env python3
"""AnyRouter Auto Sign-In — standalone cross-platform CLI tool.

Signs in to AnyRouter (https://anyrouter.top) daily to collect rewards.
Features: auto WAF bypass, session caching, network retry, configurable via JSON.
"""
from __future__ import annotations

import json
import logging
import os
import re
import socket
import sys
import time
from pathlib import Path

import requests

__version__ = "1.0.0"

# ── Default paths ───────────────────────────────────────────────────
CONFIG_FILE = Path(__file__).parent / "config.json"
DATA_DIR = Path.home() / ".local" / "share" / "anyrouter-signin"
SESSION_FILE = DATA_DIR / "session.json"
LOG_FILE = DATA_DIR / "signin.log"

# ── Network & API ──────────────────────────────────────────────────
BASE_URL = "https://anyrouter.top"
NETWORK_WAIT_TIMEOUT = 60
NETWORK_POLL_INTERVAL = 5
RETRY_BACKOFFS = [10, 30, 60]
SIGNIN_TIMEOUT = 180

NETWORK_ERRORS = (
    requests.exceptions.ConnectionError,
    requests.exceptions.Timeout,
    socket.timeout,
    OSError,
)

API_ERRORS = (requests.exceptions.HTTPError,)

BROWSER_HEADERS = {
    "accept": "application/json, text/plain, */*",
    "accept-language": "zh-CN,zh;q=0.9,en;q=0.8",
    "cache-control": "no-store",
    "origin": BASE_URL,
    "sec-ch-ua": '"Not:A-Brand";v="99", "Microsoft Edge";v="145", "Chromium";v="145"',
    "sec-ch-ua-mobile": "?0",
    "sec-ch-ua-platform": '"macOS"',
    "sec-fetch-dest": "empty",
    "sec-fetch-mode": "cors",
    "sec-fetch-site": "same-origin",
    "user-agent": (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/145.0.0.0 Safari/537.36 Edg/145.0.0.0"
    ),
}

# ── WAF (acw_sc__v2) constants ────────────────────────────────────
_UNSBOX_TABLE = [
    7, 29, 35, 32, 34, 19, 31, 24, 10, 9,
    20, 39, 18, 25, 1, 6, 33, 22, 11, 23,
    26, 15, 16, 4, 17, 28, 14, 36, 3, 30,
    12, 27, 5, 37, 2, 40, 38, 8, 21, 13,
]
_XOR_KEY = "3000176000856006061501533003690027800375"

# ── UI helpers ─────────────────────────────────────────────────────
_C_RESET = "\033[0m"
_C_GREEN = "\033[38;5;76m"
_C_RED = "\033[38;5;160m"
_C_BLUE = "\033[38;5;33m"
_C_YELLOW = "\033[38;5;214m"
_C_DIM = "\033[38;5;244m"
_C_BOLD = "\033[1m"


def _tty() -> bool:
    return sys.stdout.isatty()


def ui_header():
    user = os.environ.get("USER", "?")
    host = os.uname().nodename
    print(
        f"{_C_BLUE}{_C_BOLD} AnyRouter Auto Sign-In{_C_RESET}\n"
        f"{_C_DIM}   {user}@{host}  {BASE_URL}{_C_RESET}\n"
        f"{_C_DIM}{'─' * 50}{_C_RESET}"
    )


def ui_step(msg: str):
    print(f"  {_C_BLUE}{_C_RESET} {msg}")


def ui_ok(msg: str):
    print(f"  {_C_GREEN}✔{_C_RESET} {msg}")


def ui_warn(msg: str):
    print(f"  {_C_YELLOW}!{_C_RESET} {msg}")


def ui_footer(success: bool, elapsed: float):
    print(f"{_C_DIM}{'─' * 50}{_C_RESET}")
    if success:
        print(f"{_C_GREEN}✔ 签到完成{_C_RESET}  {_C_DIM}({elapsed:.1f}s){_C_RESET}")
    else:
        print(f"{_C_RED}✘ 签到失败{_C_RESET}  {_C_DIM}({elapsed:.1f}s){_C_RESET}")


# ── Logging ────────────────────────────────────────────────────────
log = logging.getLogger("anyrouter")


def setup_logging():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    fmt = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(message)s", datefmt="%Y-%m-%d %H:%M:%S"
    )
    fh = logging.FileHandler(LOG_FILE, encoding="utf-8")
    fh.setFormatter(fmt)
    log.setLevel(logging.INFO)
    log.addHandler(fh)
    if not _tty():
        sh = logging.StreamHandler(sys.stdout)
        sh.setFormatter(fmt)
        log.addHandler(sh)


# ── Config ─────────────────────────────────────────────────────────
def load_config() -> dict:
    """Load config.json — must exist with 'username' and 'password'."""
    if not CONFIG_FILE.exists():
        raise RuntimeError(
            f"配置文件不存在: {CONFIG_FILE}\n"
            f"  请复制 config.example.json 为 config.json 并填写账号密码"
        )
    config = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
    if not config.get("username") or not config.get("password"):
        raise RuntimeError(f"请在 {CONFIG_FILE} 中填写 username 和 password")
    return config


# ── Network readiness ─────────────────────────────────────────────
def _network_ok() -> bool:
    try:
        socket.setdefaulttimeout(3)
        socket.getaddrinfo("anyrouter.top", 443)
        return True
    except (socket.gaierror, socket.timeout, OSError):
        return False


def wait_for_network():
    if _network_ok():
        return
    log.info("网络未就绪，等待连接...")
    if _tty():
        ui_step("等待网络连接...")
    deadline = time.monotonic() + NETWORK_WAIT_TIMEOUT
    while time.monotonic() < deadline:
        time.sleep(NETWORK_POLL_INTERVAL)
        if _network_ok():
            log.info("网络已就绪")
            if _tty():
                ui_ok("网络已连接")
            return
    raise RuntimeError(f"网络等待超时 ({NETWORK_WAIT_TIMEOUT}s)")


# ── WAF bypass ────────────────────────────────────────────────────
def _solve_acw_sc_v2(arg1: str) -> str:
    unshuffled = [""] * len(arg1)
    for i, ch in enumerate(arg1):
        unshuffled[_UNSBOX_TABLE[i] - 1] = ch
    arg2 = "".join(unshuffled)
    return "".join(
        format(int(arg2[i], 16) ^ int(_XOR_KEY[i], 16), "x")
        for i in range(len(arg2))
    )


def _handle_waf(sess: requests.Session, resp: requests.Response) -> bool:
    ct = resp.headers.get("content-type", "")
    if "text/html" not in ct:
        return False
    match = re.search(r"var\s+arg1='([0-9A-Fa-f]+)'", resp.text)
    if not match:
        return False
    arg1 = match.group(1)
    cookie_val = _solve_acw_sc_v2(arg1)
    log.info("WAF 绕过: arg1=%s..., acw_sc__v2=%s", arg1[:16], cookie_val)
    sess.cookies.set("acw_sc__v2", cookie_val)
    return True


def waf_post(sess: requests.Session, url: str, **kwargs) -> requests.Response:
    resp = sess.post(url, **kwargs)
    if _handle_waf(sess, resp):
        resp = sess.post(url, **kwargs)
    return resp


# ── Session persistence ───────────────────────────────────────────
def load_session(sess: requests.Session) -> int | None:
    if not SESSION_FILE.exists():
        return None
    try:
        data = json.loads(SESSION_FILE.read_text(encoding="utf-8"))
        for name, value in data["cookies"].items():
            sess.cookies.set(name, value)
        log.info("已加载本地 session (user_id=%s)", data["user_id"])
        return data["user_id"]
    except (json.JSONDecodeError, KeyError) as e:
        log.warning("本地 session 文件损坏: %s", e)
        return None


def save_session(sess: requests.Session, user_id: int):
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    data = {"cookies": dict(sess.cookies), "user_id": user_id}
    SESSION_FILE.write_text(json.dumps(data, indent=2), encoding="utf-8")
    log.info("Session 已保存")


def delete_session():
    if SESSION_FILE.exists():
        SESSION_FILE.unlink()
        log.info("Session 已删除")


# ── API calls ────────────────────────────────────────────────────
def sign_in(sess: requests.Session, user_id: int) -> bool:
    headers = {
        **BROWSER_HEADERS,
        "new-api-user": str(user_id),
        "referer": f"{BASE_URL}/console",
    }
    resp = waf_post(sess, f"{BASE_URL}/api/user/sign_in", headers=headers)
    log.info("签到响应: status=%s, body=%s", resp.status_code, resp.text[:200])
    resp.raise_for_status()
    body = resp.json()
    if body.get("success"):
        log.info("签到成功: %s", body.get("message", "OK"))
        return True
    log.warning("签到失败: %s", body.get("message") or body)
    return False


def login(sess: requests.Session, config: dict) -> int:
    username = config["username"]
    password = config["password"]
    headers = {
        **BROWSER_HEADERS,
        "content-type": "application/json",
        "new-api-user": "-1",
        "referer": f"{BASE_URL}/login",
    }
    resp = waf_post(
        sess,
        f"{BASE_URL}/api/user/login?turnstile=",
        headers=headers,
        json={"username": username, "password": password},
    )
    log.info("登录响应: status=%s, body=%s", resp.status_code, resp.text[:200])
    resp.raise_for_status()
    body = resp.json()
    if not body.get("success"):
        raise RuntimeError(f"登录失败: {body.get('message') or body}")
    user_id = body["data"]["id"]
    log.info("登录成功 (user_id=%s)", user_id)
    return user_id


# ── Core sign-in flow ────────────────────────────────────────────
def _do_signin(config: dict) -> tuple[bool, float]:
    t0 = time.monotonic()
    tty = _tty()
    sess = requests.Session()
    user_id = load_session(sess)

    # Try cached session first
    if user_id is not None:
        if tty:
            ui_step("使用缓存 session 签到...")
        try:
            if sign_in(sess, user_id):
                save_session(sess, user_id)
                elapsed = time.monotonic() - t0
                if tty:
                    ui_ok("签到成功（缓存 session）")
                return True, elapsed
        except API_ERRORS:
            log.warning("缓存 session 已过期/未授权，准备重新登录")
            if tty:
                ui_warn("缓存 session 已过期，准备重新登录...")
        except NETWORK_ERRORS:
            raise

    # Re-login
    if tty:
        ui_step("正在登录...")
    sess.cookies.clear()
    user_id = login(sess, config)
    save_session(sess, user_id)
    if tty:
        ui_ok(f"登录成功 (uid={user_id})")

    # Sign in after login
    if tty:
        ui_step("正在签到...")
    if not sign_in(sess, user_id):
        raise RuntimeError("登录后签到仍然失败")
    save_session(sess, user_id)
    elapsed = time.monotonic() - t0
    if tty:
        ui_ok("签到成功")
    return True, elapsed


# ── Main ─────────────────────────────────────────────────────────
def main():
    setup_logging()
    tty = _tty()
    t0 = time.monotonic()
    log.info("===== AnyRouter 签到开始 =====")

    if tty:
        ui_header()

    config = load_config()
    wait_for_network()

    last_err = None
    for attempt in range(1 + len(RETRY_BACKOFFS)):
        try:
            success, elapsed = _do_signin(config)
            total = time.monotonic() - t0
            if tty:
                ui_footer(True, total)
            return
        except NETWORK_ERRORS as e:
            last_err = e
            if attempt < len(RETRY_BACKOFFS):
                delay = RETRY_BACKOFFS[attempt]
                log.warning(
                    "网络异常 (%s)，%ds 后重试 (%d/%d)...",
                    e,
                    delay,
                    attempt + 1,
                    len(RETRY_BACKOFFS),
                )
                if tty:
                    ui_warn(
                        f"网络异常，{delay}s 后重试 "
                        f"({attempt + 1}/{len(RETRY_BACKOFFS)})"
                    )
                time.sleep(delay)
            else:
                log.error("网络异常，重试已耗尽: %s", e)

    raise RuntimeError(f"网络重试耗尽: {last_err}")


def cli():
    """Entry point with argument parsing."""
    import argparse

    parser = argparse.ArgumentParser(
        description="AnyRouter Auto Sign-In Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python anyrouter_signin.py              # Sign in now\n"
            "  python anyrouter_signin.py --clear      # Clear cached session\n"
            "  python anyrouter_signin.py --version    # Show version\n"
        ),
    )
    parser.add_argument(
        "--clear", action="store_true", help="Clear cached session and exit"
    )
    parser.add_argument(
        "--version", "-V", action="store_true", help="Show version and exit"
    )
    args = parser.parse_args()

    if args.version:
        print(f"anyrouter-signin v{__version__}")
        return

    if args.clear:
        delete_session()
        print("✔ 缓存 session 已清除")
        return

    try:
        main()
    except Exception as e:
        log.error("执行失败: %s", e)
        if _tty():
            ui_footer(False, 0)
        print(f"\n{_C_RED}✘ 错误: {e}{_C_RESET}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    cli()
