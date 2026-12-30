#!/usr/bin/env python3
"""从 GitHub 公网运行器检查网站可用性，并在状态变化时发送纯文本邮件。

只使用 Python 标准库。正常路径不打印任何收件人、发件账号或口令。
"""

from __future__ import annotations

import argparse
import http.client
import ipaddress
import json
import os
import re
import smtplib
import socket
import ssl
import subprocess
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from email import policy
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from pathlib import Path
from urllib.parse import urljoin, urlsplit, urlunsplit

ROOT = Path(__file__).resolve().parent
TARGETS_FILE = ROOT / "targets.json"
STATE_FILE = ROOT / "state.json"
BEIJING = timezone(timedelta(hours=8))

MIN_BODY_BYTES = 128
MAX_BODY_BYTES = 512 * 1024
MAX_REDIRECTS = 8
PROBE_TIMEOUT_SECONDS = 30.0
RETRY_DELAY_SECONDS = 2.0
REMINDER_INTERVAL = timedelta(hours=4)
REDIRECT_STATUSES = {301, 302, 303, 307, 308}
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 "
    "ExternalAvailabilityMonitor/1.0"
)


class ProbeError(Exception):
    def __init__(self, message: str, hops: list[dict] | None = None, url: str | None = None):
        super().__init__(message)
        self.hops = hops or []
        self.url = url


def utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def iso_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_utc(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def redact(text: str) -> str:
    """避免异常文本把当前进程里的邮件配置带进公开日志。"""
    for name in ("EMAIL_PASS", "EMAIL_USER", "ALERT_TO"):
        value = os.environ.get(name, "")
        if value:
            text = text.replace(value, "<redacted>")
    return text


def describe_error(exc: BaseException) -> str:
    if isinstance(exc, ProbeError):
        return str(exc)
    if isinstance(exc, socket.gaierror):
        return f"域名解析失败：{exc}"
    if isinstance(exc, ssl.SSLCertVerificationError):
        return f"HTTPS 证书校验失败：{exc.verify_message or exc}"
    if isinstance(exc, ssl.SSLError):
        return f"TLS 握手失败：{exc.reason or exc}"
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "连接或读取超时"
    if isinstance(exc, ConnectionRefusedError):
        return "连接被拒绝"
    if isinstance(exc, ConnectionResetError):
        return "连接被重置"
    if isinstance(exc, http.client.HTTPException):
        return f"HTTP 响应异常：{type(exc).__name__}"
    return f"{type(exc).__name__}: {exc}"


def load_targets() -> list[dict]:
    targets = json.loads(TARGETS_FILE.read_text(encoding="utf-8"))
    if not isinstance(targets, list) or not targets:
        raise RuntimeError("targets.json 必须是非空数组")
    seen: set[str] = set()
    for target in targets:
        name, url = target.get("name"), target.get("url")
        if not name or not url or name in seen:
            raise RuntimeError("targets.json 中 name 必须唯一且非空，url 必须存在")
        seen.add(name)
        parts = urlsplit(url)
        if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
            raise RuntimeError(f"{name} 的 url 必须是无内嵌凭据的 https 地址")
    return targets


def extract_title(body: bytes, content_type: str) -> str:
    match = re.search(rb"<title[^>]*>(.*?)</title>", body[:65536], re.I | re.S)
    if not match:
        return ""
    raw = re.sub(rb"\s+", b" ", match.group(1)).strip()
    charset_match = re.search(r"charset\s*=\s*[\"']?([A-Za-z0-9._-]+)", content_type, re.I)
    candidates = [charset_match.group(1)] if charset_match else []
    candidates += ["utf-8", "gb18030"]
    for encoding in candidates:
        try:
            return raw.decode(encoding).strip()[:160]
        except (LookupError, UnicodeDecodeError):
            continue
    return raw.decode("utf-8", "replace").strip()[:160]


def request_once(url: str, deadline: float) -> tuple[int, dict[str, str], bytes, str, str]:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ProbeError("本次探测总超时", url=url)
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ProbeError("不支持的跳转地址", url=url)
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError as exc:
        raise ProbeError("跳转地址端口无效", url=url) from exc
    timeout = max(1.0, min(10.0, remaining))
    if parts.scheme == "https":
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            parts.hostname,
            port,
            timeout=timeout,
            context=ssl.create_default_context(),
        )
    else:
        conn = http.client.HTTPConnection(parts.hostname, port, timeout=timeout)
    try:
        conn.connect()
        if conn.sock is None:
            raise ProbeError("未能建立连接", url=url)
        peer = str(conn.sock.getpeername()[0])
        try:
            address = ipaddress.ip_address(peer)
        except ValueError as exc:
            raise ProbeError("无法确认对端为公网地址，已中止探测", url=url) from exc
        if not address.is_global:
            raise ProbeError("目标连接到非公网地址，可能是内网或零信任路径，已中止探测", url=url)
        request_target = urlunsplit(("", "", parts.path or "/", parts.query, ""))
        headers = {
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.6",
            "Accept-Encoding": "identity",
            "Connection": "close",
            "Cache-Control": "no-cache",
        }
        conn.request("GET", request_target, headers=headers)
        response = conn.getresponse()
        response_headers = {key.lower(): value for key, value in response.getheaders()}
        chunks: list[bytes] = []
        total = 0
        while total < MAX_BODY_BYTES:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ProbeError("读取响应超时", url=url)
            if conn.sock is not None:
                conn.sock.settimeout(max(0.5, min(timeout, remaining)))
            chunk = response.read(min(65536, MAX_BODY_BYTES - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        return response.status, response_headers, b"".join(chunks), peer, parts.scheme
    finally:
        conn.close()


def probe_attempt(target: dict, timeout: float = PROBE_TIMEOUT_SECONDS) -> dict:
    deadline = time.monotonic() + timeout
    current = target["url"]
    visited: set[str] = set()
    hops: list[dict] = []
    for _ in range(MAX_REDIRECTS + 1):
        if current in visited:
            raise ProbeError("重定向循环", hops=hops, url=current)
        visited.add(current)
        try:
            status, headers, body, peer, scheme = request_once(current, deadline)
        except ProbeError as exc:
            if not exc.hops:
                exc.hops = hops
            if not exc.url:
                exc.url = current
            raise
        except Exception as exc:
            raise ProbeError(describe_error(exc), hops=hops, url=current) from exc
        location = headers.get("location")
        hops.append(
            {
                "url": current,
                "status": status,
                "peer": peer,
                "scheme": scheme,
                "location": location,
            }
        )
        if status in REDIRECT_STATUSES:
            if not location:
                raise ProbeError(f"HTTP {status} 缺少 Location 跳转地址", hops=hops, url=current)
            next_url = urljoin(current, location)
            if urlsplit(next_url).scheme not in ("http", "https"):
                raise ProbeError("跳转到了不支持的协议", hops=hops, url=current)
            if len(hops) > MAX_REDIRECTS:
                raise ProbeError("重定向次数过多", hops=hops, url=current)
            current = next_url
            continue
        if not 200 <= status < 300:
            raise ProbeError(f"最终返回 HTTP {status}", hops=hops, url=current)
        if len(body) < MIN_BODY_BYTES:
            raise ProbeError(
                f"页面正文过短（{len(body)} 字节，HTTP {status}）", hops=hops, url=current
            )
        return {
            "ok": True,
            "name": target["name"],
            "start_url": target["url"],
            "final_url": current,
            "final_status": status,
            "hops": hops,
            "body_bytes": len(body),
            "title": extract_title(body, headers.get("content-type", "")),
        }
    raise ProbeError("重定向次数过多", hops=hops, url=current)


def probe_target(target: dict, attempts: int) -> dict:
    started = time.monotonic()
    last_error: ProbeError | None = None
    for attempt in range(1, attempts + 1):
        try:
            result = probe_attempt(target)
            result["attempts"] = attempt
            result["elapsed_ms"] = round((time.monotonic() - started) * 1000)
            return result
        except Exception as exc:
            if isinstance(exc, ProbeError):
                last_error = exc
            else:
                last_error = ProbeError(describe_error(exc), url=target["url"])
            if attempt < attempts:
                time.sleep(RETRY_DELAY_SECONDS)
    assert last_error is not None
    return {
        "ok": False,
        "name": target["name"],
        "start_url": target["url"],
        "error": str(last_error),
        "last_url": last_error.url or target["url"],
        "hops": last_error.hops,
        "attempts": attempts,
        "elapsed_ms": round((time.monotonic() - started) * 1000),
    }


def detect_egress_ip() -> str | None:
    for url in ("https://api.ipify.org", "https://ifconfig.me/ip"):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "ExternalAvailabilityMonitor/1.0"})
            with urllib.request.urlopen(request, timeout=8) as response:
                raw = response.read(80).decode("ascii", "ignore").strip()
            address = ipaddress.ip_address(raw)
            if address.is_global:
                return raw
        except Exception:
            continue
    return None


def default_state() -> dict:
    return {"version": 1, "targets": {}, "last_heartbeat_date": None}


def load_state() -> dict:
    if not STATE_FILE.exists():
        return default_state()
    state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
    if not isinstance(state, dict) or not isinstance(state.get("targets", {}), dict):
        raise RuntimeError("state.json 格式不正确，拒绝覆盖")
    state.setdefault("version", 1)
    state.setdefault("targets", {})
    state.setdefault("last_heartbeat_date", None)
    return state


def decide_events(results: list[dict], state: dict, now: datetime) -> dict[str, list[dict]]:
    events: dict[str, list[dict]] = {"new_down": [], "reminders": [], "recovered": []}
    for result in results:
        previous = state["targets"].get(result["name"], {})
        was_down = bool(previous.get("down"))
        if not result["ok"]:
            if not was_down:
                events["new_down"].append(result)
                continue
            last_alert = previous.get("last_alert_at")
            if not last_alert or now - parse_utc(last_alert) >= REMINDER_INTERVAL:
                events["reminders"].append(result)
        elif was_down:
            events["recovered"].append(result)
    return events


def route_text(result: dict) -> str:
    hops = result.get("hops") or []
    if not hops:
        return "未取得 HTTP 响应"
    return "；".join(f"{hop['url']} → HTTP {hop['status']}（公网对端 {hop['peer']}）" for hop in hops)


def status_line(result: dict) -> str:
    if result["ok"]:
        title = f"，页面标题《{result['title']}》" if result.get("title") else ""
        return (
            f"正常  {result['name']}  HTTP {result['final_status']}，"
            f"{result['elapsed_ms']} 毫秒，尝试 {result['attempts']} 次{title}"
        )
    return (
        f"异常  {result['name']}  {result['error']}，"
        f"{result['elapsed_ms']} 毫秒，已尝试 {result['attempts']} 次"
    )


def common_header(now: datetime, egress_ip: str | None) -> list[str]:
    beijing = now.astimezone(BEIJING).strftime("%Y-%m-%d %H:%M:%S")
    source = "GitHub Actions 公网运行器（非校园网、非零信任）"
    if egress_ip:
        source += f"，运行器公网出口 IP {egress_ip}"
    return [
        f"检查时间：{beijing} 北京时间（{now.strftime('%Y-%m-%d %H:%M:%S')} UTC）",
        f"检查来源：{source}",
        "探测规则：只连接公网 IP；最终必须返回 2xx 且页面正文不少于 128 字节。",
    ]


def build_event_email(
    events: dict[str, list[dict]],
    results: list[dict],
    now: datetime,
    egress_ip: str | None,
) -> tuple[str, str]:
    new_down, reminders, recovered = events["new_down"], events["reminders"], events["recovered"]
    failed_names = [item["name"] for item in new_down + reminders]
    if failed_names:
        subject = f"[网站外网异常] {'、'.join(failed_names)} 无法正常访问"
    else:
        subject = f"[网站外网恢复] {'、'.join(item['name'] for item in recovered)} 已恢复正常"
    lines = ["网站外网监控告警", ""]
    lines.extend(common_header(now, egress_ip))
    lines.append("")
    for title, items in (
        ("本次新发现无法访问", new_down),
        ("已持续无法访问（每 4 小时提醒）", reminders),
        ("本次已恢复", recovered),
    ):
        if not items:
            continue
        lines.append(f"{title}（{len(items)} 个）：")
        for item in items:
            if item["ok"]:
                lines.append(
                    f"- {item['name']}：已恢复，最终 HTTP {item['final_status']}，"
                    f"耗时 {item['elapsed_ms']} 毫秒"
                )
                lines.append(f"  访问路径：{route_text(item)}")
            else:
                lines.append(f"- {item['name']}：{item['error']}")
                lines.append(f"  访问路径：{route_text(item)}")
        lines.append("")
    lines.append("当前各站点状态：")
    for result in results:
        lines.append(f"- {status_line(result)}")
    lines.extend(
        [
            "",
            "说明：每 5 分钟检查一次；同一站点持续故障每 4 小时提醒一次，恢复后发送恢复通知。",
            "请检查公网域名解析、公网入口和站点服务；本邮件由自动监控发送。",
        ]
    )
    return subject, "\n".join(lines) + "\n"


def build_test_email(results: list[dict], now: datetime, egress_ip: str | None) -> tuple[str, str]:
    up = sum(1 for item in results if item["ok"])
    subject = f"[网站外网监控] 部署验证：当前 {up}/{len(results)} 个站点可从外网访问"
    lines = [
        "这是外网网站监控部署后的验证邮件，不是网站故障告警。",
        "",
    ]
    lines.extend(common_header(now, egress_ip))
    lines.append("")
    lines.append("当前外网检查结果：")
    for result in results:
        lines.append(f"- {status_line(result)}")
    lines.extend(
        [
            "",
            "后续检查：GitHub Actions 每 5 分钟执行一次；无法访问时发告警，恢复时发恢复通知。",
            "注意：这是 GitHub 公共 runner 的定时任务，平台负载高时可能晚启动几分钟，不是硬实时承诺。",
        ]
    )
    return subject, "\n".join(lines) + "\n"


def send_email(subject: str, body: str) -> None:
    host = os.environ.get("SMTP_HOST", "mail.jlth.edu.cn").strip()
    user = os.environ.get("EMAIL_USER", "").strip()
    password = os.environ.get("EMAIL_PASS", "")
    recipient = os.environ.get("ALERT_TO", "").strip()
    missing = [
        name
        for name, value in (
            ("EMAIL_USER", user),
            ("EMAIL_PASS", password),
            ("ALERT_TO", recipient),
        )
        if not value
    ]
    if missing:
        raise RuntimeError("邮件配置缺失：" + "、".join(missing))
    message = EmailMessage(policy=policy.SMTP)
    message["Subject"] = subject
    message["From"] = user
    message["To"] = recipient
    message["Date"] = formatdate(localtime=False)
    message["Message-ID"] = make_msgid(domain=user.rsplit("@", 1)[-1])
    message.set_content(body, subtype="plain", charset="utf-8")
    errors: list[str] = []
    try:
        with smtplib.SMTP_SSL(
            host, 465, timeout=25, context=ssl.create_default_context()
        ) as smtp:
            smtp.login(user, password)
            refused = smtp.send_message(message)
            if refused:
                raise RuntimeError("SMTP 服务器拒收收件人")
            print("EMAIL_ACCEPTED via=465 smtps")
            return
    except Exception as exc:
        errors.append(f"465: {type(exc).__name__}: {redact(str(exc))}")
    try:
        with smtplib.SMTP(host, 587, timeout=25) as smtp:
            smtp.ehlo()
            smtp.starttls(context=ssl.create_default_context())
            smtp.ehlo()
            smtp.login(user, password)
            refused = smtp.send_message(message)
            if refused:
                raise RuntimeError("SMTP 服务器拒收收件人")
            print("EMAIL_ACCEPTED via=587 starttls")
            return
    except Exception as exc:
        errors.append(f"587: {type(exc).__name__}: {redact(str(exc))}")
    raise RuntimeError("邮件发送失败：" + "；".join(errors))


def _git(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env.update({"GIT_TERMINAL_PROMPT": "0", "GIT_EDITOR": "true"})
    completed = subprocess.run(
        ["git", *args], cwd=ROOT, env=env, text=True, capture_output=True, check=False
    )
    if check and completed.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} 失败：{completed.stderr.strip()[-500:]}")
    return completed


def commit_and_push(message: str) -> None:
    if not (ROOT / ".git").exists():
        raise RuntimeError("state.json 已变化，但当前目录不是 git 工作区，无法持久化告警状态")
    status = _git("status", "--porcelain", "--", "state.json")
    if not status.stdout.strip():
        return
    _git("add", "--", "state.json")
    _git("commit", "-m", message)
    last_error = ""
    for attempt in range(3):
        pushed = _git("push", "origin", "HEAD:main", check=False)
        if pushed.returncode == 0:
            print("STATE_PUSHED to=origin/main")
            return
        last_error = (pushed.stderr or pushed.stdout).strip()[-500:]
        if attempt < 2:
            time.sleep(2 * (attempt + 1))
            pulled = _git("pull", "--rebase", "origin", "main", check=False)
            if pulled.returncode != 0:
                last_error += " | rebase: " + (pulled.stderr or pulled.stdout).strip()[-300:]
    raise RuntimeError("告警状态推送失败：" + redact(last_error))


def apply_events(
    state: dict,
    events: dict[str, list[dict]],
    now: datetime,
    egress_ip: str | None,
) -> None:
    stamp = iso_utc(now)
    for result in events["new_down"]:
        state["targets"][result["name"]] = {
            "down": True,
            "down_since": stamp,
            "last_alert_at": stamp,
            "last_alert_kind": "down",
        }
    for result in events["reminders"]:
        entry = state["targets"].setdefault(result["name"], {"down": True})
        entry.update(
            {
                "down": True,
                "last_alert_at": stamp,
                "last_alert_kind": "reminder",
            }
        )
    for result in events["recovered"]:
        entry = state["targets"].setdefault(result["name"], {})
        entry.update(
            {
                "down": False,
                "down_since": None,
                "last_recovered_at": stamp,
                "last_alert_at": stamp,
                "last_alert_kind": "recovered",
            }
        )
    state["last_egress_ip"] = egress_ip


def run(dry_run: bool, test_email: bool, attempts: int) -> int:
    targets = load_targets()
    now = utc_now()
    print(f"CHECK_START {iso_utc(now)} targets={len(targets)} attempts={attempts}")
    with ThreadPoolExecutor(max_workers=min(4, len(targets))) as pool:
        futures = [pool.submit(probe_target, target, attempts) for target in targets]
        results = [future.result() for future in futures]
    for result in results:
        print(f"RESULT {status_line(result)}")
        print(f"ROUTE {result['name']} {route_text(result)}")
    healthy = sum(1 for item in results if item["ok"])
    print(f"CHECK_RESULT healthy={healthy}/{len(results)}")

    egress_ip = detect_egress_ip()
    print(f"RUNNER_EGRESS_IP {egress_ip or 'unknown'}")
    if dry_run:
        print("DRY_RUN: 不发邮件、不修改 state.json")
        return 0
    if test_email:
        subject, body = build_test_email(results, now, egress_ip)
        send_email(subject, body)
        print("TEST_EMAIL_SENT; state.json 未修改")
        return 0

    state = load_state()
    events = decide_events(results, state, now)
    state_changed = False
    if any(events.values()):
        subject, body = build_event_email(events, results, now, egress_ip)
        send_email(subject, body)
        apply_events(state, events, now, egress_ip)
        state_changed = True
        print(
            "ALERT_EMAIL_SENT "
            f"new_down={len(events['new_down'])} reminders={len(events['reminders'])} "
            f"recovered={len(events['recovered'])}"
        )

    utc_day = now.astimezone(timezone.utc).strftime("%Y-%m-%d")
    if state.get("last_heartbeat_date") != utc_day:
        state["last_heartbeat_date"] = utc_day
        state["last_heartbeat_at"] = iso_utc(now)
        state["last_heartbeat_healthy"] = healthy
        state["last_heartbeat_total"] = len(results)
        state_changed = True

    if state_changed:
        state["updated_at"] = iso_utc(now)
        STATE_FILE.write_text(
            json.dumps(state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
        kinds: list[str] = []
        if events["new_down"]:
            kinds.append("alert:" + ",".join(item["name"] for item in events["new_down"]))
        if events["reminders"]:
            kinds.append("reminder:" + ",".join(item["name"] for item in events["reminders"]))
        if events["recovered"]:
            kinds.append("recovered:" + ",".join(item["name"] for item in events["recovered"]))
        if not kinds:
            kinds.append("heartbeat")
        commit_and_push(f"monitor: {'; '.join(kinds)} [{iso_utc(now)}]")
    else:
        print("STATE_UNCHANGED")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="外网网站可用性监控")
    parser.add_argument("--dry-run", action="store_true", help="只检查，不发邮件、不改状态")
    parser.add_argument("--test-email", action="store_true", help="发送一封部署验证邮件，不改告警状态")
    parser.add_argument(
        "--attempts",
        type=int,
        default=max(1, min(3, int(os.environ.get("PROBE_ATTEMPTS", "2")))),
        help="每个站点最多尝试次数（默认 2）",
    )
    args = parser.parse_args()
    try:
        return run(dry_run=args.dry_run, test_email=args.test_email, attempts=args.attempts)
    except Exception as exc:
        print("MONITOR_ERROR " + redact(str(exc)), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
