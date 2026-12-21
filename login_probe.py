r"""转嫁节点侧「真烧 ①」登录探针（Leg B）：在外部节点上独立跑 Zepp 登录①②③，并连打 ① 探每 IP 阈值。

这是转嫁方案「部署在外部免费节点上的那一半」的登录腿，用来回答两件 Leg A（出口 IP 分散度）
证明不了、却是成败关键的事：

1. **可达性/风控**：这些境外数据中心出口 IP（GH Actions runner 的 Azure/AWS 段）拿去打 Zepp
   北京 origin 的 ①，到底是被应用层正常受理、还是秒被 429/封——即「distinct ≠ clean」。
2. **每 IP 阈值**：Zepp ① 是纯 TCP 源 IP 硬计数器（每 IP 每窗口 10 次成功 ①、第 11 次 429），
   这条在境外 DC IP 上是否同样成立；多个并发 job（各自独立 IP）是否各自独立计数。

设计红线（与 zstep 探针脚本集一致）：
- 本文件**不 import 任何 app.\* 产品代码**，只依赖 httpx 与 pycryptodome，可原样拷到 VM/容器/
  GH runner 上 `pip install httpx pycryptodome` 后独立运行；登录报文（端点/头/AES 体）按
  backend/app/thirdparty 的 huami.py+endpoints.py+crypto.py 逐字复刻，改协议须两处同步。
- **口令与账号只从环境变量读，绝不进命令行、绝不打印**；令牌与 user_id 一律只打印 sha256 前 8 位
  指纹（`_fp`），原文不落 stdout/stderr、不入库、不进日志。
- 只跑到 ③（拿 app_token 即止）：不发设备查询、不发绑定、不发步数上报，零不可撤销写入。

用法（节点侧，通常由 CI workflow 调起）：

    export ZSTEP_PROBE_PASSWORD='...'          # 口令，勿写进任何文件
    python login_probe.py --account you@example.com --max-attempts 12
    python login_probe.py --account you@example.com --chain-only   # 只验可达性，不连打探阈值
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import pathlib
import re
import sys
import time
import urllib.request
import uuid
from urllib.parse import urlencode

import httpx
from Crypto.Cipher import AES

try:  # 平铺部署（与 token_seal.py 同目录，如 GH runner 上 `python login_probe.py`）
    from token_seal import seal
except ModuleNotFoundError:  # 仓库内以包路径运行
    from offload_node.token_seal import seal

# --- 协议常量：逐字复刻自 backend/app/thirdparty/crypto.py 与 endpoints.py -------------------
HM_AES_KEY = b"xeNtBVqzDc6tuNTh"
HM_AES_IV = b"MAAAYAAAAAAAAABg"
_BLOCK_SIZE = AES.block_size

ACCESS_CODE_URL = "https://api-user.zepp.com/v2/registrations/tokens"
LOGIN_TOKEN_URL = "https://account.zepp.com/v2/client/login"
APP_TOKEN_URL = "https://account-cn.zepp.com/v1/client/app_tokens"

APP_NAME = "com.xiaomi.hm.health"
APP_VERSION = "6.14.0"
APP_SOURCE = f"{APP_NAME}:{APP_VERSION}:50818"
APP_CV = f"50818_{APP_VERSION}"
COUNTRY_CODE = "CN"
USER_AGENT_ANDROID = f"MiFit{APP_VERSION} (M2007J1SC; Android 12; Density/2.75)"
USER_AGENT_IOS = "MiFit/5.3.0 (iPhone; iOS 14.7.1; Scale/3.00)"
REDIRECT_URI = "https://s3-us-west-2.amazonaws.com/hm-registration/successsignin.html"
GRANT_DN = (
    "account.zepp.com,api-user.zepp.com,api-mifit.zepp.com,api-watch.zepp.com,"
    "app-analytics.zepp.com,api-analytics.huami.com,auth.zepp.com"
)
APP_TOKEN_DN = "api-user.huami.com,api-mifit.huami.com,app-analytics.huami.com"

ACCESS_CODE_HEADERS = {
    "content-type": "application/x-www-form-urlencoded; charset=UTF-8",
    "user-agent": USER_AGENT_ANDROID,
    "app_name": APP_NAME,
    "appname": APP_NAME,
    "appplatform": "android_phone",
    "x-hm-ekv": "1",
    "hm-privacy-ceip": "true",
    "accept-language": "zh-CN",
    "cv": APP_CV,
    "v": "2.0",
}
GRANT_HEADERS = {
    "app_name": APP_NAME,
    "appname": APP_NAME,
    "accept-language": "zh-CN",
    "cv": APP_CV,
    "v": "2.0",
    "appplatform": "android_phone",
    "content-type": "application/x-www-form-urlencoded; charset=UTF-8",
}
APP_TOKEN_HEADERS = {"user-agent": USER_AGENT_IOS}

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_ACCESS_PATTERN = re.compile(r"(?<=access=)[^&]+")
_PHONE_PATTERN = re.compile(r"1[3-9][0-9]{9}")
_EGRESS_SOURCES = ("https://api.ipify.org", "https://ipapi.co/ip/")
PASSWORD_ENV = "ZSTEP_PROBE_PASSWORD"
TRANSPORT_KEY_ENV = "ZSTEP_TOKEN_TRANSPORT_KEY"


def _fp(value: str | None) -> str:
    """令牌/账号一律只以 sha256 前 8 位指纹出现，原文绝不打印。"""
    if not value:
        return "-"
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:8]


def _encrypt_login_body(plaintext: bytes) -> bytes:
    """AES-128-CBC + PKCS#7，固定 IV，返回裸密文（不带 IV 前缀、不 base64）。"""
    pad = _BLOCK_SIZE - len(plaintext) % _BLOCK_SIZE
    return AES.new(HM_AES_KEY, AES.MODE_CBC, HM_AES_IV).encrypt(plaintext + bytes([pad]) * pad)


def _discover_egress(timeout: float) -> str:
    """发现本节点当前出口 IP（只读公共回显源，不碰 Zepp）。"""
    for source in _EGRESS_SOURCES:
        try:
            req = urllib.request.Request(source, headers={"user-agent": "zstep-login-probe/1.0"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                text = resp.read(256).decode("utf-8", "replace").strip()
            if text:
                return text.splitlines()[0].strip()
        except OSError:
            continue
    return "unknown"


def _is_phone(account: str) -> bool:
    return _PHONE_PATTERN.fullmatch(account) is not None


async def _fire_access_code(client: httpx.AsyncClient, account: str, password: str) -> dict:
    """步骤①：账号口令换 access_code。返回 {status, ok, access_fp, rate_limited}。"""
    phone = _is_phone(account)
    form = {
        "emailOrPhone": f"+86{account}" if phone else account,
        "password": password,
        "state": "REDIRECTION",
        "client_id": "HuaMi",
        "country_code": COUNTRY_CODE,
        "token": "access",
        "redirect_uri": REDIRECT_URI,
    }
    cipher = _encrypt_login_body(urlencode(form).encode())
    headers = ACCESS_CODE_HEADERS | {"x-request-id": str(uuid.uuid4())}
    resp = await client.post(ACCESS_CODE_URL, headers=headers, content=cipher)
    location = resp.headers.get("Location", "") if resp.status_code in _REDIRECT_STATUSES else ""
    match = _ACCESS_PATTERN.search(location)
    return {
        "status": resp.status_code,
        "ok": bool(match),
        "access_fp": _fp(match.group(0) if match else None),
        "rate_limited": resp.status_code == 429,
        # 原文只在内存里传给 ②，_run_chain 会 pop 掉后再存证据，绝不打印/入库。
        "_access": match.group(0) if match else None,
    }


async def _grant_login_tokens(client: httpx.AsyncClient, access_code: str, phone: bool) -> dict:
    """步骤②：access_code 换 login_token（同时带回 app_token 与 user_id）。"""
    app_device_id = uuid.uuid4().hex.upper()
    body = {
        "allow_registration=": "false",
        "app_name": APP_NAME,
        "app_version": APP_VERSION,
        "code": access_code,
        "country_code": COUNTRY_CODE,
        "device_id": app_device_id,
        "device_model": "phone" if phone else "android_phone",
        "grant_type": "access_token",
        "third_name": "huami_phone" if phone else "email",
    }
    if not phone:
        body |= {"dn": GRANT_DN, "lang": "zh_CN", "os_version": "1.5.0", "source": APP_SOURCE}
    headers = GRANT_HEADERS | {"x-request-id": str(uuid.uuid4())}
    resp = await client.post(LOGIN_TOKEN_URL, headers=headers, data=body)
    payload = _json(resp)
    info = payload.get("token_info") if isinstance(payload, dict) else None
    ok = (
        isinstance(payload, dict)
        and payload.get("result") == "ok"
        and isinstance(info, dict)
        and bool(info.get("login_token"))
        and bool(info.get("user_id"))
    )
    return {
        "status": resp.status_code,
        "ok": ok,
        "result": payload.get("result") if isinstance(payload, dict) else None,
        "login_fp": _fp(info.get("login_token") if isinstance(info, dict) else None),
        "userid_fp": _fp(str(info.get("user_id")) if isinstance(info, dict) else None),
        # 以下三项是原始值，_run_chain 会 pop 出来只喂给 --emit-tokens 密封，绝不打印。
        "login_token": info.get("login_token") if ok else None,
        "user_id_raw": str(info.get("user_id")) if ok else None,
        "app_device_id": app_device_id,
    }


async def _grant_app_token(client: httpx.AsyncClient, login_token: str) -> dict:
    """步骤③：login_token 换 app_token（login_token 只在查询串，绝不打印 URL）。"""
    params = {"app_name": APP_NAME, "dn": APP_TOKEN_DN, "login_token": login_token}
    resp = await client.get(APP_TOKEN_URL, headers=APP_TOKEN_HEADERS, params=params)
    payload = _json(resp)
    info = payload.get("token_info") if isinstance(payload, dict) else None
    app_token = info.get("app_token") if isinstance(info, dict) else None
    ok = isinstance(payload, dict) and payload.get("result") == "ok" and bool(app_token)
    return {
        "status": resp.status_code,
        "ok": ok,
        "result": payload.get("result") if isinstance(payload, dict) else None,
        "app_fp": _fp(app_token if isinstance(app_token, str) else None),
        # 原始 app_token：_run_chain 会 pop 出来只喂给 --emit-tokens 密封，绝不打印。
        "app_token_raw": app_token if (ok and isinstance(app_token, str)) else None,
    }


def _json(resp: httpx.Response) -> object:
    try:
        return resp.json()
    except ValueError:
        return None


def _emit_tokens(args: argparse.Namespace, raw: dict | None) -> None:
    """把节点铸出的五列原始令牌密封回传：只在 --emit-tokens 时落盘，原文绝不打印。

    传输密钥只从 TRANSPORT_KEY_ENV 读；未设则不落盘（宁可不回传，也不明文落盘）。
    """
    if not args.emit_tokens:
        return
    if raw is None:
        print("链路未成功：无令牌可回传，跳过 --emit-tokens", file=sys.stderr)
        return
    key = os.environ.get(TRANSPORT_KEY_ENV, "")
    if not key:
        print(f"未设置 {TRANSPORT_KEY_ENV}：令牌不落盘（回传跳过）", file=sys.stderr)
        return
    blob = seal(json.dumps(raw, ensure_ascii=False), key)
    pathlib.Path(args.emit_tokens).write_text(blob + "\n", encoding="utf-8")
    print(f"已回传令牌密文 → {args.emit_tokens}（blob_fp={_fp(blob[:32])}）；原文不落盘、不打印")


async def _run_chain(client: httpx.AsyncClient, account: str, password: str) -> dict:
    """跑完整 ①②③ 一次，返回各步证据；任一步失败即停，不再发后续步骤。

    成功时在 `_raw` 里带回五列原始令牌（access/login/app_token + user_id + app_device_id + phone），
    仅供 --emit-tokens 密封回传；`_raw` 绝不被打印，_probe 会 pop 掉后再存证据。
    """
    step1 = await _fire_access_code(client, account, password)
    access_code = step1.pop("_access")
    out: dict = {
        "step1": step1,
        "step2": None,
        "step3": None,
        "chain_ok": False,
        "fires": 1,
        "_raw": None,
    }
    print(
        f"  ① access_code: HTTP {step1['status']} ok={step1['ok']} "
        f"access_fp={step1['access_fp']} rate_limited={step1['rate_limited']}"
    )
    if not step1["ok"] or access_code is None:
        return out
    step2 = await _grant_login_tokens(client, access_code, _is_phone(account))
    login_token = step2.pop("login_token", None)
    user_id_raw = step2.pop("user_id_raw", None)
    app_device_id = step2.pop("app_device_id", None)
    out["step2"] = step2
    print(
        f"  ② login_token: HTTP {step2['status']} ok={step2['ok']} result={step2['result']} "
        f"login_fp={step2['login_fp']} userid_fp={step2['userid_fp']}"
    )
    if not step2["ok"] or not login_token:
        return out
    step3 = await _grant_app_token(client, login_token)
    app_token_raw = step3.pop("app_token_raw", None)
    out["step3"] = step3
    print(
        f"  ③ app_token:   HTTP {step3['status']} ok={step3['ok']} result={step3['result']} "
        f"app_fp={step3['app_fp']}"
    )
    out["chain_ok"] = bool(step3["ok"])
    if out["chain_ok"] and app_token_raw:
        out["_raw"] = {
            "access_token": access_code,
            "login_token": login_token,
            "app_token": app_token_raw,
            "user_id": user_id_raw,
            "app_device_id": app_device_id,
            "phone": _is_phone(account),
        }
    return out


async def _threshold_loop(
    client: httpx.AsyncClient, account: str, password: str, max_attempts: int, start: int
) -> dict:
    """连打 ① 探每 IP 阈值：从 start 起计数，直到命中 429 或打满 max_attempts。"""
    first_429_at = None
    statuses: list[int] = []
    fired = 0
    for attempt in range(start, max_attempts + 1):
        step1 = await _fire_access_code(client, account, password)
        fired += 1
        statuses.append(step1["status"])
        print(f"  ① 阈值探测 attempt={attempt}: HTTP {step1['status']} ok={step1['ok']}")
        if step1["rate_limited"] and first_429_at is None:
            first_429_at = attempt
            break
        await asyncio.sleep(1.0)
    return {"first_429_at": first_429_at, "statuses": statuses, "fired": fired}


async def _probe(args: argparse.Namespace, password: str) -> int:
    egress = await asyncio.to_thread(_discover_egress, 10.0)
    acct_fp = _fp(args.account)
    print(
        f"EVIDENCE node={args.node} egress_ip={egress} acct_fp={acct_fp} "
        f"max_attempts={args.max_attempts} ts={int(time.time())}"
    )
    # trust_env=False：不读环境代理，出口就是本节点自身 IP，正是要测的对象。
    async with httpx.AsyncClient(trust_env=False, follow_redirects=False, timeout=20.0) as client:
        chain = await _run_chain(client, args.account, password)
        _emit_tokens(args, chain.pop("_raw", None))
        verdict = {
            "node": args.node,
            "egress_ip": egress,
            "acct_fp": acct_fp,
            "chain_ok": chain["chain_ok"],
            "step1_status": chain["step1"]["status"],
            "step1_rate_limited": chain["step1"]["rate_limited"],
            "fires": chain["fires"],
            "tokens_emitted": bool(args.emit_tokens and chain["chain_ok"]),
        }
        if args.chain_only:
            print(f"VERDICT {verdict}（--chain-only：未连打探阈值）")
            return 0 if chain["chain_ok"] else 1
        thr = await _threshold_loop(
            client, args.account, password, args.max_attempts, start=chain["fires"] + 1
        )
        verdict["first_429_at"] = thr["first_429_at"]
        verdict["total_fires"] = chain["fires"] + thr["fired"]
        verdict["statuses"] = chain["step1"]["status"], *thr["statuses"]
        print(f"VERDICT {verdict}")
        return 0 if chain["chain_ok"] else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="login_probe.py")
    parser.add_argument("--account", required=True, help="运动平台登录账号（邮箱或手机号）")
    parser.add_argument("--node", default="node", help="本节点标签，仅用于 EVIDENCE 行区分")
    parser.add_argument(
        "--max-attempts", type=int, default=12, help="① 阈值探测的最大打击次数（含链路里的 ①）"
    )
    parser.add_argument(
        "--chain-only", action="store_true", help="只跑 ①②③ 验可达性，不连打探每 IP 阈值"
    )
    parser.add_argument(
        "--emit-tokens",
        default=None,
        metavar="PATH",
        help="链路成功后把五列原始令牌用 ZSTEP_TOKEN_TRANSPORT_KEY 密封写入该路径供本地复铸；"
        "原文绝不打印。Leg C 通常与 --chain-only 同用，只烧一次 ①",
    )
    args = parser.parse_args(argv)
    if args.max_attempts < 1 or args.max_attempts > 30:
        parser.error("--max-attempts 应在 1~30 之间")
    password = os.environ.get(PASSWORD_ENV, "")
    if not password:
        print(f"未设置 {PASSWORD_ENV}：不发起任何请求", file=sys.stderr)
        return 2
    try:
        return asyncio.run(_probe(args, password))
    except KeyboardInterrupt:
        print("已中止：不重试", file=sys.stderr)
        return 130
    except Exception as exc:
        print(f"探针异常: {type(exc).__name__}（不打印异常原文）；不重试", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
