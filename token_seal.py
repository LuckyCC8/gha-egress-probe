r"""转嫁节点↔本地之间的令牌回传密封（Leg C 传输层）。

节点在境外出口 IP 上铸出五列令牌后，必须把它们送回 zstep 本地做 Tier2/3 复铸验证。令牌原文
绝不能明文进 artifact／日志／命令行，故用一把只有节点与本地共享的传输密钥（对标 mimotion 的
`AES_KEY` + `encrypted_tokens.data` 回传形态）做对称密封：

- 密钥派生：`sha256(secret)[:16]` → AES-128 密钥；传输密钥与 Zepp 协议密钥（crypto.py 里那把
  固定值）无关，是独立的一把，只经环境变量注入、绝不写进代码或文件。
- 形态：随机 16 字节 IV 前置 + AES-128-CBC(PKCS#7) 密文，整体 base64url 编码成一行文本。
- `seal` 在节点侧调用，`unseal` 在本地 driver 调用，两者必须严格互逆。

本模块纯 stdlib + pycryptodome，不 import 任何 app.*，可原样拷到外部节点与 login_probe.py
同目录运行。
"""

from __future__ import annotations

import base64
import hashlib
import os

from Crypto.Cipher import AES

_BLOCK = AES.block_size


def _derive_key(secret: str) -> bytes:
    """把任意长度的传输口令收敛成 AES-128 密钥（16 字节）。"""
    return hashlib.sha256(secret.encode("utf-8")).digest()[:16]


def _pad(data: bytes) -> bytes:
    pad = _BLOCK - len(data) % _BLOCK
    return data + bytes([pad]) * pad


def _unpad(data: bytes) -> bytes:
    if not data:
        return data
    pad = data[-1]
    if 1 <= pad <= _BLOCK and data[-pad:] == bytes([pad]) * pad:
        return data[:-pad]
    return data


def seal(plaintext: str, secret: str) -> str:
    """密封：返回 `base64url(IV ‖ AES-CBC(plaintext))` 一行文本。IV 每次随机，密文不可重放比对。"""
    iv = os.urandom(_BLOCK)
    cipher = AES.new(_derive_key(secret), AES.MODE_CBC, iv)
    blob = iv + cipher.encrypt(_pad(plaintext.encode("utf-8")))
    return base64.urlsafe_b64encode(blob).decode("ascii")


def unseal(blob: str, secret: str) -> str:
    """解封：`seal` 的严格逆运算。密钥不符或密文被篡改会解出乱码并在 JSON 解析处失败。"""
    raw = base64.urlsafe_b64decode(blob.strip().encode("ascii"))
    iv, body = raw[:_BLOCK], raw[_BLOCK:]
    cipher = AES.new(_derive_key(secret), AES.MODE_CBC, iv)
    return _unpad(cipher.decrypt(body)).decode("utf-8")
