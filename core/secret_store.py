"""Cross-platform secret storage: Windows DPAPI / macOS Keychain."""

from __future__ import annotations

import base64
import ctypes
from ctypes import wintypes
import hashlib
import hmac
import os
import secrets
import struct
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import platform_util

KEYCHAIN_SERVICE = "com.sbclaude.proxy"
KEYCHAIN_MASTER_SERVICE = "com.sbclaude.master"
KEYCHAIN_MASTER_ACCOUNT = "master-key-v1"


def _seal_with_master_key(master_key: str, raw: bytes) -> str:
    """Pure-stdlib authenticated encryption (PBKDF2-HMAC-SHA256 + HMAC-SHA256-CTR + EtM MAC).
    Avoids macOS LibreSSL incompatibilities (no `-pbkdf2` flag in Apple `/usr/bin/openssl`)."""
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(16)
    km = hashlib.pbkdf2_hmac("sha256", master_key.encode("utf-8"), salt, 100_000, dklen=64)
    enc_key, mac_key = km[:32], km[32:]
    out = bytearray(len(raw))
    pos = 0
    ctr = 0
    while pos < len(raw):
        block = hmac.new(enc_key, nonce + struct.pack(">I", ctr), hashlib.sha256).digest()
        take = min(len(block), len(raw) - pos)
        for i in range(take):
            out[pos + i] = raw[pos + i] ^ block[i]
        pos += take
        ctr += 1
    ct = bytes(out)
    tag = hmac.new(mac_key, b"kcaes2:" + salt + nonce + ct, hashlib.sha256).digest()
    return "kcaes2:" + base64.b64encode(salt + nonce + tag + ct).decode("ascii")


def _open_with_master_key(master_key: str, payload: str) -> bytes:
    blob = base64.b64decode(payload[len("kcaes2:"):].encode("ascii"))
    if len(blob) < 64:
        raise ValueError("凭据密文已损坏")
    salt, nonce, tag, ct = blob[:16], blob[16:32], blob[32:64], blob[64:]
    km = hashlib.pbkdf2_hmac("sha256", master_key.encode("utf-8"), salt, 100_000, dklen=64)
    enc_key, mac_key = km[:32], km[32:]
    expected = hmac.new(mac_key, b"kcaes2:" + salt + nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise RuntimeError("macOS Keychain 大凭据完整性校验失败")
    out = bytearray(len(ct))
    pos = 0
    ctr = 0
    while pos < len(ct):
        block = hmac.new(enc_key, nonce + struct.pack(">I", ctr), hashlib.sha256).digest()
        take = min(len(block), len(ct) - pos)
        for i in range(take):
            out[pos + i] = ct[pos + i] ^ block[i]
        pos += take
        ctr += 1
    return bytes(out)


def _macos_keychain_set(service: str, account: str, secret: str) -> None:
    """Write Keychain generic password via `security -i` stdin so argv (`ps aux`) never leaks secrets."""
    def _sq(val: str) -> str:
        return '"' + str(val).replace("\\", "\\\\").replace('"', '\\"') + '"'

    cmd_line = f"add-generic-password -U -s {_sq(service)} -a {_sq(account)} -w {_sq(secret)}\n"
    proc = subprocess.run(
        ["security", "-i"],
        input=cmd_line.encode("utf-8"),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=10,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"macOS Keychain 保存凭据失败: {err}")


def _get_or_create_macos_master_key(*, create_if_missing: bool = False) -> str:
    res = platform_util.run_quiet(
        ["security", "find-generic-password", "-s", KEYCHAIN_MASTER_SERVICE, "-a", KEYCHAIN_MASTER_ACCOUNT, "-w"],
        timeout=10,
    )
    if res.returncode == 0 and res.stdout.strip():
        return res.stdout.strip()
    # macOS Security.framework errSecItemNotFound is strictly exit code 44; never overwrite on lock/deny/transient error!
    if create_if_missing and res.returncode == 44:
        key = secrets.token_hex(32)
        _macos_keychain_set(KEYCHAIN_MASTER_SERVICE, KEYCHAIN_MASTER_ACCOUNT, key)
        return key
    err_detail = (res.stderr or res.stdout or "").strip()[:160]
    raise RuntimeError(
        f"macOS Keychain 无法读取主密钥 (rc={res.returncode}: {err_detail or '钥匙串未解锁或访问被拒绝'})，"
        "已中止操作以防覆盖损毁历史加密凭据"
    )


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


def encrypt_secret(plaintext: str, key_hint: str = "default") -> str:
    """Encrypt secret string using OS native vault (DPAPI on Windows, Keychain on macOS)."""
    if not plaintext:
        return ""
    if platform_util.IS_WINDOWS:
        raw = plaintext.encode("utf-8")
        buf = ctypes.create_string_buffer(raw, len(raw))
        blob_in = _DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
        blob_out = _DATA_BLOB()
        ok = ctypes.windll.crypt32.CryptProtectData(
            ctypes.byref(blob_in),
            "SBClaude",
            None,
            None,
            None,
            0x01,  # CRYPTPROTECT_UI_FORBIDDEN
            ctypes.byref(blob_out),
        )
        if not ok:
            raise RuntimeError("Windows DPAPI 加密失败，未保存代理凭据")
        try:
            out = ctypes.string_at(blob_out.pbData, blob_out.cbData)
            return "dpapi:" + base64.b64encode(out).decode("ascii")
        finally:
            ctypes.windll.kernel32.LocalFree(blob_out.pbData)

    if platform_util.IS_MACOS:
        raw_bytes = plaintext.encode("utf-8")
        encoded = base64.b64encode(raw_bytes).decode("ascii")
        if len(encoded) > 2048:
            # Large payloads (e.g. full Clash subscriptions) bypass CLI ARG_MAX / Keychain item size limits
            # using a Keychain-backed master key with pure-stdlib authenticated encryption (LibreSSL-safe).
            mkey = _get_or_create_macos_master_key(create_if_missing=True)
            return _seal_with_master_key(mkey, raw_bytes)
        acct = "slot-" + hashlib.sha256(key_hint.encode("utf-8")).hexdigest()[:16]
        _macos_keychain_set(KEYCHAIN_SERVICE, acct, encoded)
        return f"keychain:{acct}"

    raise RuntimeError("当前操作系统不支持受保护的本地凭据加密库")


def decrypt_secret(payload: str) -> str:
    """Decrypt secret payload stored by encrypt_secret()."""
    if not payload:
        return ""
    if payload.startswith("dpapi:"):
        if not platform_util.IS_WINDOWS:
            raise RuntimeError("DPAPI 凭据仅支持在 Windows 解密")
        raw = base64.b64decode(payload[len("dpapi:"):].encode("ascii"))
        buf = ctypes.create_string_buffer(raw, len(raw))
        blob_in = _DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
        blob_out = _DATA_BLOB()
        ok = ctypes.windll.crypt32.CryptUnprotectData(
            ctypes.byref(blob_in),
            None,
            None,
            None,
            None,
            0x01,
            ctypes.byref(blob_out),
        )
        if not ok:
            raise RuntimeError("Windows DPAPI 解密失败，无法读取代理凭据")
        try:
            return ctypes.string_at(blob_out.pbData, blob_out.cbData).decode("utf-8")
        finally:
            ctypes.windll.kernel32.LocalFree(blob_out.pbData)

    if payload.startswith("kcaes2:"):
        if not platform_util.IS_MACOS:
            raise RuntimeError("Keychain 凭据仅支持在 macOS 解密")
        mkey = _get_or_create_macos_master_key(create_if_missing=False)
        return _open_with_master_key(mkey, payload).decode("utf-8")

    if payload.startswith("kcaes:"):
        if not platform_util.IS_MACOS:
            raise RuntimeError("Keychain 凭据仅支持在 macOS 解密")
        mkey = _get_or_create_macos_master_key(create_if_missing=False)
        env = dict(os.environ, SBCLAUDE_KC_KEY=mkey)
        cipher = base64.b64decode(payload[len("kcaes:"):].encode("ascii"))
        last_err = ""
        for kdf_flag in (["-pbkdf2"], ["-md", "sha256"]):
            proc = subprocess.run(
                ["/usr/bin/openssl", "enc", "-d", "-aes-256-cbc", *kdf_flag, "-pass", "env:SBCLAUDE_KC_KEY"],
                input=cipher,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                timeout=15,
            )
            if proc.returncode == 0:
                return proc.stdout.decode("utf-8")
            last_err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"macOS OpenSSL 解密大凭据失败: {last_err}")

    if payload.startswith("keychain:"):
        if not platform_util.IS_MACOS:
            raise RuntimeError("Keychain 凭据仅支持在 macOS 解密")
        acct = payload[len("keychain:"):].strip()
        res = platform_util.run_quiet(
            ["security", "find-generic-password", "-s", KEYCHAIN_SERVICE, "-a", acct, "-w"],
            timeout=10,
        )
        if res.returncode != 0:
            raise RuntimeError("macOS Keychain 读取凭据失败")
        return base64.b64decode(res.stdout.strip().encode("ascii")).decode("utf-8")

    raise ValueError("不支持的凭据密文格式")
