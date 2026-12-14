"""Cross-platform secret storage: Windows DPAPI / macOS Keychain."""

from __future__ import annotations

import base64
import ctypes
from ctypes import wintypes
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import platform_util

KEYCHAIN_SERVICE = "com.sbclaude.proxy"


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
        acct = "slot-" + hashlib.sha256(key_hint.encode("utf-8")).hexdigest()[:16]
        encoded = base64.b64encode(plaintext.encode("utf-8")).decode("ascii")
        res = platform_util.run_quiet(
            ["security", "add-generic-password", "-U", "-s", KEYCHAIN_SERVICE, "-a", acct, "-w", encoded],
            timeout=10,
        )
        if res.returncode != 0:
            raise RuntimeError(f"macOS Keychain 保存凭据失败: {res.stderr.strip()}")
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
