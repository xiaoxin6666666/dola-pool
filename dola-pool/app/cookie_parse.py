# -*- coding: utf-8 -*-
"""CK 文本解析：把各种形态的 cookie 文本统一成 Playwright 能吃的格式。

支持的输入形态：
  1. Playwright storageState JSON   {"cookies":[...],"origins":[...]}
  2. Cookie JSON 数组               [{"name":"SID","value":"...","domain":".google.com",...}]
  3. 浏览器扩展导出的 JSON 数组      （字段名可能是 expirationDate / sameSite:"no_restriction" 等）
  4. 简单 JSON 对象                 {"SID":"xxx","HSID":"yyy"}
  5. Cookie 头字符串                 "SID=xxx; HSID=yyy; ..."
  6. Netscape cookies.txt

解析结果统一成：
  {"name","value","domain","path","expires","httpOnly","secure","sameSite"}
"""
from __future__ import annotations

import json
import re
from typing import Optional, Tuple

from config import DEFAULT_COOKIE_DOMAIN

# 浏览器扩展常见写法 -> Playwright 认的写法
_SAMESITE_MAP = {
    "no_restriction": "None",
    "unspecified": None,
    "none": "None",
    "lax": "Lax",
    "strict": "Strict",
    "": None,
}


def _norm_samesite(raw) -> Optional[str]:
    if raw is None:
        return None
    key = str(raw).strip().lower()
    if key in _SAMESITE_MAP:
        return _SAMESITE_MAP[key]
    return None


def _norm_expires(raw) -> Optional[float]:
    """expires: 秒（Playwright 只认秒）。-1 / 0 / 空 = 会话 cookie。"""
    if raw is None or raw == "":
        return None
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return None
    if val <= 0:
        return None
    return val


def _norm_one(raw: dict, default_domain: str) -> Tuple[Optional[dict], Optional[str]]:
    """规范化单个 cookie；返回 (cookie, 问题说明)。"""
    name = str(raw.get("name") or raw.get("key") or "").strip()
    value = raw.get("value")
    if value is None:
        return None, f"跳过 {name or '(无名)'}: 没有 value"
    value = str(value)
    if not name:
        return None, "跳过一条: 没有 name"

    domain = str(raw.get("domain") or raw.get("host") or "").strip()
    note = None
    if not domain:
        domain = default_domain
        note = f"{name}: 原始 CK 没带 domain，按 {default_domain} 填"

    path = str(raw.get("path") or "/").strip() or "/"
    secure = bool(raw.get("secure", False))
    same_site = _norm_samesite(raw.get("sameSite") or raw.get("same_site"))
    http_only = bool(raw.get("httpOnly", raw.get("http_only", False)))

    # Playwright 要求：sameSite=None 必须 secure=True
    if same_site == "None" and not secure:
        secure = True
        note = (note + "；" if note else "") + f"{name}: sameSite=None 已自动补 secure"

    cookie = {
        "name": name,
        "value": value,
        "domain": domain,
        "path": path,
        "httpOnly": http_only,
        "secure": secure,
    }
    # ★ sameSite 为 None 时**整个键都不能传**：传 None 会被 Playwright 拒绝
    #   （BrowserContext.add_cookies: cookies[0].sameSite: expected one of (Strict|Lax|None)）
    #   实测这是最常见的注入失败原因 —— 大部分 cookie 根本不带 sameSite。
    if same_site is not None:
        cookie["sameSite"] = same_site
    exp = _norm_expires(raw.get("expires") or raw.get("expirationDate") or raw.get("expiry"))
    if exp is not None:
        cookie["expires"] = exp
    return cookie, note


def _from_cookie_header(text: str) -> list[dict]:
    out = []
    for part in re.split(r"[;\n]+", text):
        part = part.strip()
        if not part or "=" not in part:
            continue
        k, _, v = part.partition("=")
        out.append({"name": k.strip(), "value": v.strip()})
    return out


def _from_netscape(text: str) -> list[dict]:
    """Netscape cookies.txt：制表符分隔，# 开头是注释。"""
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) < 7:
            continue
        domain, _flag, path, secure, expires, name, value = parts[:7]
        out.append({
            "domain": domain,
            "path": path,
            "secure": str(secure).upper() == "TRUE",
            "expires": expires,
            "name": name,
            "value": value,
        })
    return out


def parse_cookie_text(text: str, default_domain: Optional[str] = None):
    """返回 (cookies, problems, kind)。"""
    default_domain = default_domain or DEFAULT_COOKIE_DOMAIN
    problems: list[str] = []
    text = (text or "").strip()
    if not text:
        return [], ["内容为空"], "empty"

    raw_list: list[dict] = []
    kind = "unknown"

    if text[0] in "[{":
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            return [], [f"看着像 JSON 但解析失败：{exc}"], "bad-json"
        if isinstance(data, dict) and isinstance(data.get("cookies"), list):
            raw_list, kind = data["cookies"], "storageState"
            if data.get("origins"):
                problems.append("注意：这份 storageState 里还带 origins(localStorage)，本版只处理 cookies")
        elif isinstance(data, list):
            raw_list, kind = data, "json-array"
        elif isinstance(data, dict):
            raw_list = [{"name": k, "value": v} for k, v in data.items()]
            kind = "json-map"
            problems.append("这是简单的 {名字:值} 形式，没有 domain/过期时间 —— 域已按默认值填，可能不完整")
        else:
            return [], ["JSON 结构不认识（既不是数组也不是 {cookies:[...]}）"], "bad-json"
    elif "Netscape" in text[:200] or "\t" in text.splitlines()[0] if text.splitlines() else False:
        raw_list, kind = _from_netscape(text), "netscape"
    else:
        lines = text.splitlines()
        looks_netscape = bool(lines) and ("Netscape" in text[:200] or "\t" in lines[0])
        if looks_netscape:
            raw_list, kind = _from_netscape(text), "netscape"
        else:
            raw_list, kind = _from_cookie_header(text), "cookie-header"
            problems.append("这是 Cookie 头形式（只有 name=value），没有 domain/过期时间 —— 域已按默认值填，可能不完整")

    cookies: list[dict] = []
    seen = set()
    for raw in raw_list:
        if not isinstance(raw, dict):
            continue
        cookie, note = _norm_one(raw, default_domain)
        if note:
            problems.append(note)
        if not cookie:
            continue
        key = (cookie["name"], cookie["domain"], cookie["path"])
        if key in seen:
            continue
        seen.add(key)
        cookies.append(cookie)

    if not cookies:
        problems.append("解析后一条 cookie 都没有")
    return cookies, problems, kind


def summarize(cookies: list[dict]) -> dict:
    """给页面的解析预览用。"""
    domains = {}
    names = []
    for c in cookies:
        domains[c["domain"]] = domains.get(c["domain"], 0) + 1
        if c["name"] not in names:
            names.append(c["name"])
    key_names = [n for n in names if n in ("SID", "HSID", "SSID", "SAPISID", "APISID",
                                           "__Secure-1PSID", "__Secure-3PSID")]
    return {
        "count": len(cookies),
        "domains": domains,
        "names": names,
        "has_google_login_cookie": bool(key_names),
        "key_cookies": key_names,
    }
