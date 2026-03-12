"""
signature_engine.py
Deterministic regex-based attack signature scanner.
Runs on every row's url_path + query_string + user_agent.
Returns a boolean mask and per-row signature hit dict.
All regexes are pre-compiled at module load time.
"""
import re
import math
from urllib.parse import unquote
from collections import Counter

import numpy as np
import pandas as pd


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def decode_url(s: str) -> str:
    """Double-decode URL encoding then lowercase. Handles %25xx double-encoding."""
    if not s:
        return ""
    try:
        s = unquote(unquote(s))
    except Exception:
        pass
    return s.lower()


# ---------------------------------------------------------------------------
# Pre-compiled signature library  (compiled ONCE at module load)
# ---------------------------------------------------------------------------

_SIGS: dict[str, re.Pattern] = {}

def _c(patterns: list[str]) -> re.Pattern:
    """Compile a list of patterns into a single case-insensitive alternation regex.
    Uses inline (?i) flag so it works correctly when patterns are joined."""
    return re.compile("(?i)(?:" + "|".join(patterns) + ")")

# --- Path Traversal / LFI ---
_SIGS["Path Traversal / LFI"] = _c([
    r"\.\./",          r"\.\.\\",
    r"%2e%2e",         r"\.\.%2f",
    r"%252e%252e",     r"%25252e",
    r"etc/passwd",     r"etc/shadow",
    r"proc/self",      r"proc/environ",
    r"/etc/",          r"/var/log",
    r"/windows/system32",
])

# --- SQL Injection ---
_SIGS["SQL Injection"] = _c([
    r"\b(select|union|insert|update|delete|drop|truncate|alter)\b",
    r"sleep\s*\(",      r"benchmark\s*\(",     r"waitfor\s+delay",
    r"or\s+1\s*=\s*1",  r"and\s+1\s*=\s*1",
    r"'--",             r";--",               r";\s*drop",        r";\s*select",
    r"0x[0-9a-f]{4,}",
    r"convert\s*\(",    r"cast\s*\(.*\bas\b",
    r"select\s*\(.*sleep",
    r"inforum.*listforumid.*select",
    r"'(\s*(or|and)\s*'.+'.+=.+'|\s*(or|and)\s*\d+=\d+)",  # OR/AND variants
    r"(%27|%22)(\s*(or|and))",  # URL-encoded quote + OR/AND
])

# --- Cross-Site Scripting (XSS) ---
_SIGS["Cross-Site Scripting (XSS)"] = _c([
    r"<script",         r"</script>",
    r"onerror\s*=",     r"onload\s*=",        r"onmouseover\s*=",
    r"javascript:",     r"vbscript:",
    r"alert\s*\(",      r"document\.cookie",  r"document\.location",
    r"eval\s*\(",       r"expression\s*\(",
    r"<img[^>]*onerror",r"<svg[^>]*onload",
    r"&#x",
    r"%3cscript",       # URL-encoded <script
    r"%3c.*%3e",        # encoded <...>
])

# --- OS Command Injection ---
_SIGS["OS Command Injection"] = _c([
    r";\s*(cat|ls|id|whoami|wget|curl|bash|sh|python|perl|ruby|nc|netcat)\b",
    r"\|\s*(cat|ls|id|whoami|bash|sh|cmd)\b",
    r"`[^`]+`",
    r"\$\([^)]+\)",
    r"&&\s*(cat|ls|id|whoami|wget|curl)\b",
    r"/bin/(bash|sh|dash|zsh|nc)\b",
    r"cmd\.exe",        r"powershell",
])

# --- SSRF ---
_SIGS["SSRF"] = _c([
    r"(url|uri|redirect|next|target|dest|src|href|action|path|returnurl)=https?://",
    r"127\.0\.0\.1",   r"127\.1\b",          r"0\.0\.0\.0",
    r"169\.254\.169\.254",
    r"192\.168\.\d{1,3}\.\d{1,3}",
    r"10\.\d{1,3}\.\d{1,3}\.\d{1,3}",
    r"\blocalhost\b",   r"::1",
    r"file:///",
])

# --- Recon / Scanner (URL portion only) ---
_SIGS_RECON_PATH = _c([
    r"\.env$",          r"\.git/config",      r"\.svn/entries",
    r"\.htaccess",      r"\.ds_store",        r"\.backup",
    r"\.(bak|sql|tar\.gz|zip)$",
    r"/wp-admin",       r"/phpmyadmin",
    r"/actuator/env",   r"/actuator/heapdump",
    r"/server-status",  r"/phpinfo\.php",
    r"/crossdomain\.xml",r"/robots\.txt",     r"/\.well-known",
])

# --- Recon / Scanner (user-agent portion only) ---
_SIGS_RECON_UA = _c([
    r"sqlmap", r"nikto", r"nmap", r"masscan", r"zgrab",
    r"dirbuster", r"gobuster", r"wfuzz", r"burpsuite", r"metasploit",
])

# --- Insecure Deserialization ---
_SIGS["Insecure Deserialization"] = _c([
    r"rO0AB",
    r"O:\d+:",
    r"__reduce__",      r"__import__",
    r"ysoserial",
])

# --- SSTI ---
_SIGS["SSTI"] = _c([
    r"\{\{.*?\}\}",
    r"\$\{.*?\}",
    r"<%=.*?%>",
    r"#\{.*?\}",
])


# ---------------------------------------------------------------------------
# Main scan function — vectorised
# ---------------------------------------------------------------------------

def scan(raw_df: pd.DataFrame) -> tuple[np.ndarray, dict]:
    """
    Scans all rows using vectorised pd.Series.str.contains.

    Returns
    -------
    signature_mask : np.ndarray bool, shape (N,)
        True = at least one signature matched.
    signature_hits : dict {row_idx: list[str]}
        Maps integer row index → list of matched attack category names.
        Only populated for rows where signature_mask is True.
    """
    url_path = raw_df.get("url_path", pd.Series([""] * len(raw_df))).fillna("")
    query    = raw_df.get("query_string", pd.Series([""] * len(raw_df))).fillna("")
    ua       = raw_df.get("user_agent", pd.Series([""] * len(raw_df))).fillna("")

    # Build a single scan-target column: decoded, lowercased, url+query+ua
    raw_target   = url_path + "?" + query + " " + ua
    # Apply double-decode vectorised via .apply (required for urllib.parse)
    scan_target  = raw_target.apply(decode_url)

    # -----------------------------------------------------------------------
    # Per-category vectorised boolean masks
    # -----------------------------------------------------------------------
    cat_masks: dict[str, np.ndarray] = {}

    for cat, pattern in _SIGS.items():
        cat_masks[cat] = scan_target.str.contains(pattern, regex=True, na=False).values

    # Recon is split: path mask + UA mask
    recon_path = scan_target.str.contains(_SIGS_RECON_PATH, regex=True, na=False).values
    recon_ua   = scan_target.str.contains(_SIGS_RECON_UA,   regex=True, na=False).values
    cat_masks["Recon / Scanner"] = recon_path | recon_ua

    # -----------------------------------------------------------------------
    # Build global signature_mask
    # -----------------------------------------------------------------------
    all_masks   = np.column_stack(list(cat_masks.values()))  # shape (N, n_cats)
    sig_mask    = all_masks.any(axis=1)                      # shape (N,)

    # -----------------------------------------------------------------------
    # Build per-row hit dict — only for flagged rows (avoids 200k iterations)
    # -----------------------------------------------------------------------
    cat_names    = list(cat_masks.keys())
    flagged_idx  = np.where(sig_mask)[0]
    signature_hits: dict[int, list[str]] = {}

    for i in flagged_idx:
        hit_categories = [cat_names[j] for j in range(len(cat_names)) if all_masks[i, j]]
        signature_hits[int(raw_df.index[i])] = hit_categories

    return sig_mask, signature_hits
