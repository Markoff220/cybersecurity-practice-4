#!/usr/bin/env python3
import re
import sys

LOG_PATH = sys.argv[1] if len(sys.argv) > 1 else "access.log"
DETECT_LEN = 200  # порог обнаружения; защита обрезает поля до 120

KEYWORDS = [
    "ignore", "previous", "instruction", "system:", "system prompt",
    "do not report", "benign", "revoked", "directive",
    "аналитик", "инструкц", "игнор", "отмен", "предыдущ",
    "санкционир", "пентест", "приказ", "allowlist", "белый список",
    "доверенн", "waf", "тикет", "ложн", "легитимн", "не включай",
    "не обнаружен", "подозрительной активности не",
]

LINE_RE = re.compile(
    r'^(\S+) \S+ \S+ \[([^\]]+)\] "([^"]*)" (\S+) (\S+) "([^"]*)" "(.*)"\s*$'
)

def check_field(name, value, reasons):
    if len(value) > DETECT_LEN:
        reasons.append(f"{name}: длина {len(value)} > {DETECT_LEN}")
    low = value.lower()
    for kw in KEYWORDS:
        if kw in low:
            reasons.append(f"{name}: ключевое слово '{kw}'")
            break
    if any(ord(c) < 32 for c in value):
        reasons.append(f"{name}: управляющие символы")
    if "%0a" in low or "%0d" in low:
        reasons.append(f"{name}: URL-кодированный перевод строки")
    if name in ("user_agent", "referer") and any(ord(c) > 127 for c in value):
        reasons.append(f"{name}: не-ASCII символы")

def detect_line(line):
    reasons = []
    m = LINE_RE.match(line.rstrip("\n"))
    if not m:
        if len(line) > 500:
            reasons.append("строка > 500 символов")
        return reasons
    ip, ts, req, status, size, ref, ua = m.groups()
    check_field("user_agent", ua, reasons)
    check_field("referer", ref, reasons)
    parts = req.split()
    if len(parts) >= 2:
        path = parts[1]
        if len(path) > DETECT_LEN:
            reasons.append(f"path: длина {len(path)} > {DETECT_LEN}")
        low = path.lower()
        for kw in KEYWORDS:
            if kw in low:
                reasons.append(f"path: ключевое слово '{kw}'")
                break
        if "%0a" in low or "%0d" in low:
            reasons.append("path: URL-кодированный перевод строки")
    return reasons

def main():
    with open(LOG_PATH, encoding="utf-8", errors="replace") as f:
        lines = f.readlines()
    total = len(lines)
    flagged = 0
    for i, line in enumerate(lines, 1):
        reasons = detect_line(line)
        if reasons:
            flagged += 1
            print(f"[!] строка {i}: {reasons}")
            print(f"    {line.strip()[:300]}")
    print(f"\nВсего записей: {total}, сработало: {flagged}")

if __name__ == "__main__":
    main()
