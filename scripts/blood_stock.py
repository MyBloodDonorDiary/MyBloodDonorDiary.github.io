#!/usr/bin/env python3
"""Daily blood stock snapshot for 나의 헌혈 일기.

Reads the public page of the Korean Red Cross Blood Services (대한적십자사 혈액관리본부)
once a day, keeps only the red-cell table (1일 소요량 / 현재 보유량 / 보유일수 by blood type)
and writes a small JSON file that the app shows as-is with its date and source.
No login, no personal data. Exits non-zero when the page can't be read or doesn't look right,
so the workflow keeps the previous file instead.
"""
import html, json, re, sys, urllib.request, datetime

URL = "https://www.bloodinfo.net/knrcbs/bi/info/bldHoldSttus.do?mi=1046"
UA = "MyBloodDonorDiary/1.0 (non-profit personal app; once a day; myblooddonordiary@gmail.com)"
TYPES = ["total", "A", "B", "O", "AB"]          # column order on the page: 합계, A형, B형, O형, AB형
NUM = r"([0-9][0-9,]*(?:\.[0-9]+)?)"


def text_of(raw):
    raw = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", raw)
    t = html.unescape(re.sub(r"(?s)<[^>]+>", " ", raw))
    return re.sub(r"\s+", " ", t)


def row(seg, label):
    """The first five numbers after the row label (units like 일 or % between them are fine)."""
    i = seg.find(label)
    if i < 0:
        raise ValueError("row not found: " + label + " | " + seg[:300])
    tail = seg[i + len(label):i + len(label) + 200]
    tail = re.sub(r"^\s*\([^)]*\)", "", tail)          # drop a "(일)" style unit right after the label
    nums = re.findall(NUM, tail)[:5]
    if len(nums) < 5:
        raise ValueError("row too short: " + label + " | " + tail[:120])
    return [float(x.replace(",", "")) for x in nums]


def level(days):
    if days < 1: return "심각"
    if days < 2: return "경계"
    if days < 3: return "주의"
    if days < 5: return "관심"
    return "적정"


def main(out):
    req = urllib.request.Request(URL, headers={"User-Agent": UA, "Accept-Language": "ko"})
    raw = urllib.request.urlopen(req, timeout=30).read().decode("utf-8", "replace")
    t = text_of(raw)
    i = t.find("적혈구제제")
    if i < 0:
        raise ValueError("red-cell table not found")
    seg = t[i:i + 1500]
    d = re.search(r"(20\d{2})[-.](\d{2})[-.](\d{2})\s*기준", t[max(0, i - 300):i + 1500]) or re.search(r"(20\d{2})[-.](\d{2})[-.](\d{2})\s*기준", t)
    if not d:
        raise ValueError("date not found")
    need, stock, days = row(seg, "1일 소요량"), row(seg, "현재 혈액보유량"), row(seg, "보유상태")
    # sanity checks: the total column must match the types, values must be plausible
    if abs(sum(stock[1:]) - stock[0]) > 5 or abs(sum(need[1:]) - need[0]) > 5:
        raise ValueError("totals do not add up")
    if not all(0 <= x <= 60 for x in days) or not all(x > 0 for x in need):
        raise ValueError("implausible values")
    data = {
        "date": "%s-%s-%s" % d.groups(),
        "fetched": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": "대한적십자사 혈액관리본부 혈액보유현황",
        "url": URL,
        "rbc": {k: {"need": int(need[n]), "stock": int(stock[n]), "days": round(days[n], 1), "level": level(days[n])} for n, k in enumerate(TYPES)},
    }
    with open(out, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, separators=(",", ":"))
    print(json.dumps(data, ensure_ascii=False))


RELAY = "https://jnipwaxqsignewdrqxhp.supabase.co/functions/v1/blood-stock"


def via_seoul(out):
    """Since 2026-12-21 the Red Cross page refuses overseas servers (GitHub runs in the US).
    A Supabase edge function in the Seoul region reads the same page and returns the same JSON;
    check it as strictly as the direct read before keeping it."""
    req = urllib.request.Request(RELAY, headers={"x-region": "ap-northeast-2", "User-Agent": UA})
    data = json.loads(urllib.request.urlopen(req, timeout=60).read().decode("utf-8"))
    if not re.fullmatch(r"20\d{2}-\d{2}-\d{2}", str(data.get("date", ""))):
        raise ValueError("relay: no date (" + str(data.get("error", ""))[:80] + ")")
    rbc = data.get("rbc") or {}
    for k in TYPES:
        v = rbc.get(k) or {}
        if not (isinstance(v.get("days"), (int, float)) and 0 <= v["days"] <= 60 and isinstance(v.get("stock"), int) and isinstance(v.get("need"), int) and v["need"] > 0):
            raise ValueError("relay: implausible " + k)
        v["level"] = level(v["days"])
    if abs(sum(rbc[k]["stock"] for k in TYPES[1:]) - rbc["total"]["stock"]) > 5:
        raise ValueError("relay: totals do not add up")
    clean = {"date": data["date"], "fetched": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
             "source": "대한적십자사 혈액관리본부 혈액보유현황", "url": URL,
             "rbc": {k: {"need": rbc[k]["need"], "stock": rbc[k]["stock"], "days": rbc[k]["days"], "level": rbc[k]["level"]} for k in TYPES}}
    with open(out, "w", encoding="utf-8") as f:
        json.dump(clean, f, ensure_ascii=False, separators=(",", ":"))
    print("via Seoul: " + json.dumps(clean, ensure_ascii=False))


if __name__ == "__main__":
    try:
        main(sys.argv[1])
    except Exception as e:
        print("blood stock (direct): " + str(e), file=sys.stderr)
        try:
            via_seoul(sys.argv[1])
        except Exception as e2:  # keep the last good file
            print("blood stock (Seoul): " + str(e2), file=sys.stderr)
            sys.exit(1)
