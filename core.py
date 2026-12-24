"""Tool logic. Each tool returns a list of (level, message) rows."""
import difflib, email, ipaddress, re, socket, statistics, time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from email import policy
from email.utils import parseaddr
from pathlib import Path
from urllib.parse import urlsplit

BRANDS = ("google", "paypal", "facebook", "microsoft", "apple", "amazon", "gcash",
          "netflix", "instagram", "github", "linkedin", "bdo", "bpi")
MAGIC = b"STG1"


def phishing(url):
    url = url.strip()
    parts = urlsplit(url if "://" in url else "http://" + url)
    host = (parts.hostname or "").rstrip(".")
    if not host:
        raise ValueError("Enter a URL.")
    rows = []
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = bool(re.fullmatch(r"(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+))*", host))
    if is_ip:
        rows.append(("ALERT", "Link uses an IP address instead of a domain name."))
    else:
        labels = host.split(".")
        size = 3 if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in (
            "com", "co", "org", "net", "gov", "edu") else 2
        name = labels[-size] if len(labels) >= size else labels[0]
        subs = labels[:-size]
        if len(subs) >= 3:
            rows.append(("WARN", f"Too many subdomains ({len(subs)})."))
        if not host.isascii() or "xn--" in host:
            rows.append(("ALERT", "Internationalized characters can imitate letters."))
        for brand in BRANDS:
            swapped = [name.translate(str.maketrans("0135", f"o{x}es"))
                       .replace("rn", "m").replace("vv", "w") for x in "li"]
            if name == brand:
                continue
            if brand in swapped or (len(brand) > 4 and difflib.SequenceMatcher(
                    None, name, brand).ratio() >= 0.8):
                rows.append(("ALERT", f"Domain looks like '{brand}' but is not."))
            elif brand in name.split("-") or brand in subs:
                rows.append(("WARN", f"Mentions '{brand}' but the domain is '{name}'."))
    if "@" in parts.netloc:
        rows.append(("ALERT", "Text before '@' hides the real destination."))
    if parts.scheme != "https":
        rows.append(("WARN", "Not using HTTPS."))
    if len(url) > 100:
        rows.append(("WARN", "Unusually long URL."))
    if host in ("bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly"):
        rows.append(("WARN", "Shortened link hides the destination."))
    return [("INFO", f"Host: {host}")] + (rows or [
        ("OK", "No common warning signs. This does not prove it is safe.")])


def logs(path, threshold):
    limit = int(threshold or 5)
    fails, users, breached = Counter(), {}, set()
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            found = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", line)
            if not found:
                continue
            ip = found.group()
            if re.search(r"fail|invalid (user|password|login)|denied| 401 | 403 ",
                         line, re.I):
                fails[ip] += 1
                user = re.search(r"for (?:invalid user )?(\S+) from", line)
                if user:
                    users.setdefault(ip, set()).add(user[1])
            elif fails[ip] >= limit and re.search(r"accepted|success", line, re.I):
                breached.add(ip)
    rows = [("INFO", f"Failed attempts: {sum(fails.values())}")]
    for ip, n in fails.most_common():
        if n >= limit:
            names = ", ".join(sorted(users.get(ip, []))[:5])
            rows.append(("WARN", f"{ip}: {n} failures. Users: {names or 'unknown'}"))
        if ip in breached:
            rows.append(("ALERT", f"{ip}: successful login AFTER repeated failures."))
    return rows if len(rows) > 1 else rows + [("OK", "No suspicious IP addresses.")]


def ports(host, spec, consent):
    if consent.strip().upper() != "YES":
        raise ValueError("Scan only devices you own or may test. Type YES to confirm.")
    wanted = set()
    for part in (spec or "1-1024").split(","):
        low, _, high = part.partition("-")
        wanted.update(range(int(low), int(high or low) + 1))
    if not wanted or min(wanted) < 1 or max(wanted) > 65535:
        raise ValueError("Ports must be from 1 to 65535.")
    address = socket.gethostbyname(host.strip() or "127.0.0.1")

    def probe(port):
        with socket.socket() as s:
            s.settimeout(0.5)
            return port if s.connect_ex((address, port)) == 0 else None

    with ThreadPoolExecutor(100) as pool:
        opened = [p for p in pool.map(probe, sorted(wanted)) if p]
    rows = [("INFO", f"Scanned {len(wanted)} TCP ports on {address}.")]
    for p in opened:
        try:
            service = socket.getservbyport(p)
        except OSError:
            service = "unknown"
        rows.append(("WARN", f"Port {p} is open ({service})."))
    return rows if opened else rows + [("OK", "No open ports found.")]


def headers(path):
    with open(path, "rb") as f:
        msg = email.message_from_binary_file(f, policy=policy.default)
    if not msg["From"]:
        raise ValueError("No From header. Is this a raw email or header file?")
    sender = parseaddr(str(msg["From"]))[1]
    domain = sender.rpartition("@")[2].lower()
    rows = [("INFO", f"From: {sender}"), ("INFO", f"Subject: {msg['Subject']}")]
    # Only the top result is from the receiving server; lower ones can be forged.
    auth = str(msg.get("Authentication-Results", "")).lower()
    for check in ("spf", "dkim", "dmarc"):
        found = re.search(rf"\b{check}=(\w+)", auth)
        result = found[1] if found else "missing"
        level = "OK" if result == "pass" else "ALERT" if "fail" in result else "WARN"
        rows.append((level, f"{check.upper()}: {result}"))
    for name in ("Return-Path", "Reply-To"):
        other = parseaddr(str(msg.get(name, "")))[1].rpartition("@")[2].lower()
        if other and other != domain:
            rows.append(("WARN", f"{name} domain '{other}' differs from '{domain}'."))
    rows.append(("INFO", "Route, oldest first:"))
    for i, hop in enumerate(reversed(msg.get_all("Received", [])), 1):
        rows.append(("INFO", f"  {i}. {' '.join(str(hop).split())}"))
    return rows


def hide(source, message, target):
    from PIL import Image
    if not target.lower().endswith(".png"):
        raise ValueError("The output name must end in .png")
    if Path(target).exists():
        raise ValueError("Output file exists. Choose a new name.")
    image = Image.open(source).convert("RGBA")
    data = message.encode("utf-8")
    payload = MAGIC + len(data).to_bytes(4, "big") + data
    pixels = bytearray(image.tobytes())
    if not data or len(payload) * 8 > len(pixels):
        raise ValueError("Message is empty or too long for this image.")
    for i, bit in enumerate(f"{b:08b}"[j] for b in payload for j in range(8)):
        pixels[i] = pixels[i] & 254 | int(bit)
    Image.frombytes("RGBA", image.size, bytes(pixels)).save(target, "PNG")
    return [("OK", f"Saved {len(data)} hidden bytes to {target}")]


def extract(source):
    from PIL import Image
    pixels = Image.open(source).convert("RGBA").tobytes()

    def take(start, count):
        return bytes(int("".join(str(p & 1) for p in pixels[i:i + 8]), 2)
                     for i in range(start * 8, (start + count) * 8, 8))

    size = int.from_bytes(take(4, 4), "big") if len(pixels) >= 64 else 0
    if take(0, 4) != MAGIC or size > len(pixels) // 8 - 8:
        raise ValueError("No hidden message found.")
    return [("OK", "Hidden message:"), ("INFO", take(8, size).decode("utf-8"))]


def traffic(seconds, consent):
    if consent.strip().upper() != "YES":
        raise ValueError("Monitor only your own network. Type YES to confirm.")
    from scapy.all import ARP, DNS, ICMP, IP, TCP, UDP, sniff
    duration = int(seconds or 30)
    if not 10 <= duration <= 600:
        raise ValueError("Use 10 to 600 seconds.")
    kinds, talkers, timeline = Counter(), Counter(), [0] * duration
    start = time.time()

    def count(packet):
        kind = next((n for layer, n in ((DNS, "DNS"), (TCP, "TCP"), (UDP, "UDP"),
                    (ICMP, "ICMP"), (ARP, "ARP")) if packet.haslayer(layer)), "Other")
        kinds[kind] += 1
        timeline[min(int(time.time() - start), duration - 1)] += 1
        if packet.haslayer(IP):
            talkers[packet[IP].src] += 1

    sniff(prn=count, store=False, timeout=duration)
    rows = [("INFO", f"Packets: {sum(kinds.values())} in {duration}s")]
    rows += [("INFO", f"  {k}: {n}") for k, n in kinds.most_common()]
    rows += [("INFO", f"Top sender {ip}: {n}") for ip, n in talkers.most_common(5)]
    limit = max(50, 3 * statistics.median(timeline))
    spikes = [("ALERT", f"Spike at second {i + 1}: {n} packets")
              for i, n in enumerate(timeline) if n > limit]
    return rows + (spikes or [("OK", "No unusual spikes.")])


# name, function, field labels. Labels containing "file" get a file picker.
TOOLS = [
    ("Phishing URL", phishing, ["URL to check"]),
    ("Log analyzer", logs, ["Log file", "Failure limit (default 5)"]),
    ("Port scanner", ports, ["Host (default this PC)", "Ports (default 1-1024)",
                             "Type YES if you may test it"]),
    ("Email headers", headers, ["Email or header file"]),
    ("Hide message", hide, ["PNG file", "Secret message", "Save as (name.png)"]),
    ("Extract message", extract, ["PNG file"]),
    ("Traffic monitor", traffic, ["Seconds (default 30)",
                                  "Type YES if this is your network"]),
]
