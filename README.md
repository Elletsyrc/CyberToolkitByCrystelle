# Cyber Toolkit

Defensive security tools with a window (GUI) and a colorful terminal (CLI), by Crystelle Villanueva.

| File | Purpose |
|---|---|
| `core.py` | Logic for all the tools |
| `gui.py` | Tkinter window |
| `cli.py` | Animated terminal menu |

## Setup and run

Requires Python 3.9 or newer.

    py -m pip install -r requirements.txt
    py gui.py
    py cli.py

The traffic monitor also needs [Npcap](https://npcap.com/) on Windows, and a terminal opened with **Run as administrator**.

## Tools

| Tool | Input | What you get |
|---|---|---|
| Phishing URL | A link | Lookalike domains, IP links, extra subdomains and other signs |
| Log analyzer | Server or login log with IPv4 addresses | Suspicious IPs and logins that succeeded after failures |
| Port scanner | Host and ports such as `22,80,8000-8100` | Open TCP ports |
| Email headers | `.eml` file or saved raw headers | SPF, DKIM, DMARC, mismatches and route |
| Hide / Extract message | Image and text | Message stored in a new PNG |
| Traffic monitor | Duration in seconds | Protocol counts, top senders and spikes |

## Limits and responsible use

- Scan and monitor only devices and networks you own or have permission to test.
- Phishing and spoofing results are warning signs, not proof. A clean result does not mean safe.
- Email results rely on the top `Authentication-Results` header added by the receiving server.
- Hidden messages are not encrypted, and resaving or compressing the image can destroy them.

## License

MIT. See `LICENSE`.
