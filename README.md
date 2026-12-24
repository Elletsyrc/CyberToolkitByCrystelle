![Cyber Toolkit](docs/banner.svg)

# Cyber Toolkit

Defensive security tools written in Python, with a window (GUI) and a colorful terminal (CLI). Created by **Crystelle Villanueva**.

[Screenshots](#screenshots) | [Setup](#setup) | [Using the app](#using-the-app) | [Tool guide](#tool-guide) | [Troubleshooting](#troubleshooting) | [Disclaimer](#disclaimer)

![Tools](docs/tools.svg)

## Screenshots

### GUI
![GUI phishing check](docs/gui.png)

### CLI
![CLI phishing check](docs/cli.png)

## How it works
![Workflow](docs/how-it-works.svg)

| File | Purpose |
|---|---|
| `core.py` | The logic of every tool |
| `gui.py` | Tkinter window |
| `cli.py` | Animated terminal menu |

## Setup

1. Install Python 3.9 or newer.
2. Open a terminal in this folder and run `py -m pip install -r requirements.txt`.
3. For the traffic monitor on Windows, install [Npcap](https://npcap.com/) and open the terminal with **Run as administrator**.

On macOS or Linux use `python3` in a virtual environment. Traffic monitoring needs root access.

## Using the app

- **GUI:** `py gui.py`. Choose a tab, fill in the fields, click **Run tool**. **Save report** writes the results to a text file.
- **CLI:** `py cli.py`. Type a tool number and answer each prompt. Press Enter to accept a default or skip saving. `0` exits.

| Label | Meaning |
|---|---|
| ALERT | Strong warning sign or an error |
| WARN | Worth checking |
| OK | The check passed |
| INFO | Details |

## Tool guide

### 1. Phishing URL detector
Paste the full link, including `http://` or `https://`, without opening it. It flags IP addresses, lookalikes of a small brand list, 3 or more subdomains, non-English characters, `@` tricks, missing HTTPS, very long links and some shorteners.

Example: `http://paypa1.com`. An OK result does not prove a link is safe.

### 2. Log analyzer
Choose a text log and set the failure limit (default 5). It reports IPv4 addresses that reach the limit, the usernames tried, and any successful login that follows. It counts across the whole file, not within a time window.

Example log line: `Failed password for admin from 203.0.113.5 port 22`

### 3. Port scanner
Enter a host (default: this PC) and ports such as `22,80,8000-8100` (default `1-1024`), then type `YES`. It tries a TCP connection to each port. An open port is not automatically a problem; check which program uses it. UDP is not scanned.

### 4. Email header analyzer
Load an `.eml` file or a text file of raw headers. In Gmail use **Show original**, then download. It shows SPF, DKIM and DMARC results, flags a different Return-Path or Reply-To domain, and lists the route oldest first. Newsletters can differ for honest reasons.

### 5. Hide message
Choose an image, type a one-line message and give a new output name ending in `.png`. Existing files are not overwritten. The message is **hidden, not encrypted**.

### 6. Extract message
Choose a PNG made by this tool. Send it as a file or document, because chat apps that compress images destroy the message.

### 7. Traffic monitor
Enter 10 to 600 seconds (default 30) and type `YES`. It counts DNS, TCP, UDP, ICMP, ARP and other packets on the default network adapter, lists the top 5 senders, and alerts when one second exceeds both 50 packets and 3 times the median.

## Troubleshooting

| Problem | Fix |
|---|---|
| `pip` is not recognized | Use `py -m pip` |
| `No module named 'PIL'` or `'scapy'` | Run the requirements command in Setup |
| Traffic monitor permission or capture error | Install Npcap and run as administrator |
| File not found | Use the Browse button or drag the file into the terminal |

![Use responsibly](docs/safety.svg)

## Disclaimer

This project is for learning and defensive use. Scan, monitor and analyze only systems, networks and data you own or have permission to test. Unauthorized use may be against the law. Results can be wrong or incomplete.

**The author, Crystelle Villanueva, is not responsible for any misuse, tomfoolery, damage or legal trouble arising from this software. You use it at your own risk.**

## Credits and license

Created by **Crystelle Villanueva**. MIT License, see [LICENSE](LICENSE).
