# NAMI-OSINT

**A practical public-source intelligence toolkit by Dr. Mostafa Nami.**

NAMI-OSINT gathers and organizes publicly available technical metadata from a terminal. It is designed for Python 3.9+ and works on Linux, Windows, macOS, Termux and Pydroid 3.

## Modules

| Module | What it does |
|---|---|
| Username footprint | Checks public profile URLs on selected platforms |
| Domain intelligence | Queries DNS records (A, AAAA, MX, NS, TXT, CAA) and RDAP registration data |
| Public IP intelligence | Retrieves approximate network, ISP and country/region metadata |
| Email domain check | Checks basic syntax and public MX/A records; does not test mailbox existence |
| URL metadata | Reads HTTP response metadata without collecting page contents |

## Install

```bash
git clone https://github.com/YOUR-USERNAME/NAMI-OSINT.git
cd NAMI-OSINT
python main.py
```

No third-party Python packages are required. The tool uses public DNS-over-HTTPS, RDAP and IP metadata services, so an internet connection is required for live lookups.

## CLI usage

```bash
python main.py username example_user
python main.py domain example.com
python main.py ip 8.8.8.8
python main.py email contact@example.com
python main.py url https://example.com
```

## Termux / Android

```bash
pkg update
pkg install python git
git clone https://github.com/YOUR-USERNAME/NAMI-OSINT.git
cd NAMI-OSINT
python main.py
```

Pydroid 3: download the repository ZIP, extract it, open `main.py`, and press Run.

## Accuracy notes

- A profile URL returning HTTP 200 is a lead, not identity verification.
- IP geolocation is approximate and describes network infrastructure, not a person's exact location.
- DNS and RDAP results can be incomplete, cached or rate-limited.
- Email mailbox existence is not tested.
- Platform response codes can be affected by login walls, anti-bot systems and redirects.

## Project structure

```text
NAMI-OSINT/
├── main.py
├── README.md
├── LICENSE
└── requirements.txt
```

## Author

**Dr. Mostafa Nami**

GitHub: https://github.com/drnami007-cmd

---
NAMI-OSINT — Research. Correlate. Verify.
