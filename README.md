# Browser Fingerprint Mirror

Browser Fingerprint Mirror is a small, cookieless demo of browser fingerprinting and drift matching. It collects browser-exposed signals, hashes them in the browser, and compares saved visit snapshots to show which fields changed. Fingerprints are pseudonymous identifiers, not anonymous data.

## Tech stack

- HTML5 and CSS
- Vanilla JavaScript and the Web Crypto API
- Python with Flask
- SQLite

## Setup and run

### Windows (PowerShell)

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

### Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python app.py
```

Open [http://127.0.0.1:5000](http://127.0.0.1:5000) in your browser.

## Compare visits

The page creates a private comparison code. Copy it and enter the same code in another browser to share that comparison history. The server stores only a SHA-256 digest of the code and scopes visit records to that digest; anyone who has the code can retrieve its history. The latest 25 visits are retained per code in `instance/visits.sqlite3`. The code is kept in the current browser's local storage.

Visit records include the IP address, User-Agent, and collected browser signals. Select two visits to compare them; changed fields are highlighted.

## Interpreting mismatch flags

Flags such as a mobile User-Agent paired with a desktop platform or WebGL renderer are heuristic indicators of a possible mismatch. They are not definitive proof of spoofing, and browser behavior or hardware can produce legitimate differences.
