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

## Security & Privacy Design

- Each browser generates a random 32-character hexadecimal comparison code with `crypto.getRandomValues` and keeps it in `localStorage`. The server stores and queries only its SHA-256 digest; the latest 25 visits are retained per code. Anyone who knows a code can access its history, so share it only with trusted browsers.
- SQLite queries use parameterized `?` placeholders. The server validates comparison codes against `[A-Za-z0-9_-]{12,128}` and fingerprint hashes as 64 hexadecimal characters. Client-rendered values are inserted with `document.createElement` and `textContent`, not `innerHTML`.
- Mismatch checks compare User-Agent, platform, and WebGL renderer signals. These are heuristic indicators, not proof of spoofing.

### Demo test results

| Scenario | Result |
| --- | --- |
| Shared and separate comparison codes | Verified with independent Flask test-client requests: the same code retrieves shared history, while a different code has separate history. |
| 25-visit retention limit | Verified with Flask test-client requests; only the newest 25 records remain for a code. |
| User-Agent spoofing | Verified in the browser using a mobile User-Agent request-header override alongside desktop platform/WebGL signals. The mismatch notice appeared and the changed User-Agent row was highlighted. This was not a physical-device test or a DevTools device-toolbar test. |
| Cross-browser / Incognito profile | Not independently tested in separate browser products or an Incognito window. A fresh browser profile has separate `localStorage` and creates a new code; entering the same code is required to share history. |
| Narrow-screen comparison layout | Verified in the browser at a 320px viewport: field labels stay on one line and the table scrolls within its wrapper. |
