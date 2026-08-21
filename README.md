# AD Security Assessment Toolkit

Defensive, read-only Active Directory security assessment platform: enumeration →
privilege analysis → attack-path detection → findings engine → scoring/dashboard →
PDF reporting, with server-enforced RBAC, audit logging, and a React frontend.
Runs out of the box against a deterministic mock AD dataset with intentionally-
planted misconfigurations (see `backend/app/adapters/mock_adapter.py`), or against
a real (authorized) AD environment via the read-only LDAP adapter.

## Setup

```bash
cd backend
python3 -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install -r requirements.txt

python seed.py                    # creates local sqlite db + default app accounts
uvicorn app.main:app --reload     # http://localhost:8000
```

In a second terminal, for the frontend:

```bash
cd frontend
npm install
npm run dev                       # http://localhost:5173
```

Open **http://localhost:5173** and sign in with one of the demo accounts below.
The frontend dev server proxies `/api/*` to `http://127.0.0.1:8000` (see
`frontend/vite.config.js`) — the backend must be running first.

### Verify everything is installed

From the project root, after creating the venv and running `pip install -r backend/requirements.txt`:

```bash
bash check_setup.sh
```

Checks for Python 3, pip, Node/npm, the `venv` module, `backend/venv`, every
package in `backend/requirements.txt`, pytest/httpx, and `frontend/node_modules`
— and tells you the exact command to fix anything missing.

## VS Code

Open the project root (the folder containing `backend/` and `frontend/`) in
VS Code. `.vscode/settings.json` and `.vscode/launch.json` are already set up:

- Install the **Python** extension (`ms-python.python`) if you don't have it.
- After creating `backend/venv` (see Setup above), VS Code will pick it up
  automatically via `python.defaultInterpreterPath`. If it doesn't, run
  **Python: Select Interpreter** from the command palette and choose
  `backend/venv/bin/python` (`backend\venv\Scripts\python.exe` on Windows —
  edit the path in `.vscode/settings.json` and `.vscode/launch.json` if so).
- **Run and Debug** panel (Ctrl/Cmd+Shift+D) has ready-made configs: *Run API
  (uvicorn, debug)*, *Seed database*, *Debug current test file (pytest)*, and
  *Debug all tests (pytest)*. Set breakpoints in any route/service file and
  launch *Run API* — they'll hit on the next request.
- **Testing** panel (flask icon) auto-discovers the 45 tests in `backend/tests`
  via the `python.testing.*` settings; click any test to run or debug it.

## Default accounts

**Change these before any non-local use** — set a real `JWT_SECRET` env var
too, see `backend/app/config.py`.

| Username | Password              | Role              |
|----------|------------------------|-------------------|
| admin    | ChangeMe-Admin123!      | ADMIN             |
| analyst  | ChangeMe-Analyst123!    | SECURITY_ANALYST  |
| viewer   | ChangeMe-Viewer123!     | VIEWER            |

## Run the assessment (API, without the frontend)

```bash
curl -X POST http://localhost:8000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"analyst","password":"ChangeMe-Analyst123!"}'
# -> copy access_token

curl -X POST http://localhost:8000/api/assessment/run \
  -H "Authorization: Bearer <token>"

curl http://localhost:8000/api/findings -H "Authorization: Bearer <token>"
curl http://localhost:8000/api/dashboard/summary -H "Authorization: Bearer <token>"
curl http://localhost:8000/api/attack-paths -H "Authorization: Bearer <token>"
curl http://localhost:8000/api/reports/pdf -H "Authorization: Bearer <token>" -o report.pdf
```

Full interactive API docs (Swagger UI): **http://localhost:8000/docs**

## Connecting to a real Active Directory environment

By default the toolkit runs against the mock adapter (`AD_SOURCE_MODE=mock`).
To point it at a real, **authorized** AD environment instead, set:

```bash
AD_SOURCE_MODE=ldap
LDAP_SERVER=dc01.corp.local
LDAP_PORT=636
LDAP_USE_SSL=true
LDAP_BASE_DN=DC=corp,DC=local
LDAP_BIND_DN=svc-ad-readonly@corp.local   # a dedicated, least-privilege, read-only account
LDAP_BIND_PASSWORD=...
```

(as environment variables, or in a `.env` file next to `backend/app/config.py`
if you add `pydantic-settings`' `.env` support). The LDAP adapter
(`backend/app/adapters/ldap_adapter.py`) only ever issues bind + search —
see its module docstring for the full read-only contract. **Only point this
at environments you are explicitly authorized to assess.**

## Tests

```bash
cd backend
pip install pytest httpx
pytest tests/ -v
```

45 tests, all passing: enumeration correctness/idempotency, privilege-analysis
detection of every planted misconfiguration, findings-engine dedup/status-
persistence semantics, bounded graph traversal (including an injected
membership cycle), API-level RBAC enforcement, PDF report generation, and
LDAP binary-parsing logic (SIDs, userAccountControl flags, security-descriptor
DACLs) verified against hand-built byte fixtures with no directory required.

## What's implemented vs. not

**Implemented:** AD enumeration (mock + real LDAP adapters), privilege
analysis, attack-path graph engine, findings engine with dedup, security
scoring, dashboard, PDF security assessment reports, JWT auth + server-side
RBAC (ADMIN/SECURITY_ANALYST/VIEWER), audit logging, automated test suite,
and a React frontend (dashboard, findings browser with status workflow,
attack-path chain viewer, users/computers/groups browsers, admin audit log).

**Partially implemented / known limitations:**
- **LDAP adapter**: implemented and unit-tested at the parsing layer (SID/UAC/
  security-descriptor decoding — 16 tests against hand-built byte fixtures),
  but **not lab-tested against a live directory** (no AD lab was available in
  the environment this was built in). Review it and test against a lab domain
  before trusting it in production. GPO OU-linkage and per-GPO edit-rights,
  and `whenCreated`/functional-level parsing, are stubbed — everything else
  in the adapter contract is implemented.
- **Attack-path visualization**: implemented as a filterable chain list (not
  a pannable/zoomable node-link graph). The underlying graph data is fully
  available via `/api/attack-paths` if you want to add a proper graph
  renderer (e.g. react-force-graph) on top later.
- **Frontend**: not screenshot-verified in this environment (no browser
  available in the sandbox this was built in — see note below). Verified
  instead via a clean production build (`npm run build`) and full
  integration testing: every API call the frontend makes was exercised
  through the actual vite dev-server proxy end-to-end (login → run
  assessment → dashboard → findings → attack-paths → principals → groups →
  audit-log → PDF download), asserting the response shape matches what each
  component expects. Open it yourself and confirm the visuals look right.

## Security notes

- The application never writes to, modifies, or authenticates against a real
  directory service in mock mode — the only real-AD interaction is the
  read-only LDAP adapter (bind + search only, see above).
- No plaintext AD credentials are ever collected, stored, or displayed.
- RBAC is enforced server-side on every protected endpoint (`app/auth/dependencies.py`);
  the frontend has no authorization role of its own.
- `JWT_SECRET`, the three seeded app passwords, and any `LDAP_BIND_PASSWORD`
  are dev-only defaults / secrets — rotate/secure them before deploying
  anywhere beyond a local sandbox.
