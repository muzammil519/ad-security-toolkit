#!/usr/bin/env bash
# Checks that everything needed to run the AD Security Assessment Toolkit
# is installed. Run from the project root:
#
#   bash check_setup.sh
#
set -uo pipefail

PASS="\033[32mOK\033[0m"
FAIL="\033[31mMISSING\033[0m"
WARN="\033[33mWARN\033[0m"
ok=true

check_cmd() {
    local name="$1" cmd="$2"
    if command -v "$cmd" >/dev/null 2>&1; then
        local version
        version=$("$cmd" --version 2>&1 | head -n1)
        echo -e "[$PASS] $name  ($version)"
    else
        echo -e "[$FAIL] $name  -- '$cmd' not found on PATH"
        ok=false
    fi
}

echo "== Core tools =="
check_cmd "Python 3" python3
check_cmd "pip"      pip3
check_cmd "Node.js"  node
check_cmd "npm"      npm

echo
echo "== Python venv module =="
if python3 -c "import venv" >/dev/null 2>&1; then
    echo -e "[$PASS] venv module available"
else
    echo -e "[$FAIL] venv module not available (install python3-venv on Debian/Ubuntu)"
    ok=false
fi

echo
echo "== Backend virtual environment =="
VENV_PY="backend/venv/bin/python"
if [ -x "$VENV_PY" ]; then
    echo -e "[$PASS] backend/venv exists"
else
    echo -e "[$WARN] backend/venv not created yet -- run:"
    echo "         cd backend && python3 -m venv venv"
    VENV_PY="python3"  # fall back to system python for the package check below
fi

echo
echo "== Backend Python packages (from backend/requirements.txt) =="
if [ -f backend/requirements.txt ]; then
    while IFS= read -r line; do
        [ -z "$line" ] && continue
        # strip version pin and extras, e.g. "python-jose[cryptography]==3.3.0" -> "jose"
        raw_pkg=$(echo "$line" | sed -E 's/\[.*\]//; s/==.*//' | tr -d '[:space:]')
        case "$raw_pkg" in
            fastapi) mod="fastapi" ;;
            uvicorn) mod="uvicorn" ;;
            sqlalchemy) mod="sqlalchemy" ;;
            pydantic) mod="pydantic" ;;
            pydantic-settings) mod="pydantic_settings" ;;
            python-jose) mod="jose" ;;
            passlib) mod="passlib" ;;
            bcrypt) mod="bcrypt" ;;
            python-multipart) mod="multipart" ;;
            Faker) mod="faker" ;;
            *) mod="$raw_pkg" ;;
        esac
        if "$VENV_PY" -c "import $mod" >/dev/null 2>&1; then
            echo -e "[$PASS] $raw_pkg"
        else
            echo -e "[$FAIL] $raw_pkg  -- not importable as '$mod'"
            ok=false
        fi
    done < backend/requirements.txt
else
    echo -e "[$FAIL] backend/requirements.txt not found -- run this script from the project root"
    ok=false
fi

echo
echo "== Test tooling =="
if "$VENV_PY" -c "import pytest" >/dev/null 2>&1; then
    echo -e "[$PASS] pytest"
else
    echo -e "[$WARN] pytest not installed -- run: pip install pytest httpx"
fi
if "$VENV_PY" -c "import httpx" >/dev/null 2>&1; then
    echo -e "[$PASS] httpx (needed for FastAPI TestClient)"
else
    echo -e "[$WARN] httpx not installed -- run: pip install pytest httpx"
fi

echo
echo "== Frontend dependencies =="
if [ -d frontend/node_modules ]; then
    echo -e "[$PASS] frontend/node_modules exists"
else
    echo -e "[$WARN] frontend dependencies not installed -- run:"
    echo "         cd frontend && npm install"
fi

echo
if $ok; then
    echo -e "Result: [$PASS] core requirements satisfied."
else
    echo -e "Result: [$FAIL] one or more required tools/packages are missing -- see above."
fi
