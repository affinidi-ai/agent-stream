#!/bin/bash
# Tests for the setup targets `make install-git-hooks` and `make install-deps`:
# each case copies the Makefile into a fresh Git repository and runs the target
# with stand-in brew, rustup, cargo, pre-commit and python3, a clean environment
# and its own HOME, then checks the exit status, what it printed and which tools
# it ran.
set -euo pipefail

unset CDPATH
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MAKEFILE="${HERE}/../../Makefile"
TEMP_DIR="$(cd "$(mktemp -d)" && pwd -P)"
trap 'rm -rf "${TEMP_DIR}"' EXIT
MAKE_BIN="$(command -v make)"

failures=0

fail() {
    echo "❌ $1" >&2
    failures=$((failures + 1))
}

tools="${TEMP_DIR}/tools"
mkdir -p "${tools}"
for tool in git tr cut uname sed cat mkdir cp chmod date find rm grep awk dirname; do
    ln -s "$(command -v "${tool}")" "${tools}/${tool}"
done

stubs="${TEMP_DIR}/stubs"
mkdir -p "${stubs}"
cat >"${stubs}/brew" <<'EOF'
#!/bin/bash
echo "brew $*" >>"${STUB_LOG}"
case "$1" in
    --prefix) exit 0 ;;
    ls) exit "${BREW_LS_EXIT:-0}" ;;
    install)
        case " $* " in
            *" gitleaks "*) exit "${BREW_DEPS_EXIT:-0}" ;;
            *) exit "${BREW_RUST_EXIT:-0}" ;;
        esac
        ;;
esac
EOF
cat >"${stubs}/rustup" <<'EOF'
#!/bin/bash
echo "rustup $*" >>"${STUB_LOG}"
EOF
cat >"${stubs}/cargo" <<'EOF'
#!/bin/bash
echo "cargo $*" >>"${STUB_LOG}"
exit "${CARGO_EXIT:-0}"
EOF
cat >"${stubs}/pre-commit" <<'EOF'
#!/bin/bash
echo "pre-commit $*" >>"${STUB_LOG}"
EOF
# PY_* are exit statuses: 0 means the import or command succeeds. The copy
# `-m venv` places in .venv/bin answers `import yaml` with PY_VENV_YAML, the
# python3 on PATH with PY_YAML.
cat >"${stubs}/python3" <<'EOF'
#!/bin/bash
case "$0" in
    *.venv/bin/python3) where=venv ;;
    *) where=path ;;
esac
echo "python3(${where}) $*" >>"${STUB_LOG}"
case "$1 ${2-}" in
    "-c import ensurepip") exit "${PY_ENSUREPIP:-0}" ;;
    "-c import sys") exit 0 ;;
    "-c import yaml")
        if [ "${where}" = venv ]; then exit "${PY_VENV_YAML:-0}"; fi
        exit "${PY_YAML:-1}"
        ;;
    "-m venv")
        [ "${PY_VENV_EXIT:-0}" = 0 ] || exit "${PY_VENV_EXIT}"
        shift 2
        mkdir -p "$1/bin"
        cp "$0" "$1/bin/python3"
        ;;
    "-m pip") exit "${PY_PIP:-0}" ;;
esac
EOF
chmod +x "${stubs}"/*

setup_case() { # name, stand-in tools on its PATH...
    local name=$1 stub
    shift
    mkdir -p "${TEMP_DIR}/${name}/bin" "${TEMP_DIR}/${name}/home"
    for stub in "$@"; do ln -s "${stubs}/${stub}" "${TEMP_DIR}/${name}/bin/${stub}"; done
    in_case "${name}" git init -q "${TEMP_DIR}/${name}/repo" >/dev/null 2>&1
    cp "${MAKEFILE}" "${TEMP_DIR}/${name}/repo/Makefile"
}

in_case() { # name, command...
    local name=$1
    shift
    /usr/bin/env -i HOME="${TEMP_DIR}/${name}/home" PATH="${TEMP_DIR}/${name}/bin:${tools}" \
        GIT_CONFIG_NOSYSTEM=1 STUB_LOG="${TEMP_DIR}/${name}.log" "$@"
}

run_case() { # name, make target, expected make exit status (2 when the recipe fails), VAR=value settings...
    local name=$1 target=$2 want=$3 rc=0
    shift 3
    echo "▶ ${name}"
    touch "${TEMP_DIR}/${name}.log"
    in_case "${name}" "$@" "${MAKE_BIN}" --no-print-directory -C "${TEMP_DIR}/${name}/repo" "${target}" \
        >"${TEMP_DIR}/${name}.out" 2>&1 </dev/null || rc=$?
    [ "${rc}" = "${want}" ] || fail "${name}: exit status ${rc}, expected ${want}"
}

said() { # case, text its output must contain
    grep -qF -- "$2" "${TEMP_DIR}/$1.out" || fail "$1: '$2' not in its output"
}

not_said() { # case, text its output must not contain
    if grep -qF -- "$2" "${TEMP_DIR}/$1.out"; then fail "$1: '$2' in its output"; fi
}

ran() { # case, stand-in call that must be in its log
    grep -qxF -- "$2" "${TEMP_DIR}/$1.log" || fail "$1: '$2' was not run"
}

not_ran() { # case, stand-in call that must not be in its log
    if grep -qxF -- "$2" "${TEMP_DIR}/$1.log"; then fail "$1: '$2' was run"; fi
}

all_stubs=(brew rustup cargo pre-commit python3)

setup_case hooks-ok "${all_stubs[@]}"
run_case hooks-ok install-git-hooks 0
ran hooks-ok "pre-commit install"
said hooks-ok "✅ Git hooks installed!"

setup_case hooks-no-pre-commit brew rustup cargo python3
run_case hooks-no-pre-commit install-git-hooks 2
said hooks-no-pre-commit "pre-commit not found. Install it: brew install pre-commit"
not_said hooks-no-pre-commit "Git hooks installed!"

setup_case hooks-path-local "${all_stubs[@]}"
in_case hooks-path-local git -C "${TEMP_DIR}/hooks-path-local/repo" config core.hooksPath .githooks
run_case hooks-path-local install-git-hooks 2
not_ran hooks-path-local "pre-commit install"
said hooks-path-local "core.hooksPath is set to '.githooks'."
said hooks-path-local "It is set in your local config."
said hooks-path-local "git config --local --unset-all core.hooksPath"
said hooks-path-local "make install-git-hooks SKIP_GIT_HOOKS=1"
not_said hooks-path-local "Git hooks installed!"

setup_case hooks-path-global "${all_stubs[@]}"
in_case hooks-path-global git config --global core.hooksPath /shared/hooks
run_case hooks-path-global install-git-hooks 2
not_ran hooks-path-global "pre-commit install"
said hooks-path-global "It is set in your global config."
said hooks-path-global "git config --global core.hooksPath '/shared/hooks'"

setup_case hooks-path-empty "${all_stubs[@]}"
in_case hooks-path-empty git -C "${TEMP_DIR}/hooks-path-empty/repo" config core.hooksPath ''
run_case hooks-path-empty install-git-hooks 2
not_ran hooks-path-empty "pre-commit install"
said hooks-path-empty "core.hooksPath is set to ''."

setup_case hooks-skip "${all_stubs[@]}"
in_case hooks-skip git -C "${TEMP_DIR}/hooks-skip/repo" config core.hooksPath .githooks
run_case hooks-skip install-git-hooks 0 SKIP_GIT_HOOKS=YES
not_ran hooks-skip "pre-commit install"
said hooks-skip "SKIP_GIT_HOOKS set: hooks were NOT installed."
not_said hooks-skip "core.hooksPath is set"

setup_case hooks-skip-off "${all_stubs[@]}"
run_case hooks-skip-off install-git-hooks 0 SKIP_GIT_HOOKS=0
ran hooks-skip-off "pre-commit install"
not_said hooks-skip-off "SKIP_GIT_HOOKS set"

setup_case hooks-skip-quoted "${all_stubs[@]}"
# shellcheck disable=SC2016
run_case hooks-skip-quoted install-git-hooks 0 'SKIP_GIT_HOOKS=1$(touch injected)"`touch injected`'
ran hooks-skip-quoted "pre-commit install"
if [ -e "${TEMP_DIR}/hooks-skip-quoted/repo/injected" ]; then
    fail "hooks-skip-quoted: the SKIP_GIT_HOOKS value ran as a command"
fi

setup_case deps-ok "${all_stubs[@]}"
run_case deps-ok install-deps 0
ran deps-ok "brew install jq pre-commit gitleaks shellcheck"
ran deps-ok "pre-commit install"
ran deps-ok "python3(venv) -m pip install --quiet PyYAML==6.0.2"
said deps-ok "✅ Dependencies installed!"
not_said deps-ok "⚠️"
not_said deps-ok "Dependency install finished"
brew_line=$(grep -nxF "brew install jq pre-commit gitleaks shellcheck" "${TEMP_DIR}/deps-ok.log" | cut -d: -f1)
hooks_line=$(grep -nxF "pre-commit install" "${TEMP_DIR}/deps-ok.log" | cut -d: -f1)
[ "${brew_line:-0}" -lt "${hooks_line:-0}" ] || fail "deps-ok: hooks were installed before brew installed pre-commit"

setup_case deps-brew-fails "${all_stubs[@]}"
run_case deps-brew-fails install-deps 0 BREW_DEPS_EXIT=1
ran deps-brew-fails "pre-commit install"
said deps-brew-fails "brew could not install one or more of: jq pre-commit gitleaks shellcheck; see the error above."
said deps-brew-fails "📦 Dependency install finished, see the warnings below."
not_said deps-brew-fails "✅ Dependencies installed!"

setup_case deps-rust-missing "${all_stubs[@]}"
run_case deps-rust-missing install-deps 0 BREW_LS_EXIT=1
said deps-rust-missing "Rust build dependencies were NOT fully installed"
not_said deps-rust-missing "✅ Dependencies installed!"

setup_case deps-rust-fails "${all_stubs[@]}"
run_case deps-rust-fails install-deps 0 CARGO_EXIT=1
not_ran deps-rust-fails "brew ls --version sccache keith/formulae/ld64.lld protobuf xmlsec1 cmake libxml2 libxslt cyrus-sasl llvm"
ran deps-rust-fails "brew install jq pre-commit gitleaks shellcheck"
ran deps-rust-fails "pre-commit install"
said deps-rust-fails "Rust build dependencies were NOT fully installed"

setup_case deps-hooks-refused "${all_stubs[@]}"
in_case deps-hooks-refused git -C "${TEMP_DIR}/deps-hooks-refused/repo" config core.hooksPath .githooks
run_case deps-hooks-refused install-deps 2
not_ran deps-hooks-refused "pre-commit install"
said deps-hooks-refused "Git hooks were NOT installed; see the error above."
said deps-hooks-refused "This repo's pre-commit checks, gitleaks included, will not run locally."
said deps-hooks-refused "📦 Dependency install finished, see the warnings below."
not_said deps-hooks-refused "✅ Dependencies installed!"

setup_case deps-hooks-skipped "${all_stubs[@]}"
in_case deps-hooks-skipped git -C "${TEMP_DIR}/deps-hooks-skipped/repo" config core.hooksPath .githooks
run_case deps-hooks-skipped install-deps 0 SKIP_GIT_HOOKS=1
not_ran deps-hooks-skipped "pre-commit install"
said deps-hooks-skipped "SKIP_GIT_HOOKS set: hooks were NOT installed."
not_said deps-hooks-skipped "Git hooks were NOT installed; see the error above."
not_said deps-hooks-skipped "✅ Dependencies installed!"

setup_case deps-no-python brew rustup cargo pre-commit
run_case deps-no-python install-deps 0
said deps-no-python "python3 not found, skipping."
said deps-no-python "Python dependencies were NOT installed; see the warning above."
not_said deps-no-python "✅ Dependencies installed!"

setup_case deps-no-venv-module "${all_stubs[@]}"
run_case deps-no-venv-module install-deps 0 PY_ENSUREPIP=1
said deps-no-venv-module "python3 cannot create virtual environments, skipping."
said deps-no-venv-module "Python dependencies were NOT installed; see the warning above."

setup_case deps-pip-fails-fallback "${all_stubs[@]}"
run_case deps-pip-fails-fallback install-deps 0 PY_PIP=1 PY_VENV_YAML=1 PY_YAML=0
said deps-pip-fails-fallback "The .venv install did not complete; see the warning above."
said deps-pip-fails-fallback "'make lint-changelog' falls back to the python3 on PATH, which has PyYAML, so it still works."
not_said deps-pip-fails-fallback "Python dependencies were NOT installed"
not_said deps-pip-fails-fallback "✅ Dependencies installed!"

setup_case deps-pip-fails "${all_stubs[@]}"
run_case deps-pip-fails install-deps 0 PY_PIP=1 PY_VENV_YAML=1 PY_YAML=1
said deps-pip-fails "Python dependencies were NOT installed; see the warning above."
not_said deps-pip-fails "falls back to the python3 on PATH"
not_said deps-pip-fails "✅ Dependencies installed!"

own_venv() { # case, the python3 its .venv holds (stub: the stand-in; broken: one that cannot run)
    local venv="${TEMP_DIR}/$1/repo/.venv"
    mkdir -p "${venv}/bin" "${venv}/lib/own-package"
    if [ "$2" = stub ]; then
        cp "${stubs}/python3" "${venv}/bin/python3"
    else
        printf '#!/bin/bash\nexit 1\n' >"${venv}/bin/python3"
        chmod +x "${venv}/bin/python3"
    fi
}

venv_kept() { # case
    [ -d "${TEMP_DIR}/$1/repo/.venv/lib/own-package" ] || fail "$1: the existing .venv lost its packages"
}

setup_case deps-own-venv "${all_stubs[@]}"
own_venv deps-own-venv stub
run_case deps-own-venv install-deps 0
venv_kept deps-own-venv
ran deps-own-venv "python3(venv) -m pip install --quiet PyYAML==6.0.2"
said deps-own-venv "✅ Python dependencies installed!"

setup_case deps-broken-venv "${all_stubs[@]}"
own_venv deps-broken-venv broken
run_case deps-broken-venv install-deps 0 PY_VENV_EXIT=1 PY_YAML=0
venv_kept deps-broken-venv
said deps-broken-venv ".venv has no working python3 and was left as it is, packages included."
said deps-broken-venv "Remove it (rm -rf .venv) and re-run 'make install-python-deps' to rebuild it."
said deps-broken-venv "'make lint-changelog' falls back to the python3 on PATH, which has PyYAML, so it still works."

if [ "${failures}" -ne 0 ]; then
    echo "❌ install-deps and install-git-hooks: ${failures} check(s) failed" >&2
    exit 1
fi
echo "✅ install-deps and install-git-hooks: every case passed"
