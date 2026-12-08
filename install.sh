#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HELPERS="${REPO_ROOT}/scripts/install_helpers.py"
HOME_DIR="${HOME}"

ALL_COMPONENTS=(agy-fast agy-cost agy-perm agy-opencode-review agy-sess)
SELECTED=""
HAS_ALL=0
HAS_ONLY=0
DRY_RUN=0
FORCE=0

usage() {
  cat <<'EOF'
Usage: ./install.sh [options]

Options:
  --all                 Install all 5 components (default when no --only is passed)
  --only <csv>          Comma-separated subset:
                        agy-fast,agy-cost,agy-perm,agy-opencode-review,agy-sess
  --force               Overwrite existing named hook/MCP entries and perm_policy.json
  --dry-run             Preview planned changes without modifying ~/.config or ~/.local
  -h, --help            Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --all)
      if [[ "${HAS_ONLY}" -eq 1 ]]; then
        echo "Error: cannot combine --all with --only." >&2
        exit 1
      fi
      HAS_ALL=1
      SELECTED="agy-fast,agy-cost,agy-perm,agy-opencode-review,agy-sess"
      shift
      ;;
    --only)
      if [[ "${HAS_ALL}" -eq 1 ]]; then
        echo "Error: cannot combine --all with --only." >&2
        exit 1
      fi
      if [[ $# -lt 2 ]]; then
        echo "Error: --only requires a non-empty comma-separated component list." >&2
        exit 1
      fi
      SELECTED="$2"
      HAS_ONLY=1
      shift 2
      ;;
    --only=*)
      if [[ "${HAS_ALL}" -eq 1 ]]; then
        echo "Error: cannot combine --all with --only." >&2
        exit 1
      fi
      SELECTED="${1#*=}"
      HAS_ONLY=1
      shift
      ;;
    --force)
      FORCE=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ "${HAS_ONLY}" -eq 1 ]]; then
  if [[ "${SELECTED}" == *$'\n'* || "${SELECTED}" == *$'\r'* ]]; then
    echo "Error: --only cannot contain newlines." >&2
    exit 1
  fi
  if [[ -z "${SELECTED//[,[:space:]]/}" ]]; then
    echo "Error: --only value cannot be empty. Valid components: ${ALL_COMPONENTS[*]}" >&2
    exit 1
  fi
  if [[ "${SELECTED}" == ,* || "${SELECTED}" == *, || "${SELECTED}" == *,,* ]]; then
    echo "Error: malformed comma list in --only '${SELECTED}'. Valid components: ${ALL_COMPONENTS[*]}" >&2
    exit 1
  fi
  IFS=',' read -r -a _REQ_ITEMS <<< "${SELECTED}"
  _NORMALIZED=()
  for _raw in "${_REQ_ITEMS[@]}"; do
    _item="${_raw#"${_raw%%[![:space:]]*}"}"
    _item="${_item%"${_item##*[![:space:]]}"}"
    if [[ -z "${_item}" ]]; then
      echo "Error: empty component entry in --only '${SELECTED}'. Valid components: ${ALL_COMPONENTS[*]}" >&2
      exit 1
    fi
    _valid=0
    for _c in "${ALL_COMPONENTS[@]}"; do
      if [[ "${_item}" == "${_c}" ]]; then
        _valid=1
        break
      fi
    done
    if [[ "${_valid}" -ne 1 ]]; then
      echo "Error: unknown component '${_item}'. Valid components: ${ALL_COMPONENTS[*]}" >&2
      exit 1
    fi
    _NORMALIZED+=("${_item}")
  done
  SELECTED="$(IFS=','; echo "${_NORMALIZED[*]}")"
elif [[ -z "${SELECTED}" ]]; then
  SELECTED="agy-fast,agy-cost,agy-perm,agy-opencode-review,agy-sess"
fi

has_item() {
  [[ ",${SELECTED}," == *",$1,"* ]]
}

run_cmd() {
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "  [dry-run] $*"
  else
    "$@"
  fi
}

HELPER_FLAGS=()
if [[ "${DRY_RUN}" -eq 1 ]]; then
  HELPER_FLAGS+=(--dry-run)
fi
if [[ "${FORCE}" -eq 1 ]]; then
  HELPER_FLAGS+=(--force)
fi

echo "==> agy-plugins installer (HOME=${HOME_DIR}, dry-run=${DRY_RUN}, force=${FORCE})"

if has_item "agy-fast"; then
  echo ""
  echo "[1/5] agy-fast (custom optimized MCP + SessionStart plugin)"
  FAST_DST="${HOME_DIR}/.gemini/config/plugins/agy-fast"
  run_cmd mkdir -p "${FAST_DST}" "${HOME_DIR}/.local/bin"
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "  [dry-run] copy ${REPO_ROOT}/plugins/agy-fast/* -> ${FAST_DST}/"
  else
    cp -a "${REPO_ROOT}/plugins/agy-fast/." "${FAST_DST}/"
    chmod +x "${FAST_DST}/dist/mcp-server.mjs" "${FAST_DST}/dist/benchmark.mjs" "${FAST_DST}/dist/updater.mjs" "${FAST_DST}/scripts/install.mjs" "${FAST_DST}/scripts/session-start-hook.mjs"
    ln -sfn "${FAST_DST}/scripts/install.mjs" "${HOME_DIR}/.local/bin/agy-fast"
    ln -sfn "${FAST_DST}/dist/mcp-server.mjs" "${HOME_DIR}/.local/bin/agy-fast-mcp"
    if command -v agy >/dev/null 2>&1; then
      agy plugin enable agy-fast >/dev/null 2>&1 || true
    fi
  fi
  echo "  [ok] agy-fast installed -> ${FAST_DST}"
fi

if has_item "agy-cost"; then
  echo ""
  echo "[2/5] agy-cost (usage & team quota CLI)"
  COST_SHARE="${HOME_DIR}/.local/share/agy-cost"
  COST_BIN="${HOME_DIR}/.local/bin/agy-cost"
  run_cmd mkdir -p "${HOME_DIR}/.local/share" "${HOME_DIR}/.local/bin"
  if [[ ( -L "${COST_SHARE}" || -e "${COST_SHARE}/.git" ) && "${FORCE}" -eq 0 ]]; then
    echo "  [skip] ${COST_SHARE} already points to an existing checkout (use --force to replace)"
  else
    python3 "${HELPERS}" sync-cost "${REPO_ROOT}/tools/agy-cost" "${COST_SHARE}" "${HELPER_FLAGS[@]}"
    if [[ "${DRY_RUN}" -eq 0 ]]; then
      ln -sfn "${COST_SHARE}/cli.mjs" "${COST_BIN}"
      echo "  [ok] agy-cost installed -> ${COST_BIN} (Desktop UI plugin optional: agy-cost --install-plugin)"
    fi
  fi
fi

if has_item "agy-perm"; then
  echo ""
  echo "[3/5] agy-perm (permission gate + 1/2-line Sweet HUD + KDE silent notifier + /perm)"
  PERM_DIR="${HOME_DIR}/.config/agy"
  run_cmd mkdir -p "${PERM_DIR}/hooks" "${PERM_DIR}/tests" "${HOME_DIR}/.local/bin" "${HOME_DIR}/.gemini/config/skills/perm" "${HOME_DIR}/.gemini/config"
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "  [dry-run] copy runtime scripts -> ${PERM_DIR}/ and ${HOME_DIR}/.local/bin/agy-perm"
  else
    cp "${REPO_ROOT}/tools/agy-perm/perm_core.py" "${REPO_ROOT}/tools/agy-perm/notifier.py" "${REPO_ROOT}/tools/agy-perm/statusline.py" "${REPO_ROOT}/tools/agy-perm/title.py" "${REPO_ROOT}/tools/agy-perm/USAGE.md" "${REPO_ROOT}/tools/agy-perm/perm_policy.example.json" "${PERM_DIR}/"
    cp "${REPO_ROOT}/tools/agy-perm/hooks/perm_gate.py" "${PERM_DIR}/hooks/perm_gate.py"
    cp "${REPO_ROOT}/tools/agy-perm/tests/test_agy_suite.py" "${PERM_DIR}/tests/test_agy_suite.py"
    cp "${REPO_ROOT}/tools/agy-perm/bin/agy-perm" "${HOME_DIR}/.local/bin/agy-perm"
    chmod +x "${PERM_DIR}/hooks/perm_gate.py" "${PERM_DIR}/statusline.py" "${PERM_DIR}/title.py" "${PERM_DIR}/notifier.py" "${HOME_DIR}/.local/bin/agy-perm"
    ln -sfn agy-perm "${HOME_DIR}/.local/bin/ap"
    if [[ ! -f "${PERM_DIR}/perm_policy.json" || "${FORCE}" -eq 1 ]]; then
      cp "${REPO_ROOT}/tools/agy-perm/perm_policy.example.json" "${PERM_DIR}/perm_policy.json"
      echo "  [ok] wrote ${PERM_DIR}/perm_policy.json"
    else
      echo "  [keep] existing ${PERM_DIR}/perm_policy.json preserved (pass --force to overwrite)"
    fi
  fi
  python3 "${HELPERS}" render-skill "${REPO_ROOT}/tools/agy-perm/skills/perm/SKILL.md" "${HOME_DIR}/.gemini/config/skills/perm/SKILL.md" "${HOME_DIR}" "${HELPER_FLAGS[@]}"
  python3 "${HELPERS}" merge-hooks "${HOME_DIR}/.gemini/config/hooks.json" "${REPO_ROOT}/tools/agy-perm/hooks.example.json" "${HOME_DIR}" "${HELPER_FLAGS[@]}"
  echo "  [note] Wire statusLine/title in ~/.gemini/antigravity-cli/settings.json if desired:"
  echo "         statusLine.command = \"${PERM_DIR}/statusline.py\", title.command = \"${PERM_DIR}/title.py\""
fi

if has_item "agy-opencode-review"; then
  echo ""
  echo "[4/5] agy-opencode-review (MCP + Stop hook + /gpt-review)"
  REV_DIR="${HOME_DIR}/.local/share/agy-opencode-review"
  OPENCODE_CFG_DIR="${XDG_CONFIG_HOME:-${HOME_DIR}/.config}/opencode"
  AGENT_DST="${OPENCODE_CFG_DIR}/agents/agy-reviewer.md"
  run_cmd mkdir -p "${REV_DIR}" "${OPENCODE_CFG_DIR}/agents" "${HOME_DIR}/.gemini/config/skills/gpt-review" "${HOME_DIR}/.gemini/config"
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "  [dry-run] copy review scripts -> ${REV_DIR}/ and agent -> ${AGENT_DST}"
  else
    cp "${REPO_ROOT}/tools/agy-opencode-review/server.py" "${REPO_ROOT}/tools/agy-opencode-review/review_lib.py" "${REPO_ROOT}/tools/agy-opencode-review/stop_hook.py" "${REV_DIR}/"
    chmod +x "${REV_DIR}/server.py" "${REV_DIR}/review_lib.py" "${REV_DIR}/stop_hook.py"
    cp "${REPO_ROOT}/tools/agy-opencode-review/skills/gpt-review/SKILL.md" "${HOME_DIR}/.gemini/config/skills/gpt-review/SKILL.md"
  fi
  python3 "${HELPERS}" migrate-agent "${REPO_ROOT}/tools/agy-opencode-review/opencode/agents/agy-reviewer.md" "${AGENT_DST}" "${HELPER_FLAGS[@]}"
  python3 "${HELPERS}" merge-mcp "${HOME_DIR}/.gemini/config/mcp_config.json" "${REPO_ROOT}/tools/agy-opencode-review/mcp_config.example.json" "${HOME_DIR}" "${HELPER_FLAGS[@]}"
  python3 "${HELPERS}" merge-hooks "${HOME_DIR}/.gemini/config/hooks.json" "${REPO_ROOT}/tools/agy-opencode-review/hooks.example.json" "${HOME_DIR}" "${HELPER_FLAGS[@]}"
fi

if has_item "agy-sess"; then
  echo ""
  echo "[5/5] agy-sess / agys (Sweet fzf session manager)"
  run_cmd mkdir -p "${HOME_DIR}/.local/bin" "${HOME_DIR}/.local/share/agys"
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "  [dry-run] install ${HOME_DIR}/.local/bin/agy-sess and symlink agys -> agy-sess"
  else
    cp "${REPO_ROOT}/tools/agy-sess/bin/agy-sess" "${HOME_DIR}/.local/bin/agy-sess"
    chmod +x "${HOME_DIR}/.local/bin/agy-sess"
    ln -sfn agy-sess "${HOME_DIR}/.local/bin/agys"
    echo "  [ok] installed agy-sess & agys in ${HOME_DIR}/.local/bin"
  fi
fi

echo ""
echo "Done. Start a new agy session to pick up updated plugins, MCP servers, and hooks."
