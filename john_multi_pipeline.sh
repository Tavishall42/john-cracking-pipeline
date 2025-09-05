#!/usr/bin/env bash
set -euo pipefail

# ======= CONFIG =======
JTR_DIR="${HOME}/john"
JTR_BIN="${JTR_DIR}/run/john"
JTR_RUN="${JTR_DIR}/run"
SECLISTS_DIR="${HOME}/SecLists"

# Stage order: fast → deep
WORDLISTS=(
  "${SECLISTS_DIR}/Passwords/Common-Credentials/10k-most-common.txt"
  "${SECLISTS_DIR}/Passwords/darkweb2017-top1000.txt"
  "${SECLISTS_DIR}/Passwords/xato-net-10-million-passwords-1000000.txt"
  "${SECLISTS_DIR}/Passwords/Leaked-Databases/rockyou.txt"
)

APPLY_WORDLIST_RULES="yes"   # yes = --rules=Wordlist on each stage
APPLY_KORELOGIC="yes"        # extra deep pass on big lists (slower)
DO_LOOPBACK="yes"            # mutate cracked creds and retry
RUN_SELFTEST="no"            # set to "yes" to run quick --test=0
SESSION_PREFIX="mw"          # session name prefix
# ======= CONFIG END =======

usage(){ echo "Usage: $0 <file-or-dir> [...]"; exit 1; }
[[ $# -ge 1 ]] || usage
[[ -x "$JTR_BIN" ]] || { echo "john not found at $JTR_BIN"; exit 1; }

# Ensure rockyou.txt exists (extract if only .tar.gz present)
RY_DIR="${SECLISTS_DIR}/Passwords/Leaked-Databases"
if [[ -d "$RY_DIR" && ! -f "${RY_DIR}/rockyou.txt" && -f "${RY_DIR}/rockyou.txt.tar.gz" ]]; then
  echo "[*] Extracting rockyou.txt..."; (cd "$RY_DIR" && tar -xzf rockyou.txt.tar.gz)
fi

LOG_ROOT="${HOME}/john-pipeline-logs"
mkdir -p "${LOG_ROOT}"
timestamp(){ date +"%Y%m%d_%H%M%S"; }

# ---------- Extractors ----------
zip2h(){  "${JTR_RUN}/zip2john" "$1" > "$1.zip.hash";  echo "$1.zip.hash"; }
rar2h(){  "${JTR_RUN}/rar2john" "$1" > "$1.rar.hash";  echo "$1.rar.hash"; }
7z2h(){   perl "${JTR_RUN}/7z2john.pl" "$1" > "$1.7z.hash"; echo "$1.7z.hash"; }
pdf2h(){  perl "${JTR_RUN}/pdf2john.pl" "$1" > "$1.pdf.hash"; echo "$1.pdf.hash"; }
off2h(){  python3 "${JTR_RUN}/office2john.py" "$1" > "$1.office.hash"; echo "$1.office.hash"; }

is_hash_like(){ case "$1" in *.hash|*.pot|*.pwdump|*.ntds|*.ntlm|*.shadow) return 0;; *) return 1;; esac; }
collect(){ local p="$1"; if [[ -d "$p" ]]; then find "$p" -type f; else echo "$p"; fi; }

ext_hash(){
  local f="$1" ext="${f##*.}"; ext="${ext,,}"
  case "$ext" in
    zip) zip2h "$f" ;;
    rar) rar2h "$f" ;;
    7z)  7z2h  "$f" ;;
    pdf) pdf2h "$f" ;;
    doc|docx|xls|xlsx|ppt|pptx) off2h "$f" ;;
    hash|pot|pwdump|ntds|ntlm|shadow) echo "$f" ;;
    *)  # detect by 'file'
        local kind; kind="$(file -b "$f" | tr '[:upper:]' '[:lower:]')"
        if   [[ "$kind" == *"zip archive"* ]]; then zip2h "$f"
        elif [[ "$kind" == *"rar archive"* ]]; then rar2h "$f"
        elif [[ "$kind" == *"7-zip archive"* ]]; then 7z2h "$f"
        elif [[ "$kind" == *"pdf document"* ]]; then pdf2h "$f"
        elif [[ "$kind" == *"microsoft"* || "$kind" == *"word"* || "$kind" == *"excel"* || "$kind" == *"powerpoint"* ]]; then off2h "$f"
        else  cp -f "$f" "$f.hash"; echo "$f.hash"
        fi
        ;;
  esac
}

run_stage () {
  local list="${1:-}"
  local ruleset="${2:-}"
  local target="${3:-}"
  local stage_name="${4:-stage}"
  local logdir="${5:-$HOME/john-pipeline-logs}"
  local session="${SESSION_PREFIX}-${stage_name}"

  [[ -n "$list" && -n "$target" ]] || { echo "[!] run_stage missing list/target"; return; }
  [[ -f "$list" ]] || { echo "[!] Missing wordlist: $list"; return; }

  echo "[*] Stage: $stage_name"
  if [[ -n "$ruleset" ]]; then
    "${JTR_BIN}" --session="$session" --wordlist="$list" --rules="$ruleset" "$target" | tee -a "${logdir}/${stage_name}.log"
  else
    "${JTR_BIN}" --session="$session" --wordlist="$list" "$target" | tee -a "${logdir}/${stage_name}.log"
  fi
}

show_results(){ echo; echo "[*] Current cracked:"; "${JTR_BIN}" --show "$1" || true; echo; }

main() {
  local start_ts; start_ts="$(timestamp)"
  local files_to_process=() hash_files=()

  # Expand inputs
  for p in "$@"; do
    while IFS= read -r f; do files_to_process+=("$f"); done < <(collect "$p")
  done
  [[ ${#files_to_process[@]} -gt 0 ]] || { echo "No files found."; exit 1; }

  echo "[*] Processing inputs..."
  for f in "${files_to_process[@]}"; do
    if is_hash_like "$f"; then
      hash_files+=("$f")
    else
      echo "    - Extracting: $f"
      set +e; h="$(ext_hash "$f" 2>/dev/null)" || h=""; set -e
      if [[ -n "$h" && -s "$h" ]]; then
        hash_files+=("$h"); echo "      -> $h"
      else
        echo "      -> Skipped (no hashes)"
      fi
    fi
  done

  [[ ${#hash_files[@]} -gt 0 ]] || { echo "No hash files produced."; exit 1; }
  mapfile -t hash_files < <(printf "%s\n" "${hash_files[@]}" | awk '!seen[$0]++')

  echo; echo "[*] Targets:"; printf '    %s\n' "${hash_files[@]}"

  if [[ "${RUN_SELFTEST}" == "yes" ]]; then
    echo "[*] John quick self-test..."; "${JTR_BIN}" --test=0 || true
  fi

  for hf in "${hash_files[@]}"; do
    local base logdir; base="$(basename "$hf")"; logdir="${LOG_ROOT}/${base%.*}-${start_ts}"
    mkdir -p "$logdir"

    # 1) staged wordlists
    for wl in "${WORDLISTS[@]}"; do
      if [[ "${APPLY_WORDLIST_RULES}" == "yes" ]]; then
        run_stage "$wl" "Wordlist" "$hf" "wl-$(basename "$wl")" "$logdir"
      else
        run_stage "$wl" "" "$hf" "wl-$(basename "$wl")-plain" "$logdir"
      fi
      show_results "$hf"
    done

    # 2) KoreLogic deep pass (optional)
    if [[ "${APPLY_KORELOGIC}" == "yes" ]]; then
      for wl in \
        "${SECLISTS_DIR}/Passwords/Leaked-Databases/rockyou.txt" \
        "${SECLISTS_DIR}/Passwords/xato-net-10-million-passwords-1000000.txt"
      do
        [[ -f "$wl" ]] || continue
        run_stage "$wl" "KoreLogic" "$hf" "korelogic-$(basename "$wl")" "$logdir"
        show_results "$hf"
      done
    fi

    # 3) Loopback (optional)
    if [[ "${DO_LOOPBACK}" == "yes" ]]; then
      echo "[*] Loopback for $base..."
      "${JTR_BIN}" --session="${SESSION_PREFIX}-loopback-${base}" --loopback --rules "$hf" | tee -a "${logdir}/loopback.log" || true
      show_results "$hf"
    fi

    echo "[*] Finished $base → logs: $logdir"
  done

  echo "[*] All done."
}

main "$@"
