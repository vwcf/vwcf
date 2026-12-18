#!/bin/sh
# vwcf - Interactive TUI and CLI to deploy and manage Vaultwarden on Cloudflare Workers.
#
# Zero Node.js, Rust, or Wrangler required. Uses POSIX sh + curl + tar + openssl,
# plus whichever of python3, perl (built-in on macOS), or jq is available for JSON.
#
# Run interactively:
#   curl -fsSL https://raw.githubusercontent.com/vwcf/vwcf/main/scripts/deploy.sh | sh
#
# Or with CLI subcommands:
#   sh deploy.sh deploy [--worker vwcf] [--r2] [--email] [--version v0.1.0] [--yes]
#   sh deploy.sh update [--worker vwcf] [--yes]
#   sh deploy.sh status
#   sh deploy.sh config [list | set KEY=VAL | unset KEY | set-secret KEY | unset-secret KEY]
#   sh deploy.sh bindings [r2 enable [bucket] | r2 disable | email enable | email disable]
#   sh deploy.sh domain [list | add <host> | remove <host>]
#   sh deploy.sh backup [--output vwcf.sql]
#   sh deploy.sh remove [--delete-db] [--delete-r2] [--yes]
#   sh deploy.sh logout

set -eu

VWCF_REPO="${VWCF_REPO:-vwcf/vwcf}"
VWCF_DEFAULT_VERSION="" # Empty on main (latest); stamped to vX.Y.Z in GitHub Release assets
CF_API_BASE="${VWCF_CF_API_BASE:-https://api.cloudflare.com/client/v4}"
CF_API_BASE="${CF_API_BASE%/}"
GH_API_BASE="${VWCF_GITHUB_API_BASE:-https://api.github.com}"
GH_API_BASE="${GH_API_BASE%/}"

CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/vwcf"
CONFIG_FILE="$CONFIG_DIR/config"

# Runtime state
CF_TOKEN=""
CF_ACCOUNT_ID=""
CF_ACCOUNT_NAME=""
WORKER_NAME=""
D1_NAME=""
AUTO_YES=0
JSON_BACKEND=""
WORK_TMP=""
TTY_ECHO_OFF=0

cleanup() {
  if [ "$TTY_ECHO_OFF" -eq 1 ]; then
    stty echo </dev/tty 2>/dev/null || true
    TTY_ECHO_OFF=0
  fi
  if [ -n "$WORK_TMP" ] && [ -d "$WORK_TMP" ]; then
    rm -rf "$WORK_TMP"
  fi
}
trap cleanup EXIT INT TERM

# --- Colors & Console Helpers ---

if [ -z "${NO_COLOR:-}" ] && [ -t 1 ]; then
  C_RESET="$(printf '\033[0m')"
  C_CYAN="$(printf '\033[36m')"
  C_GREEN="$(printf '\033[32m')"
  C_YELLOW="$(printf '\033[33m')"
  C_RED="$(printf '\033[31m')"
  C_BOLD="$(printf '\033[1m')"
else
  C_RESET=""
  C_CYAN=""
  C_GREEN=""
  C_YELLOW=""
  C_RED=""
  C_BOLD=""
fi

info() { printf '%s  -> %s%s\n' "$C_CYAN" "$1" "$C_RESET"; }
ok()   { printf '%s  [ok] %s%s\n' "$C_GREEN" "$1" "$C_RESET"; }
warn() { printf '%s  [!] %s%s\n' "$C_YELLOW" "$1" "$C_RESET"; }
err()  { printf '%s  [error] %s%s\n' "$C_RED" "$1" "$C_RESET" >&2; }
die()  { err "$1"; exit 1; }

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "Required command '$1' was not found. Please install it and retry."
}

_NL='
'
_CR="$(printf '\r')"
_TAB="$(printf '\t')"

validate_no_newlines() {
  case "$1" in
    *"$_NL"*|*"$_CR"*) die "Invalid $2: must not contain newline characters." ;;
  esac
}

validate_worker_name() {
  case "$1" in
    ""|*[!a-z0-9_-]*|_*|-*) die "Invalid Worker name '$1'. Use 1-63 lowercase letters, digits, hyphens, or underscores." ;;
  esac
  [ "${#1}" -le 63 ] || die "Invalid Worker name '$1' (max 63 characters)."
}

validate_account_id() {
  case "$1" in
    ""|*[!a-zA-Z0-9_-]*) die "Invalid Cloudflare Account ID '$1'." ;;
  esac
  [ "${#1}" -le 64 ] || die "Invalid Cloudflare Account ID '$1'."
}

validate_version() {
  _v="$1"
  [ -n "$_v" ] || return 0
  case "$_v" in
    latest|LATEST) return 0 ;;
    *..*|*[!0-9A-Za-z._-]*) die "Invalid release version '$_v'." ;;
  esac
  [ "${#_v}" -le 64 ] || die "Invalid release version '$_v'."
}

validate_release_asset_name() {
  _n="$1"
  case "$_n" in
    vwcf-v*.tar.gz|vwcf-v*.tar.gz.sha256) ;;
    *) die "Invalid release asset filename '$_n'." ;;
  esac
  case "$_n" in
    *..*|*/*|*\\*|*[!0-9A-Za-z._-]*) die "Invalid release asset filename '$_n'." ;;
  esac
}

validate_download_url() {
  _u="$1"
  validate_no_newlines "$_u" "URL"
  case "$_u" in
    https://*|http://127.0.0.1:*|http://127.0.0.1/*|http://localhost:*|http://localhost/*) return 0 ;;
    *) die "Refusing insecure URL (HTTPS required): $_u" ;;
  esac
}

validate_migration_name() {
  case "$1" in
    *.sql) ;;
    *) die "Invalid migration filename '$1'." ;;
  esac
  case "$1" in
    *..*|*/*|*\\*|*[!0-9A-Za-z._-]*) die "Invalid migration filename '$1'." ;;
  esac
}

validate_asset_hash() {
  case "$1" in
    ""|*[!0-9a-f]*) die "Invalid asset hash '$1'." ;;
  esac
  [ "${#1}" -eq 32 ] || die "Invalid asset hash '$1'."
}

validate_asset_relpath() {
  _rp="$1"
  [ -n "$_rp" ] || die "Empty asset path in bundle metadata."
  validate_no_newlines "$_rp" "asset path"
  case "$_rp" in
    /*|*\\*|?:*|*\"*) die "Invalid asset path '$_rp' in bundle metadata." ;;
  esac
  case "/$_rp/" in
    */../*) die "Invalid asset path traversal '$_rp' in bundle metadata." ;;
  esac
}

validate_asset_ctype() {
  validate_no_newlines "$1" "asset Content-Type"
  case "$1" in
    *\"*) die "Invalid asset Content-Type '$1'." ;;
  esac
}

validate_var_entry() {
  _vk="$1"
  _vv="$2"
  validate_no_newlines "$_vk" "variable name"
  validate_no_newlines "$_vv" "variable value"
  case "$_vk" in
    ""|*"$_TAB"*) die "Invalid variable name '$_vk'." ;;
  esac
}

validate_tar_archive() {
  _arc="$1"
  _tv="$WORK_TMP/tar_tv.txt"
  _tz="$WORK_TMP/tar_tz.txt"
  tar -tvzf - < "$_arc" > "$_tv" || die "Failed to inspect bundle archive '$_arc'."
  tar -tzf - < "$_arc" > "$_tz" || die "Failed to list bundle archive '$_arc'."
  while IFS= read -r _line; do
    [ -n "$_line" ] || continue
    case "$_line" in
      -*|d*) ;;
      *) die "Refusing bundle archive with unsupported entry type: $_line" ;;
    esac
  done < "$_tv"
  while IFS= read -r _entry; do
    _entry="${_entry%$_CR}"
    [ -n "$_entry" ] || continue
    case "$_entry" in
      /*|*\\*|?:*) die "Refusing bundle archive with unsafe path: $_entry" ;;
    esac
    _clean="${_entry#./}"
    case "/$_clean/" in
      */../*) die "Refusing bundle archive with path traversal entry: $_entry" ;;
    esac
    case "$_clean" in
      vwcf|vwcf/*) ;;
      *) die "Refusing bundle archive entry outside vwcf/: $_entry" ;;
    esac
  done < "$_tz"
}

is_workers_dev_host() {
  _ih="$(printf '%s' "$1" | tr 'A-Z' 'a-z')"
  case "$_ih" in
    workers.dev|*.workers.dev) return 0 ;;
    *) return 1 ;;
  esac
}

has_non_workers_dev_domain() {
  _hdoms="$1"
  [ -n "$_hdoms" ] || return 1
  ensure_tmp
  _hfound=0
  _htmp="$WORK_TMP/check_domains.tsv"
  printf '%s\n' "$_hdoms" > "$_htmp"
  while IFS="$_TAB" read -r _hid _hhost; do
    [ -n "$_hhost" ] || continue
    if ! is_workers_dev_host "$_hhost"; then
      _hfound=1
      break
    fi
  done < "$_htmp"
  [ "$_hfound" -eq 1 ]
}

read_tty() {
  if [ -r /dev/tty ]; then
    IFS= read -r _reply </dev/tty || _reply=""
  else
    IFS= read -r _reply || _reply=""
  fi
}

prompt() {
  _label="$1"
  _default="${2:-}"
  if [ -n "$_default" ]; then
    printf '%s [%s]: ' "$_label" "$_default" >/dev/tty 2>/dev/null || printf '%s [%s]: ' "$_label" "$_default"
  else
    printf '%s: ' "$_label" >/dev/tty 2>/dev/null || printf '%s: ' "$_label"
  fi
  read_tty
  if [ -z "$_reply" ]; then
    REPLY="$_default"
  else
    REPLY="$_reply"
  fi
}

prompt_secret() {
  _label="$1"
  printf '%s: ' "$_label" >/dev/tty 2>/dev/null || printf '%s: ' "$_label"
  if [ -r /dev/tty ]; then
    TTY_ECHO_OFF=1
    stty -echo </dev/tty 2>/dev/null || true
    IFS= read -r REPLY </dev/tty || REPLY=""
    stty echo </dev/tty 2>/dev/null || true
    TTY_ECHO_OFF=0
    printf '\n' >/dev/tty 2>/dev/null || printf '\n'
  else
    IFS= read -r REPLY || REPLY=""
  fi
}

confirm() {
  _label="$1"
  _default="${2:-n}"
  if [ "$AUTO_YES" -eq 1 ]; then
    return 0
  fi
  if [ "$_default" = "y" ]; then
    _hint="[Y/n]"
  else
    _hint="[y/N]"
  fi
  printf '%s %s: ' "$_label" "$_hint" >/dev/tty 2>/dev/null || printf '%s %s: ' "$_label" "$_hint"
  read_tty
  case "$_reply" in
    y|Y|yes|YES|Yes) return 0 ;;
    n|N|no|NO|No) return 1 ;;
    "") [ "$_default" = "y" ] && return 0 || return 1 ;;
    *) return 1 ;;
  esac
}

pause_tui() {
  printf '\nPress Enter to continue...' >/dev/tty 2>/dev/null || printf '\nPress Enter to continue...'
  read_tty
}

url_encode() {
  printf '%s' "$1" | sed \
    -e 's/%/%25/g' \
    -e 's/ /%20/g' \
    -e 's/!/%21/g' \
    -e 's/#/%23/g' \
    -e 's/\$/%24/g' \
    -e 's/&/%26/g' \
    -e "s/'/%27/g" \
    -e 's/(/%28/g' \
    -e 's/)/%29/g' \
    -e 's/+/%2B/g' \
    -e 's/,/%2C/g' \
    -e 's/\//%2F/g' \
    -e 's/:/%3A/g' \
    -e 's/;/%3B/g' \
    -e 's/=/%3D/g' \
    -e 's/?/%3F/g' \
    -e 's/@/%40/g'
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print tolower($1)}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$1" | awk '{print tolower($NF)}'
  else
    die "No SHA-256 tool found (need sha256sum, shasum, or openssl)."
  fi
}

generate_rsa_key() {
  require_cmd openssl
  if openssl genrsa -traditional 2048 2>/dev/null; then
    return 0
  fi
  openssl genrsa 2048 2>/dev/null
}

generate_random_token() {
  require_cmd openssl
  openssl rand -base64 48 | tr -d '\r\n'
}

# --- JSON Backend Detection (jq / python3 / perl with JSON::PP) ---

python3_is_usable() {
  command -v python3 >/dev/null 2>&1 || return 1
  if [ "$(uname -s)" = "Darwin" ]; then
    _py_path="$(command -v python3)"
    if [ "$_py_path" = "/usr/bin/python3" ]; then
      xcode-select -p >/dev/null 2>&1 || return 1
    fi
  fi
  python3 -c 'import json' >/dev/null 2>&1
}

perl_is_usable() {
  command -v perl >/dev/null 2>&1 || return 1
  perl -MJSON::PP -e '1' >/dev/null 2>&1
}

jq_is_usable() {
  command -v jq >/dev/null 2>&1 || return 1
  printf '{}' | jq -e . >/dev/null 2>&1
}

detect_json_backend() {
  if [ -n "$JSON_BACKEND" ]; then return 0; fi
  if [ -n "${VWCF_JSON_BACKEND:-}" ]; then
    JSON_BACKEND="$VWCF_JSON_BACKEND"
    return 0
  fi
  if [ "$(uname -s)" = "Darwin" ]; then
    if jq_is_usable; then JSON_BACKEND="jq"
    elif perl_is_usable; then JSON_BACKEND="perl"
    elif python3_is_usable; then JSON_BACKEND="python3"
    else die "Need perl (with JSON::PP), jq, or python3 to parse JSON."
    fi
  else
    if python3_is_usable; then JSON_BACKEND="python3"
    elif jq_is_usable; then JSON_BACKEND="jq"
    elif perl_is_usable; then JSON_BACKEND="perl"
    else die "Need python3, jq, or perl (with JSON::PP) to parse JSON."
    fi
  fi
}

# Unified JSON helper dispatcher supporting python3, perl (JSON::PP), and jq.
json_op() {
  detect_json_backend
  _op="$1"
  shift
  case "$JSON_BACKEND" in
    python3) json_op_python "$_op" "$@" ;;
    perl)    json_op_perl "$_op" "$@" ;;
    jq)      json_op_jq "$_op" "$@" ;;
    *)       die "Unsupported JSON backend: $JSON_BACKEND" ;;
  esac
}

json_op_python() {
  python3 -c '
import base64, json, sys

op = sys.argv[1]
args = sys.argv[2:]

def read_stdin():
    return sys.stdin.read()

def read_json_stdin():
    s = read_stdin().strip()
    return json.loads(s) if s else {}

if op == "json_str":
    sys.stdout.write(json.dumps(read_stdin()))
elif op == "cf_unwrap":
    data = read_json_stdin()
    if isinstance(data, dict) and data.get("success") is False:
        errs = data.get("errors") or []
        parts = ["[" + str(e.get("code")) + "] " + str(e.get("message")) for e in errs]
        msg = "; ".join(parts) or json.dumps(data)
        sys.stderr.write(msg + "\n")
        sys.exit(1)
    res = data.get("result") if isinstance(data, dict) and "result" in data else data
    sys.stdout.write(json.dumps(res, separators=(",", ":")))
elif op == "cf_not_found_code":
    data = read_json_stdin()
    codes = set(e.get("code") for e in (data.get("errors") or []) if isinstance(e, dict))
    sys.exit(0 if codes & {10007, 10006, 7404, 10002} else 1)
elif op == "parse_accounts":
    for a in (read_json_stdin() or []):
        print((a.get("id") or "") + "\t" + (a.get("name") or ""))
elif op == "parse_d1_find":
    target = args[0]
    for db in (read_json_stdin() or []):
        if db.get("name") == target:
            print(db.get("uuid") or "")
            break
elif op == "parse_d1_uuid":
    d = read_json_stdin() or {}
    print(d.get("uuid") or "")
elif op == "parse_d1_migrations":
    for stmt in (read_json_stdin() or []):
        for row in (stmt.get("results") or []):
            if "name" in row:
                print(row["name"])
elif op == "parse_d1_count":
    data = read_json_stdin() or []
    cnt = 0
    if data and data[0].get("results"):
        cnt = data[0]["results"][0].get("count", 0)
    print(cnt)
elif op == "parse_d1_export":
    d = read_json_stdin() or {}
    res = d.get("result") or {}
    print("\t".join([d.get("status") or "", d.get("at_bookmark") or "", res.get("signed_url") or "", d.get("error") or ""]))
elif op == "parse_upload_session":
    d = read_json_stdin() or {}
    jwt = d.get("jwt") or ""
    single = 0
    try:
        parts = jwt.split(".")
        if len(parts) >= 2:
            p = parts[1].replace("-", "+").replace("_", "/")
            p += "=" * ((4 - len(p) % 4) % 4)
            payload = json.loads(base64.b64decode(p).decode("utf-8"))
            if payload.get("wrangler_single_asset_uploads") is True:
                single = 1
    except Exception:
        pass
    print("JWT\t" + jwt + "\t" + str(single))
    for b in (d.get("buckets") or []):
        if b:
            print("BUCKET\t" + "\t".join(b))
elif op == "parse_jwt":
    d = read_json_stdin() or {}
    if isinstance(d, dict) and d.get("jwt"):
        print(d["jwt"])
elif op == "parse_service_migration_tag":
    d = read_json_stdin() or {}
    tag = ((d.get("default_environment") or {}).get("script") or {}).get("migration_tag") or ""
    print(tag)
elif op == "parse_settings":
    d = read_json_stdin() or {}
    for b in (d.get("bindings") or []):
        t = b.get("type") or ""
        n = b.get("name") or ""
        if t == "d1" and n == "DB":
            print("D1\t" + str(b.get("id") or b.get("database_id") or ""))
        elif t == "r2_bucket" and n == "STORAGE":
            print("R2\t" + str(b.get("bucket_name") or ""))
        elif t == "send_email" and n == "EMAIL":
            print("EMAIL\t1")
        elif t == "plain_text":
            val = str(b.get("text") or "").replace("\n", "\\n")
            print("VAR\t" + n + "\t" + val)
elif op == "parse_secrets":
    for s in (read_json_stdin() or []):
        print(s.get("name") or "")
elif op == "parse_schedules":
    d = read_json_stdin() or {}
    for s in (d.get("schedules") or []):
        print(s.get("cron") or "")
elif op == "parse_subdomain":
    d = read_json_stdin() or {}
    print(d.get("subdomain") or "")
elif op == "parse_domains":
    for d in (read_json_stdin() or []):
        print((d.get("id") or "") + "\t" + (d.get("hostname") or ""))
elif op == "parse_zones":
    for z in (read_json_stdin() or []):
        print((z.get("id") or "") + "\t" + (z.get("name") or ""))
elif op == "parse_release":
    d = read_json_stdin() or {}
    tag = d.get("tag_name") or ""
    arc_n = arc_u = sha_n = sha_u = ""
    for a in (d.get("assets") or []):
        name = a.get("name") or ""
        if name.startswith("vwcf-v") and name.endswith(".tar.gz"):
            arc_n, arc_u = name, a.get("browser_download_url") or ""
        elif name.startswith("vwcf-v") and name.endswith(".tar.gz.sha256"):
            sha_n, sha_u = name, a.get("browser_download_url") or ""
    print("\t".join([tag, arc_n, arc_u, sha_n, sha_u]))
elif op == "parse_token_status":
    d = read_json_stdin() or {}
    print(d.get("status") or "")
elif op == "parse_enabled":
    d = read_json_stdin()
    print("1" if isinstance(d, dict) and d.get("enabled") is True else "0")
elif op == "parse_id":
    d = read_json_stdin()
    print((d.get("id") or "") if isinstance(d, dict) else "")
elif op == "parse_bundle_info":
    with open(args[0], "r", encoding="utf-8") as f:
        b = json.load(f)
    crons = b.get("crons") or ["0 * * * *"]
    print("\t".join([str(b.get("version") or ""), str(b.get("vaultwarden") or ""), str(b.get("webVault") or ""), str(crons[0])]))
elif op == "build_worker_metadata":
    bundle_path, headers_path, db_id, jwt, r2_bucket, enable_email, existing_tag = args[:7]
    enable_obs = args[7] if len(args) > 7 else "0"
    with open(bundle_path, "r", encoding="utf-8") as f:
        bundle = json.load(f)
    with open(headers_path, "r", encoding="utf-8") as f:
        headers_txt = f.read()
    bindings = [
        {"type": "assets", "name": "ASSETS"},
        {"type": "d1", "name": "DB", "database_id": db_id},
        {
            "type": "durable_object_namespace",
            "name": bundle["durable_object"]["binding"],
            "class_name": bundle["durable_object"]["class_name"],
        },
    ]
    for rl in bundle.get("ratelimits", []):
        bindings.append({
            "type": "ratelimit",
            "name": rl["name"],
            "namespace_id": rl["namespace_id"],
            "simple": {"limit": int(rl["simple"]["limit"]), "period": int(rl["simple"]["period"])},
        })
    if r2_bucket:
        bindings.append({"type": "r2_bucket", "name": "STORAGE", "bucket_name": r2_bucket})
    if enable_email == "1":
        bindings.append({"type": "send_email", "name": "EMAIL"})
    meta = {
        "main_module": bundle["main_module"],
        "compatibility_date": bundle["compatibility_date"],
        "bindings": bindings,
        "keep_bindings": ["plain_text", "json", "secret_text", "secret_key"],
        "assets": {
            "jwt": jwt,
            "config": {
                "run_worker_first": bundle.get("run_worker_first", []),
                "_headers": headers_txt,
            },
        },
        "observability": {"enabled": enable_obs == "1"},
    }
    target_tag = bundle["durable_object"]["migration_tag"]
    if existing_tag != target_tag:
        mig = {
            "new_tag": target_tag,
            "steps": [{"new_sqlite_classes": bundle["durable_object"]["new_sqlite_classes"]}],
        }
        if existing_tag:
            mig["old_tag"] = existing_tag
        meta["migrations"] = mig
    sys.stdout.write(json.dumps(meta, separators=(",", ":")))
elif op == "build_settings_patch":
    settings_path, ops_path = args
    with open(settings_path, "r", encoding="utf-8") as f:
        settings = json.load(f)
    set_vars = {}
    unset_vars = set()
    set_r2 = None
    remove_r2 = False
    add_email = False
    remove_email = False
    with open(ops_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\r\n")
            if not line:
                continue
            parts = line.split("\t", 2)
            kind = parts[0]
            if kind == "SET_VAR":
                set_vars[parts[1]] = parts[2] if len(parts) > 2 else ""
            elif kind == "UNSET_VAR":
                unset_vars.add(parts[1])
            elif kind == "SET_R2":
                set_r2 = parts[1]
            elif kind == "REMOVE_R2":
                remove_r2 = True
            elif kind == "ADD_EMAIL":
                add_email = True
            elif kind == "REMOVE_EMAIL":
                remove_email = True
    bindings = []
    plain = {}
    has_r2 = False
    has_email = False
    for b in (settings.get("bindings") or []):
        t = b.get("type")
        n = b.get("name")
        if t == "plain_text":
            plain[n] = b.get("text", "")
        elif t == "r2_bucket" and n == "STORAGE":
            if remove_r2:
                continue
            if set_r2 is not None:
                bindings.append({"type": "r2_bucket", "name": "STORAGE", "bucket_name": set_r2})
            else:
                bindings.append({"type": "inherit", "name": n})
            has_r2 = True
        elif t == "send_email" and n == "EMAIL":
            if remove_email:
                continue
            bindings.append({"type": "inherit", "name": n})
            has_email = True
        else:
            bindings.append({"type": "inherit", "name": n})
    if set_r2 is not None and not has_r2:
        bindings.append({"type": "r2_bucket", "name": "STORAGE", "bucket_name": set_r2})
    if add_email and not has_email:
        bindings.append({"type": "send_email", "name": "EMAIL"})
    for k in unset_vars:
        plain.pop(k, None)
    for k, v in set_vars.items():
        plain[k] = v
    for k, v in plain.items():
        bindings.append({"type": "plain_text", "name": k, "text": v})
    sys.stdout.write(json.dumps({"bindings": bindings}, separators=(",", ":")))
elif op == "build_crons":
    with open(args[0], "r", encoding="utf-8") as f:
        bundle = json.load(f)
    sys.stdout.write(json.dumps([{"cron": c} for c in bundle.get("crons", ["0 * * * *"])], separators=(",", ":")))
else:
    sys.stderr.write("Unknown json op: " + op + "\n")
    sys.exit(2)
' "$@"
}

json_op_perl() {
  perl -MJSON::PP -MMIME::Base64 -e '
use strict;
use warnings;
binmode(STDIN, ":utf8");
binmode(STDOUT, ":utf8");
binmode(STDERR, ":utf8");
my $op = shift @ARGV;
my $json = JSON::PP->new->utf8(0);
sub read_stdin { local $/; my $s = <STDIN>; return defined $s ? $s : ""; }
sub read_file { open my $fh, "<:utf8", $_[0] or die $!; local $/; my $s = <$fh>; close $fh; return defined $s ? $s : ""; }
sub read_json_stdin { my $s = read_stdin(); $s =~ s/^\s+|\s+$//g; return $s eq "" ? undef : $json->decode($s); }
sub as_array { return (defined $_[0] && ref($_[0]) eq "ARRAY") ? @{$_[0]} : (); }
sub as_hash { return (defined $_[0] && ref($_[0]) eq "HASH") ? $_[0] : {}; }

if ($op eq "json_str") {
  my $s = read_stdin();
  my $arr = $json->encode([$s]);
  $arr =~ s/^\[//; $arr =~ s/\]$//;
  print $arr;
} elsif ($op eq "cf_unwrap") {
  my $d = read_json_stdin();
  if (ref($d) eq "HASH" && exists $d->{success} && !$d->{success}) {
    my @msgs = map { "[$_->{code}] $_->{message}" } as_array($d->{errors});
    print STDERR (@msgs ? join("; ", @msgs) : $json->encode($d)), "\n";
    exit 1;
  }
  my $res = (ref($d) eq "HASH" && exists $d->{result}) ? $d->{result} : (defined $d ? $d : {});
  print $json->encode($res);
} elsif ($op eq "cf_not_found_code") {
  my $d = as_hash(read_json_stdin());
  my %nf = map { $_ => 1 } (10007, 10006, 7404, 10002);
  for my $e (as_array($d->{errors})) {
    exit 0 if ref($e) eq "HASH" && defined $e->{code} && $nf{$e->{code}};
  }
  exit 1;
} elsif ($op eq "parse_accounts") {
  for my $a (as_array(read_json_stdin())) { my $h = as_hash($a); print(($h->{id}//""), "\t", ($h->{name}//""), "\n"); }
} elsif ($op eq "parse_d1_find") {
  my $target = shift @ARGV;
  for my $db (as_array(read_json_stdin())) {
    my $h = as_hash($db);
    if (($h->{name}//"") eq $target) { print(($h->{uuid}//""), "\n"); last; }
  }
} elsif ($op eq "parse_d1_uuid") {
  my $d = as_hash(read_json_stdin());
  print(($d->{uuid}//""), "\n");
} elsif ($op eq "parse_d1_migrations") {
  for my $st (as_array(read_json_stdin())) {
    for my $row (as_array(as_hash($st)->{results})) {
      my $rh = as_hash($row);
      print "$rh->{name}\n" if exists $rh->{name};
    }
  }
} elsif ($op eq "parse_d1_count") {
  my @arr = as_array(read_json_stdin());
  my @rows = @arr ? as_array(as_hash($arr[0])->{results}) : ();
  my $c = @rows ? (as_hash($rows[0])->{count}//0) : 0;
  print "$c\n";
} elsif ($op eq "parse_d1_export") {
  my $d = as_hash(read_json_stdin());
  my $r = as_hash($d->{result});
  print(($d->{status}//""), "\t", ($d->{at_bookmark}//""), "\t", ($r->{signed_url}//""), "\t", ($d->{error}//""), "\n");
} elsif ($op eq "parse_upload_session") {
  my $d = as_hash(read_json_stdin());
  my $jwt = $d->{jwt} // "";
  my $single = 0;
  eval {
    my @p = split /\./, $jwt;
    if (@p >= 2) {
      my $b = $p[1]; $b =~ tr/-_/+\//;
      $b .= "=" x ((4 - length($b) % 4) % 4);
      my $pl = $json->decode(decode_base64($b));
      $single = 1 if ref($pl) eq "HASH" && $pl->{wrangler_single_asset_uploads};
    }
  };
  print "JWT\t$jwt\t$single\n";
  for my $b (as_array($d->{buckets})) {
    my @items = as_array($b);
    print "BUCKET\t", join("\t", @items), "\n" if @items;
  }
} elsif ($op eq "parse_jwt") {
  my $d = as_hash(read_json_stdin());
  print "$d->{jwt}\n" if $d->{jwt};
} elsif ($op eq "parse_service_migration_tag") {
  my $d = as_hash(read_json_stdin());
  my $t = as_hash(as_hash($d->{default_environment})->{script})->{migration_tag} // "";
  print "$t\n";
} elsif ($op eq "parse_settings") {
  my $d = as_hash(read_json_stdin());
  for my $b (as_array($d->{bindings})) {
    my $bh = as_hash($b);
    my ($t, $n) = ($bh->{type}//"", $bh->{name}//"");
    if ($t eq "d1" && $n eq "DB") { print "D1\t", ($bh->{id} || $bh->{database_id} || ""), "\n"; }
    elsif ($t eq "r2_bucket" && $n eq "STORAGE") { print "R2\t", ($bh->{bucket_name}//""), "\n"; }
    elsif ($t eq "send_email" && $n eq "EMAIL") { print "EMAIL\t1\n"; }
    elsif ($t eq "plain_text") { my $v = $bh->{text}//""; $v =~ s/\n/\\n/g; print "VAR\t$n\t$v\n"; }
  }
} elsif ($op eq "parse_secrets") {
  for my $s (as_array(read_json_stdin())) { print((as_hash($s)->{name}//""), "\n"); }
} elsif ($op eq "parse_schedules") {
  my $d = as_hash(read_json_stdin());
  for my $s (as_array($d->{schedules})) { print((as_hash($s)->{cron}//""), "\n"); }
} elsif ($op eq "parse_subdomain") {
  my $d = as_hash(read_json_stdin());
  print(($d->{subdomain}//""), "\n");
} elsif ($op eq "parse_domains") {
  for my $d (as_array(read_json_stdin())) { my $h = as_hash($d); print(($h->{id}//""), "\t", ($h->{hostname}//""), "\n"); }
} elsif ($op eq "parse_zones") {
  for my $z (as_array(read_json_stdin())) { my $h = as_hash($z); print(($h->{id}//""), "\t", ($h->{name}//""), "\n"); }
} elsif ($op eq "parse_release") {
  my $d = as_hash(read_json_stdin());
  my ($tag, $an, $au, $sn, $su) = ($d->{tag_name}//"", "", "", "", "");
  for my $a (as_array($d->{assets})) {
    my $h = as_hash($a);
    my $n = $h->{name}//"";
    if ($n =~ /^vwcf-v.*\.tar\.gz$/) { $an = $n; $au = $h->{browser_download_url}//""; }
    elsif ($n =~ /^vwcf-v.*\.tar\.gz\.sha256$/) { $sn = $n; $su = $h->{browser_download_url}//""; }
  }
  print "$tag\t$an\t$au\t$sn\t$su\n";
} elsif ($op eq "parse_token_status") {
  my $d = as_hash(read_json_stdin());
  print(($d->{status}//""), "\n");
} elsif ($op eq "parse_enabled") {
  my $d = as_hash(read_json_stdin());
  print(($d->{enabled} ? "1" : "0"), "\n");
} elsif ($op eq "parse_id") {
  my $d = as_hash(read_json_stdin());
  print(($d->{id}//""), "\n");
} elsif ($op eq "parse_bundle_info") {
  my $b = as_hash($json->decode(read_file($ARGV[0])));
  my @crons = as_array($b->{crons});
  my $c0 = @crons ? $crons[0] : "0 * * * *";
  print(($b->{version}//""), "\t", ($b->{vaultwarden}//""), "\t", ($b->{webVault}//""), "\t", $c0, "\n");
} elsif ($op eq "build_worker_metadata") {
  my ($bp, $hp, $db_id, $jwt, $r2, $email, $etag, $obs) = @ARGV;
  my $bundle = $json->decode(read_file($bp));
  my $headers = read_file($hp);
  my @bindings = (
    { type => "assets", name => "ASSETS" },
    { type => "d1", name => "DB", database_id => $db_id },
    { type => "durable_object_namespace", name => $bundle->{durable_object}{binding}, class_name => $bundle->{durable_object}{class_name} },
  );
  for my $rl (@{$bundle->{ratelimits} || []}) {
    push @bindings, { type => "ratelimit", name => $rl->{name}, namespace_id => $rl->{namespace_id}, simple => { limit => 0 + $rl->{simple}{limit}, period => 0 + $rl->{simple}{period} } };
  }
  push @bindings, { type => "r2_bucket", name => "STORAGE", bucket_name => $r2 } if $r2 ne "";
  push @bindings, { type => "send_email", name => "EMAIL" } if $email eq "1";
  my $meta = {
    main_module => $bundle->{main_module},
    compatibility_date => $bundle->{compatibility_date},
    bindings => \@bindings,
    keep_bindings => ["plain_text", "json", "secret_text", "secret_key"],
    assets => { jwt => $jwt, config => { run_worker_first => $bundle->{run_worker_first}, _headers => $headers } },
    observability => { enabled => (defined($obs) && $obs eq "1" ? JSON::PP::true : JSON::PP::false) },
  };
  my $ttag = $bundle->{durable_object}{migration_tag};
  if ($etag ne $ttag) {
    my $mig = { new_tag => $ttag, steps => [{ new_sqlite_classes => $bundle->{durable_object}{new_sqlite_classes} }] };
    $mig->{old_tag} = $etag if $etag ne "";
    $meta->{migrations} = $mig;
  }
  print $json->encode($meta);
} elsif ($op eq "build_settings_patch") {
  my ($sp, $op_file) = @ARGV;
  my $settings = $json->decode(read_file($sp));
  my (%set_v, %unset_v, $set_r2, $rm_r2, $add_em, $rm_em);
  open my $fh, "<:raw", $op_file or die $!;
  while (my $line = <$fh>) {
    $line =~ s/[\r\n]+$//;
    next if $line eq "";
    my ($k, $a, $b) = split /\t/, $line, 3;
    if ($k eq "SET_VAR") { $set_v{$a} = defined($b) ? $b : ""; }
    elsif ($k eq "UNSET_VAR") { $unset_v{$a} = 1; }
    elsif ($k eq "SET_R2") { $set_r2 = $a; }
    elsif ($k eq "REMOVE_R2") { $rm_r2 = 1; }
    elsif ($k eq "ADD_EMAIL") { $add_em = 1; }
    elsif ($k eq "REMOVE_EMAIL") { $rm_em = 1; }
  }
  close $fh;
  my (@bindings, %plain, @plain_order, $has_r2, $has_em);
  for my $b (@{$settings->{bindings} || []}) {
    my ($t, $n) = ($b->{type}//"", $b->{name}//"");
    if ($t eq "plain_text") { push @plain_order, $n unless exists $plain{$n}; $plain{$n} = $b->{text}//""; }
    elsif ($t eq "r2_bucket" && $n eq "STORAGE") {
      next if $rm_r2;
      push @bindings, (defined $set_r2 ? { type => "r2_bucket", name => "STORAGE", bucket_name => $set_r2 } : { type => "inherit", name => $n });
      $has_r2 = 1;
    } elsif ($t eq "send_email" && $n eq "EMAIL") {
      next if $rm_em;
      push @bindings, { type => "inherit", name => $n };
      $has_em = 1;
    } else {
      push @bindings, { type => "inherit", name => $n };
    }
  }
  push @bindings, { type => "r2_bucket", name => "STORAGE", bucket_name => $set_r2 } if defined $set_r2 && !$has_r2;
  push @bindings, { type => "send_email", name => "EMAIL" } if $add_em && !$has_em;
  delete $plain{$_} for keys %unset_v;
  for my $k (keys %set_v) { push @plain_order, $k unless exists $plain{$k}; $plain{$k} = $set_v{$k}; }
  for my $k (@plain_order) { push @bindings, { type => "plain_text", name => $k, text => $plain{$k} } if exists $plain{$k}; }
  print $json->encode({ bindings => \@bindings });
} elsif ($op eq "build_crons") {
  my $bundle = $json->decode(read_file($ARGV[0]));
  my @c = map { { cron => $_ } } @{$bundle->{crons} || ["0 * * * *"]};
  print $json->encode(\@c);
} else {
  die "Unknown json op: $op\n";
}
' "$@"
}

json_op_jq() {
  _jop="$1"
  shift
  case "$_jop" in
    json_str)
      jq -Rs .
      ;;
    cf_unwrap)
      _raw="$(cat)"
      if printf '%s' "$_raw" | jq -e 'type == "object" and .success == false' >/dev/null 2>&1; then
        printf '%s' "$_raw" | jq -r '(.errors // []) | map("[\(.code)] \(.message)") | join("; ")' >&2
        return 1
      fi
      printf '%s' "$_raw" | jq -c 'if (type == "object" and has("result")) then .result else . end'
      ;;
    cf_not_found_code)
      jq -e '(.errors // []) | any(.code == 10007 or .code == 10006 or .code == 7404 or .code == 10002)' >/dev/null 2>&1
      ;;
    parse_accounts)
      jq -r '.[]? | "\(.id // "")\t\(.name // "")"'
      ;;
    parse_d1_find)
      jq -r --arg name "$1" '([.[]? | select(.name == $name) | .uuid][0] // "")'
      ;;
    parse_d1_uuid)
      jq -r '.uuid // ""'
      ;;
    parse_d1_migrations)
      jq -r '.[]?.results[]?.name // empty'
      ;;
    parse_d1_count)
      jq -r '.[0].results[0].count // 0'
      ;;
    parse_d1_export)
      jq -r '"\(.status // "")\t\(.at_bookmark // "")\t\(.result.signed_url // "")\t\(.error // "")"'
      ;;
    parse_upload_session)
      _raw="$(cat)"
      _jwt="$(printf '%s' "$_raw" | jq -r '.jwt // ""')"
      _single=0
      _seg="$(printf '%s' "$_jwt" | awk -F. '{print $2}' | tr '_-' '/+')"
      if [ -n "$_seg" ]; then
        _rem=$(( ${#_seg} % 4 ))
        if [ "$_rem" -eq 2 ]; then _seg="${_seg}=="; elif [ "$_rem" -eq 3 ]; then _seg="${_seg}="; fi
        if (printf '%s' "$_seg" | base64 -d 2>/dev/null || printf '%s' "$_seg" | base64 -D 2>/dev/null) | jq -e '.wrangler_single_asset_uploads == true' >/dev/null 2>&1; then
          _single=1
        fi
      fi
      printf 'JWT\t%s\t%s\n' "$_jwt" "$_single"
      printf '%s' "$_raw" | jq -r '(.buckets // [])[] | select(length > 0) | "BUCKET\t" + join("\t")'
      ;;
    parse_jwt)
      jq -r '.jwt // empty'
      ;;
    parse_service_migration_tag)
      jq -r '.default_environment.script.migration_tag // ""'
      ;;
    parse_settings)
      jq -r '(.bindings // [])[] |
        if .type == "d1" and .name == "DB" then "D1\t\(.id // .database_id // "")"
        elif .type == "r2_bucket" and .name == "STORAGE" then "R2\t\(.bucket_name // "")"
        elif .type == "send_email" and .name == "EMAIL" then "EMAIL\t1"
        elif .type == "plain_text" then "VAR\t\(.name)\t\((.text // "") | gsub("\n"; "\\n"))"
        else empty end'
      ;;
    parse_secrets)
      jq -r '.[]?.name // empty'
      ;;
    parse_schedules)
      jq -r '(.schedules // [])[]?.cron // empty'
      ;;
    parse_subdomain)
      jq -r '.subdomain // ""'
      ;;
    parse_domains)
      jq -r '.[]? | "\(.id // "")\t\(.hostname // "")"'
      ;;
    parse_zones)
      jq -r '.[]? | "\(.id // "")\t\(.name // "")"'
      ;;
    parse_release)
      jq -r '
        (.tag_name // "") as $tag |
        ([.assets[]? | select(.name | test("^vwcf-v.*\\.tar\\.gz$"))][0] // {}) as $arc |
        ([.assets[]? | select(.name | test("^vwcf-v.*\\.tar\\.gz\\.sha256$"))][0] // {}) as $sha |
        "\($tag)\t\($arc.name // "")\t\($arc.browser_download_url // "")\t\($sha.name // "")\t\($sha.browser_download_url // "")"
      '
      ;;
    parse_token_status)
      jq -r '.status // ""'
      ;;
    parse_enabled)
      jq -r 'if (type == "object" and .enabled == true) then "1" else "0" end'
      ;;
    parse_id)
      jq -r 'if type == "object" then (.id // "") else "" end'
      ;;
    parse_bundle_info)
      jq -r '"\(.version // "")\t\(.vaultwarden // "")\t\(.webVault // "")\t\((.crons // ["0 * * * *"])[0])"' "$1"
      ;;
    build_worker_metadata)
      _bp="$1"; _hp="$2"; _db_id="$3"; _jwt="$4"; _r2="$5"; _email="$6"; _etag="$7"; _obs="${8:-0}"
      jq -c \
        --rawfile headers "$_hp" \
        --arg db_id "$_db_id" \
        --arg jwt "$_jwt" \
        --arg r2 "$_r2" \
        --arg email "$_email" \
        --arg etag "$_etag" \
        --arg obs "$_obs" '
        (
          [
            {type: "assets", name: "ASSETS"},
            {type: "d1", name: "DB", database_id: $db_id},
            {type: "durable_object_namespace", name: .durable_object.binding, class_name: .durable_object.class_name}
          ]
          + ((.ratelimits // []) | map({type: "ratelimit", name: .name, namespace_id: .namespace_id, simple: {limit: (.simple.limit | tonumber), period: (.simple.period | tonumber)}}))
          + (if $r2 != "" then [{type: "r2_bucket", name: "STORAGE", bucket_name: $r2}] else [] end)
          + (if $email == "1" then [{type: "send_email", name: "EMAIL"}] else [] end)
        ) as $bindings |
        {
          main_module: .main_module,
          compatibility_date: .compatibility_date,
          bindings: $bindings,
          keep_bindings: ["plain_text", "json", "secret_text", "secret_key"],
          assets: {
            jwt: $jwt,
            config: {
              run_worker_first: (.run_worker_first // []),
              _headers: $headers
            }
          },
          observability: {enabled: ($obs == "1")}
        }
        + (
          if $etag != .durable_object.migration_tag then
            {
              migrations: (
                {new_tag: .durable_object.migration_tag, steps: [{new_sqlite_classes: .durable_object.new_sqlite_classes}]}
                + (if $etag != "" then {old_tag: $etag} else {} end)
              )
            }
          else {} end
        )
      ' "$_bp"
      ;;
    build_settings_patch)
      _sp="$1"; _ops="$2"
      jq -c --rawfile ops "$_ops" '
        ($ops | split("\n") | map(select(length > 0) | rtrimstr("\r") | split("\t"))) as $rows |
        (reduce $rows[] as $r ({}; if $r[0] == "SET_VAR" then .[$r[1]] = ($r[2:] | join("\t")) else . end)) as $set_vars |
        ($rows | map(select(.[0] == "UNSET_VAR") | .[1])) as $unset_vars |
        ([$rows[] | select(.[0] == "SET_R2") | .[1]][0] // null) as $set_r2 |
        (any($rows[]; .[0] == "REMOVE_R2")) as $rm_r2 |
        (any($rows[]; .[0] == "ADD_EMAIL")) as $add_em |
        (any($rows[]; .[0] == "REMOVE_EMAIL")) as $rm_em |
        (reduce (.bindings // [])[] as $b (
          {bindings: [], plain: {}, has_r2: false, has_em: false};
          if $b.type == "plain_text" then
            .plain[$b.name] = ($b.text // "")
          elif $b.type == "r2_bucket" and $b.name == "STORAGE" then
            if $rm_r2 then .
            else
              .has_r2 = true |
              .bindings += [if $set_r2 != null then {type: "r2_bucket", name: "STORAGE", bucket_name: $set_r2} else {type: "inherit", name: $b.name} end]
            end
          elif $b.type == "send_email" and $b.name == "EMAIL" then
            if $rm_em then .
            else
              .has_em = true |
              .bindings += [{type: "inherit", name: $b.name}]
            end
          else
            .bindings += [{type: "inherit", name: $b.name}]
          end
        )) as $acc |
        (
          $acc.bindings
          + (if $set_r2 != null and ($acc.has_r2 | not) then [{type: "r2_bucket", name: "STORAGE", bucket_name: $set_r2}] else [] end)
          + (if $add_em and ($acc.has_em | not) then [{type: "send_email", name: "EMAIL"}] else [] end)
          + (
              ((reduce $unset_vars[] as $k ($acc.plain; del(.[$k]))) + $set_vars)
              | to_entries | map({type: "plain_text", name: .key, text: .value})
            )
        ) | {bindings: .}
      ' "$_sp"
      ;;
    build_crons)
      jq -c '(.crons // ["0 * * * *"]) | map({cron: .})' "$1"
      ;;
    *)
      die "Unknown json op: $_jop"
      ;;
  esac
}

# --- Saved Config (chmod 600) ---

load_saved_config() {
  _token_overridden="${1:-0}"
  [ -f "$CONFIG_FILE" ] || return 0
  _saved_token=""
  _saved_acct_id=""
  _saved_acct_name=""
  while IFS='=' read -r _k _v; do
    case "$_k" in
      CF_ACCOUNT_ID)   _saved_acct_id="$_v" ;;
      CF_ACCOUNT_NAME) _saved_acct_name="$_v" ;;
      WORKER_NAME)     [ -n "$WORKER_NAME" ] || WORKER_NAME="$_v" ;;
      D1_NAME)         [ -n "$D1_NAME" ] || D1_NAME="$_v" ;;
      CF_TOKEN)        _saved_token="$_v" ;;
    esac
  done < "$CONFIG_FILE"
  [ -n "$CF_TOKEN" ] || CF_TOKEN="$_saved_token"
  if [ -z "$CF_ACCOUNT_ID" ] && [ -n "$_saved_acct_id" ]; then
    if [ "$_token_overridden" -eq 0 ] || [ -z "$_saved_token" ] || [ "$CF_TOKEN" = "$_saved_token" ]; then
      CF_ACCOUNT_ID="$_saved_acct_id"
      CF_ACCOUNT_NAME="$_saved_acct_name"
    fi
  fi
}

save_config() {
  _include_token="${1:-0}"
  _existing_token=""
  if [ "$_include_token" -eq 0 ] && [ -f "$CONFIG_FILE" ]; then
    _existing_token="$(awk -F= '$1=="CF_TOKEN"{sub(/^CF_TOKEN=/,""); print; exit}' "$CONFIG_FILE" 2>/dev/null || true)"
  fi
  validate_no_newlines "$CF_ACCOUNT_ID" "CF_ACCOUNT_ID"
  validate_no_newlines "$CF_ACCOUNT_NAME" "CF_ACCOUNT_NAME"
  validate_no_newlines "$WORKER_NAME" "WORKER_NAME"
  validate_no_newlines "$D1_NAME" "D1_NAME"
  validate_no_newlines "$CF_TOKEN" "CF_TOKEN"
  validate_no_newlines "$_existing_token" "saved CF_TOKEN"
  _saving_token=0
  if { [ "$_include_token" -eq 1 ] && [ -n "$CF_TOKEN" ]; } || [ -n "$_existing_token" ]; then
    _saving_token=1
  fi
  mkdir -p "$CONFIG_DIR"
  chmod 700 "$CONFIG_DIR" 2>/dev/null || true
  (
    umask 077
    {
      printf 'CF_ACCOUNT_ID=%s\n' "$CF_ACCOUNT_ID"
      printf 'CF_ACCOUNT_NAME=%s\n' "$CF_ACCOUNT_NAME"
      printf 'WORKER_NAME=%s\n' "$WORKER_NAME"
      if [ -n "$D1_NAME" ]; then printf 'D1_NAME=%s\n' "$D1_NAME"; fi
      if [ "$_include_token" -eq 1 ] && [ -n "$CF_TOKEN" ]; then
        printf 'CF_TOKEN=%s\n' "$CF_TOKEN"
      elif [ -n "$_existing_token" ]; then
        printf 'CF_TOKEN=%s\n' "$_existing_token"
      fi
    } > "$CONFIG_FILE"
  )
  if ! chmod 600 "$CONFIG_FILE" 2>/dev/null; then
    case "$(uname -s)" in
      MINGW*|MSYS*|CYGWIN*) ;;
      *)
        if [ "$_saving_token" -eq 1 ]; then
          rm -f "$CONFIG_FILE"
          die "Failed to set chmod 600 on $CONFIG_FILE; refusing to store API token."
        fi
        ;;
    esac
  fi
}

clear_saved_config() {
  rm -f "$CONFIG_FILE"
}

# --- Cloudflare HTTP Helpers ---

ensure_tmp() {
  if [ -z "$WORK_TMP" ] || [ ! -d "$WORK_TMP" ]; then
    WORK_TMP="$(mktemp -d "${TMPDIR:-/tmp}/vwcf.XXXXXX")"
    chmod 700 "$WORK_TMP" 2>/dev/null || true
  fi
}

write_auth_cfg() {
  _tok="$1"
  _out="$2"
  validate_no_newlines "$_tok" "API token"
  _esc="$(printf '%s' "$_tok" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g')"
  (
    umask 077
    printf 'header = "Authorization: Bearer %s"\n' "$_esc" > "$_out"
  )
  chmod 600 "$_out" 2>/dev/null || true
}

curl_path() {
  if command -v cygpath >/dev/null 2>&1; then
    cygpath -m "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'
  else
    printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'
  fi
}

# cf_api <METHOD> <PATH> [json_file|-] [allow_not_found:0|1] [bearer_override]
# Prints unwrapped result JSON to stdout. If allow_not_found=1 and 404, prints nothing and returns 2.
cf_api() {
  _method="$1"
  _path="$2"
  _body_file="${3:-}"
  _allow_404="${4:-0}"
  _bearer="${5:-$CF_TOKEN}"

  ensure_tmp
  _resp_file="$WORK_TMP/cf_resp.json"
  _auth_cfg="$WORK_TMP/cf_auth.cfg"
  : > "$_resp_file"
  write_auth_cfg "$_bearer" "$_auth_cfg"
  _url="$CF_API_BASE$_path"
  validate_download_url "$_url"

  case "$_url" in
    https://*)
      if [ -n "$_body_file" ]; then
        _code="$(curl -g --proto =https --proto-redir =https --tlsv1.2 -sS -o "$_resp_file" -w '%{http_code}' -X "$_method" \
          -K "$_auth_cfg" \
          -H "Content-Type: application/json" \
          --data-binary "@$_body_file" \
          "$_url" || printf '000')"
      else
        _code="$(curl -g --proto =https --proto-redir =https --tlsv1.2 -sS -o "$_resp_file" -w '%{http_code}' -X "$_method" \
          -K "$_auth_cfg" \
          "$_url" || printf '000')"
      fi
      ;;
    *)
      if [ -n "$_body_file" ]; then
        _code="$(curl -g -sS -o "$_resp_file" -w '%{http_code}' -X "$_method" \
          -K "$_auth_cfg" \
          -H "Content-Type: application/json" \
          --data-binary "@$_body_file" \
          "$_url" || printf '000')"
      else
        _code="$(curl -g -sS -o "$_resp_file" -w '%{http_code}' -X "$_method" \
          -K "$_auth_cfg" \
          "$_url" || printf '000')"
      fi
      ;;
  esac

  if [ "$_allow_404" -eq 1 ] && [ "$_code" -eq 404 ]; then
    return 2
  fi
  if [ "$_allow_404" -eq 1 ] && json_op cf_not_found_code < "$_resp_file"; then
    return 2
  fi

  if [ "$_code" -lt 200 ] || [ "$_code" -ge 300 ]; then
    _err_msg="$(json_op cf_unwrap < "$_resp_file" 2>&1 >/dev/null || cat "$_resp_file")"
    die "Cloudflare API $_method $_path failed (HTTP $_code): $_err_msg"
  fi

  _out="$(json_op cf_unwrap < "$_resp_file")" || die "Cloudflare API $_method $_path returned an error."
  printf '%s' "$_out"
}

# cf_api_curl_cfg <METHOD> <PATH> <curl_cfg_file> [bearer_override]
cf_api_curl_cfg() {
  _method="$1"
  _path="$2"
  _cfg="$3"
  _bearer="${4:-$CF_TOKEN}"

  ensure_tmp
  _resp_file="$WORK_TMP/cf_resp_mp.json"
  _auth_cfg="$WORK_TMP/cf_auth_mp.cfg"
  : > "$_resp_file"
  write_auth_cfg "$_bearer" "$_auth_cfg"
  _url="$CF_API_BASE$_path"
  validate_download_url "$_url"

  case "$_url" in
    https://*)
      _code="$(curl -g --proto =https --proto-redir =https --tlsv1.2 -sS -o "$_resp_file" -w '%{http_code}' -X "$_method" \
        -K "$_auth_cfg" \
        -K "$_cfg" \
        "$_url" || printf '000')"
      ;;
    *)
      _code="$(curl -g -sS -o "$_resp_file" -w '%{http_code}' -X "$_method" \
        -K "$_auth_cfg" \
        -K "$_cfg" \
        "$_url" || printf '000')"
      ;;
  esac

  if [ "$_code" -lt 200 ] || [ "$_code" -ge 300 ]; then
    _err_msg="$(json_op cf_unwrap < "$_resp_file" 2>&1 >/dev/null || cat "$_resp_file")"
    err "Cloudflare API $_method $_path failed (HTTP $_code): $_err_msg"
    return 1
  fi

  _out="$(json_op cf_unwrap < "$_resp_file")" || return 1
  printf '%s' "$_out"
}

# --- Auth & Account Resolution ---

ensure_auth() {
  _force="${1:-0}"
  require_cmd curl
  detect_json_backend

  if [ "$_force" -eq 0 ]; then
    [ -n "$WORKER_NAME" ] || WORKER_NAME="${VWCF_WORKER_NAME:-}"
    [ -n "$CF_ACCOUNT_ID" ] || CF_ACCOUNT_ID="${CLOUDFLARE_ACCOUNT_ID:-}"
    _tok_overridden=0
    if [ -n "$CF_TOKEN" ]; then
      _tok_overridden=1
    elif [ -n "${CLOUDFLARE_API_TOKEN:-}" ]; then
      CF_TOKEN="$CLOUDFLARE_API_TOKEN"
      _tok_overridden=1
    fi
    load_saved_config "$_tok_overridden"
  fi
  [ -n "$WORKER_NAME" ] || WORKER_NAME="vwcf"
  validate_worker_name "$WORKER_NAME"

  _prompted=0
  if [ -z "$CF_TOKEN" ]; then
    [ "$AUTO_YES" -eq 0 ] || die "CLOUDFLARE_API_TOKEN is required in non-interactive mode."
    printf '\n%s  Cloudflare API Token setup%s\n' "$C_CYAN" "$C_RESET"
    printf '  Create a Custom Token at: https://dash.cloudflare.com/profile/api-tokens\n'
    printf '  Required permissions:\n'
    printf '    - Account -> Workers Scripts -> Edit\n'
    printf '    - Account -> D1 -> Edit\n'
    printf '    - Account -> Account Settings -> Read\n'
    printf '  Optional permissions (only if using those features):\n'
    printf '    - Account -> Workers R2 Storage -> Edit   (attachments / file Sends)\n'
    printf '    - Zone -> Workers Routes -> Edit + Zone -> Read   (custom domains)\n\n'
    prompt_secret "Enter Cloudflare API Token"
    CF_TOKEN="$REPLY"
    [ -n "$CF_TOKEN" ] || die "No API token provided."
    _prompted=1
  fi

  # Verify token: explicit non-active status or 401 fails immediately; 403/404 falls back to /accounts for scoped tokens
  ensure_tmp
  _vresp="$WORK_TMP/verify_resp.json"
  _vauth="$WORK_TMP/verify_auth.cfg"
  : > "$_vresp"
  write_auth_cfg "$CF_TOKEN" "$_vauth"
  _vurl="$CF_API_BASE/user/tokens/verify"
  validate_download_url "$_vurl"
  case "$_vurl" in
    https://*) _vcode="$(curl -g --proto =https --proto-redir =https --tlsv1.2 -sS -o "$_vresp" -w '%{http_code}' -X GET -K "$_vauth" "$_vurl" 2>/dev/null)" || _vcode="000" ;;
    *)         _vcode="$(curl -g -sS -o "$_vresp" -w '%{http_code}' -X GET -K "$_vauth" "$_vurl" 2>/dev/null)" || _vcode="000" ;;
  esac
  [ -n "$_vcode" ] || _vcode="000"
  if [ "$_vcode" -ge 200 ] && [ "$_vcode" -lt 300 ]; then
    _vres="$(json_op cf_unwrap < "$_vresp")" || die "Cloudflare API token verification failed."
    _vstatus="$(printf '%s' "$_vres" | json_op parse_token_status)"
    if [ -n "$_vstatus" ] && [ "$_vstatus" != "active" ]; then
      die "API token status is '$_vstatus', expected 'active'."
    fi
  elif [ "$_vcode" -eq 403 ] || [ "$_vcode" -eq 404 ]; then
    # Scoped tokens may not allow /user/tokens/verify; fall through to /accounts check
    :
  elif [ "$_vcode" -eq 401 ]; then
    die "Cloudflare API token is invalid (HTTP 401)."
  elif [ "$_vcode" -eq 000 ]; then
    die "Could not reach Cloudflare API at $CF_API_BASE."
  else
    die "Cloudflare API token verification failed (HTTP $_vcode)."
  fi

  if [ -z "$CF_ACCOUNT_ID" ]; then
    _accts=""
    if _ares="$(cf_api GET "/accounts?per_page=50" "" 1 2>/dev/null)"; then
      _accts="$(printf '%s' "$_ares" | json_op parse_accounts)"
    fi
    _cnt="$(printf '%s\n' "$_accts" | awk 'NF>0{c++} END{print c+0}')"
    if [ "$_cnt" -eq 1 ]; then
      CF_ACCOUNT_ID="$(printf '%s' "$_accts" | cut -f1)"
      CF_ACCOUNT_NAME="$(printf '%s' "$_accts" | cut -f2)"
      ok "Account: $CF_ACCOUNT_NAME ($CF_ACCOUNT_ID)"
    elif [ "$_cnt" -gt 1 ]; then
      [ "$AUTO_YES" -eq 0 ] || die "Multiple Cloudflare accounts found. Set CLOUDFLARE_ACCOUNT_ID or pass --account."
      printf '\n%s  Select a Cloudflare account:%s\n' "$C_CYAN" "$C_RESET"
      _idx=0
      printf '%s\n' "$_accts" | while IFS="$(printf '\t')" read -r _aid _aname; do
        [ -n "$_aid" ] || continue
        _idx=$((_idx + 1))
        printf '    %d) %s (%s)\n' "$_idx" "$_aname" "$_aid"
      done
      prompt "Account number" "1"
      case "$REPLY" in
        ''|*[!0-9]*) die "Invalid selection: '$REPLY'." ;;
      esac
      [ "$REPLY" -ge 1 ] && [ "$REPLY" -le "$_cnt" ] || die "Invalid selection: '$REPLY'."
      _picked="$(printf '%s\n' "$_accts" | sed -n "${REPLY}p")"
      [ -n "$_picked" ] || die "Invalid selection."
      CF_ACCOUNT_ID="$(printf '%s' "$_picked" | cut -f1)"
      CF_ACCOUNT_NAME="$(printf '%s' "$_picked" | cut -f2)"
    else
      [ "$AUTO_YES" -eq 0 ] || die "Could not auto-detect Account ID. Set CLOUDFLARE_ACCOUNT_ID or pass --account."
      warn "Could not list accounts automatically (token may lack Account Settings:Read)."
      prompt "Enter Cloudflare Account ID"
      CF_ACCOUNT_ID="$REPLY"
      [ -n "$CF_ACCOUNT_ID" ] || die "Account ID is required."
    fi
  fi

  validate_account_id "$CF_ACCOUNT_ID"

  if [ "$_prompted" -eq 1 ] && [ "$AUTO_YES" -eq 0 ]; then
    if confirm "Save API token locally in $CONFIG_FILE (chmod 600)?" "n"; then
      save_config 1
    else
      save_config 0
    fi
  fi
}

# --- Resource Helpers ---

d1_query() {
  _db_id="$1"
  _sql_file="$2"
  ensure_tmp
  _body="$WORK_TMP/d1_query.json"
  _sql_json="$(json_op json_str < "$_sql_file")"
  printf '{"sql":%s}' "$_sql_json" > "$_body"
  cf_api POST "/accounts/$CF_ACCOUNT_ID/d1/database/$_db_id/query" "$_body"
}

d1_query_str() {
  ensure_tmp
  _sf="$WORK_TMP/d1_inline.sql"
  printf '%s' "$2" > "$_sf"
  d1_query "$1" "$_sf"
}

find_d1_database() {
  _name="$1"
  _enc="$(url_encode "$_name")"
  if _res="$(cf_api GET "/accounts/$CF_ACCOUNT_ID/d1/database?name=$_enc" "" 1)"; then
    printf '%s' "$_res" | json_op parse_d1_find "$_name"
  fi
}

ensure_d1_database() {
  _name="$1"
  _id="$(find_d1_database "$_name")"
  if [ -n "$_id" ]; then
    ok "Using existing D1 database '$_name' ($_id)" >&2
    printf '%s' "$_id"
    return 0
  fi
  info "Creating D1 database '$_name'..." >&2
  ensure_tmp
  _body="$WORK_TMP/d1_create.json"
  printf '{"name":%s}' "$(printf '%s' "$_name" | json_op json_str)" > "$_body"
  if _res="$(cf_api POST "/accounts/$CF_ACCOUNT_ID/d1/database" "$_body" 0 2>"$WORK_TMP/d1_create.err")"; then
    _id="$(printf '%s' "$_res" | json_op parse_d1_uuid)"
    ok "Created D1 database '$_name' ($_id)" >&2
    printf '%s' "$_id"
    return 0
  fi
  # Handle concurrent first-deploy race where another deploy created the database first
  _id="$(find_d1_database "$_name")"
  if [ -n "$_id" ]; then
    ok "Using existing D1 database '$_name' ($_id)" >&2
    printf '%s' "$_id"
    return 0
  fi
  cat "$WORK_TMP/d1_create.err" >&2
  exit 1
}

ensure_r2_bucket() {
  _bucket="$1"
  _enc="$(url_encode "$_bucket")"
  if cf_api GET "/accounts/$CF_ACCOUNT_ID/r2/buckets/$_enc" "" 1 >/dev/null; then
    ok "Using existing R2 bucket '$_bucket'"
    return 0
  fi
  info "Creating R2 bucket '$_bucket'..."
  ensure_tmp
  _body="$WORK_TMP/r2_create.json"
  printf '{"name":%s}' "$(printf '%s' "$_bucket" | json_op json_str)" > "$_body"
  cf_api POST "/accounts/$CF_ACCOUNT_ID/r2/buckets" "$_body" >/dev/null
  ok "Created R2 bucket '$_bucket'"
}

patch_worker_bindings() {
  _ops_file="$1"
  ensure_tmp
  _settings_file="$WORK_TMP/existing_settings.json"
  cf_api GET "/accounts/$CF_ACCOUNT_ID/workers/scripts/$WORKER_NAME/settings" "" 1 > "$_settings_file" \
    || die "Worker '$WORKER_NAME' is not deployed yet."

  _patch_file="$WORK_TMP/settings_patch.json"
  json_op build_settings_patch "$_settings_file" "$_ops_file" > "$_patch_file"

  _cfg="$WORK_TMP/patch_settings.cfg"
  printf 'form = "settings=@%s;filename=settings.json;headers=\\"Content-Type: application/json\\""\n' "$(curl_path "$_patch_file")" > "$_cfg"
  cf_api_curl_cfg PATCH "/accounts/$CF_ACCOUNT_ID/workers/scripts/$WORKER_NAME/settings" "$_cfg" >/dev/null \
    || die "Failed to update Worker settings."
}

set_worker_secret() {
  _sname="$1"
  _sval="$2"
  ensure_tmp
  _body="$WORK_TMP/secret_put.json"
  _nj="$(printf '%s' "$_sname" | json_op json_str)"
  _vj="$(printf '%s' "$_sval" | json_op json_str)"
  (
    umask 077
    printf '{"name":%s,"text":%s,"type":"secret_text"}' "$_nj" "$_vj" > "$_body"
  )
  cf_api PUT "/accounts/$CF_ACCOUNT_ID/workers/scripts/$WORKER_NAME/secrets" "$_body" >/dev/null
  rm -f "$_body"
}

remove_worker_secret() {
  _enc="$(url_encode "$1")"
  cf_api DELETE "/accounts/$CF_ACCOUNT_ID/workers/scripts/$WORKER_NAME/secrets/$_enc" >/dev/null
}

get_account_subdomain() {
  if _res="$(cf_api GET "/accounts/$CF_ACCOUNT_ID/workers/subdomain" "" 1)"; then
    printf '%s' "$_res" | json_op parse_subdomain
  fi
}

fetch_worker_domains() {
  _out_file="$1"
  : > "$_out_file"
  _raw_file="$WORK_TMP/domains_raw.json"
  _rc=0
  ( trap - EXIT; cf_api GET "/accounts/$CF_ACCOUNT_ID/workers/domains?service=$(url_encode "$WORKER_NAME")" "" 1 > "$_raw_file" ) || _rc=$?
  if [ "$_rc" -eq 0 ]; then
    json_op parse_domains < "$_raw_file" > "$_out_file" || return 1
    return 0
  elif [ "$_rc" -eq 2 ]; then
    return 0
  fi
  return 1
}

set_worker_subdomain_enabled() {
  _want="$1"
  _force_set="${2:-0}"
  _sub_known=0
  _sub_enabled="0"
  if _sub_res="$(cf_api GET "/accounts/$CF_ACCOUNT_ID/workers/scripts/$WORKER_NAME/subdomain" "" 1 2>/dev/null)" \
    && _parsed_sub="$(printf '%s' "$_sub_res" | json_op parse_enabled 2>/dev/null)" \
    && { [ "$_parsed_sub" = "0" ] || [ "$_parsed_sub" = "1" ]; }; then
    _sub_enabled="$_parsed_sub"
    _sub_known=1
  fi
  if [ "$_want" = "true" ]; then
    if [ "$_force_set" -eq 1 ] || [ "$_sub_known" -eq 0 ] || [ "$_sub_enabled" != "1" ]; then
      _sub_body="$WORK_TMP/subdomain.json"
      printf '{"enabled":true}' > "$_sub_body"
      if ! cf_api POST "/accounts/$CF_ACCOUNT_ID/workers/scripts/$WORKER_NAME/subdomain" "$_sub_body" 0 >/dev/null 2>"$WORK_TMP/sub.err"; then
        warn "Could not enable workers.dev subdomain for '$WORKER_NAME': $(cat "$WORK_TMP/sub.err")"
        return 1
      fi
    fi
  else
    if [ "$_force_set" -eq 1 ] || [ "$_sub_known" -eq 0 ] || [ "$_sub_enabled" = "1" ]; then
      _sub_body="$WORK_TMP/subdomain.json"
      printf '{"enabled":false}' > "$_sub_body"
      if ! cf_api POST "/accounts/$CF_ACCOUNT_ID/workers/scripts/$WORKER_NAME/subdomain" "$_sub_body" 0 >/dev/null 2>"$WORK_TMP/sub.err"; then
        warn "Could not disable workers.dev subdomain for '$WORKER_NAME': $(cat "$WORK_TMP/sub.err")"
        return 1
      fi
    fi
  fi
  return 0
}

# --- Bundle Download & Verification ---

resolve_release_bundle() {
  _req_ver="$1"
  _local_bundle="$2"
  _dest_dir="$3"

  if [ -n "$_local_bundle" ]; then
    [ -f "$_local_bundle" ] || die "Bundle file not found: $_local_bundle"
    info "Using local bundle: $_local_bundle" >&2
    printf '%s' "$_local_bundle"
    return 0
  fi

  if [ -n "$_req_ver" ] && [ "$_req_ver" != "latest" ] && [ "$_req_ver" != "LATEST" ]; then
    validate_version "$_req_ver"
    case "$_req_ver" in
      v*) _tag="$_req_ver" ;;
      *)  _tag="v$_req_ver" ;;
    esac
    _rel_url="$GH_API_BASE/repos/$VWCF_REPO/releases/tags/$_tag"
  else
    _rel_url="$GH_API_BASE/repos/$VWCF_REPO/releases/latest"
  fi

  validate_download_url "$_rel_url"
  info "Checking GitHub release ($_rel_url)..." >&2
  _rel_json="$_dest_dir/release.json"
  case "$_rel_url" in
    https://*) _code="$(curl -g --proto =https --proto-redir =https --tlsv1.2 -sSL -H "User-Agent: vwcf-cli/1.0" -o "$_rel_json" -w '%{http_code}' "$_rel_url")" ;;
    *)         _code="$(curl -g -sSL -H "User-Agent: vwcf-cli/1.0" -o "$_rel_json" -w '%{http_code}' "$_rel_url")" ;;
  esac
  if [ "$_code" -lt 200 ] || [ "$_code" -ge 300 ]; then
    die "Could not fetch release info from GitHub (HTTP $_code). Has a release been published on $VWCF_REPO yet?"
  fi

  _parsed="$(json_op parse_release < "$_rel_json")"
  _tag_name="$(printf '%s' "$_parsed" | cut -f1)"
  _arc_name="$(printf '%s' "$_parsed" | cut -f2)"
  _arc_url="$(printf '%s' "$_parsed" | cut -f3)"
  _sha_name="$(printf '%s' "$_parsed" | cut -f4)"
  _sha_url="$(printf '%s' "$_parsed" | cut -f5)"

  [ -n "$_arc_url" ] || die "Release $_tag_name does not contain a prebuilt vwcf bundle (.tar.gz)."
  validate_release_asset_name "$_arc_name"
  validate_download_url "$_arc_url"

  _arc_path="$_dest_dir/$_arc_name"
  info "Downloading $_arc_name ($_tag_name)..." >&2
  case "$_arc_url" in
    https://*) curl -g --proto =https --proto-redir =https --tlsv1.2 -fsSL -H "User-Agent: vwcf-cli/1.0" "$_arc_url" -o "$_arc_path" ;;
    *)         curl -g -fsSL -H "User-Agent: vwcf-cli/1.0" "$_arc_url" -o "$_arc_path" ;;
  esac

  [ -n "$_sha_url" ] || die "Release $_tag_name is missing its .sha256 checksum asset; refusing to deploy an unverified archive."
  validate_release_asset_name "$_sha_name"
  validate_download_url "$_sha_url"
  _sha_path="$_dest_dir/$_sha_name"
  case "$_sha_url" in
    https://*) curl -g --proto =https --proto-redir =https --tlsv1.2 -fsSL -H "User-Agent: vwcf-cli/1.0" "$_sha_url" -o "$_sha_path" ;;
    *)         curl -g -fsSL -H "User-Agent: vwcf-cli/1.0" "$_sha_url" -o "$_sha_path" ;;
  esac
  _expected="$(awk '{print tolower($1); exit}' "$_sha_path")"
  _actual="$(sha256_file "$_arc_path")"
  [ "$_actual" = "$_expected" ] || die "SHA-256 verification failed for $_arc_name! Expected $_expected, got $_actual."
  ok "Verified SHA-256 ($(printf '%s' "$_actual" | cut -c1-12)...)" >&2
  printf '%s' "$_arc_path"
}

# --- D1 Migrations (Wrangler-compatible d1_migrations table) ---

apply_d1_migrations() {
  _db_id="$1"
  _bdir="$2"

  d1_query_str "$_db_id" 'CREATE TABLE IF NOT EXISTS "d1_migrations"(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE, applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL);' >/dev/null
  _applied_file="$WORK_TMP/applied_migs.txt"
  d1_query_str "$_db_id" 'SELECT name FROM "d1_migrations" ORDER BY id;' | json_op parse_d1_migrations > "$_applied_file"

  _pending_file="$WORK_TMP/pending_migs.txt"
  : > "$_pending_file"
  while IFS= read -r _mname; do
    _mname="${_mname%$_CR}"
    [ -n "$_mname" ] || continue
    validate_migration_name "$_mname"
    if ! grep -Fxq -- "$_mname" "$_applied_file" 2>/dev/null; then
      printf '%s\n' "$_mname" >> "$_pending_file"
    fi
  done < "$_bdir/migrations-list.txt"

  _pending_count="$(awk 'NF>0{c++} END{print c+0}' "$_pending_file")"
  _applied_count="$(awk 'NF>0{c++} END{print c+0}' "$_applied_file")"
  if [ "$_pending_count" -eq 0 ]; then
    ok "D1 schema is up to date ($_applied_count migrations applied)"
  else
    info "Applying $_pending_count D1 migration(s)..."
    _idx=0
    while IFS= read -r _mname; do
      [ -n "$_mname" ] || continue
      _idx=$((_idx + 1))
      _esc="$(printf '%s' "$_mname" | sed "s/'/''/g")"
      _sql_tmp="$WORK_TMP/cur_mig.sql"
      {
        cat "$_bdir/migrations/$_mname"
        printf '\nINSERT INTO "d1_migrations" (name) VALUES ('"'"'%s'"'"');\n' "$_esc"
      } > "$_sql_tmp"
      d1_query "$_db_id" "$_sql_tmp" >/dev/null
      if [ "$_idx" -eq "$_pending_count" ] || [ $((_idx % 10)) -eq 0 ]; then
        printf '    Applied %d/%d: %s\n' "$_idx" "$_pending_count" "$_mname"
      fi
    done < "$_pending_file"
    ok "Applied $_pending_count migration(s)"
  fi

  if [ -s "$_bdir/d1-indexes.sql" ]; then
    d1_query "$_db_id" "$_bdir/d1-indexes.sql" >/dev/null
    ok "Ensured D1 secondary indexes"
  fi
}

# --- Static Assets Upload ---

lookup_asset_meta() {
  _hash="$1"
  _tsv="$2"
  awk -F'\t' -v h="$_hash" '$1 == h { print $2 "\t" $4; exit }' "$_tsv"
}

upload_static_assets() {
  _bdir="$1"
  info "Starting static asset upload session..." >&2
  _sess_res="$(cf_api POST "/accounts/$CF_ACCOUNT_ID/workers/scripts/$WORKER_NAME/assets-upload-session" "$_bdir/assets-manifest.json")"
  _sess_parsed="$WORK_TMP/upload_session.tsv"
  printf '%s' "$_sess_res" | json_op parse_upload_session > "$_sess_parsed"

  _jwt_line="$(head -n 1 "$_sess_parsed")"
  _upload_jwt="$(printf '%s' "$_jwt_line" | cut -f2)"
  _single_mode="$(printf '%s' "$_jwt_line" | cut -f3)"

  _buckets_file="$WORK_TMP/upload_buckets.tsv"
  tail -n +2 "$_sess_parsed" > "$_buckets_file"
  _bucket_count="$(awk 'NF>0{c++} END{print c+0}' "$_buckets_file")"

  if [ "$_bucket_count" -eq 0 ]; then
    ok "All static assets already cached on Cloudflare" >&2
    printf '%s' "$_upload_jwt"
    return 0
  fi

  _completion_jwt="$_upload_jwt"
  _total_files="$(awk -F'\t' '{n += NF - 1} END{print n+0}' "$_buckets_file")"
  _b64_dir="$WORK_TMP/b64"
  mkdir -p "$_b64_dir"

  if [ "$_single_mode" = "1" ]; then
    info "Uploading $_total_files static asset(s) (single-file mode)..." >&2
    _done=0
    while IFS= read -r _bline; do
      [ -n "$_bline" ] || continue
      _hashes="$(printf '%s' "$_bline" | cut -f2- | tr '\t' '\n')"
      set -f
      for _h in $_hashes; do
        set +f
        validate_asset_hash "$_h"
        _meta="$(lookup_asset_meta "$_h" "$_bdir/assets-meta.tsv")"
        [ -n "$_meta" ] || die "Asset hash $_h missing from bundle metadata."
        _rel="$(printf '%s' "$_meta" | cut -f1)"
        _ctype="$(printf '%s' "$_meta" | cut -f2)"
        validate_asset_relpath "$_rel"
        validate_asset_ctype "$_ctype"
        _abs="$_bdir/web-vault/$_rel"

        _attempt=1
        _asset_auth_cfg="$WORK_TMP/asset_auth.cfg"
        write_auth_cfg "$_upload_jwt" "$_asset_auth_cfg"
        _up_url="$CF_API_BASE/accounts/$CF_ACCOUNT_ID/workers/assets/upload/$_h"
        validate_download_url "$_up_url"
        while [ "$_attempt" -le 4 ]; do
          _resp_f="$WORK_TMP/asset_single.json"
          : > "$_resp_f"
          case "$_up_url" in
            https://*)
              _code="$(curl -g --proto =https --proto-redir =https --tlsv1.2 -sS -o "$_resp_f" -w '%{http_code}' -X POST \
                -K "$_asset_auth_cfg" \
                -H "Content-Type: $_ctype" \
                --data-binary "@$_abs" \
                "$_up_url" || printf '000')"
              ;;
            *)
              _code="$(curl -g -sS -o "$_resp_f" -w '%{http_code}' -X POST \
                -K "$_asset_auth_cfg" \
                -H "Content-Type: $_ctype" \
                --data-binary "@$_abs" \
                "$_up_url" || printf '000')"
              ;;
          esac
          if [ "$_code" -ge 200 ] && [ "$_code" -lt 300 ]; then
            _unw="$(json_op cf_unwrap < "$_resp_f")" && {
              _njwt="$(printf '%s' "$_unw" | json_op parse_jwt)"
              [ -n "$_njwt" ] && _completion_jwt="$_njwt"
              break
            }
          fi
          [ "$_attempt" -lt 4 ] || die "Failed uploading asset $_rel (HTTP $_code)"
          _delay=$((1 << _attempt))
          warn "Asset upload attempt $_attempt failed, retrying in ${_delay}s..." >&2
          sleep "$_delay"
          _attempt=$((_attempt + 1))
        done

        _done=$((_done + 1))
        if [ "$_done" -eq "$_total_files" ] || [ $((_done % 25)) -eq 0 ]; then
          printf '    Uploaded %d/%d assets...\n' "$_done" "$_total_files" >&2
        fi
        set -f
      done
      set +f
    done < "$_buckets_file"
  else
    info "Uploading $_total_files static asset(s) in $_bucket_count batch(es)..." >&2
    _bnum=0
    while IFS= read -r _bline; do
      [ -n "$_bline" ] || continue
      _bnum=$((_bnum + 1))
      _cfg="$WORK_TMP/asset_batch.cfg"
      : > "$_cfg"
      _fcount=0
      _hashes="$(printf '%s' "$_bline" | cut -f2- | tr '\t' '\n')"
      set -f
      for _h in $_hashes; do
        set +f
        validate_asset_hash "$_h"
        _meta="$(lookup_asset_meta "$_h" "$_bdir/assets-meta.tsv")"
        [ -n "$_meta" ] || die "Asset hash $_h missing from bundle metadata."
        _rel="$(printf '%s' "$_meta" | cut -f1)"
        _ctype="$(printf '%s' "$_meta" | cut -f2)"
        validate_asset_relpath "$_rel"
        validate_asset_ctype "$_ctype"
        _b64f="$_b64_dir/$_h"
        base64 < "$_bdir/web-vault/$_rel" | tr -d '\r\n' > "$_b64f"
        printf 'form = "%s=@%s;filename=%s;headers=\\"Content-Type: %s\\""\n' "$_h" "$(curl_path "$_b64f")" "$_h" "$_ctype" >> "$_cfg"
        _fcount=$((_fcount + 1))
        set -f
      done
      set +f

      _attempt=1
      while [ "$_attempt" -le 4 ]; do
        if _unw="$(cf_api_curl_cfg POST "/accounts/$CF_ACCOUNT_ID/workers/assets/upload?base64=true" "$_cfg" "$_upload_jwt")"; then
          _njwt="$(printf '%s' "$_unw" | json_op parse_jwt)"
          [ -n "$_njwt" ] && _completion_jwt="$_njwt"
          break
        fi
        [ "$_attempt" -lt 4 ] || die "Failed uploading asset batch $_bnum/$_bucket_count"
        _delay=$((1 << _attempt))
        warn "Asset batch $_bnum attempt $_attempt failed, retrying in ${_delay}s..." >&2
        sleep "$_delay"
        _attempt=$((_attempt + 1))
      done

      rm -f "$_b64_dir"/*
      printf '    Uploaded batch %d/%d (%d files)\n' "$_bnum" "$_bucket_count" "$_fcount" >&2
    done < "$_buckets_file"
  fi

  ok "Uploaded $_total_files static asset(s)" >&2
  printf '%s' "$_completion_jwt"
}

# --- Deploy / Update ---

cmd_deploy() {
  _ver="$1"
  _bundle_arg="$2"
  _r2_opt="$3"
  _r2_bucket_arg="$4"
  _email_opt="$5"
  _rsa_file="$6"
  _skip_name_prompt="${7:-0}"

  require_cmd tar
  ensure_auth 0
  ensure_tmp

  _is_first=1
  _existing_mig_tag=""
  _existing_db_id=""
  _existing_r2=""
  _existing_email=0

  load_existing_worker_state() {
    _is_first=1
    _existing_mig_tag=""
    _existing_db_id=""
    _existing_r2=""
    _existing_email=0
    if _svc="$(cf_api GET "/accounts/$CF_ACCOUNT_ID/workers/services/$WORKER_NAME" "" 1)"; then
      _is_first=0
      _existing_mig_tag="$(printf '%s' "$_svc" | json_op parse_service_migration_tag)"
      if _set="$(cf_api GET "/accounts/$CF_ACCOUNT_ID/workers/scripts/$WORKER_NAME/settings" "" 1)"; then
        _parsed_set="$WORK_TMP/parsed_settings.tsv"
        printf '%s' "$_set" | json_op parse_settings > "$_parsed_set"
        _existing_db_id="$(awk -F'\t' '$1=="D1"{print $2; exit}' "$_parsed_set")"
        _existing_r2="$(awk -F'\t' '$1=="R2"{print $2; exit}' "$_parsed_set")"
        if grep -q '^EMAIL	1$' "$_parsed_set" 2>/dev/null; then _existing_email=1; fi
      fi
    fi
  }

  load_existing_worker_state

  if [ "$_is_first" -eq 1 ] && [ "$AUTO_YES" -eq 0 ]; then
    if [ "$_skip_name_prompt" -eq 0 ]; then
      _prev_worker="$WORKER_NAME"
      prompt "Worker name" "$WORKER_NAME"
      validate_worker_name "$REPLY"
      WORKER_NAME="$REPLY"
      if [ "$WORKER_NAME" != "$_prev_worker" ]; then
        load_existing_worker_state
      fi
    fi
    if [ "$_is_first" -eq 1 ]; then
      [ -n "$D1_NAME" ] || D1_NAME="$WORKER_NAME"
      if [ "$_r2_opt" = "auto" ]; then
        if confirm "Enable R2 file storage for attachments & file Sends? (requires R2 activated in Cloudflare)" "n"; then
          _r2_opt="1"
        else
          _r2_opt="0"
        fi
      fi
      if [ "$_email_opt" = "auto" ]; then
        if confirm "Enable Cloudflare Email Service binding (EMAIL)?" "n"; then
          _email_opt="1"
        else
          _email_opt="0"
        fi
      fi
    fi
  fi

  _use_r2=0
  if [ "$_r2_opt" = "1" ]; then _use_r2=1
  elif [ "$_r2_opt" = "0" ]; then _use_r2=0
  elif [ -n "$_existing_r2" ]; then _use_r2=1
  fi

  _r2_bucket=""
  if [ "$_use_r2" -eq 1 ]; then
    if [ -n "$_r2_bucket_arg" ]; then _r2_bucket="$_r2_bucket_arg"
    elif [ -n "$_existing_r2" ]; then _r2_bucket="$_existing_r2"
    else _r2_bucket="$WORKER_NAME"
    fi
  fi

  _use_email=0
  if [ "$_email_opt" = "1" ]; then _use_email=1
  elif [ "$_email_opt" = "0" ]; then _use_email=0
  else _use_email="$_existing_email"
  fi

  _d1_name="${D1_NAME:-$WORKER_NAME}"

  _stage="$WORK_TMP/stage"
  rm -rf "$_stage"
  mkdir -p "$_stage"

  _archive="$(resolve_release_bundle "$_ver" "$_bundle_arg" "$_stage")"
  validate_tar_archive "$_archive"
  tar -xzf - -C "$_stage" < "$_archive"
  _bdir="$_stage/vwcf"
  [ -f "$_bdir/bundle.json" ] || die "Invalid bundle archive: missing vwcf/bundle.json"
  _binfo="$(json_op parse_bundle_info "$_bdir/bundle.json")"
  VWCF_VERSION="$(printf '%s' "$_binfo" | cut -f1)"
  VWCF_VAULTWARDEN="$(printf '%s' "$_binfo" | cut -f2)"
  VWCF_WEB_VAULT="$(printf '%s' "$_binfo" | cut -f3)"
  VWCF_CRON="$(printf '%s' "$_binfo" | cut -f4)"

  printf '\n%s  Deploying vwcf v%s (Vaultwarden %s, web vault %s) -> %s%s\n' \
    "$C_CYAN" "$VWCF_VERSION" "$VWCF_VAULTWARDEN" "$VWCF_WEB_VAULT" "$WORKER_NAME" "$C_RESET"

  # 1. Ensure D1 database & optional R2 bucket exist
  if [ -n "$_existing_db_id" ]; then
    ok "Using Worker's bound D1 database ($_existing_db_id)"
    _db_id="$_existing_db_id"
  else
    _db_id="$(ensure_d1_database "$_d1_name")"
  fi

  if [ -n "$_r2_bucket" ]; then
    ensure_r2_bucket "$_r2_bucket"
  fi

  # 2. Upload static assets before mutating D1 schema so a failed upload leaves D1 untouched
  _completion_jwt="$(upload_static_assets "$_bdir")"

  # 3. Apply pending D1 migrations immediately before Worker upload
  apply_d1_migrations "$_db_id" "$_bdir"

  # 4. Upload Worker script + WASM + metadata
  info "Uploading Worker '$WORKER_NAME'..."
  _use_obs="0"
  _obs_norm="$(printf '%s' "${ENABLE_OBSERVABILITY:-}" | tr 'A-Z' 'a-z' | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
  case "$_obs_norm" in
    true|1|yes) _use_obs="1" ;;
  esac
  _meta_file="$WORK_TMP/worker_metadata.json"
  json_op build_worker_metadata \
    "$_bdir/bundle.json" \
    "$_bdir/headers.txt" \
    "$_db_id" \
    "$_completion_jwt" \
    "$_r2_bucket" \
    "$_use_email" \
    "$_existing_mig_tag" \
    "$_use_obs" > "$_meta_file"

  _wcfg="$WORK_TMP/worker_upload.cfg"
  {
    printf 'form = "metadata=@%s;headers=\\"Content-Type: application/json\\""\n' "$(curl_path "$_meta_file")"
    printf 'form = "index.js=@%s;filename=index.js;headers=\\"Content-Type: application/javascript+module\\""\n' "$(curl_path "$_bdir/build/index.js")"
    printf 'form = "index_bg.wasm=@%s;filename=index_bg.wasm;headers=\\"Content-Type: application/wasm\\""\n' "$(curl_path "$_bdir/build/index_bg.wasm")"
  } > "$_wcfg"
  cf_api_curl_cfg PUT "/accounts/$CF_ACCOUNT_ID/workers/scripts/$WORKER_NAME" "$_wcfg" >/dev/null \
    || die "Failed to upload Worker '$WORKER_NAME'."
  ok "Worker '$WORKER_NAME' deployed"

  # 5. Cron trigger
  _cron_file="$WORK_TMP/crons.json"
  json_op build_crons "$_bdir/bundle.json" > "$_cron_file"
  cf_api PUT "/accounts/$CF_ACCOUNT_ID/workers/scripts/$WORKER_NAME/schedules" "$_cron_file" >/dev/null
  ok "Configured cron trigger ($VWCF_CRON)"

  # 6. Enable workers.dev subdomain when no non-workers.dev custom domain exists; disable it otherwise
  _subdomain="$(get_account_subdomain || true)"
  _domains_file="$WORK_TMP/deploy_domains.tsv"
  _domains=""
  _domains_known=0
  if fetch_worker_domains "$_domains_file"; then
    _domains="$(cat "$_domains_file")"
    _domains_known=1
  else
    warn "Could not list custom domains for '$WORKER_NAME'; leaving workers.dev subdomain state unchanged."
  fi
  _has_non_wdev=0
  if [ "$_domains_known" -eq 1 ] && has_non_workers_dev_domain "$_domains"; then
    _has_non_wdev=1
  fi
  if [ -n "$_subdomain" ] && [ "$_domains_known" -eq 1 ]; then
    if [ "$_has_non_wdev" -eq 1 ]; then
      set_worker_subdomain_enabled "false" 0 || true
    else
      set_worker_subdomain_enabled "true" "$_is_first" || true
    fi
  fi

  # 7. RSA_KEY secret
  _secrets="$(cf_api GET "/accounts/$CF_ACCOUNT_ID/workers/scripts/$WORKER_NAME/secrets" "" 1 | json_op parse_secrets || true)"
  if [ -n "$_rsa_file" ]; then
    [ -f "$_rsa_file" ] || die "RSA key file not found: $_rsa_file"
    set_worker_secret "RSA_KEY" "$(cat "$_rsa_file")"
    ok "Uploaded RSA_KEY from $_rsa_file"
  elif ! printf '%s\n' "$_secrets" | grep -Fxq "RSA_KEY"; then
    info "Generating 2048-bit RSA_KEY secret..."
    _pem="$(generate_rsa_key)"
    set_worker_secret "RSA_KEY" "$_pem"
    ok "Created RSA_KEY secret"
  else
    ok "Kept existing RSA_KEY secret"
  fi

  # Summary
  printf '\n%s  Deployment complete!%s\n' "$C_GREEN" "$C_RESET"
  if [ -n "$_domains" ]; then
    printf '%s\n' "$_domains" | while IFS="$(printf '\t')" read -r _did _dhost; do
      [ -n "$_dhost" ] && printf '  Vault URL: https://%s\n' "$_dhost"
    done
  fi
  if [ -n "$_subdomain" ] && [ "$_domains_known" -eq 1 ] && [ "$_has_non_wdev" -eq 0 ]; then
    printf '  workers.dev URL: https://%s.%s.workers.dev\n' "$WORKER_NAME" "$_subdomain"
  fi
  if [ "$_is_first" -eq 1 ]; then
    printf '\n'
    warn "Next step: Open the URL above and create your account, then disable sign-ups (SIGNUPS_ALLOWED=false)."
  fi
}

# --- Status ---

cmd_status() {
  ensure_auth 0
  ensure_tmp

  if ! _set="$(cf_api GET "/accounts/$CF_ACCOUNT_ID/workers/scripts/$WORKER_NAME/settings" "" 1)"; then
    warn "Worker '$WORKER_NAME' is not deployed on account $CF_ACCOUNT_ID."
    return 0
  fi

  _parsed="$WORK_TMP/status_settings.tsv"
  printf '%s' "$_set" | json_op parse_settings > "$_parsed"
  _db_id="$(awk -F'\t' '$1=="D1"{print $2; exit}' "$_parsed")"
  _r2="$(awk -F'\t' '$1=="R2"{print $2; exit}' "$_parsed")"
  _email=0; grep -q '^EMAIL	1$' "$_parsed" 2>/dev/null && _email=1

  _secrets="$(cf_api GET "/accounts/$CF_ACCOUNT_ID/workers/scripts/$WORKER_NAME/secrets" "" 1 | json_op parse_secrets | sort || true)"
  _subdomain="$(get_account_subdomain || true)"
  _sub_enabled="1"
  if [ -n "$_subdomain" ]; then
    if _sub_res="$(cf_api GET "/accounts/$CF_ACCOUNT_ID/workers/scripts/$WORKER_NAME/subdomain" "" 1 2>/dev/null)"; then
      _sub_enabled="$(printf '%s' "$_sub_res" | json_op parse_enabled)"
    fi
  fi
  _domains="$(cf_api GET "/accounts/$CF_ACCOUNT_ID/workers/domains?service=$(url_encode "$WORKER_NAME")" "" 1 | json_op parse_domains || true)"
  _crons="$(cf_api GET "/accounts/$CF_ACCOUNT_ID/workers/scripts/$WORKER_NAME/schedules" "" 1 | json_op parse_schedules || true)"

  printf '\n%s  vwcf status (%s)%s\n' "$C_CYAN" "$WORKER_NAME" "$C_RESET"
  if [ -n "$_domains" ]; then
    _dlist="$(printf '%s\n' "$_domains" | awk -F'\t' 'NF>=2{printf "%shttps://%s", (c++?", ":""), $2}')"
    printf '  Custom domains: %s\n' "$_dlist"
  fi
  if [ -n "$_subdomain" ]; then
    if [ "$_sub_enabled" = "1" ]; then
      printf '  workers.dev:    https://%s.%s.workers.dev\n' "$WORKER_NAME" "$_subdomain"
    else
      printf '  workers.dev:    disabled\n'
    fi
  fi
  printf '  D1 database:    %s\n' "${_db_id:-(none)}"
  if [ -n "$_r2" ]; then printf '  R2 storage:     enabled (%s)\n' "$_r2"; else printf '  R2 storage:     disabled\n'; fi
  if [ "$_email" -eq 1 ]; then printf '  Email binding:  enabled (EMAIL)\n'; else printf '  Email binding:  disabled\n'; fi
  if [ -n "$_crons" ]; then
    printf '  Cron triggers:  %s\n' "$(printf '%s\n' "$_crons" | awk 'NF>0{printf "%s%s", (c++?", ":""), $0}')"
  fi
  if [ -n "$_secrets" ]; then
    printf '  Secrets:        %s\n' "$(printf '%s\n' "$_secrets" | awk 'NF>0{printf "%s%s", (c++?", ":""), $0}')"
  else
    printf '  Secrets:        (none)\n'
  fi

  _vars="$(awk -F'\t' '$1=="VAR"{print $2 "\t" $3}' "$_parsed" | sort)"
  if [ -n "$_vars" ]; then
    printf '  Variables:\n'
    printf '%s\n' "$_vars" | while IFS="$(printf '\t')" read -r _vk _vv; do
      [ -n "$_vk" ] && printf '    %s = %s\n' "$_vk" "$_vv"
    done
  else
    printf '  Variables:      (using defaults)\n'
  fi

  if [ -n "$_db_id" ]; then
    if _mcnt="$(d1_query_str "$_db_id" 'SELECT COUNT(*) AS count FROM "d1_migrations";' 2>/dev/null | json_op parse_d1_count)"; then
      printf '  D1 migrations:  %s applied\n' "$_mcnt"
    fi
  fi

  _probe=""
  if [ -n "$_domains" ]; then
    _probe="https://$(printf '%s\n' "$_domains" | head -n 1 | cut -f2)"
  elif [ -n "$_subdomain" ]; then
    _probe="https://$WORKER_NAME.$_subdomain.workers.dev"
  fi
  case "$CF_API_BASE" in
    https://api.cloudflare.com*)
      if [ -n "$_probe" ]; then
        _acode="$(curl -sS -o /dev/null -w '%{http_code}' "$_probe/alive" 2>/dev/null || echo 000)"
        if [ "$_acode" = "200" ]; then
          _vtxt="$(curl -sS "$_probe/api/version" 2>/dev/null || true)"
          ok "Health check: /alive OK, version $_vtxt"
        else
          warn "Health check: /alive returned HTTP $_acode"
        fi
      fi
      ;;
  esac
}

# --- Config & Secrets ---

get_var_from_tsv() {
  awk -F'\t' -v k="$1" '$1=="VAR" && $2==k { print $3; exit }' "$2"
}

cmd_config() {
  ensure_auth 0
  ensure_tmp
  if [ $# -eq 0 ]; then
    menu_config
    return 0
  fi
  _sub="$1"
  shift
  case "$_sub" in
    list)
      _set="$(cf_api GET "/accounts/$CF_ACCOUNT_ID/workers/scripts/$WORKER_NAME/settings" "" 1)" || die "Worker '$WORKER_NAME' not found."
      _sec="$(cf_api GET "/accounts/$CF_ACCOUNT_ID/workers/scripts/$WORKER_NAME/secrets" "" 1 | json_op parse_secrets | sort || true)"
      printf '%s  Variables:%s\n' "$C_CYAN" "$C_RESET"
      printf '%s' "$_set" | json_op parse_settings | awk -F'\t' '$1=="VAR"{print $2 "=" $3}' | sort | while IFS= read -r _line; do
        printf '    %s\n' "$_line"
      done
      printf '%s  Secrets:%s\n' "$C_CYAN" "$C_RESET"
      printf '%s\n' "$_sec" | while IFS= read -r _s; do
        [ -n "$_s" ] && printf '    %s (set)\n' "$_s"
      done
      ;;
    set)
      [ $# -ge 1 ] || die "Usage: config set KEY=VALUE [KEY2=VALUE2 ...]"
      _ops="$WORK_TMP/ops.tsv"
      : > "$_ops"
      _keys=""
      for _pair in "$@"; do
        case "$_pair" in
          *=*)
            _k="${_pair%%=*}"
            _v="${_pair#*=}"
            [ -n "$_k" ] || die "Invalid KEY=VALUE: $_pair"
            validate_var_entry "$_k" "$_v"
            printf 'SET_VAR\t%s\t%s\n' "$_k" "$_v" >> "$_ops"
            _keys="${_keys:+$_keys, }$_k"
            ;;
          *) die "Expected KEY=VALUE, got '$_pair'" ;;
        esac
      done
      patch_worker_bindings "$_ops"
      ok "Updated variable(s): $_keys"
      ;;
    unset)
      [ $# -ge 1 ] || die "Usage: config unset KEY [KEY2 ...]"
      _ops="$WORK_TMP/ops.tsv"
      : > "$_ops"
      _keys=""
      for _k in "$@"; do
        validate_var_entry "$_k" ""
        printf 'UNSET_VAR\t%s\n' "$_k" >> "$_ops"
        _keys="${_keys:+$_keys, }$_k"
      done
      patch_worker_bindings "$_ops"
      ok "Removed variable(s): $_keys"
      ;;
    set-secret)
      [ $# -ge 1 ] || die "Usage: config set-secret KEY [VALUE | --generate]"
      _k="$1"
      if [ $# -ge 2 ]; then
        if [ "$2" = "--generate" ]; then
          _v="$(generate_random_token)"
          printf '  Generated %s (save this somewhere safe!):\n' "$_k"
          printf '%s  %s%s\n' "$C_YELLOW" "$_v" "$C_RESET"
        else
          _v="$2"
        fi
      else
        prompt_secret "Enter value for secret $_k"
        _v="$REPLY"
      fi
      [ -n "$_v" ] || die "Secret value cannot be empty."
      set_worker_secret "$_k" "$_v"
      ok "Updated secret $_k"
      ;;
    unset-secret)
      [ $# -ge 1 ] || die "Usage: config unset-secret KEY"
      remove_worker_secret "$1"
      ok "Removed secret $1"
      ;;
    *) die "Unknown config subcommand: $_sub" ;;
  esac
}

menu_config() {
  ensure_tmp
  while :; do
    if ! _set="$(cf_api GET "/accounts/$CF_ACCOUNT_ID/workers/scripts/$WORKER_NAME/settings" "" 1)"; then
      warn "Worker '$WORKER_NAME' is not deployed yet."
      return 0
    fi
    _tsv="$WORK_TMP/cfg_settings.tsv"
    printf '%s' "$_set" | json_op parse_settings > "$_tsv"
    _sec="$(cf_api GET "/accounts/$CF_ACCOUNT_ID/workers/scripts/$WORKER_NAME/secrets" "" 1 | json_op parse_secrets || true)"

    _signups="$(get_var_from_tsv SIGNUPS_ALLOWED "$_tsv")"
    _domain="$(get_var_from_tsv DOMAIN "$_tsv")"
    _smtp="$(get_var_from_tsv SMTP_HOST "$_tsv")"
    _push="$(get_var_from_tsv PUSH_ENABLED "$_tsv")"
    _admin="disabled"
    printf '%s\n' "$_sec" | grep -Fxq "ADMIN_TOKEN" && _admin="enabled"

    printf '\n%s  Settings & Secrets (%s)%s\n' "$C_CYAN" "$WORKER_NAME" "$C_RESET"
    printf '    1) Toggle SIGNUPS_ALLOWED        [%s]\n' "${_signups:-true (default)}"
    printf '    2) Set DOMAIN                    [%s]\n' "${_domain:-(auto)}"
    printf '    3) Configure Admin panel         [ADMIN_TOKEN: %s]\n' "$_admin"
    printf '    4) Configure SMTP email          [%s]\n' "${_smtp:-(not configured)}"
    printf '    5) Configure mobile push relay   [%s]\n' "$([ "$_push" = "true" ] && echo enabled || echo disabled)"
    printf '    6) Set or unset any variable\n'
    printf '    7) Set or remove any secret\n'
    printf '    0) Back\n\n'
    prompt "Choose an option" "0"
    _ops="$WORK_TMP/menu_ops.tsv"
    : > "$_ops"
    case "$REPLY" in
      1)
        _next="false"
        if [ "$_signups" = "false" ]; then _next="true"; fi
        printf 'SET_VAR\tSIGNUPS_ALLOWED\t%s\n' "$_next" > "$_ops"
        patch_worker_bindings "$_ops"
        ok "SIGNUPS_ALLOWED set to $_next"
        ;;
      2)
        if [ -n "$_domain" ]; then printf '  Current DOMAIN: %s\n' "$_domain"; fi
        prompt "Vault URL (e.g. https://vault.example.com, '-' to unset, blank to cancel)"
        if [ "$REPLY" = "-" ]; then
          printf 'UNSET_VAR\tDOMAIN\n' > "$_ops"
          patch_worker_bindings "$_ops"
          ok "DOMAIN unset"
        elif [ -n "$REPLY" ]; then
          case "$REPLY" in http://*|https://*) _d="$REPLY" ;; *) _d="https://$REPLY" ;; esac
          _d="${_d%/}"
          printf 'SET_VAR\tDOMAIN\t%s\n' "$_d" > "$_ops"
          patch_worker_bindings "$_ops"
          ok "DOMAIN set to $_d"
        fi
        ;;
      3)
        printf '    a) Generate a strong random ADMIN_TOKEN (recommended for Free plan)\n'
        printf '    b) Enter custom ADMIN_TOKEN (or Argon2 PHC hash)\n'
        printf '    c) Disable /admin (remove ADMIN_TOKEN)\n'
        prompt "Action" "a"
        case "$REPLY" in
          a|A)
            _tok="$(generate_random_token)"
            set_worker_secret "ADMIN_TOKEN" "$_tok"
            ok "Enabled /admin with a generated ADMIN_TOKEN."
            printf '%s  Save this token now (it cannot be read back): %s%s\n' "$C_YELLOW" "$_tok" "$C_RESET"
            ;;
          b|B)
            prompt_secret "Enter ADMIN_TOKEN"
            if [ -n "$REPLY" ]; then set_worker_secret "ADMIN_TOKEN" "$REPLY"; ok "Updated ADMIN_TOKEN"; fi
            ;;
          c|C)
            remove_worker_secret "ADMIN_TOKEN"
            ok "Removed ADMIN_TOKEN (/admin disabled)"
            ;;
        esac
        ;;
      4)
        prompt "SMTP_HOST (e.g. smtp.example.com)" "$_smtp"
        _shost="$REPLY"
        [ -n "$_shost" ] || continue
        _cur_sec="$(get_var_from_tsv SMTP_SECURITY "$_tsv")"
        prompt "SMTP_SECURITY (starttls / force_tls)" "${_cur_sec:-starttls}"
        _ssec="$REPLY"
        _def_port="587"
        if [ "$_ssec" = "force_tls" ]; then _def_port="465"; fi
        _cur_port="$(get_var_from_tsv SMTP_PORT "$_tsv")"
        prompt "SMTP_PORT" "${_cur_port:-$_def_port}"
        _sport="$REPLY"
        prompt "SMTP_FROM (sender email)" "$(get_var_from_tsv SMTP_FROM "$_tsv")"
        _sfrom="$REPLY"
        _cur_fn="$(get_var_from_tsv SMTP_FROM_NAME "$_tsv")"
        prompt "SMTP_FROM_NAME" "${_cur_fn:-Vaultwarden}"
        _sfname="$REPLY"
        prompt "SMTP_USERNAME (optional)" "$(get_var_from_tsv SMTP_USERNAME "$_tsv")"
        _suser="$REPLY"
        {
          printf 'SET_VAR\tSMTP_HOST\t%s\n' "$_shost"
          printf 'SET_VAR\tSMTP_SECURITY\t%s\n' "$_ssec"
          printf 'SET_VAR\tSMTP_PORT\t%s\n' "$_sport"
          printf 'SET_VAR\tSMTP_FROM\t%s\n' "$_sfrom"
          printf 'SET_VAR\tSMTP_FROM_NAME\t%s\n' "$_sfname"
          if [ -n "$_suser" ]; then printf 'SET_VAR\tSMTP_USERNAME\t%s\n' "$_suser"; fi
        } > "$_ops"
        patch_worker_bindings "$_ops"
        if [ -n "$_suser" ]; then
          prompt_secret "SMTP_PASSWORD (leave blank to keep unchanged)"
          if [ -n "$REPLY" ]; then set_worker_secret "SMTP_PASSWORD" "$REPLY"; fi
        fi
        ok "SMTP settings updated"
        ;;
      5)
        _pdef="n"
        if [ "$_push" = "true" ]; then _pdef="y"; fi
        if ! confirm "Enable Bitwarden mobile push notifications?" "$_pdef"; then
          printf 'SET_VAR\tPUSH_ENABLED\tfalse\n' > "$_ops"
          patch_worker_bindings "$_ops"
          ok "Push notifications disabled"
          continue
        fi
        prompt "Bitwarden push region (us / eu)" "us"
        _reg="$REPLY"
        prompt "PUSH_INSTALLATION_ID (from bitwarden.com/host)" "$(get_var_from_tsv PUSH_INSTALLATION_ID "$_tsv")"
        _pid="$REPLY"
        prompt_secret "PUSH_INSTALLATION_KEY (leave blank to keep unchanged)"
        _pkey="$REPLY"
        {
          printf 'SET_VAR\tPUSH_ENABLED\ttrue\n'
          printf 'SET_VAR\tPUSH_INSTALLATION_ID\t%s\n' "$_pid"
          if [ "$_reg" = "eu" ] || [ "$_reg" = "EU" ]; then
            printf 'SET_VAR\tPUSH_RELAY_URI\thttps://push.bitwarden.eu\n'
            printf 'SET_VAR\tPUSH_IDENTITY_URI\thttps://identity.bitwarden.eu\n'
          else
            printf 'SET_VAR\tPUSH_RELAY_URI\thttps://push.bitwarden.com\n'
            printf 'SET_VAR\tPUSH_IDENTITY_URI\thttps://identity.bitwarden.com\n'
          fi
        } > "$_ops"
        patch_worker_bindings "$_ops"
        if [ -n "$_pkey" ]; then set_worker_secret "PUSH_INSTALLATION_KEY" "$_pkey"; fi
        ok "Mobile push notifications configured"
        ;;
      6)
        prompt "Variable name (e.g. ICON_SERVICE)"
        _vk="$REPLY"
        [ -n "$_vk" ] || continue
        _cur_val="$(get_var_from_tsv "$_vk" "$_tsv")"
        if [ -n "$_cur_val" ]; then printf '  Current value: %s\n' "$_cur_val"; fi
        prompt "Value for $_vk ('-' to unset, blank to cancel)"
        if [ "$REPLY" = "-" ]; then
          printf 'UNSET_VAR\t%s\n' "$_vk" > "$_ops"
          patch_worker_bindings "$_ops"
          ok "Unset $_vk"
        elif [ -n "$REPLY" ]; then
          printf 'SET_VAR\t%s\t%s\n' "$_vk" "$REPLY" > "$_ops"
          patch_worker_bindings "$_ops"
          ok "Set $_vk=$REPLY"
        fi
        ;;
      7)
        prompt "Secret name (e.g. YUBICO_SECRET_KEY)"
        _sk="$REPLY"
        [ -n "$_sk" ] || continue
        prompt_secret "Secret value for $_sk (leave empty to remove)"
        if [ -n "$REPLY" ]; then
          set_worker_secret "$_sk" "$REPLY"
          ok "Set secret $_sk"
        elif confirm "Remove secret $_sk?" "n"; then
          remove_worker_secret "$_sk"
          ok "Removed secret $_sk"
        fi
        ;;
      0) return 0 ;;
    esac
  done
}

# --- Bindings (R2 & Email Service) ---

cmd_bindings() {
  ensure_auth 0
  ensure_tmp
  if [ $# -eq 0 ]; then
    menu_bindings
    return 0
  fi
  [ $# -ge 2 ] || die "Usage: bindings <r2|email> <enable|disable> [bucket_name]"
  _ops="$WORK_TMP/bind_ops.tsv"
  : > "$_ops"
  case "$1:$2" in
    r2:enable)
      _b="${3:-$WORKER_NAME}"
      ensure_r2_bucket "$_b"
      printf 'SET_R2\t%s\n' "$_b" > "$_ops"
      patch_worker_bindings "$_ops"
      ok "Enabled R2 binding STORAGE -> '$_b'"
      ;;
    r2:disable)
      printf 'REMOVE_R2\n' > "$_ops"
      patch_worker_bindings "$_ops"
      ok "Disabled R2 binding STORAGE (bucket data was not deleted)"
      ;;
    email:enable)
      printf 'ADD_EMAIL\n' > "$_ops"
      patch_worker_bindings "$_ops"
      ok "Enabled Cloudflare Email Service binding EMAIL (set SMTP_FROM to a verified domain address)"
      ;;
    email:disable)
      printf 'REMOVE_EMAIL\n' > "$_ops"
      patch_worker_bindings "$_ops"
      ok "Disabled Cloudflare Email Service binding EMAIL"
      ;;
    *) die "Unknown bindings command: $*" ;;
  esac
}

menu_bindings() {
  ensure_tmp
  while :; do
    if ! _set="$(cf_api GET "/accounts/$CF_ACCOUNT_ID/workers/scripts/$WORKER_NAME/settings" "" 1)"; then
      warn "Worker '$WORKER_NAME' is not deployed yet."
      return 0
    fi
    _tsv="$WORK_TMP/bind_settings.tsv"
    printf '%s' "$_set" | json_op parse_settings > "$_tsv"
    _r2="$(awk -F'\t' '$1=="R2"{print $2; exit}' "$_tsv")"
    _email=0; grep -q '^EMAIL	1$' "$_tsv" 2>/dev/null && _email=1

    printf '\n%s  Optional Bindings (%s)%s\n' "$C_CYAN" "$WORKER_NAME" "$C_RESET"
    printf '    1) R2 file storage (STORAGE)          [%s]\n' "$([ -n "$_r2" ] && echo "enabled: $_r2" || echo disabled)"
    printf '    2) Cloudflare Email Service (EMAIL)   [%s]\n' "$([ "$_email" -eq 1 ] && echo enabled || echo disabled)"
    printf '    0) Back\n\n'
    prompt "Choose an option" "0"
    _ops="$WORK_TMP/bind_menu_ops.tsv"
    : > "$_ops"
    case "$REPLY" in
      1)
        if [ -n "$_r2" ]; then
          if confirm "Disable R2 binding STORAGE ('$_r2')?" "n"; then
            printf 'REMOVE_R2\n' > "$_ops"
            patch_worker_bindings "$_ops"
            ok "Disabled R2 binding STORAGE"
          fi
        else
          prompt "R2 bucket name" "$WORKER_NAME"
          _b="$REPLY"
          ensure_r2_bucket "$_b"
          printf 'SET_R2\t%s\n' "$_b" > "$_ops"
          patch_worker_bindings "$_ops"
          ok "Enabled R2 binding STORAGE -> '$_b'"
        fi
        ;;
      2)
        if [ "$_email" -eq 1 ]; then
          if confirm "Disable Cloudflare Email Service binding (EMAIL)?" "n"; then
            printf 'REMOVE_EMAIL\n' > "$_ops"
            patch_worker_bindings "$_ops"
            ok "Disabled EMAIL binding"
          fi
        else
          printf 'ADD_EMAIL\n' > "$_ops"
          patch_worker_bindings "$_ops"
          ok "Enabled EMAIL binding. Set SMTP_FROM in Settings to a verified sending domain address."
        fi
        ;;
      0) return 0 ;;
    esac
  done
}

# --- Custom Domains ---

normalize_host() {
  printf '%s' "$1" | sed -e 's|^https://||' -e 's|^http://||' -e 's|/.*$||' | tr 'A-Z' 'a-z'
}

add_custom_domain() {
  _host="$(normalize_host "$1")"
  _set_var="${2:-1}"
  ensure_tmp

  _best_id=""
  _best_name=""
  _cand="$_host"
  while :; do
    case "$_cand" in *.*) ;; *) break ;; esac
    _zones="$(cf_api GET "/zones?account.id=$CF_ACCOUNT_ID&name=$(url_encode "$_cand")" "" 1 | json_op parse_zones || true)"
    _zid="$(printf '%s\n' "$_zones" | awk -F'\t' -v c="$_cand" '$2==c{print $1; exit}')"
    if [ -n "$_zid" ]; then
      _best_id="$_zid"
      _best_name="$_cand"
      break
    fi
    _cand="${_cand#*.}"
  done

  [ -n "$_best_id" ] || die "No matching Cloudflare zone found on your account for '$_host'. Add the domain to Cloudflare first (and ensure your token has Zone:Read + Zone:Workers Routes:Edit)."

  _existing_domains="$(cf_api GET "/accounts/$CF_ACCOUNT_ID/workers/domains?service=$(url_encode "$WORKER_NAME")" "" 1 | json_op parse_domains || true)"
  _already_attached=0
  if printf '%s\n' "$_existing_domains" | awk -F'\t' -v h="$_host" '$2==h{found=1} END{exit(found?0:1)}'; then
    _already_attached=1
  fi

  info "Attaching '$_host' (zone $_best_name) to '$WORKER_NAME'..."
  _body="$WORK_TMP/domain_put.json"
  printf '{"hostname":%s,"service":%s,"zone_id":%s,"environment":"production"}' \
    "$(printf '%s' "$_host" | json_op json_str)" \
    "$(printf '%s' "$WORKER_NAME" | json_op json_str)" \
    "$(printf '%s' "$_best_id" | json_op json_str)" > "$_body"
  _attached_res="$(cf_api PUT "/accounts/$CF_ACCOUNT_ID/workers/domains" "$_body")"
  _attached_id="$(printf '%s' "$_attached_res" | json_op parse_id)"
  ok "Attached custom domain https://$_host"

  if [ "$_set_var" -eq 1 ]; then
    _ops="$WORK_TMP/dom_ops.tsv"
    printf 'SET_VAR\tDOMAIN\thttps://%s\n' "$_host" > "$_ops"
    if ( trap - EXIT; patch_worker_bindings "$_ops" ); then
      ok "Set DOMAIN=https://$_host"
    else
      if [ "$_already_attached" -eq 0 ] && [ -n "$_attached_id" ]; then
        if ( trap - EXIT; cf_api DELETE "/accounts/$CF_ACCOUNT_ID/workers/domains/$_attached_id" "" 1 >/dev/null ); then
          warn "Rolled back custom domain attachment for https://$_host after DOMAIN update failed."
        else
          warn "Custom domain https://$_host is still attached and updating DOMAIN failed. Re-run 'domain add $_host' or 'config set DOMAIN=https://$_host'."
        fi
      else
        warn "Custom domain https://$_host is attached, but updating DOMAIN failed. Re-run 'config set DOMAIN=https://$_host' to finish."
      fi
      return 1
    fi
  fi

  if ! is_workers_dev_host "$_host"; then
    if set_worker_subdomain_enabled "false" 0; then
      ok "Disabled workers.dev subdomain"
    fi
  fi
}

remove_custom_domain() {
  _host="$(normalize_host "$1")"
  ensure_tmp
  _domains="$(cf_api GET "/accounts/$CF_ACCOUNT_ID/workers/domains?service=$(url_encode "$WORKER_NAME")" "" 1 | json_op parse_domains || true)"
  _did="$(printf '%s\n' "$_domains" | awk -F'\t' -v h="$_host" '$2==h{print $1; exit}')"
  [ -n "$_did" ] || die "Custom domain '$_host' is not attached to '$WORKER_NAME'."
  cf_api DELETE "/accounts/$CF_ACCOUNT_ID/workers/domains/$_did" >/dev/null
  ok "Detached custom domain $_host"

  # Clear DOMAIN variable if it still points to the removed custom domain
  if _set="$(cf_api GET "/accounts/$CF_ACCOUNT_ID/workers/scripts/$WORKER_NAME/settings" "" 1)"; then
    _tsv="$WORK_TMP/rm_dom_settings.tsv"
    printf '%s' "$_set" | json_op parse_settings > "$_tsv"
    _cur_dom="$(get_var_from_tsv DOMAIN "$_tsv")"
    _cur_norm="$(printf '%s' "$_cur_dom" | sed -e 's|/*$||' | tr 'A-Z' 'a-z')"
    if [ "$_cur_norm" = "https://$_host" ] || [ "$_cur_norm" = "http://$_host" ]; then
      _ops="$WORK_TMP/rm_dom_ops.tsv"
      printf 'UNSET_VAR\tDOMAIN\n' > "$_ops"
      patch_worker_bindings "$_ops"
      ok "Cleared DOMAIN variable (was $_cur_dom)"
    fi
  fi

  # Re-enable workers.dev subdomain only when the remaining domains lookup succeeds and no
  # non-workers.dev custom domains remain.
  _rem_file="$WORK_TMP/rem_domains.tsv"
  if fetch_worker_domains "$_rem_file"; then
    _rem_domains="$(cat "$_rem_file")"
    if ! has_non_workers_dev_domain "$_rem_domains"; then
      _subdomain="$(get_account_subdomain || true)"
      if [ -n "$_subdomain" ]; then
        if set_worker_subdomain_enabled "true" 0; then
          ok "Re-enabled workers.dev subdomain (https://$WORKER_NAME.$_subdomain.workers.dev)"
        fi
      fi
    fi
  else
    warn "Could not verify remaining custom domains for '$WORKER_NAME'; leaving workers.dev subdomain state unchanged."
  fi
}

cmd_domain() {
  ensure_auth 0
  if [ $# -eq 0 ]; then
    menu_domain
    return 0
  fi
  _sub="$1"
  shift
  case "$_sub" in
    list)
      _domains="$(cf_api GET "/accounts/$CF_ACCOUNT_ID/workers/domains?service=$(url_encode "$WORKER_NAME")" "" 1 | json_op parse_domains || true)"
      if [ -z "$_domains" ]; then
        printf '  No custom domains attached.\n'
        return 0
      fi
      printf '%s\n' "$_domains" | while IFS="$(printf '\t')" read -r _did _dhost; do
        [ -n "$_dhost" ] && printf '  https://%s (id: %s)\n' "$_dhost" "$_did"
      done
      ;;
    add)
      [ $# -ge 1 ] || die "Usage: domain add <hostname> [--no-set-domain]"
      _h="$1"; shift
      _setv=1
      for _a in "$@"; do [ "$_a" = "--no-set-domain" ] && _setv=0; done
      add_custom_domain "$_h" "$_setv"
      ;;
    remove)
      [ $# -ge 1 ] || die "Usage: domain remove <hostname>"
      remove_custom_domain "$1"
      ;;
    *) die "Unknown domain subcommand: $_sub" ;;
  esac
}

menu_domain() {
  while :; do
    _domains="$(cf_api GET "/accounts/$CF_ACCOUNT_ID/workers/domains?service=$(url_encode "$WORKER_NAME")" "" 1 | json_op parse_domains || true)"
    printf '\n%s  Custom Domains (%s)%s\n' "$C_CYAN" "$WORKER_NAME" "$C_RESET"
    if [ -z "$_domains" ]; then
      printf '  Currently attached: (none)\n'
    else
      printf '%s\n' "$_domains" | while IFS="$(printf '\t')" read -r _did _dhost; do
        [ -n "$_dhost" ] && printf '    - https://%s\n' "$_dhost"
      done
    fi
    printf '\n    1) Attach a custom domain\n    2) Remove a custom domain\n    0) Back\n\n'
    prompt "Choose an option" "0"
    case "$REPLY" in
      1)
        prompt "Hostname (e.g. vault.example.com)"
        _h="$REPLY"
        [ -n "$_h" ] || continue
        _sv=0
        if confirm "Also set DOMAIN=https://$_h on the Worker?" "y"; then _sv=1; fi
        add_custom_domain "$_h" "$_sv"
        ;;
      2)
        prompt "Hostname to remove"
        if [ -n "$REPLY" ]; then remove_custom_domain "$REPLY"; fi
        ;;
      0) return 0 ;;
    esac
  done
}

# --- D1 Backup ---

cmd_backup() {
  _out_path="${1:-}"
  ensure_auth 0
  ensure_tmp

  _db_id=""
  if _set="$(cf_api GET "/accounts/$CF_ACCOUNT_ID/workers/scripts/$WORKER_NAME/settings" "" 1)"; then
    _db_id="$(printf '%s' "$_set" | json_op parse_settings | awk -F'\t' '$1=="D1"{print $2; exit}')"
  fi
  if [ -z "$_db_id" ]; then
    _db_id="$(find_d1_database "${D1_NAME:-$WORKER_NAME}")"
  fi
  [ -n "$_db_id" ] || die "Could not find a D1 database for this Worker."

  if [ -z "$_out_path" ]; then
    _def="vwcf-backup-$(date +%Y%m%d-%H%M%S).sql"
    if [ "$AUTO_YES" -eq 1 ]; then
      _out_path="$_def"
    else
      prompt "Backup output file" "$_def"
      _out_path="$REPLY"
    fi
  fi

  info "Exporting D1 database ($_db_id)..."
  _bookmark=""
  _signed_url=""
  _i=0
  while [ "$_i" -lt 120 ]; do
    _i=$((_i + 1))
    _body="$WORK_TMP/export_req.json"
    if [ -n "$_bookmark" ]; then
      printf '{"output_format":"polling","current_bookmark":%s}' "$(printf '%s' "$_bookmark" | json_op json_str)" > "$_body"
    else
      printf '{"output_format":"polling"}' > "$_body"
    fi
    _res="$(cf_api POST "/accounts/$CF_ACCOUNT_ID/d1/database/$_db_id/export" "$_body")"
    _parsed="$(printf '%s' "$_res" | json_op parse_d1_export)"
    _st="$(printf '%s' "$_parsed" | cut -f1)"
    _bm="$(printf '%s' "$_parsed" | cut -f2)"
    _su="$(printf '%s' "$_parsed" | cut -f3)"
    _er="$(printf '%s' "$_parsed" | cut -f4)"
    [ -n "$_bm" ] && _bookmark="$_bm"
    if [ "$_st" = "complete" ] && [ -n "$_su" ]; then
      _signed_url="$_su"
      break
    fi
    if [ "$_st" = "error" ]; then
      die "D1 export failed: $_er"
    fi
    sleep 1
  done
  [ -n "$_signed_url" ] || die "Timed out waiting for D1 export."

  validate_download_url "$_signed_url"
  (
    umask 077
    case "$_signed_url" in
      https://*) curl -g --proto =https --proto-redir =https --tlsv1.2 -fsSL "$_signed_url" -o "$_out_path" ;;
      *)         curl -g -fsSL "$_signed_url" -o "$_out_path" ;;
    esac
  )
  chmod 600 "$_out_path" 2>/dev/null || true
  _bytes="$(wc -c < "$_out_path" | tr -d ' ')"
  ok "Saved SQL backup to $_out_path (${_bytes} bytes)"
}

# --- Remove / Uninstall ---

cmd_remove() {
  _del_db="${1:-0}"
  _del_r2="${2:-0}"
  ensure_auth 0
  ensure_tmp

  _db_id=""
  _r2=""
  if _set="$(cf_api GET "/accounts/$CF_ACCOUNT_ID/workers/scripts/$WORKER_NAME/settings" "" 1)"; then
    _tsv="$WORK_TMP/rm_settings.tsv"
    printf '%s' "$_set" | json_op parse_settings > "$_tsv"
    _db_id="$(awk -F'\t' '$1=="D1"{print $2; exit}' "$_tsv")"
    _r2="$(awk -F'\t' '$1=="R2"{print $2; exit}' "$_tsv")"
  fi
  if [ -z "$_db_id" ]; then
    _db_id="$(find_d1_database "${D1_NAME:-$WORKER_NAME}")"
  fi

  if [ "$AUTO_YES" -eq 0 ]; then
    printf '\n'
    warn "This will delete Worker '$WORKER_NAME'."
    prompt "Type '$WORKER_NAME' to confirm"
    if [ "$REPLY" != "$WORKER_NAME" ]; then
      printf '  Cancelled.\n'
      return 0
    fi
    if [ -n "$_db_id" ] && [ "$_del_db" -eq 0 ]; then
      confirm "Also PERMANENTLY delete D1 database ($_db_id) and all vault data?" "n" && _del_db=1
    fi
    if [ -n "$_r2" ] && [ "$_del_r2" -eq 0 ]; then
      confirm "Also delete R2 bucket '$_r2'? (must be empty)" "n" && _del_r2=1
    fi
  fi

  info "Deleting Worker '$WORKER_NAME'..."
  _wdel_rc=0
  ( trap - EXIT; cf_api DELETE "/accounts/$CF_ACCOUNT_ID/workers/scripts/$WORKER_NAME" "" 1 >/dev/null ) || _wdel_rc=$?
  if [ "$_wdel_rc" -ne 0 ] && [ "$_wdel_rc" -ne 2 ]; then
    die "Failed to delete Worker '$WORKER_NAME'; aborting before deleting storage."
  fi
  ok "Deleted Worker '$WORKER_NAME'"

  if [ "$_del_db" -eq 1 ] && [ -n "$_db_id" ]; then
    info "Deleting D1 database ($_db_id)..."
    _ddel_rc=0
    ( trap - EXIT; cf_api DELETE "/accounts/$CF_ACCOUNT_ID/d1/database/$_db_id" "" 1 >/dev/null ) || _ddel_rc=$?
    if [ "$_ddel_rc" -ne 0 ] && [ "$_ddel_rc" -ne 2 ]; then
      die "Failed to delete D1 database '$_db_id' (you can retry 'remove --delete-db')."
    fi
    ok "Deleted D1 database ($_db_id)"
  fi

  if [ "$_del_r2" -eq 1 ] && [ -n "$_r2" ]; then
    info "Deleting R2 bucket '$_r2'..."
    if cf_api DELETE "/accounts/$CF_ACCOUNT_ID/r2/buckets/$(url_encode "$_r2")" "" 1 >/dev/null; then
      ok "Deleted R2 bucket '$_r2'"
    else
      warn "Could not delete R2 bucket '$_r2' (ensure it is empty first)."
    fi
  fi
}

# --- Main Interactive TUI ---

menu_main() {
  ensure_auth 0
  ensure_tmp
  while :; do
    _deployed=0
    _has_db=0; _r2=""; _has_email=0; _has_admin=0
    if _set="$(cf_api GET "/accounts/$CF_ACCOUNT_ID/workers/scripts/$WORKER_NAME/settings" "" 1)"; then
      _deployed=1
      _tsv="$WORK_TMP/main_settings.tsv"
      printf '%s' "$_set" | json_op parse_settings > "$_tsv"
      [ -n "$(awk -F'\t' '$1=="D1"{print $2; exit}' "$_tsv")" ] && _has_db=1
      _r2="$(awk -F'\t' '$1=="R2"{print $2; exit}' "$_tsv")"
      grep -q '^EMAIL	1$' "$_tsv" 2>/dev/null && _has_email=1
      _sec="$(cf_api GET "/accounts/$CF_ACCOUNT_ID/workers/scripts/$WORKER_NAME/secrets" "" 1 | json_op parse_secrets || true)"
      printf '%s\n' "$_sec" | grep -Fxq "ADMIN_TOKEN" && _has_admin=1
    fi
    _subdomain="$(get_account_subdomain || true)"
    _domains=""
    [ "$_deployed" -eq 1 ] && _domains="$(cf_api GET "/accounts/$CF_ACCOUNT_ID/workers/domains?service=$(url_encode "$WORKER_NAME")" "" 1 | json_op parse_domains || true)"

    _url=""
    if [ -n "$_domains" ]; then
      _url="https://$(printf '%s\n' "$_domains" | head -n 1 | cut -f2)"
    elif [ "$_deployed" -eq 1 ] && [ -n "$_subdomain" ]; then
      _url="https://$WORKER_NAME.$_subdomain.workers.dev"
    fi

    printf '\n%s  =============================================%s\n' "$C_CYAN" "$C_RESET"
    printf '%s     vwcf - Vaultwarden on Cloudflare Workers  %s\n' "$C_CYAN" "$C_RESET"
    printf '%s  =============================================%s\n' "$C_CYAN" "$C_RESET"
    if [ -n "$CF_ACCOUNT_NAME" ]; then
      printf '  Account:   %s (%s)\n' "$CF_ACCOUNT_NAME" "$CF_ACCOUNT_ID"
    else
      printf '  Account:   %s\n' "$CF_ACCOUNT_ID"
    fi
    if [ "$_deployed" -eq 1 ]; then
      printf '  Worker:    %s  [deployed%s]\n' "$WORKER_NAME" "${_url:+ | $_url}"
      printf '  Bindings:  DB %s | R2 %s | Email %s | Admin %s\n' \
        "$([ "$_has_db" -eq 1 ] && echo OK || echo --)" \
        "${_r2:-off}" \
        "$([ "$_has_email" -eq 1 ] && echo on || echo off)" \
        "$([ "$_has_admin" -eq 1 ] && echo on || echo off)"
    else
      printf '  Worker:    %s  [not deployed]\n' "$WORKER_NAME"
    fi
    printf '\n'
    if [ "$_deployed" -eq 1 ]; then
      printf '    1) Update vwcf (latest)\n'
    elif [ -n "$VWCF_DEFAULT_VERSION" ]; then
      printf '    1) Deploy vwcf (%s)\n' "$VWCF_DEFAULT_VERSION"
    else
      printf '    1) Deploy vwcf (latest)\n'
    fi
    printf '    2) Configure settings & secrets (SIGNUPS_ALLOWED, DOMAIN, ADMIN_TOKEN, SMTP...)\n'
    printf '    3) Manage optional bindings (R2 file storage, Email Service)\n'
    printf '    4) Custom domain setup\n'
    printf '    5) Backup database (export D1 to SQL)\n'
    printf '    6) Status & diagnostics\n'
    printf '    7) Switch worker / credentials\n'
    printf '    8) Remove vwcf\n'
    printf '    0) Exit\n\n'

    prompt "Select an option" "0"
    case "$REPLY" in
      1)
        _mver="$VWCF_DEFAULT_VERSION"
        _skip_np=0
        if [ "$_deployed" -eq 1 ]; then
          _mver="latest"
          _skip_np=1
        else
          prompt "Worker name" "$WORKER_NAME"
          if [ -n "$REPLY" ]; then
            validate_worker_name "$REPLY"
            WORKER_NAME="$REPLY"
          fi
          _skip_np=1
        fi
        ( trap - EXIT; cmd_deploy "$_mver" "" "auto" "" "auto" "" "$_skip_np" ) || true
        pause_tui
        ;;
      2) ( trap - EXIT; menu_config ) || true ;;
      3) ( trap - EXIT; menu_bindings ) || true ;;
      4) ( trap - EXIT; menu_domain ) || true ;;
      5) ( trap - EXIT; cmd_backup "" ) || true; pause_tui ;;
      6) ( trap - EXIT; cmd_status ) || true; pause_tui ;;
      7)
        prompt "Worker name" "$WORKER_NAME"
        if [ -n "$REPLY" ]; then
          validate_worker_name "$REPLY"
          WORKER_NAME="$REPLY"
        fi
        if confirm "Re-enter Cloudflare API token / switch account?" "n"; then
          clear_saved_config
          CF_TOKEN=""
          CF_ACCOUNT_ID=""
          CF_ACCOUNT_NAME=""
          ensure_auth 1
        else
          save_config 0
        fi
        ;;
      8) ( trap - EXIT; cmd_remove 0 0 ) || true; pause_tui ;;
      0) return 0 ;;
      *) warn "Unknown choice: $REPLY" ;;
    esac
  done
}

usage() {
  cat <<'EOF'
vwcf - Deploy and manage Vaultwarden on Cloudflare Workers (no Node/Rust required)

Usage:
  deploy.sh                                  Launch interactive TUI menu
  deploy.sh deploy [options]                 First deploy or update to latest release
  deploy.sh update [options]                 Update Worker, web vault, and D1 migrations
  deploy.sh status                           Show Worker status, bindings, and health
  deploy.sh config [subcommand]              Manage variables & secrets (or interactive menu)
  deploy.sh bindings [subcommand]            Manage R2 & Email Service bindings
  deploy.sh domain [list|add|remove]         Manage custom domains
  deploy.sh backup [--output file.sql]       Export D1 database to a SQL file
  deploy.sh remove [--delete-db] [--delete-r2]  Delete Worker (and optionally D1/R2)
  deploy.sh logout                           Clear saved local credentials/defaults

Global options:
  --token <token>        Cloudflare API token (prefer CLOUDFLARE_API_TOKEN env var on shared hosts)
  --account <id>         Cloudflare Account ID (or set CLOUDFLARE_ACCOUNT_ID)
  --worker <name>        Worker script name (default: vwcf)
  --db <name>            D1 database name (default: worker name)
  --yes, -y              Non-interactive mode (accept defaults / confirmations)

Deploy / update options:
  --version <vX.Y.Z>     Deploy a specific release tag (default: latest)
  --bundle <path>        Deploy from a local vwcf-v*.tar.gz bundle file
  --r2                   Enable R2 file storage binding (STORAGE)
  --no-r2                Disable R2 binding on update
  --r2-bucket <name>     Custom R2 bucket name (default: worker name)
  --email                Enable Cloudflare Email Service binding (EMAIL)
  --no-email             Disable EMAIL binding on update
  --rsa-key-file <path>  Import an existing Vaultwarden rsa_key.pem as RSA_KEY
EOF
}

# --- Main Argument Parser ---

main() {
  _ver=""
  _bundle=""
  _r2_opt="auto"
  _r2_bucket=""
  _email_opt="auto"
  _rsa_file=""
  _out_file=""
  _del_db=0
  _del_r2=0

  # Collect positional args cleanly without arrays (POSIX sh)
  _pos_count=0
  _cmd=""
  _arg1=""
  _arg2=""
  _arg3=""
  _arg_file=""

  ensure_tmp
  _arg_file="$WORK_TMP/pos_args.txt"
  : > "$_arg_file"

  while [ $# -gt 0 ]; do
    case "$1" in
      --token)
        [ $# -ge 2 ] || die "Missing value for $1"
        CF_TOKEN="$2"
        warn "Passing --token via CLI arguments may expose it in process listings; prefer CLOUDFLARE_API_TOKEN."
        shift 2
        ;;
      --account)      [ $# -ge 2 ] || die "Missing value for $1"; CF_ACCOUNT_ID="$2"; shift 2 ;;
      --worker)       [ $# -ge 2 ] || die "Missing value for $1"; WORKER_NAME="$2"; shift 2 ;;
      --db)           [ $# -ge 2 ] || die "Missing value for $1"; D1_NAME="$2"; shift 2 ;;
      --version)      [ $# -ge 2 ] || die "Missing value for $1"; _ver="$2"; shift 2 ;;
      --bundle)       [ $# -ge 2 ] || die "Missing value for $1"; _bundle="$2"; shift 2 ;;
      --r2)           _r2_opt="1"; shift ;;
      --no-r2)        _r2_opt="0"; shift ;;
      --r2-bucket)    [ $# -ge 2 ] || die "Missing value for $1"; _r2_bucket="$2"; _r2_opt="1"; shift 2 ;;
      --email)        _email_opt="1"; shift ;;
      --no-email)     _email_opt="0"; shift ;;
      --rsa-key-file) [ $# -ge 2 ] || die "Missing value for $1"; _rsa_file="$2"; shift 2 ;;
      --output|-o)    [ $# -ge 2 ] || die "Missing value for $1"; _out_file="$2"; shift 2 ;;
      --delete-db)    _del_db=1; shift ;;
      --delete-r2)    _del_r2=1; shift ;;
      --yes|-y)       AUTO_YES=1; shift ;;
      --help|-h)      usage; return 0 ;;
      *)
        _pos_count=$((_pos_count + 1))
        if [ "$_pos_count" -eq 1 ]; then
          _cmd="$1"
        else
          printf '%s\n' "$1" >> "$_arg_file"
        fi
        shift
        ;;
    esac
  done

  if [ "$_pos_count" -eq 0 ]; then
    menu_main
    return 0
  fi

  # Reconstruct remaining positional arguments safely into $@
  set --
  while IFS= read -r _p; do
    set -- "$@" "$_p"
  done < "$_arg_file"

  case "$_cmd" in
    deploy)        cmd_deploy "${_ver:-$VWCF_DEFAULT_VERSION}" "$_bundle" "$_r2_opt" "$_r2_bucket" "$_email_opt" "$_rsa_file" ;;
    update)        cmd_deploy "$_ver" "$_bundle" "$_r2_opt" "$_r2_bucket" "$_email_opt" "$_rsa_file" ;;
    status)        cmd_status ;;
    config)        cmd_config "$@" ;;
    bindings)      cmd_bindings "$@" ;;
    domain)        cmd_domain "$@" ;;
    backup)        cmd_backup "$_out_file" ;;
    remove)        cmd_remove "$_del_db" "$_del_r2" ;;
    logout)        clear_saved_config; ok "Cleared saved local credentials and defaults." ;;
    help)          usage ;;
    *)             die "Unknown command: $_cmd. Run with --help for usage." ;;
  esac
}

main "$@"
