#!/usr/bin/env bash
# Install the custom-soc-l1 integration into a Wazuh manager, so the manager
# pushes alerts to the SOC L1 triage agent (POST /api/wazuh/alert).
#
# Works against any manager you run:
#   * a container          --docker <container-name>
#   * a bare-metal/VM node --wazuh-path /var/ossec      (default; run as root)
# and, for wazuh-docker style deployments whose ossec.conf is mounted from the
# host, --ossec-conf <host file> patches that file too so the change survives
# container re-creation.
#
#   ./install.sh --docker single-node-wazuh.manager-1 \
#       --hook-url http://soc-agent:5001/api/wazuh/alert \
#       --api-key "$WAZUH_INTEGRATION_TOKEN" --level 7 \
#       --ossec-conf ../config/wazuh_cluster/wazuh_manager.conf
#
# Idempotent: re-running replaces the previous block. A timestamped backup of
# every ossec.conf it edits is kept next to the original.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd -P)"
NAME="custom-soc-l1"
DOCKER=""
WAZUH_PATH="/var/ossec"
HOST_CONF=""
HOOK_URL=""
API_KEY=""
LEVEL="7"
RULE_GROUPS=""
RULE_IDS=""
RESTART=1
UNINSTALL=0
CONF_ONLY=0

usage() { sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; cat <<USAGE

Options:
  --hook-url URL        triage agent endpoint (required unless --uninstall)
  --api-key TOKEN       WAZUH_INTEGRATION_TOKEN of the triage agent
  --level N             minimum alert level to forward (default 7)
  --groups a,b          only alerts in these rule groups
  --rule-ids 1,2        only these rule ids
  --docker NAME         manager runs in this container
  --wazuh-path DIR      manager install dir (default /var/ossec)
  --ossec-conf FILE     also patch this host-side ossec.conf (mounted configs)
  --no-restart          don't restart the manager afterwards
  --conf-only           only patch --ossec-conf (no scripts, no restart) - for
                        docker-compose.soc.yml, which mounts the scripts itself
  --uninstall           remove the block and the scripts
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    --hook-url) HOOK_URL="$2"; shift 2 ;;
    --api-key) API_KEY="$2"; shift 2 ;;
    --level) LEVEL="$2"; shift 2 ;;
    --groups) RULE_GROUPS="$2"; shift 2 ;;
    --rule-ids) RULE_IDS="$2"; shift 2 ;;
    --docker) DOCKER="$2"; shift 2 ;;
    --wazuh-path) WAZUH_PATH="$2"; shift 2 ;;
    --ossec-conf) HOST_CONF="$2"; shift 2 ;;
    --no-restart) RESTART=0; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    --conf-only) CONF_ONLY=1; RESTART=0; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 1 ;;
  esac
done

die() { echo "error: $*" >&2; exit 1; }
command -v python3 >/dev/null || die "python3 is needed on this host to patch ossec.conf"

if [ "$UNINSTALL" -eq 0 ]; then
  [ -n "$HOOK_URL" ] || die "--hook-url is required"
  [[ "$HOOK_URL" =~ ^https?://[^[:space:]\<\>\&\"\']+$ ]] || die "--hook-url must be a plain http(s) URL"
  [[ -z "$API_KEY" || "$API_KEY" =~ ^[A-Za-z0-9._~+/=-]+$ ]] || die "--api-key has characters that are unsafe in XML"
  [[ "$LEVEL" =~ ^[0-9]+$ ]] && [ "$LEVEL" -le 16 ] || die "--level must be 0-16"
  [[ -z "$RULE_GROUPS" || "$RULE_GROUPS" =~ ^[A-Za-z0-9_,.-]+$ ]] || die "--groups: letters, digits, _ . - and commas only"
  [[ -z "$RULE_IDS" || "$RULE_IDS" =~ ^[0-9,]+$ ]] || die "--rule-ids: digits and commas only"
  [ -n "$API_KEY" ] || echo "warning: no --api-key; the endpoint will reject the manager unless dashboard auth is off" >&2
fi

if [ "$CONF_ONLY" -eq 1 ]; then
  [ -n "$HOST_CONF" ] || die "--conf-only needs --ossec-conf <file>"
  run() { :; }
elif [ -n "$DOCKER" ]; then
  command -v docker >/dev/null || die "docker not found"
  docker inspect "$DOCKER" >/dev/null 2>&1 || die "container '$DOCKER' not found"
  run() { docker exec "$DOCKER" "$@"; }
else
  [ "$(id -u)" -eq 0 ] || die "run as root to install into $WAZUH_PATH (or use --docker)"
  [ -d "$WAZUH_PATH/integrations" ] || die "$WAZUH_PATH/integrations not found - is this a Wazuh manager?"
  run() { "$@"; }
fi
LIVE_CONF="$WAZUH_PATH/etc/ossec.conf"

# ---- 1) the block --------------------------------------------------------- #
BLOCK_FILE="$(mktemp)"; trap 'rm -f "$BLOCK_FILE" "$BLOCK_FILE".conf' EXIT
if [ "$UNINSTALL" -eq 0 ]; then
  {
    echo "  <!-- BEGIN $NAME -->"
    echo "  <integration>"
    echo "    <name>$NAME</name>"
    echo "    <hook_url>$HOOK_URL</hook_url>"
    [ -n "$API_KEY" ] && echo "    <api_key>$API_KEY</api_key>"
    echo "    <level>$LEVEL</level>"
    [ -n "$RULE_GROUPS" ] && echo "    <group>$RULE_GROUPS</group>"
    [ -n "$RULE_IDS" ] && echo "    <rule_id>$RULE_IDS</rule_id>"
    echo "    <alert_format>json</alert_format>"
    echo "  </integration>"
    echo "  <!-- END $NAME -->"
  } > "$BLOCK_FILE"
fi

patch_conf() {  # $1 = local file path to rewrite in place
  python3 - "$1" "$BLOCK_FILE" "$NAME" <<'PY'
import re, sys
path, block_path, name = sys.argv[1:4]
text = open(path).read()
block = open(block_path).read()
text = re.sub(r"[ \t]*<!-- BEGIN %s -->.*?<!-- END %s -->[ \t]*\n?" % (name, name), "", text, flags=re.S)
if block:
    idx = text.rfind("</ossec_config>")
    if idx < 0:
        sys.exit("no </ossec_config> in %s" % path)
    text = text[:idx] + block + text[idx:]
open(path, "w").write(text)
PY
}

STAMP="$(date +%Y%m%d%H%M%S)"

# ---- 2) scripts ------------------------------------------------------------ #
if [ "$CONF_ONLY" -eq 1 ]; then
  :
elif [ "$UNINSTALL" -eq 1 ]; then
  run rm -f "$WAZUH_PATH/integrations/$NAME" "$WAZUH_PATH/integrations/$NAME.py"
else
  if [ -n "$DOCKER" ]; then
    docker cp "$HERE/$NAME" "$DOCKER:$WAZUH_PATH/integrations/$NAME"
    docker cp "$HERE/$NAME.py" "$DOCKER:$WAZUH_PATH/integrations/$NAME.py"
  else
    cp "$HERE/$NAME" "$HERE/$NAME.py" "$WAZUH_PATH/integrations/"
  fi
  run chown root:wazuh "$WAZUH_PATH/integrations/$NAME" "$WAZUH_PATH/integrations/$NAME.py"
  run chmod 750 "$WAZUH_PATH/integrations/$NAME" "$WAZUH_PATH/integrations/$NAME.py"
fi

# ---- 3) live ossec.conf ---------------------------------------------------- #
if [ "$CONF_ONLY" -eq 1 ]; then
  :
elif [ -n "$DOCKER" ]; then
  docker cp "$DOCKER:$LIVE_CONF" "$BLOCK_FILE.conf"
  docker cp "$BLOCK_FILE.conf" "$DOCKER:$LIVE_CONF.bak-$STAMP"
  patch_conf "$BLOCK_FILE.conf"
  docker cp "$BLOCK_FILE.conf" "$DOCKER:$LIVE_CONF"
  run chown root:wazuh "$LIVE_CONF"
  run chmod 660 "$LIVE_CONF"
  if [ -z "$HOST_CONF" ] && run test -f /wazuh-config-mount/etc/ossec.conf 2>/dev/null; then
    echo "note: this container copies /wazuh-config-mount/etc/ossec.conf over ossec.conf when it is" >&2
    echo "      re-created. Re-run with --ossec-conf <host file mounted there> to make this permanent." >&2
  fi
else
  cp -p "$LIVE_CONF" "$LIVE_CONF.bak-$STAMP"
  patch_conf "$LIVE_CONF"
fi

# ---- 4) host-side mounted config ------------------------------------------ #
if [ -n "$HOST_CONF" ]; then
  [ -f "$HOST_CONF" ] || die "--ossec-conf $HOST_CONF not found"
  cp -p "$HOST_CONF" "$HOST_CONF.bak-$STAMP"
  patch_conf "$HOST_CONF"
  echo "patched $HOST_CONF (backup: $HOST_CONF.bak-$STAMP)"
fi

# ---- 5) restart ------------------------------------------------------------ #
if [ "$RESTART" -eq 1 ]; then
  if [ -n "$DOCKER" ]; then
    run "$WAZUH_PATH/bin/wazuh-control" restart
  elif command -v systemctl >/dev/null && systemctl list-unit-files wazuh-manager.service >/dev/null 2>&1; then
    systemctl restart wazuh-manager
  else
    "$WAZUH_PATH/bin/wazuh-control" restart
  fi
fi

if [ "$UNINSTALL" -eq 1 ]; then
  echo "$NAME removed."
else
  echo "$NAME installed: alerts level >= $LEVEL -> $HOOK_URL"
  echo "check delivery with: tail -f $WAZUH_PATH/logs/integrations.log  (and logs/ossec.log for integratord)"
fi
