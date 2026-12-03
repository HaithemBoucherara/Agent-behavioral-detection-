#!/usr/bin/env bash
# Rejoue les lignes d'exemple dans wazuh-logtest et affiche la règle déclenchée pour chacune.
# Usage : ./wazuh/tester_regles.sh [nom_du_conteneur_manager]
set -euo pipefail
MANAGER="${1:-single-node-wazuh.manager-1}"
DIR="$(cd "$(dirname "$0")" && pwd)/exemples"
cat "$DIR/evenements.jsonl" "$DIR/findings.jsonl" \
  | docker exec -i "$MANAGER" /var/ossec/bin/wazuh-logtest 2>&1 \
  | grep -E "^\s*(id|level|description):" \
  | paste - - - \
  | sed -E "s/\s+/ /g"
