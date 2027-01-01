#!/bin/sh
# Smoke test dell'immagine Docker (docs/DOCKER.md).
#
#   scripts/docker-smoke.sh                       # immagine checkmate:dev
#   CHECKMATE_IMAGE=checkmate:1.2 scripts/docker-smoke.sh
#
# Avvia docker-compose.yml con il profilo "test" (checkmate su SQLite e un
# nginx come bersaglio), con i privilegi di docker-compose.yml e il sandbox
# dei plugin attivo, poi verifica che:
#
#   1. il server diventi healthy;
#   2. tutti i plugin dell'immagine siano caricati, in particolare nmap-scan,
#      nuclei-scan, container-scan, iac-scan, sbom-generate e image-trust,
#      che dipendono da strumenti esterni nel loro rootfs (trivy, cosign),
#      smb-audit e remote-access-audit, e lan-discovery (che dichiara
#      CAP_NET_BIND_SERVICE e si carica anche senza concessione),
#      printer-bmc-audit e registry-audit, repo-scan (Betterleaks nel suo
#      rootfs) e remediation-pr, winrm-inventory, e zap-baseline
#      (java e ZAP nel suo rootfs) se l'immagine è costruita con ZAP=1;
#      web-screenshot (chrome-headless-shell) se l'immagine e' costruita
#      con WEB_SCREENSHOT=1;
#   3. il cgroup dei plugin sia attivo e il sandbox non sia stato disattivato;
#   4. un workflow port-scan + http-headers + nuclei-scan + nmap-scan contro
#      il nginx termini con SUCCESS, e port-scan trovi la porta 80.
#
# Alla fine smonta tutto, volumi compresi. Il progetto compose è separato
# (checkmate-smoke) e non legge il .env del repository: non tocca uno stack
# già avviato. Servono docker (con compose v2), curl e jq.
set -eu

repo=$(cd "$(dirname "$0")/.." && pwd)
IMAGE=${CHECKMATE_IMAGE:-checkmate:dev}
PORT=${SMOKE_PORT:-18080}
PROJECT=${SMOKE_PROJECT:-checkmate-smoke}
KEEP=${SMOKE_KEEP:-0}

for c in docker curl jq; do
    command -v "$c" >/dev/null 2>&1 || { echo "smoke: manca $c" >&2; exit 2; }
done

# Una directory di progetto vuota: compose ci cerca .env (env_file e
# interpolazione), quindi quello del repository resta fuori.
work=$(mktemp -d)
token() { head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
API_TOKEN=$(token)
ADMIN_TOKEN=$(token)
cat > "$work/.env" <<EOF
API_TOKEN=$API_TOKEN
ADMIN_TOKEN=$ADMIN_TOKEN
ALLOWED_HOSTS=localhost,127.0.0.1
CHECKMATE_IMAGE=$IMAGE
CHECKMATE_PORT=$PORT
CHECKMATE_BIND=127.0.0.1
DB_TYPE=SQLITE
DB_NAME=/data/checkmate.db
# Senza cgroup il test fallisce: è parte di ciò che verifica.
CHECKMATE_CGROUP=required
EOF

# printf e non echo: echo di alcune shell interpreta le sequenze con la barra
# rovesciata, e un JSON con "\n" in una stringa non sarebbe più valido.
dc() { docker compose -p "$PROJECT" --project-directory "$work" -f "$repo/docker-compose.yml" --profile test "$@"; }

fine() {
    code=$?
    if [ "$code" -ne 0 ]; then
        echo "smoke: FALLITO (codice $code). Ultimi log di checkmate:" >&2
        dc logs --no-color --tail 80 checkmate >&2 || true
    fi
    if [ "$KEEP" != "1" ]; then
        dc down -v --remove-orphans >/dev/null 2>&1 || true
    else
        echo "smoke: SMOKE_KEEP=1, stack lasciato attivo (progetto $PROJECT)" >&2
    fi
    rm -rf "$work"
    exit "$code"
}
trap fine EXIT INT TERM

passo() { echo "smoke: $*"; }
fallisci() { echo "smoke: ERRORE: $*" >&2; exit 1; }

base="http://127.0.0.1:$PORT"
api() {
    metodo=$1; percorso=$2; shift 2
    curl -fsS -X "$metodo" -H "Authorization: Bearer $API_TOKEN" -H 'Content-Type: application/json' \
        --max-time 600 "$@" "$base$percorso"
}

passo "avvio di $IMAGE (progetto $PROJECT, porta $PORT)"
dc up -d --no-build --wait --wait-timeout 180

passo "health"
curl -fsS "$base/health" >/dev/null || fallisci "/health non risponde"

# 2. Plugin. Il registry elenca solo i plugin caricati: un plugin disabilitato
# o che non si è caricato non c'è.
plugins=$(api GET /api/plugins)
attesi=$(dc exec -T checkmate sh -c 'ls /opt/checkmate/plugins' | tr -d '\r')
mancanti=""
n_attesi=$(printf "%s\n" "$attesi" | wc -w | tr -d ' ')
n_caricati=$(printf "%s\n" "$plugins" | jq '[.[] | select(.runtime == "subprocess")] | length')
passo "plugin subprocess caricati: $n_caricati su $n_attesi binari nell'immagine"
attesi_id="nmap-scan@subprocess nuclei-scan@subprocess container-scan@subprocess iac-scan@subprocess sbom-generate@subprocess image-trust@subprocess smb-audit@subprocess remote-access-audit@subprocess lan-discovery@subprocess printer-bmc-audit@subprocess registry-audit@subprocess repo-scan@subprocess remediation-pr@subprocess winrm-inventory@subprocess port-scan@subprocess http-headers@subprocess approval-gate@builtin evidence-pack@builtin exposure-graph@builtin"
# zap-baseline c'è solo nelle immagini con ZAP=1 (il default): se il binario è
# nell'immagine deve essersi caricato, cioè java deve essere nel suo rootfs.
if printf "%s\n" "$attesi" | grep -qx 'zap-baseline'; then
    attesi_id="$attesi_id zap-baseline@subprocess"
    dc exec -T checkmate sh -c '[ -x "$PLUGIN_DEPS_DIR/zap-baseline/usr/bin/java" ] && [ -f "$PLUGIN_DEPS_DIR/zap-baseline/opt/zap/zap.jar" ]' \
        || fallisci "rootfs di zap-baseline senza java o zap.jar"
fi
for id in $attesi_id; do
    # Un plugin subprocess si pretende caricato solo se il suo binario è in
    # questa immagine: i plugin dell'edizione commerciale (assenti nell'open-core)
    # si saltano. I builtin non hanno binario e si controllano sempre.
    case "$id" in
    *@builtin) : ;;
    *) printf "%s\n" "$attesi" | grep -qx "${id%@*}" || continue ;;
    esac
    printf "%s\n" "$plugins" | jq -e --arg id "$id" 'any(.[]; .id == $id)' >/dev/null || mancanti="$mancanti $id"
done
# web-screenshot c'e' solo con WEB_SCREENSHOT=1: se il binario e'
# nell'immagine, deve essersi caricato con il suo rootfs.
if dc exec -T checkmate test -x /opt/checkmate/plugins/web-screenshot; then
    printf "%s\n" "$plugins" | jq -e 'any(.[]; .id == "web-screenshot@subprocess")' >/dev/null || mancanti="$mancanti web-screenshot@subprocess"
    screenshot=1
else
    screenshot=0
fi
[ -z "$mancanti" ] || fallisci "plugin non caricati:$mancanti"
if [ "$n_caricati" -lt "$n_attesi" ]; then
    dc logs --no-color checkmate | grep -E 'caricamento|seed plugin|rootfs' >&2 || true
    fallisci "caricati $n_caricati plugin subprocess su $n_attesi"
fi

# 3. Sandbox: il cgroup e nessun plugin senza rootfs.
log=$(dc logs --no-color checkmate)
printf "%s\n" "$log" | grep -q 'cgroup dei plugin:' || fallisci "cgroup dei plugin non attivo"
if printf "%s\n" "$log" | grep -q 'SICUREZZA'; then
    fallisci "il server ha segnalato un problema di integrità dei plugin"
fi
senza_rootfs=$(dc exec -T checkmate sh -c 'for p in /opt/checkmate/plugins/*; do [ -d "$PLUGIN_DEPS_DIR/$(basename "$p")" ] || basename "$p"; done' | tr -d '\r')
[ -z "$senza_rootfs" ] || fallisci "plugin senza rootfs (girerebbero fuori dal sandbox): $senza_rootfs"
# repo-scan dichiara Requires betterleaks: il binario deve essere nel suo
# rootfs (e opengrep solo se l'immagine e' costruita con OPENGREP=1).
dc exec -T checkmate sh -c 'test -x "$PLUGIN_DEPS_DIR/repo-scan/usr/local/bin/betterleaks"' \
    || fallisci "betterleaks mancante nel rootfs di repo-scan"
if dc exec -T checkmate sh -c 'test -x "$PLUGIN_DEPS_DIR/repo-scan/usr/local/bin/opengrep"'; then
    passo "opengrep presente nel rootfs di repo-scan"
fi

# 4. Workflow contro il nginx del profilo test. I nodi non hanno ingressi:
# il bersaglio è nella config di ciascuno. nuclei-scan solo con i template
# del tag "tech", per tenerlo breve.
passo "workflow port-scan + http-headers + nuclei-scan + nmap-scan contro http://web"
wf=$(api POST /api/workflows -d '{
  "name": "smoke docker",
  "nodes": [
    {"key": "ports",   "name": "Porte",   "plugin_id": "port-scan@subprocess",
     "config": {"host": "web", "ports": "80,443,8080"}},
    {"key": "headers", "name": "Header",  "plugin_id": "http-headers@subprocess",
     "config": {"url": "http://web/"}},
    {"key": "nuclei",  "name": "Nuclei",  "plugin_id": "nuclei-scan@subprocess",
     "config": {"target": "http://web", "tags": ["tech"], "severities": ["info", "low", "medium", "high", "critical"], "timeout_ms": 240000}},
    {"key": "nmap",    "name": "Nmap",    "plugin_id": "nmap-scan@subprocess",
     "config": {"host": "web", "ports": "80", "detect_versions": true, "no_ping": true}}
  ],
  "edges": []
}')
wf_id=$(printf "%s\n" "$wf" | jq -r '.id')
[ -n "$wf_id" ] && [ "$wf_id" != "null" ] || fallisci "workflow non creato: $wf"

run=$(api POST "/api/workflows/$wf_id/run")
stato=$(printf "%s\n" "$run" | jq -r '.status')
printf "%s\n" "$run" | jq -r '.node_runs[] | "  nodo \(.node_id): \(.status) \(.error // "")"'
[ "$stato" = "SUCCESS" ] || fallisci "run $stato: $(printf "%s\n" "$run" | jq -c '{error, node_runs: [.node_runs[] | {node_id, status, error}]}')"
printf "%s\n" "$run" | jq -e '[.node_runs[] | select(.status != "SUCCESS")] | length == 0' >/dev/null \
    || fallisci "nodi non riusciti"
printf "%s\n" "$run" | jq -e 'any(.node_runs[]; (.output | tostring | test("\"open\":\\[80\\]")))' >/dev/null \
    || fallisci "port-scan non ha trovato la porta 80 aperta"

# 4b. web-screenshot, se c'e': Chromium nel suo rootfs, con il traffico nel
# proxy netguard, fotografa il nginx.
if [ "$screenshot" = "1" ]; then
    passo "web-screenshot contro http://web"
    out=$(api POST /api/plugins/execute -d '{"id": "web-screenshot@subprocess", "config": {"urls": ["http://web/"], "wait_ms": 0}}') \
        || fallisci "web-screenshot non eseguito"
    printf "%s\n" "$out" | jq -e '[.. | objects | select(has("captured"))][0].captured == 1' >/dev/null \
        || fallisci "web-screenshot non ha catturato la pagina: $(printf "%s\n" "$out" | jq -c '[.. | objects | select(has("error"))] | .[0:3]')"
fi

# 4c. zap-baseline, se c'e': ZAP deve partire davvero nel suo rootfs (Java,
# add-on obbligatori, limiti di memoria) e completare il piano contro nginx.
if printf "%s\n" "$attesi" | grep -qx 'zap-baseline'; then
    passo "zap-baseline contro http://web"
    out=$(api POST /api/plugins/execute -d '{"id": "zap-baseline@subprocess", "config": {"target": "http://web/", "spider_minutes": 1, "passive_wait_minutes": 1, "timeout_ms": 300000}}') \
        || fallisci "zap-baseline non eseguito"
    printf "%s\n" "$out" | jq -e '.data.result.zap_version and (.data.result.warning == null) and (.data.findings != null)' >/dev/null \
        || fallisci "zap-baseline non ha completato il piano: $(printf "%s\n" "$out" | jq -c '{error, result: .data.result}')"
fi

# 5. Approvazioni: il run si ferma WAITING sul gate e, approvato, prosegue
# lo stesso run fino in fondo (services/approvals).
passo "workflow con approval-gate: attesa e approvazione"
wf=$(api POST /api/workflows -d '{
  "name": "smoke approvazione",
  "nodes": [
    {"key": "ports", "name": "Porte", "plugin_id": "port-scan@subprocess", "config": {"host": "web", "ports": "80"}},
    {"key": "gate",  "name": "Gate",  "plugin_id": "approval-gate@builtin", "config": {"title": "smoke", "timeout_hours": 1}}
  ],
  "edges": [{"from_key": "ports", "from_port": "open_ports", "to_key": "gate", "to_port": "in"}]
}')
wf_id=$(printf "%s\n" "$wf" | jq -r '.id')
[ -n "$wf_id" ] && [ "$wf_id" != "null" ] || fallisci "workflow con approval-gate non creato: $wf"
run=$(api POST "/api/workflows/$wf_id/run")
run_id=$(printf "%s\n" "$run" | jq -r '.id')
[ "$(printf "%s\n" "$run" | jq -r '.status')" = "WAITING" ] || fallisci "il run doveva fermarsi WAITING: $(printf "%s\n" "$run" | jq -c '{status, error}')"
ap_id=$(api GET "/api/approvals?run_id=$run_id" | jq -r '.items[0].id')
api POST "/api/approvals/$ap_id/decision" -d '{"decision": "approve", "comment": "smoke"}' >/dev/null || fallisci "decisione rifiutata"
stato=""
for _ in $(seq 1 30); do
    stato=$(api GET "/api/runs/$run_id" | jq -r '.status')
    [ "$stato" = "SUCCESS" ] && break
    sleep 1
done
[ "$stato" = "SUCCESS" ] || fallisci "il run approvato è $stato"

passo "OK"
