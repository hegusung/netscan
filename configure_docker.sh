#!/usr/bin/env bash

set -Eeuo pipefail

#########################
###       CONFIG      ###
#########################
RED="\e[31m"
GREEN="\e[32m"
YELLOW="\e[33m"
BLUE="\e[34m"
BLACK_BACKGROUND="\e[40m"
BLUE_BACKGROUND="\e[44m"
ENDCOLOR="\e[0m"

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"
ENV_FILE="$SCRIPT_DIR/docker/docker.env"
COMPOSE=(docker compose -f "$SCRIPT_DIR/docker-compose.yml")

fail() {
    echo -e "${RED}[!] $*${ENDCOLOR}" >&2
    exit 1
}

compose_diagnostics() {
    "${COMPOSE[@]}" ps -a || true
    "${COMPOSE[@]}" logs --tail=80 netscan-setup elasticsearch netscan-kibana || true
}

wait_for_elasticsearch() {
    local deadline=$((SECONDS + 180))
    while (( SECONDS < deadline )); do
        if curl -sS -k https://127.0.0.1:9200/ | grep -q "missing authentication credentials"; then
            return 0
        fi
        sleep 5
    done
    echo -e "${RED}[!] Elasticsearch did not become ready within 180 seconds.${ENDCOLOR}" >&2
    compose_diagnostics
    return 1
}

wait_for_kibana() {
    local deadline=$((SECONDS + 180))
    while (( SECONDS < deadline )); do
        if [[ "$(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:5601/)" == "302" ]]; then
            return 0
        fi
        sleep 5
    done
    echo -e "${RED}[!] Kibana did not become ready within 180 seconds.${ENDCOLOR}" >&2
    compose_diagnostics
    return 1
}

command -v docker >/dev/null || fail "docker is not installed"
command -v curl >/dev/null || fail "curl is not installed"
docker info >/dev/null 2>&1 || fail "Docker daemon is unavailable or the current user cannot access it"
[[ -f "$ENV_FILE" ]] || fail "Missing Docker environment file: $ENV_FILE"

# Export the shell-compatible env file without word-splitting values.
set -a
# shellcheck disable=SC1090
source "$ENV_FILE"
set +a

[[ -n "${ELASTIC_PASSWORD:-}" ]] || fail "ELASTIC_PASSWORD is not set in $ENV_FILE"
[[ -n "${KIBANA_PASSWORD:-}" ]] || fail "KIBANA_PASSWORD is not set in $ENV_FILE"

echo -e "${GREEN}[+] Initializing env variables.${ENDCOLOR}"

if docker ps -a --filter "name=^/netscan-kibana$" --format '{{.Names}}' | grep -q '^netscan-kibana$'; then
    echo -e "${GREEN}[+] Containers already exist; starting the Compose project.${ENDCOLOR}"
    "${COMPOSE[@]}" up -d --remove-orphans
else
    echo -e "${GREEN}[+] Configuring the host system to run Docker.${ENDCOLOR}"
    sudo sysctl -w vm.max_map_count=262144 >/dev/null || fail "Unable to set vm.max_map_count"

    echo -e "${GREEN}[+] Building and starting containers.${ENDCOLOR}"
    "${COMPOSE[@]}" up --build --remove-orphans -d
    docker build "$SCRIPT_DIR" -f "$SCRIPT_DIR/docker/Dockerfile" -t netscan:latest >/dev/null
fi

setup_exit_code="$(docker inspect -f '{{.State.ExitCode}}' netscan-setup 2>/dev/null || true)"
[[ "$setup_exit_code" == "0" ]] || {
    echo -e "${RED}[!] netscan-setup did not complete successfully.${ENDCOLOR}" >&2
    compose_diagnostics
    exit 1
}

wait_for_elasticsearch
curl -k -u "elastic:$ELASTIC_PASSWORD" -sS \
    -H "Content-Type: application/json" \
    https://127.0.0.1:9200/_security/user/kibana_system/_password \
    -d '{"password":"'"$KIBANA_PASSWORD"'"}' >/dev/null

wait_for_kibana
curl --fail-with-body -u "elastic:$ELASTIC_PASSWORD" -sS \
    'http://127.0.0.1:5601/api/saved_objects/_import?overwrite=true' \
    -H "kbn-xsrf: true" \
    --form "file=@$SCRIPT_DIR/kibana/kibana_dashboards.ndjson" >/dev/null

if [[ ! -f "$SCRIPT_DIR/config.cfg" ]]; then
    cp "$SCRIPT_DIR/docker/config-docker.cfg.sample" "$SCRIPT_DIR/config.cfg"
fi

echo -e "${GREEN}[+] Checking that everything is ok...${ENDCOLOR}"
"${COMPOSE[@]}" ps

echo -e "${GREEN}================================================================${ENDCOLOR}"
echo -e "${GREEN}[+] Kibana interface: ${BLUE}http://127.0.0.1:5601/${ENDCOLOR}"
echo -e "${GREEN}[+] Kibana credentials: ${ENDCOLOR}${RED}${BLACK_BACKGROUND} elastic:$ELASTIC_PASSWORD ${ENDCOLOR}"
echo -e "${GREEN}[+] Bloodhound interface: ${BLUE}http://127.0.0.1:${BLOODHOUND_PORT}/${ENDCOLOR}"
echo -e "${GREEN}[+] Bloodhound initial credentials: ${ENDCOLOR}${RED}${BLACK_BACKGROUND} admin:netscan${ENDCOLOR}"
echo -e "${GREEN}[+] Neo4J credentials: ${ENDCOLOR}${RED}${BLACK_BACKGROUND} $NEO4J_AUTH ${ENDCOLOR}"
echo -e "${GREEN}[+] Gowitness interface: ${BLUE}http://127.0.0.1:7171/${ENDCOLOR}"
echo -e "${GREEN}================================================================${ENDCOLOR}"

echo -e "${GREEN}[+] Adding an alias in your personal settings...${ENDCOLOR}"

netscan_docker_command="docker run -it --rm --name netscan-tool-\$RANDOM --env-file $SCRIPT_DIR/docker/docker.env --network host -v /etc/localtime:/etc/localtime:ro -v \"$SCRIPT_DIR/:/app/\" -h netscan -e HOST_PWD=\$(pwd) -u \$(id -u \${USER}):\$(id -g \${USER}) netscan:latest"
netscan_alias_command="alias netscan='${netscan_docker_command}'"

if [[ -f "$HOME/.zshrc" ]]; then
    sed -i '/^alias netscan=/d' "$HOME/.zshrc"
    echo "$netscan_alias_command" >> "$HOME/.zshrc"
elif [[ -f "$HOME/.bash_aliases" ]]; then
    sed -i '/^alias netscan=/d' "$HOME/.bash_aliases"
    echo "$netscan_alias_command" >> "$HOME/.bash_aliases"
elif [[ -f "$HOME/.bashrc" ]]; then
    sed -i '/^alias netscan=/d' "$HOME/.bashrc"
    echo "$netscan_alias_command" >> "$HOME/.bashrc"
else
    echo -e "${YELLOW}[!] Set this alias manually: $netscan_alias_command${ENDCOLOR}"
fi

echo -e "${GREEN}[+] You can now use the ${ENDCOLOR}${YELLOW}${RED_BACKGROUND} netscan ${ENDCOLOR}${GREEN} command!${ENDCOLOR}"
