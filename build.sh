#!/usr/bin/env bash


IMAGE="app-container"

build_image() {
    if [[ -z $(docker image ls | grep "$IMAGE") ]]; then
        docker build -t "$IMAGE" .
    fi
}

HOSTNAME="app-container-"
PREFIX="10.0.0"

create_and_start_container() {
    local HOSTNAME="$HOSTNAME$1"
    local IP="$PREFIX.$1"

    if [[ -z $(docker container ls -a | grep "$HOSTNAME") ]]; then
        docker container create \
            --name "$HOSTNAME" --hostname "$HOSTNAME" --add-host "$HOSTNAME:$IP" --network none "$IMAGE"
    fi

    if [[ $(docker container ls -a | grep "$HOSTNAME") ]]; then
        docker container start "$HOSTNAME"
    fi
}

create_veth_pair_to_ns() {
    local HOST_VETH="veth$1"
    local CONT_VETH="veth$2"

    if [[ -z $(ip link show type veth | grep "$HOST_VETH") ]]; then
        ip link add name "$HOST_VETH" type veth peer name "$CONT_VETH"
        ip link set "$CONT_VETH" netns "$3"
    fi
}

MASK="31"

configure_veth_pair() {
    local HOST_VETH="veth$1"
    local CONT_VETH="veth$2"

    local HOST_IP="$PREFIX.$1/$MASK"
    local CONT_IP="$PREFIX.$2/$MASK"

    local HOSTNAME="$HOSTNAME$2"

    nsenter -t "$3" -n ip link change dev "$CONT_VETH" name eth0
    nsenter -t "$3" -n ip link set dev eth0 inet arp_notify on
    nsenter -t "$3" -n ip addr add "$CONT_IP" dev eth0

    ip addr add "$HOST_IP" dev "$HOST_VETH"
    ip link set dev "$HOST_VETH" inet arp_accept 2
    ip link set dev "$HOST_VETH" up

    nsenter -t "$3" -n ip link set dev eth0 up
    nsenter -t "$3" -n ip route add default via "${HOST_IP%\/$MASK}" dev eth0

#     local CONT_MAC=$(nsenter -t "$3" -n ip link show dev eth0 | awk 'NR == 2 {print $2}')
#     ip neigh add "${CONT_IP%\/24}" lladdr "$CONT_MAC" dev "$HOST_VETH"
}

NUM_CONTAINERS=5

main() {
    build_image
    if [[ "$?" -ne 0 ]]; then
        exit 1
    fi

    for i in $(seq 2 2 $(( "$NUM_CONTAINERS" * 2 ))); do
        local HOST_ID="$i"
        local CONT_ID="$(( "$i" + 1 ))"

        create_and_start_container "$CONT_ID"
        if [[ "$?" -ne 0 ]]; then
            continue
        fi

        local CONTAINER="$HOSTNAME$CONT_ID"
        local PID=$(docker container inspect "$CONTAINER" | grep -w "Pid" | grep -o "[0-9]*")

        if [[ "$PID" && "$PID" -ne 0 ]]; then
            create_veth_pair_to_ns "$HOST_ID" "$CONT_ID" "$PID"
            configure_veth_pair "$HOST_ID" "$CONT_ID" "$PID"
        fi
    done
}

if [[ "$EUID" -ne 0 ]]; then
    echo "Run this script with sudo"
    exit 1
fi

main
