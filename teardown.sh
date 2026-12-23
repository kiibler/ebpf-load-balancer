#!/usr/bin/env bash


BASE_IMAGE="python:3-slim"
APP_IMAGE="app-container"

remove_image() {
    if [[ $(docker image ls | grep "$APP_IMAGE") ]]; then
        docker image rm "$APP_IMAGE"
    fi

    if [[ $(docker image ls | grep "$BASE_IMAGE") ]]; then
        docker image rm "$BASE_IMAGE"
    fi
}

HOSTNAME="app-container-"

stop_container() {
    local HOSTNAME="$HOSTNAME$1"

    if [[ $(docker container ls | grep "$HOSTNAME") ]]; then
        docker container stop "$HOSTNAME"
    fi
}

remove_container() {
    local HOSTNAME="$HOSTNAME$1"

    if [[ $(docker container ls -a | grep "$HOSTNAME") ]]; then
        docker container rm "$HOSTNAME"
    fi
}

NUM_CONTAINERS=5

main() {
    for i in $(seq 2 2 $(( "$NUM_CONTAINERS" * 2 ))); do
        local CONT_ID="$(( "$i" + 1 ))"

        stop_container "$CONT_ID"
        remove_container "$CONT_ID"
    done

    remove_image "$IMAGE"
}

if [[ "$EUID" -ne 0 ]]; then
    echo "Run this script with sudo"
    exit 1
fi

main
