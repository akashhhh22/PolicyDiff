# Source after setting PD_BIN, PD_EVIDENCE, and PD_IDENTITY_CHECK (the AWK file).
# Set PD_PID, PD_CHID, PD_TYPE and PD_INSTANCE from verified service evidence.

pd_inspect() {
    pidin -p "$1" -f a_n &&
    pidin -p "$1" users &&
    pidin -p "$1" abilities
}

pd_serve() {
    on -T pd_status_t -u 2000:2000 "$PD_BIN" "$1" >"$PD_EVIDENCE/$1.log" 2>&1 &
    printf '%s\n' "$!" >"$PD_EVIDENCE/$1.launcher"
}

pd_gate() {
    rm -f "$PD_EVIDENCE/$1.go" "$PD_EVIDENCE/$1.abort" || return 1
    printf '%s\n' "$2" >"$PD_EVIDENCE/$1.type" || return 1
    (
        while [ ! -e "$PD_EVIDENCE/$1.go" ] && [ ! -e "$PD_EVIDENCE/$1.abort" ]; do
            sleep 0.2 2>/dev/null || sleep 1
        done
        if [ -e "$PD_EVIDENCE/$1.go" ]; then
            printf '\n'
        else
            printf 'abort\n'
        fi
    ) 2>/dev/null | on -T "$2" -u 2000:2000 "$PD_BIN" probe \
        "$PD_PID" "$PD_CHID" "$PD_TYPE" "$PD_INSTANCE" ${3:+"$3"} >"$PD_EVIDENCE/$1.log" 2>&1 &
    printf '%s\n' "$!" >"$PD_EVIDENCE/$1.launcher"
}

# Argument 2 is the actual PID independently inspected while the client is gated.
pd_release() {
    case "$2" in ''|0|*[!0-9]*) return 1;; esac
    if ! grep -q "^event=gated pid=$2 " "$PD_EVIDENCE/$1.log" || ! kill -0 "$2"; then
        return 1
    fi
    probe_type=$(cat "$PD_EVIDENCE/$1.type") || return 1
    if ! pd_inspect "$2" >"$PD_EVIDENCE/$1.identity" 2>&1 ||
        ! awk -v pid="$2" -v security_type="$probe_type" -v uid=2000 -v gid=2000 \
            -f "$PD_IDENTITY_CHECK" "$PD_EVIDENCE/$1.identity"; then
        : >"$PD_EVIDENCE/$1.abort"
        return 1
    fi
    launcher=$(cat "$PD_EVIDENCE/$1.launcher") || return 1
    printf 'event=release label=%s pid=%s\n' "$1" "$2" >>"$PD_EVIDENCE/sequence.log"
    (
        sleep 10 &
        sleeper=$!
        trap 'kill "$sleeper" 2>/dev/null; exit 0' TERM
        wait "$sleeper" || exit 0
        printf 'event=watchdog label=%s pid=%s seconds=10\n' "$1" "$2" >>"$PD_EVIDENCE/sequence.log"
        kill -TERM "$2"
    ) &
    watchdog=$!
    : >"$PD_EVIDENCE/$1.go"
    probe_status=0
    wait "$launcher" || probe_status=$?
    kill -TERM "$watchdog" 2>/dev/null || :
    wait "$watchdog" 2>/dev/null || :
    printf 'event=exit label=%s pid=%s status=%s\n' "$1" "$2" "$probe_status" >>"$PD_EVIDENCE/sequence.log"
    printf 'probe=%s exit=%s\n' "$1" "$probe_status"
}
