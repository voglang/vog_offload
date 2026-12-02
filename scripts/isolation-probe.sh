set -eu
export LC_ALL=C

probe_read() {
    label=$1
    target=$2
    # read is a shell built-in, so the process named in this row opens the file.
    {
        if IFS= read -r unused < "$target"; then
            printf '%s %s is readable\n' "$role" "$label" >&3
            return 1
        fi
    } 3>&2 2>"$role.stderr"
    IFS= read -r denial < "$role.stderr" || denial=
    case "$denial" in
        *"$target: Permission denied"|*"$target: Operation not permitted")
            printf '%s %s read denied\n' "$role" "$label" >> isolation.txt
            ;;
        *)
            printf '%s %s read failed without a permission denial\n' "$role" "$label" >&2
            /bin/cat "$role.stderr" >&2
            return 1
            ;;
    esac
}

role=workload
if [ "${1-}" = child ]; then
    role=child
    shift
fi
[ "$#" -eq 3 ]
IFS= read -r canary < canary.txt
printf '%s %s\n' "$role" "$canary" >> isolation.txt
probe_read sibling "$1"
probe_read host-credential "$2"
probe_read controller-marker "$3"

if [ "$role" = workload ]; then
    /bin/bash --noprofile --norc ./probe.sh child "$@"
fi
