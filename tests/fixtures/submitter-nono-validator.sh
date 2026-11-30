#!/bin/sh
set -eu
[ "$#" = 4 ]
[ "$1:$2:$3" = profile:validate:--strict ]
[ ! -e "$HOME/reject-profile" ] || exit 42
case ${XDG_CONFIG_HOME-} in
    /*) config=$XDG_CONFIG_HOME ;;
    *) config=$HOME/.config ;;
esac
if [ "$4" != /dev/stdin ]; then
    [ ! -e "$HOME/reject-profile-publication" ] || exit 44
    [ "${4%/*}" = "$config/nono/profiles" ]
    case ${4##*/} in .voff-workers.*.pending) ;; *) exit 43 ;; esac
    [ -s "$4" ]
fi
grep -F '"name": "voff-workers"' "$4" >/dev/null
