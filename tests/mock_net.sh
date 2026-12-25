#!/system/bin/sh

# Stateful command doubles: reject malformed argv and unknown chains, rather
# than reporting success for every command like the original harness did.
mock_iptables_family() {
    local family=$1 table=filter op chain file rule position
    shift
    while [ "$#" -gt 0 ]; do
        case "$1" in
            -w) [ "$#" -ge 2 ] || return 2; shift 2 ;;
            -t)
                [ "$#" -ge 2 ] || return 2
                table=$2
                case "$table" in filter|nat) ;; *) return 2 ;; esac
                shift 2
                ;;
            *) break ;;
        esac
    done
    [ "$#" -ge 2 ] || return 2
    op=$1
    chain=$2
    shift 2
    file="$MOCK_RUN/fw-$family-$table-$chain"
    printf '%s %s %s %s %s\n' "$family" "$table" "$op" "$chain" "$*" >> "$MOCK_RUN/commands"
    if [ -f "$MOCK_RUN/fail" ] && [ "$(cat "$MOCK_RUN/fail")" = "$family $table $op $chain" ]; then
        return 1
    fi
    case "$op" in
        -N)
            [ ! -e "$file" ] || return 1
            : > "$file"
            return 0
            ;;
        -F) [ -f "$file" ] || return 1; : > "$file"; return 0 ;;
        -X)
            [ -f "$file" ] && [ ! -s "$file" ] || return 1
            rm -f "$file"
            return 0
            ;;
    esac
    [ -f "$file" ] || return 1
    rule=$*
    case "$op" in
        -A) printf '%s\n' "$rule" >> "$file" ;;
        -I)
            position=$1
            shift
            rule=$*
            awk -v position="$position" -v rule="$rule" 'NR==position {print rule; inserted=1} {print} END {if (!inserted) print rule}' "$file" > "$file.tmp"
            mv "$file.tmp" "$file"
            ;;
        -C) grep -F -x -q -- "$rule" "$file" ;;
        -D)
            grep -F -x -q -- "$rule" "$file" || return 1
            awk -v rule="$rule" '!removed && $0==rule {removed=1; next} {print}' "$file" > "$file.tmp"
            mv "$file.tmp" "$file"
            ;;
        -S)
            case "$chain" in FORWARD|PREROUTING|POSTROUTING) printf -- '-P %s ACCEPT\n' "$chain" ;; *) printf -- '-N %s\n' "$chain" ;; esac
            while IFS= read -r rule; do printf -- '-A %s %s\n' "$chain" "$rule"; done < "$file"
            ;;
        *) return 2 ;;
    esac
}

mock_ip() {
    local rule pref file
    [ "$1" = -4 ] && shift
    case "$*" in
        'link show tun0'|'link show wg0') [ ! -f "$MOCK_RUN/vpn-down" ]; return $? ;;
        'link show rmnet_data1') return 0 ;;
        'route show table all') printf '%s\n' 'default dev tun0 table 2222'; return 0 ;;
        'route flush cache') return 0 ;;
        'rule show pref '*)
            pref=$4
            [ -f "$MOCK_RUN/rule-$pref" ] && cat "$MOCK_RUN/rule-$pref"
            return 0
            ;;
        'rule add '*|'rule del '*)
            rule=$*
            pref=$(printf '%s\n' "$rule" | sed 's/.* pref //')
            file="$MOCK_RUN/rule-$pref"
            if [ "$2" = del ]; then
                [ -f "$file" ] || return 1
                rm -f "$file"
                return 0
            fi
            [ ! -f "$MOCK_RUN/fail-ip" ] || return 1
            [ ! -f "$file" ] || return 1
            shift 2
            rule=$*
            rule=$(printf '%s\n' "$rule" | sed 's/ pref [0-9]*$//')
            case "$rule" in from*) ;; *) rule="from all $rule" ;; esac
            printf '%s: %s \n' "$pref" "$rule" > "$file"
            return 0
            ;;
    esac
    return 1
}

mock_setting() {
    local kind=$1
    shift
    case "$1" in
        get) if [ -f "$MOCK_RUN/setting-$kind" ]; then cat "$MOCK_RUN/setting-$kind"; else echo null; fi ;;
        put)
            [ ! -f "$MOCK_RUN/fail-setting" ] || return 1
            printf '%s\n' "$4" > "$MOCK_RUN/setting-$kind"
            ;;
        delete)
            [ ! -f "$MOCK_RUN/fail-setting" ] || return 1
            rm -f "$MOCK_RUN/setting-$kind"
            ;;
        *) return 1 ;;
    esac
}
