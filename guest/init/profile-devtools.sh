# Enable the extra diagnostic tools for this shell session.
devtools() {
    case ":$PATH:" in
        *:/usr/lib/lsb-compat:*) ;;
        *) PATH="/usr/lib/lsb-compat:$PATH"; export PATH ;;
    esac
    hash -r 2>/dev/null
}
[ -n "${BASH_VERSION:-}" ] && export -f devtools
export HISTSIZE=5000 HISTFILESIZE=5000
