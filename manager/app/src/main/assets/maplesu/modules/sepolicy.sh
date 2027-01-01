#!/system/bin/sh
# Called only by a module installer/script. This entry installs no manager base policy.
set -u
loader=/data/adb/maplesu/bin/maplesu-policy
if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ] || [ "$#" -eq 0 ]; then
  if [ "$#" -eq 0 ]; then
    printf 'sepolicy: expected check, apply or patch\n' >&2
    exit 2
  fi
  printf 'usage: sepolicy check|apply|patch <rules-file|statement>...\n'
  exit 0
fi
mode=
rules=$(mktemp /data/adb/maplesu/.module-rules-XXXXXX) || exit 1
trap 'rm -f "$rules"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
chmod 0600 "$rules" || exit 1
has_rules=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    check)
      [ -n "$mode" ] || mode=module-check
      ;;
    apply|patch|--live)
      mode=module-apply
      ;;
    --rules|--file|--apply|-f)
      [ "$1" != "--apply" ] || mode=module-apply
      shift
      [ "$#" -gt 0 ] && [ -f "$1" ] || { printf 'sepolicy: missing rule file\n' >&2; exit 2; }
      cat "$1" >> "$rules" || exit 1
      printf '\n' >> "$rules"
      has_rules=1
      ;;
    *)
      if [ -f "$1" ]; then
        cat "$1" >> "$rules" || exit 1
      else
        printf '%s\n' "$1" >> "$rules" || exit 1
      fi
      printf '\n' >> "$rules"
      has_rules=1
      ;;
  esac
  shift
done
[ -n "$mode" ] || { printf 'sepolicy: expected check, apply or patch\n' >&2; exit 2; }
[ "$has_rules" -eq 1 ] || { printf 'sepolicy: missing rules\n' >&2; exit 2; }
if [ "$mode" = module-apply ]; then
  "$loader" module-apply --require-boot-policy --rules "$rules"
else
  "$loader" "$mode" --rules "$rules"
fi
exit "$?"
