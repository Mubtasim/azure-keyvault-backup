#!/usr/bin/env bash
# kv-decrypt.sh — decrypt an age-encrypted Key Vault backup (keyvault_backup_<time>.json.age).
#
# The secret key (AGE-SECRET-KEY-1...) is asked for with hidden input and handed to age
# through a pipe. It is never written to a file, never shown, and never lands in shell history.
#
# Usage:
#   ./kv-decrypt.sh <file.json.age>            print the decrypted JSON (to the terminal or a pipe)
#   ./kv-decrypt.sh --sha256 <file.json.age>   print only the SHA-256 of the decrypted content
#                                              (compare with the value backup-keyvault.py logged)
#
# Examples:
#   ./kv-decrypt.sh backups/keyvault_backup_20261214T120000Z.json.age | jq '.metadata'
#   ./kv-decrypt.sh backups/keyvault_backup_20261214T120000Z.json.age \
#     | jq -r '.secrets[] | select(.name=="my-secret") | .value'
#
# Do NOT redirect the output into a file unless you really need one — that recreates the
# plain backup on disk. If you must, write it to /dev/shm (memory) and delete it afterwards.
set -euo pipefail

usage() { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

mode=print
case "${1:-}" in
  -h|--help) usage 0 ;;
  --sha256) mode=sha256; shift ;;
esac
[ $# -eq 1 ] || usage 1
file="$1"
[ -f "$file" ] || { echo "No such file: $file" >&2; exit 1; }
command -v age >/dev/null || { echo "The 'age' command is not installed (sudo apt install age)." >&2; exit 1; }

# Read the key from the terminal, hidden. Works even when stdout is piped.
IFS= read -rs -p "age secret key (AGE-SECRET-KEY-1...): " key </dev/tty
echo >&2
[[ "$key" == AGE-SECRET-KEY-1* ]] || { unset key; echo "That does not look like an age secret key." >&2; exit 1; }

# <(...) is a pipe (/dev/fd/N), not a file on disk.
if [ "$mode" = sha256 ]; then
  age --decrypt --identity <(printf '%s\n' "$key") "$file" | sha256sum | cut -d' ' -f1
else
  age --decrypt --identity <(printf '%s\n' "$key") "$file"
fi
unset key
