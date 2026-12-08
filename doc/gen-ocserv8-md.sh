#!/bin/sh
# Embeds ocserv.conf, indented as a markdown code block, into ocserv.8.md
# in place of the @CONFIGFILE@ placeholder, and the example drop-in file in
# place of @DROPINFILE@.
set -e

md="$1"
config="$2"
dropin="$3"
out="$4"

tmp_config=$(mktemp)
tmp_dropin=$(mktemp)
trap 'rm -f "$tmp_config" "$tmp_dropin"' EXIT

sed 's/^/    /' "$config" >"$tmp_config"
sed 's/^/    /' "$dropin" >"$tmp_dropin"
sed -e "/@CONFIGFILE@/{r $tmp_config" -e 'd}' \
    -e "/@DROPINFILE@/{r $tmp_dropin" -e 'd}' "$md" >"$out"
