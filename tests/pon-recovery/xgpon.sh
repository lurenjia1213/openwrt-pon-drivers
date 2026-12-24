#!/bin/sh
# Compile the actual key confirmation and IRQ paths without kernel headers.
set -eu
cd "$(dirname "$0")"
src=../../airoha-xpon/src
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
sed '/^#include/d' "$src/airoha-xpon-regs.h" > "$tmp/regs.h"
sed -n '/^int airoha_xpon_activate_data_key(/,/^}/p' "$src/airoha-xpon-crypto.c" > "$tmp/functions.h"
sed -n '/^#define AIROHA_XGPON_KEY_CONTROL_/p; /^static int airoha_xpon_handle_key_control(/,/^}/p' "$src/airoha-xpon-ploam.c" >> "$tmp/functions.h"
sed -n '/^void airoha_xpon_xgpon_drain_ploamd_locked(/,/^}/p; /^irqreturn_t airoha_xpon_xgpon_irq(/,/^}/p' "$src/airoha-xpon-xgpon.c" >> "$tmp/functions.h"
"${CC:-cc}" -Wall -Werror -Wno-unused-variable -I"$tmp" xgpon.c -o "$tmp/check"
"$tmp/check"
