// SPDX-License-Identifier: GPL-2.0-only
#include <assert.h>
#include "stubs.h"
#include "regs.h"
#undef airoha_xpon_xgpon_drain_ploamd_locked

typedef int irqreturn_t;
enum { IRQ_NONE, IRQ_HANDLED, AIROHA_XGPON_O5 = 5, AIROHA_XGPON_KEY_WAIT_CONFIRM,
       AIROHA_XGPON_KEY_ACTIVE, AIROHA_XGPON_PLOAMD_MAX_DRAIN = 20 };
struct airoha_xpon {
    struct mutex state_lock;
    struct delayed_work link_work;
    bool stopping, active_mode_valid, mac_initialized;
    int active_mode, onu_state, onu_id, mac_restart_pending, aes_restart_limit;
    int data_path_retry_pending, tx_resync_pending, dev;
    struct {
        int exchange_state, pending_data_key_index, active_data_key_index;
        int key_control_rx_count, key_exchange_completed_count, key_exchange_error_count;
        bool o4_key_switch_observed;
        u8 data_keys[2][16];
    } crypto;
    struct {
        unsigned int count;
        struct { bool us_encrypt; } entries[4];
    } data_path;
    struct {
        u32 sn_request_count, sn_sent_count, ranging_request_count, registration_sent_count;
        u32 latched_fifo_error, latched_tx_error, latched_rx_error, latched_bwm_check;
        u32 mac_error_irq_count, rx_mbi_header_overrun_irq_count;
        u32 rx_mbi_payload_overrun_irq_count, tx_late_error_count;
    } stats;
};

static int reports, retired, drains, rx_mbi_threshold;
static u32 completion;
#define airoha_xgpon_read(x, reg) AIROHA_XGPON_INT_PLOAMD_RECV
#define airoha_xgpon_write(x, reg, val) ((void)(val))
#define readl_poll_timeout_atomic(addr, val, cond, us, timeout) \
    ((val) = completion, (cond) ? 0 : -ETIMEDOUT)
#define get_unaligned_be16(p) (((p)[0] << 8) | (p)[1])
#define memzero_explicit(p, n) memset(p, 0, n)
#define get_random_bytes(...) abort()
#define airoha_xpon_get_active_kek(x, key) (memset(key, 0, 16), 0)
#define airoha_xpon_aes_encrypt_block(...) 0
#define airoha_xpon_program_data_key(...) 0
#define airoha_xpon_set_data_key_rx_valid(...) 0
#define airoha_xpon_aes_cmac_32(...) 0
#define airoha_xpon_retire_other_data_key(...) (++retired)
#define airoha_xpon_send_key_report(...) (++reports, 0)
#define __ratelimit(p) (*(p) > 0 && --*(p) >= 0)
#define atomic_cmpxchg(p, old, new) do { if (*(p) == (old)) *(p) = (new); } while (0)
#define atomic_read(p) (*(p))
#define lockdep_assert_held(m) assert((m)->held == 1)
#define mutex_trylock(m) (!(m)->held && ++(m)->held)
#define airoha_xpon_mode_is_epon(mode) (mode)
#define airoha_xpon_count_mbi_overrun(x) abort()
#define airoha_xpon_drain_ploamd(x) (++drains)
#include <stdlib.h>
#include "functions.h"

int main(void)
{
    struct airoha_xpon x = { .active_mode_valid = true, .mac_initialized = true,
        .onu_state = AIROHA_XGPON_O5, .aes_restart_limit = 1,
        .crypto = { .exchange_state = AIROHA_XGPON_KEY_WAIT_CONFIRM,
                    .pending_data_key_index = 1, .active_data_key_index = 0 } };
    u8 confirm1[8] = { [5] = AIROHA_XGPON_KEY_CONTROL_CONFIRM, [6] = 1, [7] = 1 };
    u8 confirm[8] = { [5] = AIROHA_XGPON_KEY_CONTROL_CONFIRM, [6] = 2, [7] = 1 };

    /* Initial key confirmation without active upstream encrypted GEM must not time out. */
    assert(!airoha_xpon_handle_key_control(&x, confirm1));
    assert(x.crypto.active_data_key_index == 1 && reports == 1 && retired == 1);
    assert(!x.mac_restart_pending);

    /* Live rotation with an active upstream encrypted GEM requires SWITCH_DONE. */
    reports = retired = 0;
    x.data_path.count = 1;
    x.data_path.entries[0].us_encrypt = true;
    x.crypto.exchange_state = AIROHA_XGPON_KEY_WAIT_CONFIRM;
    x.crypto.pending_data_key_index = 2;
    assert(airoha_xpon_handle_key_control(&x, confirm) == -ETIMEDOUT);
    assert(x.mac_restart_pending == AIROHA_XPON_RESTART_AES_TIMEOUT);
    assert(x.crypto.active_data_key_index == 1 && !reports && !retired);
    x.mac_restart_pending = 0;
    assert(airoha_xpon_handle_key_control(&x, confirm) == -ETIMEDOUT);
    assert(!x.mac_restart_pending);
    x.aes_restart_limit = 1;
    x.mac_restart_pending = AIROHA_XPON_RESTART_MBI_OVERRUN;
    assert(airoha_xpon_handle_key_control(&x, confirm) == -ETIMEDOUT);
    assert(x.mac_restart_pending == AIROHA_XPON_RESTART_MBI_OVERRUN);
    x.mac_restart_pending = 0;
    completion = AIROHA_XGPON_INT_AES_KEY_SWITCH_DONE;
    assert(!airoha_xpon_handle_key_control(&x, confirm));
    assert(x.crypto.active_data_key_index == 2 && reports == 1 && retired == 1);

    assert(airoha_xpon_xgpon_irq(&x) == IRQ_HANDLED);
    assert(drains == 1 && !x.state_lock.held && !x.link_work.queued);
    mutex_lock(&x.state_lock);
    assert(airoha_xpon_xgpon_irq(&x) == IRQ_HANDLED);
    assert(drains == 1 && x.link_work.queued && x.state_lock.held == 1);
    airoha_xpon_xgpon_drain_ploamd_locked(&x);
    assert(drains == 2);
    x.mac_initialized = false;
    airoha_xpon_xgpon_drain_ploamd_locked(&x);
    assert(drains == 2);
    mutex_unlock(&x.state_lock);
    puts("PASS XG-PON key switch and PLOAMd IRQ");
}
