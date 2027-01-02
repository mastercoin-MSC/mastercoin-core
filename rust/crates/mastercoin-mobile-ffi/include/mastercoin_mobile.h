/*
 * Mastercoin Mobile Core — C ABI Header (mastercoin_mobile.h)
 *
 * Shared std-only Rust cryptographic core for iOS (XCFramework / staticlib),
 * Android (JNI / cdylib), and Flutter (dart:ffi).
 *
 * Memory contract:
 *   Every function returning `char*` allocates a NUL-terminated UTF-8 JSON
 *   string (`{"ok":true,...}` or `{"ok":false,"error":"..."}`).
 *   Callers MUST release every returned pointer with
 *   `mastercoin_mobile_free_string(ptr)`.
 *
 * Thread safety & zeroization:
 *   Unlocked wallet handles are stored inside an internal mutex-protected
 *   vault; `mastercoin_mobile_wallet_lock(handle)` removes and volatile-
 *   zeroizes all spend/view/ML-KEM secret key material immediately.
 */

#ifndef MASTERCOIN_MOBILE_H
#define MASTERCOIN_MOBILE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

uint8_t* mastercoin_mobile_alloc_bytes(size_t len);
void mastercoin_mobile_free_bytes(uint8_t* ptr, size_t len);
void mastercoin_mobile_free_string(char* ptr);

char* mastercoin_mobile_version(void);

char* mastercoin_mobile_wallet_create(const char* params_json);
char* mastercoin_mobile_wallet_unlock(const char* params_json);
char* mastercoin_mobile_wallet_lock(uint64_t handle);
char* mastercoin_mobile_wallet_status(uint64_t handle);
char* mastercoin_mobile_wallet_subaddress(uint64_t handle, uint32_t account, uint32_t index);
char* mastercoin_mobile_wallet_backup_mcw(uint64_t handle, const char* params_json);
char* mastercoin_mobile_wallet_export_recovery(uint64_t handle, const char* params_json);
char* mastercoin_mobile_wallet_sync(uint64_t handle);
char* mastercoin_mobile_wallet_send_shielded(uint64_t handle, const char* params_json);
char* mastercoin_mobile_wallet_send_cover(uint64_t handle, uint32_t asset_id);
char* mastercoin_mobile_wallet_export_audit_key(uint64_t handle, const char* params_json);

char* mastercoin_mobile_validate_address(const char* address);
char* mastercoin_mobile_estimate_send(const char* params_json);
char* mastercoin_mobile_build_l1_simple_send(const char* params_json);
char* mastercoin_mobile_audit_qsb_bundle(const char* params_json);
char* mastercoin_mobile_parse_payment_uri(const char* params_json);
char* mastercoin_mobile_build_payment_uri(const char* params_json);
char* mastercoin_mobile_wallet_detect_import(const char* params_json);
char* mastercoin_mobile_wallet_import(const char* params_json);

char* mastercoin_mobile_batcher_status(const char* params_json);
char* mastercoin_mobile_batcher_submit_zero_fee(const char* params_json);
char* mastercoin_mobile_batcher_settle_now(const char* params_json);
char* mastercoin_mobile_batcher_receipt(const char* params_json);
char* mastercoin_mobile_batcher_escape(const char* params_json);
char* mastercoin_mobile_mcpm2_seal(const char* params_json);
char* mastercoin_mobile_mcpm2_scan(const char* params_json);
char* mastercoin_mobile_mcpm2_verify_tvk(const char* params_json);
char* mastercoin_mobile_batcher_auto_split_plan(const char* params_json);

char* mastercoin_mobile_commerce_evaluate_checkout(const char* params_json);
char* mastercoin_mobile_commerce_pos_invoice(const char* params_json);
char* mastercoin_mobile_commerce_chat_seal(const char* params_json);
char* mastercoin_mobile_commerce_chat_open(const char* params_json);
char* mastercoin_mobile_commerce_selective_receipt(const char* params_json);

char* mastercoin_mobile_stealth_comm_seal(const char* params_json);
char* mastercoin_mobile_stealth_comm_scan(const char* params_json);
char* mastercoin_mobile_stealth_comm_audit_open(const char* params_json);
char* mastercoin_mobile_privacy_dial_preview(const char* params_json);

#ifdef __cplusplus
}
#endif

#endif /* MASTERCOIN_MOBILE_H */
