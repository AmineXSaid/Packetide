#ifndef PACKETIDE_HOOK_H
#define PACKETIDE_HOOK_H

#include <ws_symbol_export.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct epan_dissect;
struct wtap_rec;
struct _frame_data;
struct epan_column_info;

/**
 * Initialize dense protocol mapping after epan_init().
 */
WS_DLL_PUBLIC void packetide_hook_init(void);

/**
 * Free dense protocol mapping tables and scratch buffers.
 */
WS_DLL_PUBLIC void packetide_hook_cleanup(void);

/**
 * Return true if packetide_hook_init() has completed.
 */
WS_DLL_PUBLIC bool packetide_hook_is_initialized(void);

/**
 * Begin per-packet bitset capture (clears active frame bitset).
 */
WS_DLL_PUBLIC void packetide_capture_begin(struct epan_dissect *edt);

/**
 * End per-packet bitset capture and copy bitset to out_bitset (up to out_words).
 */
WS_DLL_PUBLIC void packetide_capture_end(struct epan_dissect *edt, uint64_t *out_bitset, size_t out_words);

/**
 * Exception-safe wrapper around epan_dissect_run() with Pass 1 bitset capture.
 */
WS_DLL_PUBLIC void packetide_dissect_run_captured(struct epan_dissect *edt,
						  int file_type_subtype,
						  struct wtap_rec *rec,
						  struct _frame_data *fd,
						  struct epan_column_info *cinfo,
						  uint64_t *out_bitset,
						  size_t out_words);

/**
 * Hot-path capture hook called from epan/proto.c, epan/packet.c, and epan/expert.c.
 */
WS_DLL_PUBLIC void packetide_record_hfid(int hfid);

/**
 * While on, captured dissections run as if a filter had asked for every field: dissectors
 * that skip their work when no filter needs it (proto_field_is_referenced) do all of it.
 * Without this the bits would miss what only a later filter makes a dissector add.
 */
WS_DLL_PUBLIC void packetide_capture_every_field(bool on);

/**
 * Called from proto_field_is_referenced(): true if the capture wants every field. Notes that
 * a dissector's work hangs on `hfid`.
 */
WS_DLL_PUBLIC bool packetide_wants_every_field(int hfid);

/**
 * Whether any dissector asked about `hfid` while every field was wanted: asking for it can
 * change what else is in the tree.
 */
WS_DLL_PUBLIC bool packetide_field_gates_work(int hfid);

/**
 * Pass 1 fake leaf proto_node reuse status and counter hooks.
 */
WS_DLL_PUBLIC bool packetide_is_capturing(void);
/** The protocols found so far in the packet that `edt` is capturing, or NULL if it isn't. */
WS_DLL_PUBLIC const uint64_t *packetide_captured_so_far(const struct epan_dissect *edt, size_t *words);
WS_DLL_PUBLIC void packetide_record_fake_node_reused(void);
WS_DLL_PUBLIC uint64_t packetide_fake_nodes_reused(void);

/**
 * Opaque refcounted snapshot of the dense protocol mapping tables.
 */
typedef struct packetide_hook_tables packetide_hook_tables_t;

/**
 * Acquire a refcounted snapshot of the active protocol mapping tables under g_hook_mutex.
 * Returns NULL if packetide_hook_init() has not been called (or after cleanup).
 * Caller must release via packetide_hook_tables_release().
 */
WS_DLL_PUBLIC packetide_hook_tables_t *packetide_hook_tables_acquire(void);

/**
 * Release a refcounted snapshot previously returned by packetide_hook_tables_acquire().
 * Safe with NULL.
 */
WS_DLL_PUBLIC void packetide_hook_tables_release(packetide_hook_tables_t *tables);

/**
 * Lock-free accessors reading strictly from an acquired snapshot.
 */
WS_DLL_PUBLIC int packetide_hook_tables_num_protos(const packetide_hook_tables_t *tables);
WS_DLL_PUBLIC size_t packetide_hook_tables_bitset_words(const packetide_hook_tables_t *tables);
WS_DLL_PUBLIC int packetide_hook_tables_n_hfids(const packetide_hook_tables_t *tables);
WS_DLL_PUBLIC int32_t packetide_hook_tables_hfid_to_dense(const packetide_hook_tables_t *tables, int hfid);
WS_DLL_PUBLIC const char *packetide_hook_tables_dense_to_proto_name(const packetide_hook_tables_t *tables, int32_t dense);
WS_DLL_PUBLIC int packetide_hook_tables_dense_to_proto_id(const packetide_hook_tables_t *tables, int32_t dense);
WS_DLL_PUBLIC bool packetide_hook_tables_dense_is_postdissector(const packetide_hook_tables_t *tables, int32_t dense);

/**
 * Dense protocol metadata accessors.
 */
WS_DLL_PUBLIC int packetide_num_protos(void);
WS_DLL_PUBLIC size_t packetide_bitset_words(void);
WS_DLL_PUBLIC int packetide_n_hfids(void);
WS_DLL_PUBLIC int32_t packetide_hfid_to_dense(int hfid);
WS_DLL_PUBLIC const char *packetide_dense_to_proto_name(int32_t dense);
WS_DLL_PUBLIC int packetide_dense_to_proto_id(int32_t dense);
WS_DLL_PUBLIC bool packetide_dense_is_postdissector(int32_t dense);

/**
 * What a custom column shows for a dissected packet: `fields` is a list of col_custom_t. (The
 * columns of the session itself are fixed; proto_custom_set isn't exported.)
 */
WS_DLL_PUBLIC void packetide_custom_text(struct epan_dissect *edt, GSList *fields, char *text, int size);

/**
 * A filter that finds the packet by what such a column shows for it. NULL if there is none,
 * else to be freed with g_free().
 */
WS_DLL_PUBLIC char *packetide_custom_filter(struct epan_dissect *edt, GSList *fields);

#ifdef __cplusplus
}
#endif

#endif /* PACKETIDE_HOOK_H */
