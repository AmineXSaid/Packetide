#ifndef PACKETIDE_DFILTER_BRIDGE_H
#define PACKETIDE_DFILTER_BRIDGE_H

#include <ws_symbol_export.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct stnode;

typedef enum {
	PACKETIDE_UPPER_UNIVERSE = 0,
	PACKETIDE_UPPER_PROTO_SET,
	PACKETIDE_UPPER_AND,
	PACKETIDE_UPPER_OR,
	PACKETIDE_UPPER_BYTES /* the packet's own bytes contain `needle` */
} packetide_upper_kind_t;

typedef struct packetide_upper_node {
	packetide_upper_kind_t kind;
	uint64_t *bitset; /* non-NULL only when kind == PACKETIDE_UPPER_PROTO_SET */
	size_t first, end; /* its words that aren't 0 are in first..end */
	struct packetide_upper_node *left;
	struct packetide_upper_node *right;
	uint8_t *needle; /* PACKETIDE_UPPER_BYTES only */
	size_t needle_len;
} packetide_upper_node_t;

typedef struct packetide_upper_spec {
	packetide_upper_node_t *root;
	size_t bitset_words;
	int num_protos;
	bool has_bytes; /* a PACKETIDE_UPPER_BYTES node: packetide_upper_test() can rule out more */
} packetide_upper_spec_t;

/**
 * Walk post-semcheck AST root (before dfw_gencode steals AST data) to construct Upper(F).
 * Returns NULL if packetide_hook_init() has not been called.
 */
WS_DLL_PUBLIC packetide_upper_spec_t *packetide_build_upper_from_ast(struct stnode *st_root);

/**
 * Free an Upper(F) specification. Safe with NULL.
 */
WS_DLL_PUBLIC void packetide_upper_spec_free(packetide_upper_spec_t *spec);

/**
 * Return true if the compiled Upper(F) specification degenerates to UNIVERSE.
 */
WS_DLL_PUBLIC bool packetide_upper_spec_is_universe(const packetide_upper_spec_t *spec);

/**
 * Return a newly allocated human-readable description of Upper(F) (free with g_free).
 */
WS_DLL_PUBLIC char *packetide_upper_spec_describe(const packetide_upper_spec_t *spec);

/**
 * Evaluate Upper(F), less its byte searches, against per-protocol frame bitmaps.
 * proto_frame_bitmaps: array of length packetide_num_protos(), where each entry is either NULL
 * (no frames recorded that protocol) or a uint64_t array of ceil(num_frames / 64) words.
 * out_frame_bitmap: caller-allocated uint64_t array of ceil(num_frames / 64) words.
 */
WS_DLL_PUBLIC void packetide_upper_eval_bitmaps(const packetide_upper_spec_t *spec,
						uint64_t *const *proto_frame_bitmaps,
						size_t num_frames,
						uint64_t *out_frame_bitmap);

/**
 * Whether Upper(F) admits one packet, given its bytes: false means F can't match it.
 * `frame_idx` is its bit in proto_frame_bitmaps, or SIZE_MAX if its protocols aren't known.
 */
WS_DLL_PUBLIC bool packetide_upper_test(const packetide_upper_spec_t *spec,
					uint64_t *const *proto_frame_bitmaps,
					size_t frame_idx, const uint8_t *data, size_t len);

/**
 * The same for the one packet whose protocols are the bits of `protos`, whatever its bytes.
 */
WS_DLL_PUBLIC bool packetide_upper_admits(const packetide_upper_spec_t *spec,
					  const uint64_t *protos, size_t words);

/**
 * Search for `needle` in `hay` (memmem, with SSE2 where there is any).
 */
WS_DLL_PUBLIC bool packetide_find_bytes(const uint8_t *hay, size_t hay_len,
					const uint8_t *needle, size_t needle_len);

/**
 * The fields a compiled filter tests (owned by it). `n`: how many.
 */
struct epan_dfilter;
WS_DLL_PUBLIC const int *packetide_dfilter_fields(const struct epan_dfilter *df, int *n);

/**
 * Return true if the compiled filter tests field `hfid`. Wireshark has this as
 * dfilter_interested_in_field(), which libwireshark doesn't export.
 */
struct epan_dfilter;
WS_DLL_PUBLIC bool packetide_dfilter_tests_field(const struct epan_dfilter *df, int hfid);

#ifdef __cplusplus
}
#endif

#endif /* PACKETIDE_DFILTER_BRIDGE_H */
