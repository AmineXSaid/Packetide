#include "config.h"

#include <string.h>
#include <glib.h>

#ifdef _MSC_VER
#include <windows.h>
#else
#include <stdatomic.h>
#endif

#include <epan/epan_dissect.h>
#include <epan/exceptions.h>
#include <epan/proto.h>
#include <epan/column-utils.h>
#include <epan/packet.h>
#include <epan/ftypes/ftypes.h>

#include "packetide_hook.h"

struct packetide_hook_tables {
	gint refcount;
	int n_hfids;
	int num_protos;
	size_t num_words;
	int32_t *hfid_to_dense_proto;
	int *dense_to_proto_id;
	const char **dense_to_proto_name;
	uint8_t *dense_is_postdissector;
};

static GMutex g_hook_mutex;
static packetide_hook_tables_t *g_tables = NULL;

#ifdef _MSC_VER
static volatile LONG64 g_fake_nodes_reused = 0;
#else
static _Atomic uint64_t g_fake_nodes_reused = 0;
#endif

static inline packetide_hook_tables_t *
tables_ref(packetide_hook_tables_t *t)
{
	if (t != NULL) {
		g_atomic_int_inc(&t->refcount);
	}
	return t;
}

static void
tables_unref(packetide_hook_tables_t *t)
{
	if (t != NULL && g_atomic_int_dec_and_test(&t->refcount)) {
		g_free(t->hfid_to_dense_proto);
		g_free(t->dense_to_proto_id);
		g_free(t->dense_to_proto_name);
		g_free(t->dense_is_postdissector);
		g_free(t);
	}
}

typedef struct packetide_tls_state {
	bool capturing;
	struct epan_dissect *active_edt;
	packetide_hook_tables_t *active_tables;
	size_t words;
	uint64_t *bitset;
	bool every_field;
	GHashTable *gates; /* hfids proto_field_is_referenced() was asked about */
} packetide_tls_state_t;

static void
packetide_tls_state_free(gpointer p)
{
	packetide_tls_state_t *st = (packetide_tls_state_t *)p;
	if (st != NULL) {
		tables_unref(st->active_tables);
		st->active_tables = NULL;
		g_free(st->bitset);
		if (st->gates != NULL) g_hash_table_destroy(st->gates);
		g_free(st);
	}
}

/* Frees the state when its thread ends. */
static GPrivate g_tls_key = G_PRIVATE_INIT(packetide_tls_state_free);
/* The same state, to look at: this happens for every field of a packet. */
#ifdef _MSC_VER
static __declspec(thread) packetide_tls_state_t *g_tls_state;
#elif defined(__ELF__)
/* libwireshark is loaded with the program, never later: no call is needed to find it. */
static _Thread_local packetide_tls_state_t *g_tls_state __attribute__((tls_model("initial-exec")));
#else
static _Thread_local packetide_tls_state_t *g_tls_state;
#endif

static inline packetide_tls_state_t *
get_tls_state(bool create)
{
	if (G_UNLIKELY(g_tls_state == NULL && create)) {
		g_tls_state = g_new0(packetide_tls_state_t, 1);
		g_private_set(&g_tls_key, g_tls_state);
	}
	return g_tls_state;
}

static void
reset_fake_nodes_reused(void)
{
#ifdef _MSC_VER
	InterlockedExchange64(&g_fake_nodes_reused, 0);
#else
	atomic_store_explicit(&g_fake_nodes_reused, 0, memory_order_relaxed);
#endif
}

static bool
is_protocol_or_pino(const header_field_info *hfinfo)
{
	if (hfinfo->type == FT_PROTOCOL) {
		return true;
	}
	if (hfinfo->type == FT_BYTES && (hfinfo->display & BASE_PROTOCOL_INFO) != 0) {
		return true;
	}
	return false;
}

void
packetide_hook_init(void)
{
	packetide_hook_tables_t *tables = g_new0(packetide_hook_tables_t, 1);
	tables->refcount = 1;

	int n_hfids = proto_registrar_n();
	if (n_hfids <= 0) {
		tables->n_hfids = 0;
		tables->num_protos = 0;
		tables->num_words = 1U;
	} else {
		tables->n_hfids = n_hfids;
		tables->hfid_to_dense_proto = g_new(int32_t, (size_t)n_hfids);
		int32_t *proto_id_to_dense = g_new(int32_t, (size_t)n_hfids);
		for (int i = 0; i < n_hfids; i++) {
			tables->hfid_to_dense_proto[i] = -1;
			proto_id_to_dense[i] = -1;
		}

		/* Pass 1: assign dense ordinals 0 .. num_protos - 1 to every registered protocol (including PINOs). */
		int cap_protos = 0;
		for (int id = 0; id < n_hfids; id++) {
			header_field_info *hfinfo = proto_registrar_get_nth_or_null(id);
			if (hfinfo == NULL || proto_is_hf_text_only(id)) {
				continue;
			}
			if (is_protocol_or_pino(hfinfo) && find_protocol_by_id(id) != NULL) {
				cap_protos++;
			} else if (hfinfo->type == FT_PROTOCOL) {
				cap_protos++;
			}
		}

		if (cap_protos > 0) {
			tables->dense_to_proto_id = g_new0(int, (size_t)cap_protos);
			tables->dense_to_proto_name = g_new0(const char *, (size_t)cap_protos);
			tables->dense_is_postdissector = g_new0(uint8_t, (size_t)cap_protos);
		}

		int num_protos = 0;
		for (int id = 0; id < n_hfids; id++) {
			header_field_info *hfinfo = proto_registrar_get_nth_or_null(id);
			if (hfinfo == NULL || proto_is_hf_text_only(id)) {
				continue;
			}
			bool has_proto = is_protocol_or_pino(hfinfo) && (find_protocol_by_id(id) != NULL);
			if (hfinfo->type == FT_PROTOCOL || has_proto) {
				int32_t dense = num_protos++;
				proto_id_to_dense[id] = dense;
				tables->dense_to_proto_id[dense] = id;
				const char *fname = NULL;
				if (has_proto) {
					fname = proto_get_protocol_filter_name(id);
				}
				if (fname == NULL) {
					fname = hfinfo->abbrev;
				}
				tables->dense_to_proto_name[dense] = fname;
				tables->dense_is_postdissector[dense] = packetide_is_postdissector_proto(id) ? 1 : 0;
			}
		}
		tables->num_protos = num_protos;

		/* Pass 2: build hfid_to_dense_proto[0 .. n_hfids - 1]. */
		for (int id = 0; id < n_hfids; id++) {
			header_field_info *hfinfo = proto_registrar_get_nth_or_null(id);
			if (hfinfo == NULL || proto_is_hf_text_only(id)) {
				tables->hfid_to_dense_proto[id] = -1;
				continue;
			}
			if (proto_id_to_dense[id] >= 0) {
				tables->hfid_to_dense_proto[id] = proto_id_to_dense[id];
			} else if (hfinfo->parent >= 0 && hfinfo->parent < n_hfids) {
				tables->hfid_to_dense_proto[id] = proto_id_to_dense[hfinfo->parent];
			} else {
				tables->hfid_to_dense_proto[id] = -1;
			}
		}

		g_free(proto_id_to_dense);

		/* Per-packet bitset size: ceil(num_protos / 64) uint64_t's. */
		tables->num_words = num_protos > 0 ? ((size_t)num_protos + 63U) / 64U : 1U;
	}

	packetide_tls_state_t *st = get_tls_state(false);
	if (st != NULL) {
		if (st->active_edt != NULL &&
		    st->active_edt->tree != NULL && st->active_edt->tree->tree_data != NULL) {
			st->active_edt->tree->tree_data->packetide_capturing = false;
		}
		st->capturing = false;
		st->active_edt = NULL;
		if (st->active_tables != NULL) {
			tables_unref(st->active_tables);
			st->active_tables = NULL;
		}
	}

	g_mutex_lock(&g_hook_mutex);
	packetide_hook_tables_t *old = g_tables;
	g_tables = tables;
	g_mutex_unlock(&g_hook_mutex);

	if (old != NULL) {
		tables_unref(old);
	}
	reset_fake_nodes_reused();
}

void
packetide_hook_cleanup(void)
{
	g_mutex_lock(&g_hook_mutex);
	packetide_hook_tables_t *old = g_tables;
	g_tables = NULL;
	g_mutex_unlock(&g_hook_mutex);

	if (old != NULL) {
		tables_unref(old);
	}
	g_tls_state = NULL;
	g_private_replace(&g_tls_key, NULL);
	reset_fake_nodes_reused();
}

bool
packetide_hook_is_initialized(void)
{
	g_mutex_lock(&g_hook_mutex);
	bool ret = (g_tables != NULL);
	g_mutex_unlock(&g_hook_mutex);
	return ret;
}

void
packetide_capture_begin(struct epan_dissect *edt)
{
	packetide_tls_state_t *st = get_tls_state(true);
	if (st->active_edt != NULL && st->active_edt != edt &&
	    st->active_edt->tree != NULL && st->active_edt->tree->tree_data != NULL) {
		st->active_edt->tree->tree_data->packetide_capturing = false;
	}
	if (st->active_tables != NULL) {
		tables_unref(st->active_tables);
		st->active_tables = NULL;
	}

	g_mutex_lock(&g_hook_mutex);
	packetide_hook_tables_t *t = tables_ref(g_tables);
	g_mutex_unlock(&g_hook_mutex);

	if (t == NULL) {
		st->capturing = false;
		st->active_edt = NULL;
		if (edt != NULL && edt->tree != NULL && edt->tree->tree_data != NULL) {
			edt->tree->tree_data->packetide_capturing = false;
		}
		return;
	}

	size_t needed_words = t->num_words > 0 ? t->num_words : 1U;
	if (st->bitset == NULL || st->words != needed_words) {
		g_free(st->bitset);
		st->bitset = g_new0(uint64_t, needed_words);
		st->words = needed_words;
	} else {
		memset(st->bitset, 0, st->words * sizeof(uint64_t));
	}

	st->active_tables = t;
	st->active_edt = edt;
	st->capturing = true;
	if (edt != NULL && edt->tree != NULL && edt->tree->tree_data != NULL) {
		edt->tree->tree_data->packetide_capturing = true;
	}
}

void
packetide_capture_end(struct epan_dissect *edt, uint64_t *out_bitset, size_t out_words)
{
	if (edt != NULL && edt->tree != NULL && edt->tree->tree_data != NULL) {
		edt->tree->tree_data->packetide_capturing = false;
	}
	packetide_tls_state_t *st = get_tls_state(false);
	if (st == NULL) {
		return;
	}
	if (st->active_edt != NULL && st->active_edt != edt &&
	    st->active_edt->tree != NULL && st->active_edt->tree->tree_data != NULL) {
		st->active_edt->tree->tree_data->packetide_capturing = false;
	}
	st->active_edt = NULL;
	st->capturing = false;

	if (st->active_tables != NULL && st->bitset != NULL && out_bitset != NULL && out_words > 0) {
		size_t n = out_words < st->words ? out_words : st->words;
		memcpy(out_bitset, st->bitset, n * sizeof(uint64_t));
		if (out_words > n) {
			memset(out_bitset + n, 0, (out_words - n) * sizeof(uint64_t));
		}
	}

	if (st->active_tables != NULL) {
		tables_unref(st->active_tables);
		st->active_tables = NULL;
	}
}

void
packetide_dissect_run_captured(struct epan_dissect *edt,
			       int file_type_subtype,
			       struct wtap_rec *rec,
			       struct _frame_data *fd,
			       struct epan_column_info *cinfo,
			       uint64_t *out_bitset,
			       size_t out_words)
{
	packetide_capture_begin(edt);
	TRY {
		epan_dissect_run(edt, file_type_subtype, rec, fd, cinfo);
	}
	FINALLY {
		packetide_capture_end(edt, out_bitset, out_words);
	}
	ENDTRY;
}

void
packetide_record_hfid(int hfid)
{
	packetide_tls_state_t *st = get_tls_state(false);
	if (G_LIKELY(st == NULL || !st->capturing)) {
		return;
	}
	const packetide_hook_tables_t *t = st->active_tables;
	if (t == NULL || st->bitset == NULL || t->hfid_to_dense_proto == NULL) {
		return;
	}
	if (hfid >= 0 && hfid < t->n_hfids) {
		int32_t dense = t->hfid_to_dense_proto[hfid];
		if (dense >= 0 && dense < t->num_protos) {
			size_t word_idx = (size_t)dense >> 6;
			unsigned bit_idx = (unsigned)dense & 63U;
			if (word_idx < st->words) {
				st->bitset[word_idx] |= (UINT64_C(1) << bit_idx);
			}
		}
	}
}

void
packetide_capture_every_field(bool on)
{
	packetide_tls_state_t *st = get_tls_state(true);
	st->every_field = on;
	if (on && st->gates == NULL)
		st->gates = g_hash_table_new(g_direct_hash, g_direct_equal);
}

bool
packetide_wants_every_field(int hfid)
{
	packetide_tls_state_t *st = get_tls_state(false);
	if (st == NULL || !st->capturing || !st->every_field) {
		return false;
	}
	g_hash_table_add(st->gates, GINT_TO_POINTER(hfid));
	return true;
}

bool
packetide_field_gates_work(int hfid)
{
	packetide_tls_state_t *st = get_tls_state(false);
	return st != NULL && st->gates != NULL && g_hash_table_contains(st->gates, GINT_TO_POINTER(hfid));
}

bool
packetide_is_capturing(void)
{
	packetide_tls_state_t *st = get_tls_state(false);
	return st != NULL && st->capturing;
}

const uint64_t *
packetide_captured_so_far(const struct epan_dissect *edt, size_t *words)
{
	const packetide_tls_state_t *st = get_tls_state(false);
	if (st == NULL || !st->capturing || st->active_edt != edt) {
		return NULL;
	}
	*words = st->words;
	return st->bitset;
}

void
packetide_record_fake_node_reused(void)
{
#ifdef _MSC_VER
	InterlockedIncrement64(&g_fake_nodes_reused);
#else
	atomic_fetch_add_explicit(&g_fake_nodes_reused, 1, memory_order_relaxed);
#endif
}

uint64_t
packetide_fake_nodes_reused(void)
{
#ifdef _MSC_VER
	return (uint64_t)InterlockedCompareExchange64(&g_fake_nodes_reused, 0, 0);
#else
	return (uint64_t)atomic_load_explicit(&g_fake_nodes_reused, memory_order_relaxed);
#endif
}

packetide_hook_tables_t *
packetide_hook_tables_acquire(void)
{
	g_mutex_lock(&g_hook_mutex);
	packetide_hook_tables_t *t = tables_ref(g_tables);
	g_mutex_unlock(&g_hook_mutex);
	return t;
}

void
packetide_hook_tables_release(packetide_hook_tables_t *tables)
{
	tables_unref(tables);
}

int
packetide_hook_tables_num_protos(const packetide_hook_tables_t *tables)
{
	return (tables != NULL) ? tables->num_protos : 0;
}

size_t
packetide_hook_tables_bitset_words(const packetide_hook_tables_t *tables)
{
	return (tables != NULL) ? tables->num_words : 0;
}

int
packetide_hook_tables_n_hfids(const packetide_hook_tables_t *tables)
{
	return (tables != NULL) ? tables->n_hfids : 0;
}

int32_t
packetide_hook_tables_hfid_to_dense(const packetide_hook_tables_t *tables, int hfid)
{
	if (tables == NULL || tables->hfid_to_dense_proto == NULL ||
	    hfid < 0 || hfid >= tables->n_hfids) {
		return -1;
	}
	return tables->hfid_to_dense_proto[hfid];
}

const char *
packetide_hook_tables_dense_to_proto_name(const packetide_hook_tables_t *tables, int32_t dense)
{
	if (tables == NULL || tables->dense_to_proto_name == NULL ||
	    dense < 0 || dense >= tables->num_protos) {
		return NULL;
	}
	return tables->dense_to_proto_name[dense];
}

int
packetide_hook_tables_dense_to_proto_id(const packetide_hook_tables_t *tables, int32_t dense)
{
	if (tables == NULL || tables->dense_to_proto_id == NULL ||
	    dense < 0 || dense >= tables->num_protos) {
		return -1;
	}
	return tables->dense_to_proto_id[dense];
}

bool
packetide_hook_tables_dense_is_postdissector(const packetide_hook_tables_t *tables, int32_t dense)
{
	if (tables == NULL || tables->dense_is_postdissector == NULL ||
	    dense < 0 || dense >= tables->num_protos) {
		return false;
	}
	return (tables->dense_is_postdissector[dense] != 0);
}

int
packetide_num_protos(void)
{
	g_mutex_lock(&g_hook_mutex);
	int ret = packetide_hook_tables_num_protos(g_tables);
	g_mutex_unlock(&g_hook_mutex);
	return ret;
}

size_t
packetide_bitset_words(void)
{
	g_mutex_lock(&g_hook_mutex);
	size_t ret = packetide_hook_tables_bitset_words(g_tables);
	g_mutex_unlock(&g_hook_mutex);
	return ret;
}

int
packetide_n_hfids(void)
{
	g_mutex_lock(&g_hook_mutex);
	int ret = packetide_hook_tables_n_hfids(g_tables);
	g_mutex_unlock(&g_hook_mutex);
	return ret;
}

int32_t
packetide_hfid_to_dense(int hfid)
{
	g_mutex_lock(&g_hook_mutex);
	int32_t ret = packetide_hook_tables_hfid_to_dense(g_tables, hfid);
	g_mutex_unlock(&g_hook_mutex);
	return ret;
}

const char *
packetide_dense_to_proto_name(int32_t dense)
{
	g_mutex_lock(&g_hook_mutex);
	const char *ret = packetide_hook_tables_dense_to_proto_name(g_tables, dense);
	g_mutex_unlock(&g_hook_mutex);
	return ret;
}

int
packetide_dense_to_proto_id(int32_t dense)
{
	g_mutex_lock(&g_hook_mutex);
	int ret = packetide_hook_tables_dense_to_proto_id(g_tables, dense);
	g_mutex_unlock(&g_hook_mutex);
	return ret;
}

bool
packetide_dense_is_postdissector(int32_t dense)
{
	g_mutex_lock(&g_hook_mutex);
	bool ret = packetide_hook_tables_dense_is_postdissector(g_tables, dense);
	g_mutex_unlock(&g_hook_mutex);
	return ret;
}

void
packetide_custom_text(struct epan_dissect *edt, GSList *fields, char *text, int size)
{
	char expr[COL_MAX_LEN];
	text[0] = expr[0] = '\0';
	proto_custom_set(edt->tree, fields, 0, false, text, expr, size);
}

char *
packetide_custom_filter(struct epan_dissect *edt, GSList *fields)
{
	return proto_custom_get_filter(edt, fields, 0);
}
