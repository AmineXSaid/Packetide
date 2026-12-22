#include "config.h"

#include <string.h>
#include <glib.h>

#include <wsutil/bits_ctz.h>

#include "syntax-tree.h"
#include "dfilter-int.h"
#include "sttype-field.h"
#include "sttype-slice.h"
#include "sttype-op.h"

#include "packetide_hook.h"
#include "packetide_dfilter_bridge.h"

#define PACKETIDE_AST_MAX_DEPTH 128

static void
upper_node_free(packetide_upper_node_t *node)
{
	if (node == NULL) {
		return;
	}
	upper_node_free(node->left);
	upper_node_free(node->right);
	g_free(node->bitset);
	g_free(node);
}

static packetide_upper_node_t *
make_universe(void)
{
	packetide_upper_node_t *n = g_new0(packetide_upper_node_t, 1);
	n->kind = PACKETIDE_UPPER_UNIVERSE;
	return n;
}

static packetide_upper_node_t *
make_proto_set(uint64_t *bitset)
{
	packetide_upper_node_t *n = g_new0(packetide_upper_node_t, 1);
	n->kind = PACKETIDE_UPPER_PROTO_SET;
	n->bitset = bitset;
	return n;
}

static packetide_upper_node_t *
make_and(packetide_upper_node_t *lhs, packetide_upper_node_t *rhs)
{
	if (lhs->kind == PACKETIDE_UPPER_UNIVERSE) {
		upper_node_free(lhs);
		return rhs;
	}
	if (rhs->kind == PACKETIDE_UPPER_UNIVERSE) {
		upper_node_free(rhs);
		return lhs;
	}
	packetide_upper_node_t *n = g_new0(packetide_upper_node_t, 1);
	n->kind = PACKETIDE_UPPER_AND;
	n->left = lhs;
	n->right = rhs;
	return n;
}

static packetide_upper_node_t *
make_or(packetide_upper_node_t *lhs, packetide_upper_node_t *rhs, size_t num_words)
{
	if (lhs->kind == PACKETIDE_UPPER_UNIVERSE) {
		upper_node_free(rhs);
		return lhs;
	}
	if (rhs->kind == PACKETIDE_UPPER_UNIVERSE) {
		upper_node_free(lhs);
		return rhs;
	}
	if (lhs->kind == PACKETIDE_UPPER_PROTO_SET && rhs->kind == PACKETIDE_UPPER_PROTO_SET) {
		for (size_t i = 0; i < num_words; i++) {
			lhs->bitset[i] |= rhs->bitset[i];
		}
		upper_node_free(rhs);
		return lhs;
	}
	packetide_upper_node_t *n = g_new0(packetide_upper_node_t, 1);
	n->kind = PACKETIDE_UPPER_OR;
	n->left = lhs;
	n->right = rhs;
	return n;
}

static bool
is_excluded_proto_name(const char *pname)
{
	if (pname == NULL) {
		return true;
	}
	if (strcmp(pname, "frame") == 0) {
		return true;
	}
	if (strncmp(pname, "_ws.col", 7) == 0) {
		return true;
	}
	if (strcmp(pname, "darwin") == 0) {
		return true;
	}
	if (strcmp(pname, "_ws.expert") == 0) {
		return true;
	}
	return false;
}

static packetide_upper_node_t *
req_expr(stnode_t *node, const packetide_hook_tables_t *tables, size_t num_words, unsigned depth)
{
	if (node == NULL || depth > PACKETIDE_AST_MAX_DEPTH) {
		return make_universe();
	}

	switch (stnode_type_id(node)) {
		case STTYPE_FIELD:
		{
			header_field_info *hf = sttype_field_hfinfo(node);
			if (hf == NULL) {
				return make_universe();
			}
			/* Rewind to the head of the same-name field chain. */
			while (hf->same_name_prev_id != -1) {
				header_field_info *prev = proto_registrar_get_nth_or_null(hf->same_name_prev_id);
				if (prev == NULL) {
					break;
				}
				hf = prev;
			}

			uint64_t *bitset = g_new0(uint64_t, num_words);
			bool has_any = false;
			for (; hf != NULL; hf = hf->same_name_next) {
				int32_t dense = packetide_hook_tables_hfid_to_dense(tables, hf->id);
				if (dense < 0) {
					g_free(bitset);
					return make_universe();
				}
				const char *pname = packetide_hook_tables_dense_to_proto_name(tables, dense);
				if (is_excluded_proto_name(pname) ||
				    packetide_hook_tables_dense_is_postdissector(tables, dense)) {
					g_free(bitset);
					return make_universe();
				}
				size_t w = (size_t)dense >> 6;
				unsigned b = (unsigned)dense & 63U;
				if (w >= num_words) {
					g_free(bitset);
					return make_universe();
				}
				bitset[w] |= (UINT64_C(1) << b);
				has_any = true;
			}
			if (!has_any) {
				g_free(bitset);
				return make_universe();
			}
			return make_proto_set(bitset);
		}

		case STTYPE_SLICE:
		{
			stnode_t *entity = sttype_slice_entity(node);
			return req_expr(entity, tables, num_words, depth + 1);
		}

		case STTYPE_ARITHMETIC:
		{
			stnode_op_t op = STNODE_OP_UNINITIALIZED;
			stnode_t *lhs = NULL;
			stnode_t *rhs = NULL;
			sttype_oper_get(node, &op, &lhs, &rhs);
			if (op == STNODE_OP_UNARY_MINUS || rhs == NULL) {
				return req_expr(lhs, tables, num_words, depth + 1);
			}
			return make_and(req_expr(lhs, tables, num_words, depth + 1),
					req_expr(rhs, tables, num_words, depth + 1));
		}

		case STTYPE_REFERENCE:
		case STTYPE_FUNCTION:
		case STTYPE_FVALUE:
		case STTYPE_SET:
		case STTYPE_PCRE:
		case STTYPE_UNPARSED:
		default:
			return make_universe();
	}
}

static packetide_upper_node_t *
build_upper_node(stnode_t *node, const packetide_hook_tables_t *tables, size_t num_words, unsigned depth)
{
	if (node == NULL || depth > PACKETIDE_AST_MAX_DEPTH) {
		return make_universe();
	}

	switch (stnode_type_id(node)) {
		case STTYPE_TEST:
		{
			stnode_op_t op = STNODE_OP_UNINITIALIZED;
			stnode_t *lhs = NULL;
			stnode_t *rhs = NULL;
			sttype_oper_get(node, &op, &lhs, &rhs);

			switch (op) {
				case STNODE_OP_AND:
					return make_and(
						build_upper_node(lhs, tables, num_words, depth + 1),
						build_upper_node(rhs, tables, num_words, depth + 1));

				case STNODE_OP_OR:
				case STNODE_OP_XOR:
					return make_or(
						build_upper_node(lhs, tables, num_words, depth + 1),
						build_upper_node(rhs, tables, num_words, depth + 1),
						num_words);

				case STNODE_OP_NOT:
					return make_universe();

				case STNODE_OP_ALL_EQ:
				case STNODE_OP_ANY_EQ:
				case STNODE_OP_ALL_NE:
				case STNODE_OP_ANY_NE:
				case STNODE_OP_GT:
				case STNODE_OP_GE:
				case STNODE_OP_LT:
				case STNODE_OP_LE:
				case STNODE_OP_CONTAINS:
				case STNODE_OP_MATCHES:
				case STNODE_OP_IN:
				case STNODE_OP_NOT_IN:
				case STNODE_OP_BITWISE_AND:
					return make_and(req_expr(lhs, tables, num_words, depth + 1),
							req_expr(rhs, tables, num_words, depth + 1));

				case STNODE_OP_UNARY_MINUS:
				case STNODE_OP_ADD:
				case STNODE_OP_SUBTRACT:
				case STNODE_OP_MULTIPLY:
				case STNODE_OP_DIVIDE:
				case STNODE_OP_MODULO:
				case STNODE_OP_UNINITIALIZED:
				default:
					return make_universe();
			}
		}

		case STTYPE_FIELD:
		case STTYPE_SLICE:
		case STTYPE_ARITHMETIC:
			return req_expr(node, tables, num_words, depth + 1);

		default:
			return make_universe();
	}
}

packetide_upper_spec_t *
packetide_build_upper_from_ast(struct stnode *st_root)
{
	packetide_hook_tables_t *tables = packetide_hook_tables_acquire();
	if (tables == NULL) {
		return NULL;
	}

	size_t num_words = packetide_hook_tables_bitset_words(tables);
	if (num_words == 0) {
		num_words = 1;
	}

	packetide_upper_spec_t *spec = g_new0(packetide_upper_spec_t, 1);
	spec->bitset_words = num_words;
	spec->num_protos = packetide_hook_tables_num_protos(tables);
	spec->root = build_upper_node((stnode_t *)st_root, tables, num_words, 0);

	packetide_hook_tables_release(tables);
	return spec;
}

void
packetide_upper_spec_free(packetide_upper_spec_t *spec)
{
	if (spec == NULL) {
		return;
	}
	upper_node_free(spec->root);
	g_free(spec);
}

bool
packetide_upper_spec_is_universe(const packetide_upper_spec_t *spec)
{
	if (spec == NULL || spec->root == NULL) {
		return true;
	}
	return spec->root->kind == PACKETIDE_UPPER_UNIVERSE;
}

static void
describe_node(const packetide_upper_node_t *node,
	      const packetide_hook_tables_t *tables,
	      size_t num_words,
	      int num_protos,
	      GString *out)
{
	if (node == NULL) {
		g_string_append(out, "UNIVERSE");
		return;
	}

	switch (node->kind) {
		case PACKETIDE_UPPER_UNIVERSE:
			g_string_append(out, "UNIVERSE");
			break;
		case PACKETIDE_UPPER_PROTO_SET:
		{
			g_string_append_c(out, '{');
			bool first = true;
			for (size_t w = 0; w < num_words; w++) {
				uint64_t word = node->bitset[w];
				while (word != 0) {
					unsigned b = (unsigned)ws_ctz(word);
					int32_t dense = (int32_t)(w * 64U + b);
					if (dense < num_protos) {
						const char *pname = packetide_hook_tables_dense_to_proto_name(tables, dense);
						if (!first) {
							g_string_append(out, ", ");
						}
						g_string_append(out, pname ? pname : "?");
						first = false;
					}
					word &= (word - 1);
				}
			}
			g_string_append_c(out, '}');
			break;
		}
		case PACKETIDE_UPPER_AND:
			g_string_append_c(out, '(');
			describe_node(node->left, tables, num_words, num_protos, out);
			g_string_append(out, " && ");
			describe_node(node->right, tables, num_words, num_protos, out);
			g_string_append_c(out, ')');
			break;
		case PACKETIDE_UPPER_OR:
			g_string_append_c(out, '(');
			describe_node(node->left, tables, num_words, num_protos, out);
			g_string_append(out, " || ");
			describe_node(node->right, tables, num_words, num_protos, out);
			g_string_append_c(out, ')');
			break;
	}
}

char *
packetide_upper_spec_describe(const packetide_upper_spec_t *spec)
{
	GString *out = g_string_new(NULL);
	if (spec == NULL || spec->root == NULL) {
		g_string_append(out, "UNIVERSE");
	} else {
		packetide_hook_tables_t *tables = packetide_hook_tables_acquire();
		describe_node(spec->root, tables, spec->bitset_words, spec->num_protos, out);
		packetide_hook_tables_release(tables);
	}
	return g_string_free(out, FALSE);
}

static void
mask_trailing_bits(uint64_t *bitmap, size_t num_frames, size_t frame_words)
{
	if (frame_words == 0) {
		return;
	}
	size_t rem = num_frames & 63U;
	if (rem != 0) {
		bitmap[frame_words - 1] &= ((UINT64_C(1) << rem) - 1U);
	}
}

static void
eval_node(const packetide_upper_node_t *node,
	  size_t bitset_words,
	  int num_protos,
	  uint64_t *const *proto_frame_bitmaps,
	  size_t num_frames,
	  size_t frame_words,
	  uint64_t *out_bitmap)
{
	if (node == NULL || node->kind == PACKETIDE_UPPER_UNIVERSE) {
		memset(out_bitmap, 0xff, frame_words * sizeof(uint64_t));
		mask_trailing_bits(out_bitmap, num_frames, frame_words);
		return;
	}

	switch (node->kind) {
		case PACKETIDE_UPPER_PROTO_SET:
			memset(out_bitmap, 0, frame_words * sizeof(uint64_t));
			for (size_t w = 0; w < bitset_words; w++) {
				uint64_t word = node->bitset[w];
				while (word != 0) {
					unsigned b = (unsigned)ws_ctz(word);
					int32_t dense = (int32_t)(w * 64U + b);
					if (dense < num_protos && proto_frame_bitmaps[dense] != NULL) {
						const uint64_t *pbm = proto_frame_bitmaps[dense];
						for (size_t fw = 0; fw < frame_words; fw++) {
							out_bitmap[fw] |= pbm[fw];
						}
					}
					word &= (word - 1);
				}
			}
			mask_trailing_bits(out_bitmap, num_frames, frame_words);
			break;

		case PACKETIDE_UPPER_AND:
		{
			uint64_t *rhs = g_new0(uint64_t, frame_words);
			eval_node(node->left, bitset_words, num_protos, proto_frame_bitmaps,
				  num_frames, frame_words, out_bitmap);
			eval_node(node->right, bitset_words, num_protos, proto_frame_bitmaps,
				  num_frames, frame_words, rhs);
			for (size_t fw = 0; fw < frame_words; fw++) {
				out_bitmap[fw] &= rhs[fw];
			}
			g_free(rhs);
			break;
		}

		case PACKETIDE_UPPER_OR:
		{
			uint64_t *rhs = g_new0(uint64_t, frame_words);
			eval_node(node->left, bitset_words, num_protos, proto_frame_bitmaps,
				  num_frames, frame_words, out_bitmap);
			eval_node(node->right, bitset_words, num_protos, proto_frame_bitmaps,
				  num_frames, frame_words, rhs);
			for (size_t fw = 0; fw < frame_words; fw++) {
				out_bitmap[fw] |= rhs[fw];
			}
			g_free(rhs);
			break;
		}

		case PACKETIDE_UPPER_UNIVERSE:
		default:
			memset(out_bitmap, 0xff, frame_words * sizeof(uint64_t));
			mask_trailing_bits(out_bitmap, num_frames, frame_words);
			break;
	}
}

void
packetide_upper_eval_bitmaps(const packetide_upper_spec_t *spec,
			     uint64_t *const *proto_frame_bitmaps,
			     size_t num_frames,
			     uint64_t *out_frame_bitmap)
{
	if (num_frames == 0 || out_frame_bitmap == NULL) {
		return;
	}
	size_t frame_words = (num_frames + 63U) / 64U;
	if (spec == NULL || spec->root == NULL) {
		memset(out_frame_bitmap, 0xff, frame_words * sizeof(uint64_t));
		mask_trailing_bits(out_frame_bitmap, num_frames, frame_words);
		return;
	}
	eval_node(spec->root, spec->bitset_words, spec->num_protos,
		  proto_frame_bitmaps, num_frames, frame_words, out_frame_bitmap);
}

bool
packetide_dfilter_tests_field(const struct epan_dfilter *df, int hfid)
{
	return dfilter_interested_in_field(df, hfid);
}
