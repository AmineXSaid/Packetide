/*
 * Statistics over the capture, or over what is displayed: part of serve.c, which includes this.
 *
 * Each request is a run of its own (fjob_t with `stats`) that visits the packets once, as a
 * search does. Conversations, endpoints, expert information and the protocols' own statistics
 * come from the taps tshark's -z and Wireshark's Statistics menu use; the protocol hierarchy is
 * counted as Wireshark's window counts it.
 */

#include <math.h>

#include <epan/conversation_table.h>
#include <epan/stats_tree.h>
#include <epan/stats_tree_priv.h>
#include <wiretap/wtap_opttypes.h>

#include <ui/io_graph_item.h>
/* It isn't in a library of its own, and nothing else of ui/ is wanted. */
#include <ui/io_graph_item.c>

#define TABLE_ROWS (1u << 18) /* more rows of a table aren't sent */
#define SERIES_ITEMS (1 << 18) /* more intervals would need too much memory */

/* The run whose packet is being dissected: every tap listener hears of every packet. */
static const void *g_tapping;

/* A tap listener that only hears of its own run's packets. */
typedef struct {
	const void *owner;
	tap_packet_cb packet;
	void *data;
	const dfilter_t *df; /* only of packets that pass, or NULL */
} listen_t;

static tap_packet_status listen_packet(void *p, packet_info *pinfo, epan_dissect_t *edt, const void *data, tap_flags_t flags)
{
	const listen_t *l = p;
	if (l->owner != g_tapping || (l->df && !dfilter_apply_edt((dfilter_t *)l->df, edt))) return TAP_PACKET_DONT_REDRAW;
	return l->packet(l->data, pinfo, edt, data, flags);
}

/* Returns NULL and why in `error` if there is no such tap. */
static listen_t *listen_to(const char *tap, const void *owner, tap_packet_cb packet, void *data, const dfilter_t *df,
			   unsigned flags, char **error)
{
	listen_t *l = g_new0(listen_t, 1);
	*l = (listen_t){ owner, packet, data, df };
	GString *e = register_tap_listener(tap, l, NULL, flags, NULL, listen_packet, NULL, NULL);
	if (!e) return l;
	if (error && !*error) *error = g_strdup(e->str);
	g_string_free(e, TRUE);
	g_free(l);
	return NULL;
}

static void listen_stop(listen_t *l)
{
	if (!l) return;
	remove_tap_listener(l);
	g_free(l);
}

/* A protocol's conversations and endpoints. */
typedef struct {
	register_ct_t *ct;
	conv_hash_t conversations, endpoints;
} talkers_t;

typedef struct {
	const header_field_info *hfinfo;
	uint32_t packets, pdus, last_packets;
	uint64_t bytes, last_bytes;
	uint32_t last_seen;
} layer_t;

typedef struct {
	int severity, group;
	const char *protocol;
	char *summary;
	char *filter;
	uint32_t count, first;
} expert_t;

struct sessions;

typedef struct {
	uint8_t what; /* PI_STATS_* */
	uint32_t req;
	bool tree; /* it needs the protocol tree */
	bool cols;
	GPtrArray *listeners;
	uint32_t packets; /* visited, and their bytes and times */
	uint64_t bytes;
	double first_time, last_time;
	bool has_time;
	GPtrArray *talkers;
	GNode *layers;
	stats_tree *st;
	GHashTable *experts; /* key -> expert_t; `expert_list` has them in order */
	GPtrArray *expert_list;
	io_graph_item_t *items;
	int n_items, last_item;
	uint32_t interval; /* us */
	int hf_index;
	io_graph_item_unit_t unit;
	bool overflow;
	GPtrArray *objects; /* objects_t */
	bool displayed; /* only of what is */
	struct sessions *sessions;
} stats_t;

/* ---------- tables ---------- */

typedef struct {
	buf_t *b;
	uint32_t req;
	const char *id, *title;
	const char *const *columns;
	const uint8_t *kinds;
	uint32_t n_columns, rows, all;
	size_t more_pos, n_pos;
} table_t;

static void table_begin(table_t *t)
{
	t->b = msg_begin(PI_MSG_STATS_TABLE);
	put_u32(t->b, t->req);
	put_str(t->b, t->id);
	put_str(t->b, t->title);
	put_u32(t->b, t->all);
	put_u32(t->b, t->n_columns);
	for (uint32_t i = 0; i < t->n_columns; i++) {
		put_str(t->b, t->columns[i]);
		put_u8(t->b, t->kinds[i]);
	}
	t->n_pos = t->b->len;
	put_u32(t->b, 0);
	t->rows = 0;
}

static void table_end(table_t *t)
{
	put_u32_at(t->b, t->n_pos, t->rows);
	msg_send(t->b);
	t->b = NULL;
}

/* Starts a row; its cells follow. */
static void table_row(table_t *t, uint32_t depth, const char *filter, uint32_t frame)
{
	if (t->b->len > 1u << 20) {
		table_end(t);
		table_begin(t);
	}
	t->rows++;
	put_u16(t->b, (uint16_t)MIN(depth, UINT16_MAX));
	put_str(t->b, filter);
	put_u32(t->b, frame);
}

static void put_u64(buf_t *b, uint64_t v) { put_u32(b, (uint32_t)v); put_u32(b, (uint32_t)(v >> 32)); }

static void put_f64(buf_t *b, double v)
{
	uint64_t bits;
	memcpy(&bits, &v, sizeof bits);
	put_u64(b, bits);
}

/* ---------- conversations and endpoints ---------- */

static void talkers_free(gpointer p)
{
	talkers_t *t = p;
	reset_conversation_table_data(&t->conversations);
	reset_endpoint_table_data(&t->endpoints);
	g_free(t);
}

typedef struct { stats_t *s; const void *owner; } talkers_new_t;

static bool talkers_new(const void *key _U_, void *value, void *data)
{
	const talkers_new_t *n = data;
	register_ct_t *ct = value;
	talkers_t *t = g_new0(talkers_t, 1);
	t->ct = ct;
	const char *tap = proto_get_protocol_filter_name(get_conversation_proto_id(ct));
	listen_t *l;
	if (get_conversation_packet_func(ct) &&
	    (l = listen_to(tap, n->owner, get_conversation_packet_func(ct), &t->conversations, NULL, 0, NULL)))
		g_ptr_array_add(n->s->listeners, l);
	if (get_endpoint_packet_func(ct) &&
	    (l = listen_to(tap, n->owner, get_endpoint_packet_func(ct), &t->endpoints, NULL, 0, NULL)))
		g_ptr_array_add(n->s->listeners, l);
	g_ptr_array_add(n->s->talkers, t);
	return false;
}

static double per_second(uint64_t bytes, double seconds) { return seconds > 0 ? (double)bytes * 8 / seconds : NAN; }

static void send_conversations(uint32_t req, const talkers_t *t)
{
	const GArray *all = t->conversations.conv_array;
	if (!all || all->len == 0) return;
	static const char *const titles[] = { "Address A", "Port A", "Address B", "Port B", "Packets", "Bytes", "Stream",
		"Packets A → B", "Bytes A → B", "Packets B → A", "Bytes B → A", "Start", "Duration", "Bits/s A → B", "Bits/s B → A" };
	static const uint8_t kinds[] = { PI_CELL_TEXT, PI_CELL_TEXT, PI_CELL_TEXT, PI_CELL_TEXT, PI_CELL_COUNT, PI_CELL_BYTES,
		PI_CELL_NUMBER, PI_CELL_COUNT, PI_CELL_BYTES, PI_CELL_COUNT, PI_CELL_BYTES, PI_CELL_SECONDS, PI_CELL_SECONDS,
		PI_CELL_BITRATE, PI_CELL_BITRATE };
	const protocol_t *proto = find_protocol_by_id(get_conversation_proto_id(t->ct));
	char *id = g_strdup_printf("conversations.%s", proto_get_protocol_filter_name(get_conversation_proto_id(t->ct)));
	table_t out = { .req = req, .id = id, .title = proto_get_protocol_short_name(proto), .columns = titles,
			.kinds = kinds, .n_columns = G_N_ELEMENTS(kinds), .all = all->len };
	const bool ports = !get_conversation_hide_ports(t->ct);
	table_begin(&out);
	for (unsigned i = 0; i < all->len && i < TABLE_ROWS; i++) {
		conv_item_t *c = &g_array_index(all, conv_item_t, i);
		char *filter = get_conversation_filter(c, CONV_DIR_A_TO_FROM_B);
		table_row(&out, 0, filter, 0);
		wmem_free(NULL, filter);
		const address *ends[2] = { &c->src_address, &c->dst_address };
		const uint32_t port[2] = { c->src_port, c->dst_port };
		for (int k = 0; k < 2; k++) {
			char *s = get_conversation_address(NULL, (address *)ends[k], true);
			put_str(out.b, s);
			wmem_free(NULL, s);
			s = ports ? get_conversation_port(NULL, port[k], c->ctype, true) : NULL;
			put_str(out.b, s);
			wmem_free(NULL, s);
		}
		const double start = nstime_to_sec(&c->start_time), took = nstime_to_sec(&c->stop_time) - start;
		put_u64(out.b, c->tx_frames + c->rx_frames);
		put_u64(out.b, c->tx_bytes + c->rx_bytes);
		put_u64(out.b, c->conv_id == CONV_ID_UNSET ? UINT64_MAX : c->conv_id);
		put_u64(out.b, c->tx_frames);
		put_u64(out.b, c->tx_bytes);
		put_u64(out.b, c->rx_frames);
		put_u64(out.b, c->rx_bytes);
		put_f64(out.b, start);
		put_f64(out.b, took);
		put_f64(out.b, per_second(c->tx_bytes, took));
		put_f64(out.b, per_second(c->rx_bytes, took));
	}
	table_end(&out);
	g_free(id);
}

static void send_endpoints(uint32_t req, const talkers_t *t)
{
	const GArray *all = t->endpoints.conv_array;
	if (!all || all->len == 0) return;
	static const char *const titles[] = { "Address", "Port", "Packets", "Bytes", "Sent packets", "Sent bytes",
		"Received packets", "Received bytes" };
	static const uint8_t kinds[] = { PI_CELL_TEXT, PI_CELL_TEXT, PI_CELL_COUNT, PI_CELL_BYTES, PI_CELL_COUNT,
		PI_CELL_BYTES, PI_CELL_COUNT, PI_CELL_BYTES };
	const protocol_t *proto = find_protocol_by_id(get_conversation_proto_id(t->ct));
	char *id = g_strdup_printf("endpoints.%s", proto_get_protocol_filter_name(get_conversation_proto_id(t->ct)));
	table_t out = { .req = req, .id = id, .title = proto_get_protocol_short_name(proto), .columns = titles,
			.kinds = kinds, .n_columns = G_N_ELEMENTS(kinds), .all = all->len };
	const bool ports = !get_conversation_hide_ports(t->ct);
	table_begin(&out);
	for (unsigned i = 0; i < all->len && i < TABLE_ROWS; i++) {
		endpoint_item_t *e = &g_array_index(all, endpoint_item_t, i);
		char *s = get_endpoint_filter(e);
		table_row(&out, 0, s, 0);
		g_free(s);
		s = get_conversation_address(NULL, &e->myaddress, true);
		put_str(out.b, s);
		wmem_free(NULL, s);
		s = ports ? get_endpoint_port(NULL, e, true) : NULL;
		put_str(out.b, s);
		wmem_free(NULL, s);
		put_u64(out.b, e->tx_frames + e->rx_frames);
		put_u64(out.b, e->tx_bytes + e->rx_bytes);
		put_u64(out.b, e->tx_frames);
		put_u64(out.b, e->tx_bytes);
		put_u64(out.b, e->rx_frames);
		put_u64(out.b, e->rx_bytes);
	}
	table_end(&out);
	g_free(id);
}

/* ---------- protocol hierarchy ----------
 *
 * As Wireshark's ui/proto_hier_stats.c counts: the protocols a packet's tree has at its top level
 * are nested in each other, but the same one twice in a row is counted in one place. */

static bool is_layer(const proto_node *n)
{
	static int comment = -2;
	if (comment == -2) comment = proto_registrar_get_id_byname("pkt_comment");
	if (!PNODE_FINFO(n)) return false;
	const int id = PNODE_FINFO(n)->hfinfo->id;
	return id != comment && proto_registrar_is_protocol(id);
}

static GNode *layer_at(GNode *parent, const header_field_info *hfinfo)
{
	for (GNode *n = parent->children; n; n = n->next)
		if (((layer_t *)n->data)->hfinfo->id == hfinfo->id) return n;
	if (parent->data && ((layer_t *)parent->data)->hfinfo->id == hfinfo->id) return parent;
	layer_t *l = g_new0(layer_t, 1);
	l->hfinfo = hfinfo;
	return g_node_append(parent, g_node_new(l));
}

static void layers_add(stats_t *s, const proto_tree *tree)
{
	GNode *at = s->layers;
	const proto_node *n = tree ? tree->first_child : NULL;
	while (n && !is_layer(n)) n = n->next;
	while (n) {
		const field_info *fi = PNODE_FINFO(n);
		at = layer_at(at, fi->hfinfo);
		layer_t *l = at->data;
		const uint64_t bytes = (uint64_t)(int64_t)(fi->length + fi->appendix_length);
		if (l->last_seen != s->packets) {
			l->packets++;
			l->last_seen = s->packets;
		}
		l->pdus++;
		l->bytes += bytes;
		do n = n->next;
		while (n && !is_layer(n));
		if (!n) {
			l->last_packets++;
			l->last_bytes += bytes;
		}
	}
}

static void layers_send(const stats_t *s, table_t *t, const GNode *n, uint32_t depth)
{
	const double took = s->last_time - s->first_time;
	for (; n; n = n->next) {
		const layer_t *l = n->data;
		table_row(t, depth, l->hfinfo->abbrev, 0);
		put_str(t->b, l->hfinfo->name);
		put_f64(t->b, s->packets ? 100.0 * l->packets / s->packets : 0);
		put_u64(t->b, l->packets);
		put_f64(t->b, s->bytes ? 100.0 * (double)l->bytes / (double)s->bytes : 0);
		put_u64(t->b, l->bytes);
		put_f64(t->b, per_second(l->bytes, took));
		put_u64(t->b, l->last_packets);
		put_u64(t->b, l->last_bytes);
		put_u64(t->b, l->pdus);
		layers_send(s, t, n->children, depth + 1);
	}
}

static gboolean layer_free(GNode *n, gpointer data _U_)
{
	g_free(n->data);
	return FALSE;
}

/* ---------- expert information ---------- */

static void expert_free(gpointer p)
{
	expert_t *e = p;
	g_free(e->summary);
	g_free(e->filter);
	g_free(e);
}

static tap_packet_status expert_packet(void *data, packet_info *pinfo, epan_dissect_t *edt _U_, const void *p, tap_flags_t flags _U_)
{
	stats_t *s = data;
	const expert_info_t *ei = p;
	const header_field_info *hf = ei->hf_index > 0 ? proto_registrar_get_nth((unsigned)ei->hf_index) : NULL;
	/* One row for what is the same thing said about different packets. */
	char *key = g_strdup_printf("%x %x %s %s", (unsigned)ei->severity, (unsigned)ei->group, ei->protocol,
				    hf ? hf->abbrev : ei->summary);
	expert_t *e = g_hash_table_lookup(s->experts, key);
	if (!e) {
		e = g_new0(expert_t, 1);
		e->severity = ei->severity;
		e->group = ei->group;
		e->protocol = ei->protocol;
		e->summary = g_strdup(ei->summary);
		e->filter = hf ? g_strdup(hf->abbrev) : NULL;
		if (!hf) {
			char *text = ws_escape_string(NULL, ei->summary, true);
			e->filter = g_strdup_printf("_ws.expert.message == %s", text);
			wmem_free(NULL, text);
		}
		e->first = pinfo->num;
		g_hash_table_insert(s->experts, g_strdup(key), e);
		g_ptr_array_add(s->expert_list, e);
	} else if (hf && strcmp(e->summary, ei->summary) != 0 && strcmp(e->summary, hf->name) != 0) {
		g_free(e->summary); /* it says more about each packet */
		e->summary = g_strdup(hf->name);
	}
	e->count++;
	g_free(key);
	return TAP_PACKET_REDRAW;
}

static gint by_severity(gconstpointer a, gconstpointer b)
{
	const expert_t *x = *(const expert_t *const *)a, *y = *(const expert_t *const *)b;
	if (x->severity != y->severity) return x->severity > y->severity ? -1 : 1;
	if (x->count != y->count) return x->count > y->count ? -1 : 1;
	return x->first < y->first ? -1 : x->first > y->first;
}

static void send_experts(uint32_t req, stats_t *s)
{
	static const char *const titles[] = { "Severity", "Summary", "Group", "Protocol", "Count" };
	static const uint8_t kinds[] = { PI_CELL_TEXT, PI_CELL_TEXT, PI_CELL_TEXT, PI_CELL_TEXT, PI_CELL_COUNT };
	g_ptr_array_sort(s->expert_list, by_severity);
	table_t t = { .req = req, .id = "expert", .title = "Expert information", .columns = titles, .kinds = kinds,
		      .n_columns = G_N_ELEMENTS(kinds), .all = s->expert_list->len };
	table_begin(&t);
	for (unsigned i = 0; i < s->expert_list->len && i < TABLE_ROWS; i++) {
		const expert_t *e = g_ptr_array_index(s->expert_list, i);
		table_row(&t, 0, e->filter, e->first);
		put_str(t.b, val_to_str_const((uint32_t)e->severity, expert_severity_vals, "Unknown"));
		put_str(t.b, e->summary);
		put_str(t.b, val_to_str_const((uint32_t)e->group, expert_group_vals, "Unknown"));
		put_str(t.b, e->protocol);
		put_u64(t.b, e->count);
	}
	table_end(&t);
}

/* ---------- the protocols' own statistics ---------- */

static void tree_rows(table_t *t, const stat_node *parent, uint32_t depth)
{
	GArray *nodes = g_array_new(FALSE, FALSE, sizeof(stat_node *));
	for (const stat_node *n = parent->children; n; n = n->next) g_array_append_val(nodes, n);
	/* As stat_node_array_sortcmp() has it. */
	struct { int column; bool descending; } how = { stats_tree_get_default_sort_col(parent->st), stats_tree_is_default_sort_DESC(parent->st) };
	g_array_sort_with_data(nodes, stat_node_array_sortcmp, &how);
	for (unsigned i = 0; i < nodes->len; i++) {
		const stat_node *n = g_array_index(nodes, const stat_node *, i);
		if (t->all++ >= TABLE_ROWS) break;
		table_row(t, depth, "", 0);
		char **v = stats_tree_get_values_from_node(n);
		for (uint32_t c = 0; c < t->n_columns; c++) {
			put_str(t->b, v[c]);
			g_free(v[c]);
		}
		g_free(v);
		tree_rows(t, n, depth + 1);
	}
	g_array_free(nodes, TRUE);
}

static void send_tree(uint32_t req, const stats_t *s)
{
	const char *titles[32];
	uint8_t kinds[32];
	const uint32_t n = (uint32_t)MIN(s->st->num_columns, 32);
	for (uint32_t i = 0; i < n; i++) {
		titles[i] = stats_tree_get_column_name(s->st->cfg, (int)i);
		kinds[i] = i == 0 ? PI_CELL_TEXT : PI_CELL_NUMERAL;
	}
	table_t t = { .req = req, .id = s->st->cfg->abbr, .title = s->st->cfg->title, .columns = titles, .kinds = kinds,
		      .n_columns = n };
	table_begin(&t);
	tree_rows(&t, &s->st->root, 0);
	table_end(&t);
}

/* The protocol called `name`, or what is before its first '_'; -1 if there is none. */
static int proto_named(const char *name)
{
	const int id = proto_get_id_by_filter_name(name);
	const char *end = strchr(name, '_');
	if (id >= 0 || !end) return id;
	char *first = g_strndup(name, (gsize)(end - name));
	const int short_id = proto_get_id_by_filter_name(first);
	g_free(first);
	return short_id;
}

/* Whether the capture has the protocol that `c` is about: 1 (also if nothing tells) or 0, UINT64_MAX as long as
 * that isn't known. The tap has the protocol's name ("http", "someip_messages"), or the statistics have
 * ("lbmr_topic_ads_topic"). */
static uint64_t kind_seen(const stats_tree_cfg *c)
{
	if (!g_shortcuts) return 1;
	if (cf.count == 0 || g_indexed < cf.count) return UINT64_MAX;
	int id = proto_named(c->tapname);
	if (id < 0) id = proto_named(c->abbr);
	const int dense = id < 0 ? -1 : packetide_hfid_to_dense(id);
	return dense < 0 || dense >= g_num_protos || g_proto_bm[dense] != NULL;
}

/* What protocols have such statistics: "SOME/IP Messages", "HTTP / Requests" and the like. */
static void send_kinds(uint32_t req)
{
	static const char *const titles[] = { "Name", "Seen" };
	static const uint8_t kinds[] = { PI_CELL_TEXT, PI_CELL_NUMBER };
	GList *all = stats_tree_get_cfg_list();
	table_t t = { .req = req, .id = "kinds", .title = "", .columns = titles, .kinds = kinds, .n_columns = 2,
		      .all = g_list_length(all) };
	table_begin(&t);
	for (GList *l = all; l; l = l->next) {
		const stats_tree_cfg *c = l->data;
		table_row(&t, 0, c->abbr, 0);
		put_str(t.b, c->title);
		put_u64(t.b, kind_seen(c));
	}
	table_end(&t);
	g_list_free(all);
}

/* ---------- capture file properties ---------- */

static char *block_text(wtap_block_t block, unsigned option)
{
	char *s = NULL;
	return wtap_block_get_string_option_value(block, option, &s) == WTAP_OPTTYPE_SUCCESS ? s : NULL;
}

typedef struct { uint32_t packets; uint64_t bytes; bool has_time; nstime_t first, last; } tally_t;

static void tally(tally_t *t, const frame_data *fd)
{
	t->packets++;
	t->bytes += fd->pkt_len;
	if (!fd->has_ts) return;
	if (!t->has_time || nstime_cmp(&fd->abs_ts, &t->first) < 0) t->first = fd->abs_ts;
	if (!t->has_time || nstime_cmp(&fd->abs_ts, &t->last) > 0) t->last = fd->abs_ts;
	t->has_time = true;
}

static void send_properties(uint32_t req)
{
	int err = 0;
	wtap *wth = cf.provider.wth;
	buf_t *b = msg_begin(PI_MSG_PROPERTIES);
	put_u32(b, req);
	put_str(b, wtap_file_type_subtype_description(cf.cd_t));
	put_str(b, wtap_encap_description(wtap_file_encap(wth)));
	const ws_compression_type packed = wtap_get_compression_type(wth);
	put_str(b, packed == WS_FILE_UNCOMPRESSED ? "" : ws_compression_type_description(packed));
	put_u64(b, (uint64_t)MAX(wtap_file_size(wth, &err), 0));
	put_u32(b, (uint32_t)wtap_snapshot_length(wth));
	tally_t all[3] = { 0 }; /* everything, displayed, marked */
	unsigned next = 0;
	for (uint32_t fn = 1; fn <= cf.count; fn++) {
		const frame_data *fd = frame_data_sequence_find(cf.provider.frames, fn);
		if (!fd) continue;
		tally(&all[0], fd);
		if (user_marked(fn)) tally(&all[2], fd);
		if (g_view.frames) {
			if (next >= g_view.len || g_array_index(g_view.frames, uint32_t, next) != fn) continue;
			next++;
		}
		tally(&all[1], fd);
	}
	for (int i = 0; i < 3; i++) {
		put_u32(b, all[i].packets);
		put_u64(b, all[i].bytes);
		put_u8(b, all[i].has_time);
		put_u64(b, (uint64_t)((int64_t)all[i].first.secs * 1000000000 + all[i].first.nsecs));
		put_u64(b, (uint64_t)((int64_t)all[i].last.secs * 1000000000 + all[i].last.nsecs));
	}
	const unsigned sections = wtap_file_get_num_shbs(wth);
	put_u32(b, sections);
	for (unsigned i = 0; i < sections; i++) {
		wtap_block_t shb = wtap_file_get_shb(wth, i);
		put_str(b, block_text(shb, OPT_SHB_HARDWARE));
		put_str(b, block_text(shb, OPT_SHB_OS));
		put_str(b, block_text(shb, OPT_SHB_USERAPPL));
		const size_t pos = b->len;
		uint32_t n = 0;
		char *text = NULL;
		put_u32(b, 0);
		while (wtap_block_get_nth_string_option_value(shb, OPT_COMMENT, n, &text) == WTAP_OPTTYPE_SUCCESS) {
			put_str(b, text);
			n++;
		}
		put_u32_at(b, pos, n);
	}
	wtapng_iface_descriptions_t *idb = wtap_file_get_idb_info(wth);
	put_u32(b, idb->interface_data->len);
	for (unsigned i = 0; i < idb->interface_data->len; i++) {
		wtap_block_t block = g_array_index(idb->interface_data, wtap_block_t, i);
		const wtapng_if_descr_mandatory_t *m = wtap_block_get_mandatory_data(block);
		if_filter_opt_t filter;
		const bool has_filter = wtap_block_get_if_filter_option_value(block, OPT_IDB_FILTER, &filter) == WTAP_OPTTYPE_SUCCESS &&
					filter.type == if_filter_pcap;
		put_str(b, block_text(block, OPT_IDB_NAME));
		put_str(b, block_text(block, OPT_IDB_DESCRIPTION));
		put_str(b, has_filter ? filter.data.filter_str : "");
		put_str(b, wtap_encap_description(m->wtap_encap));
		put_u32(b, m->snap_len);
		/* The last count of the packets lost is the whole one. */
		uint64_t lost = UINT64_MAX;
		for (unsigned k = 0; k < m->num_stat_entries; k++)
			if (wtap_block_get_uint64_option_value(g_array_index(m->interface_statistics, wtap_block_t, k),
							       OPT_ISB_IFDROP, &lost) != WTAP_OPTTYPE_SUCCESS) continue;
		put_u64(b, lost);
	}
	g_free(idb);
	msg_send(b);
}

#include "serve_sessions.c"

/* ---------- runs ---------- */

static void objects_free(gpointer p);
static void objects_send(uint32_t req, GPtrArray *all, bool displayed);

static void stats_free(stats_t *s)
{
	for (unsigned i = 0; i < s->listeners->len; i++) listen_stop(g_ptr_array_index(s->listeners, i));
	g_ptr_array_free(s->listeners, TRUE);
	if (s->talkers) g_ptr_array_free(s->talkers, TRUE);
	if (s->layers) {
		g_node_traverse(s->layers, G_PRE_ORDER, G_TRAVERSE_ALL, -1, layer_free, NULL);
		g_node_destroy(s->layers);
	}
	if (s->st) stats_tree_free(s->st);
	if (s->objects) g_ptr_array_free(s->objects, TRUE);
	if (s->experts) g_hash_table_destroy(s->experts);
	if (s->expert_list) g_ptr_array_free(s->expert_list, TRUE);
	sessions_free(s->sessions);
	g_free(s->items);
	g_free(s);
}

/* The I/O graph's interval `idx` exists from now on. */
static bool series_reach(stats_t *s, int64_t idx)
{
	if (idx < 0) return false;
	if (idx >= SERIES_ITEMS) {
		s->overflow = true;
		return false;
	}
	if (idx >= s->n_items) {
		const int n = (int)MIN(MAX(idx + 1, (int64_t)s->n_items * 2 + 256), SERIES_ITEMS);
		s->items = g_renew(io_graph_item_t, s->items, n);
		reset_io_graph_items(s->items + s->n_items, (size_t)(n - s->n_items), s->hf_index);
		s->n_items = n;
	}
	s->last_item = MAX(s->last_item, (int)idx);
	return true;
}

static void series_add(stats_t *s, packet_info *pinfo, epan_dissect_t *edt)
{
	const int64_t idx = get_io_graph_index(pinfo, (int)s->interval);
	if (series_reach(s, idx)) update_io_graph_item(s->items, (int)idx, pinfo, s->hf_index >= 0 ? edt : NULL, s->hf_index, s->unit, s->interval);
}

/* Packets or bytes of all packets, or of those displayed: nothing has to be dissected. */
static void series_quick(stats_t *s, bool displayed)
{
	packet_info pinfo;
	memset(&pinfo, 0, sizeof pinfo);
	/* Time runs from the first packet, as in Wireshark's graphs, whatever the time references. */
	const frame_data *first = cf.count ? frame_data_sequence_find(cf.provider.frames, 1) : NULL;
	const uint32_t n = displayed && g_view.frames ? g_view.len : cf.count;
	for (uint32_t i = 0; i < n; i++) {
		const uint32_t fn = displayed && g_view.frames ? g_array_index(g_view.frames, uint32_t, i) : i + 1;
		frame_data *fd = skipped_visited(fn) ? NULL : frame_data_sequence_find(cf.provider.frames, fn);
		if (!fd) continue;
		pinfo.fd = fd;
		pinfo.num = fn;
		nstime_set_zero(&pinfo.rel_ts);
		if (fd->has_ts && first && first->has_ts) nstime_delta(&pinfo.rel_ts, &fd->abs_ts, &first->abs_ts);
		series_add(s, &pinfo, NULL);
	}
}

static void send_series(uint32_t req, const stats_t *s)
{
	buf_t *b = msg_begin(PI_MSG_STATS_SERIES);
	put_u32(b, req);
	put_u32(b, s->interval);
	put_u32(b, (uint32_t)(s->last_item + 1));
	const size_t pos = b->len;
	uint32_t n = 0;
	put_u32(b, 0);
	for (int i = 0; i <= s->last_item; i++) {
		const io_graph_item_t *it = &s->items[i];
		if (it->frames == 0 && it->fields == 0) continue;
		put_u32(b, (uint32_t)i);
		put_f64(b, get_io_graph_item(s->items, s->unit, i, s->hf_index, &cf, (int)s->interval, s->last_item, false));
		put_u32(b, it->first_frame_in_invl);
		n++;
	}
	put_u32_at(b, pos, n);
	msg_send(b);
}

/* A packet of the run has been dissected, and passes. */
static void stats_packet(stats_t *s, epan_dissect_t *edt, const frame_data *fd)
{
	s->packets++;
	s->bytes += fd->pkt_len;
	if (fd->has_ts) {
		const double at = nstime_to_sec(&fd->abs_ts);
		if (!s->has_time || at < s->first_time) s->first_time = at;
		if (!s->has_time || at > s->last_time) s->last_time = at;
		s->has_time = true;
	}
	if (s->what == PI_STATS_HIERARCHY) layers_add(s, edt->tree);
	else if (s->what == PI_STATS_SERIES) series_add(s, &edt->pi, edt);
	else if (s->what == PI_STATS_SESSIONS) sessions_packet(s->sessions, s->req, edt, fd);
}

static void stats_send(uint32_t req, stats_t *s)
{
	switch (s->what) {
	case PI_STATS_HIERARCHY: {
		static const char *const titles[] = { "Protocol", "% Packets", "Packets", "% Bytes", "Bytes", "Bits/s",
			"End packets", "End bytes", "PDUs" };
		static const uint8_t kinds[] = { PI_CELL_TEXT, PI_CELL_PERCENT, PI_CELL_COUNT, PI_CELL_PERCENT, PI_CELL_BYTES,
			PI_CELL_BITRATE, PI_CELL_COUNT, PI_CELL_BYTES, PI_CELL_COUNT };
		table_t t = { .req = req, .id = "hierarchy", .title = "Protocol hierarchy", .columns = titles, .kinds = kinds,
			      .n_columns = G_N_ELEMENTS(kinds), .all = g_node_n_nodes(s->layers, G_TRAVERSE_ALL) - 1 };
		table_begin(&t);
		layers_send(s, &t, s->layers->children, 0);
		table_end(&t);
		break;
	}
	case PI_STATS_TALKERS:
		for (unsigned i = 0; i < s->talkers->len; i++) send_conversations(req, g_ptr_array_index(s->talkers, i));
		for (unsigned i = 0; i < s->talkers->len; i++) send_endpoints(req, g_ptr_array_index(s->talkers, i));
		break;
	case PI_STATS_EXPERT: send_experts(req, s); break;
	case PI_STATS_TREE: send_tree(req, s); break;
	case PI_STATS_SERIES: send_series(req, s); break;
	case PI_STATS_SESSIONS: sessions_send(s->sessions, req); break;
	case PI_STATS_OBJECTS: objects_send(req, s->objects, s->displayed); break;
	}
}
