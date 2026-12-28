/*
 * DoIP and SOME/IP sessions: part of serve_stats.c, which includes this.
 *
 * The app pairs requests with answers and finds what was lost; this only sends it the start of
 * every message of these protocols, as the dissectors found them (put together, decrypted), and
 * the names the user's profile has for their numbers.
 */

#define SESSIONS_FLUSH (256u * 1024)

enum { SES_DOIP, SES_UDS, SES_SOMEIP, SES_SD, SES_KINDS };

/* How much of a message is sent. Service discovery needs all of it: its entries and options. */
static const uint32_t ses_most[SES_KINDS] = { 32, 72, 20, 4096 };

/* Fields with a name for a number that is in the packet at the same place. */
typedef struct {
	const char *abbrev;
	uint8_t what;    /* PI_NAME_* */
	int8_t scope;    /* where the number of the service is from there, for names that depend on it (0: they don't) */
} ses_name_t;

static const ses_name_t ses_names[] = {
	{ "doip.source_address_name", PI_NAME_ECU, 0 },
	{ "doip.target_address_name", PI_NAME_ECU, 0 },
	{ "doip.tester_logical_address_name", PI_NAME_ECU, 0 },
	{ "someip.servicename", PI_NAME_SERVICE, 0 },
	{ "someip.methodname", PI_NAME_METHOD, -2 },
	{ "someip.clientname", PI_NAME_CLIENT, -8 },
	{ "someipsd.entry.servicename", PI_NAME_SERVICE, 0 },
	{ "someipsd.entry.eventgroupname", PI_NAME_EVENTGROUP, -10 },
};

typedef struct sessions {
	buf_t *b; /* NULL: nothing is waiting */
	size_t n_pos;
	uint32_t n;
	GHashTable *ends;  /* GBytes (address and port) -> its number, from 1 */
	GHashTable *named; /* (what << 32 | key) that were sent */
	int protos[SES_KINDS];
	int names[G_N_ELEMENTS(ses_names)];
} sessions_t;

static sessions_t *sessions_new(void)
{
	static const char *const protos[SES_KINDS] = { "doip", "uds", "someip", "someipsd" };
	sessions_t *x = g_new0(sessions_t, 1);
	for (int i = 0; i < SES_KINDS; i++) x->protos[i] = proto_registrar_get_id_byname(protos[i]);
	for (size_t i = 0; i < G_N_ELEMENTS(ses_names); i++) x->names[i] = proto_registrar_get_id_byname(ses_names[i].abbrev);
	x->ends = g_hash_table_new_full(g_bytes_hash, g_bytes_equal, (GDestroyNotify)g_bytes_unref, NULL);
	x->named = g_hash_table_new_full(g_int64_hash, g_int64_equal, g_free, NULL);
	return x;
}

static void sessions_free(sessions_t *x)
{
	if (!x) return;
	if (x->b) g_byte_array_free(x->b, TRUE);
	g_hash_table_destroy(x->ends);
	g_hash_table_destroy(x->named);
	g_free(x);
}

/* Before each packet: the tree has the protocols themselves, and these fields. */
static void sessions_prime(const sessions_t *x, epan_dissect_t *edt)
{
	epan_dissect_fake_protocols(edt, false);
	for (size_t i = 0; i < G_N_ELEMENTS(ses_names); i++)
		if (x->names[i] >= 0) epan_dissect_prime_with_hfid(edt, x->names[i]);
}

static void sessions_flush(sessions_t *x)
{
	if (!x->b) return;
	put_u32_at(x->b, x->n_pos, x->n);
	msg_send(x->b);
	x->b = NULL;
}

static buf_t *sessions_part(sessions_t *x, uint32_t req, uint8_t kind)
{
	if (!x->b) {
		x->b = msg_begin(PI_MSG_SESSIONS);
		put_u32(x->b, req);
		x->n_pos = x->b->len;
		put_u32(x->b, 0);
		x->n = 0;
	}
	x->n++;
	put_u8(x->b, kind);
	return x->b;
}

/* The number of an address and port, which are sent when they are first seen. */
static uint32_t sessions_end(sessions_t *x, uint32_t req, packet_info *pinfo, const address *a, uint32_t port)
{
	uint8_t key[8 + 32];
	const uint32_t len = MIN((uint32_t)MAX(a->len, 0), 32), type = (uint32_t)a->type;
	memcpy(key, &type, 4);
	memcpy(key + 4, &port, 4);
	if (len) memcpy(key + 8, a->data, len);
	GBytes *k = g_bytes_new(key, 8 + len);
	uint32_t id = GPOINTER_TO_UINT(g_hash_table_lookup(x->ends, k));
	if (id) {
		g_bytes_unref(k);
		return id;
	}
	id = g_hash_table_size(x->ends) + 1;
	g_hash_table_insert(x->ends, k, GUINT_TO_POINTER(id));
	buf_t *b = sessions_part(x, req, PI_PART_END);
	put_u32(b, id);
	put_str(b, address_to_str(pinfo->pool, a));
	put_u16(b, (uint16_t)port);
	return id;
}

static void sessions_names(sessions_t *x, uint32_t req, const proto_node *parent)
{
	for (const proto_node *n = parent->first_child; n; n = n->next) {
		const field_info *fi = PNODE_FINFO(n);
		for (size_t i = 0; fi && i < G_N_ELEMENTS(ses_names); i++) {
			if (fi->hfinfo->id != x->names[i]) continue;
			const ses_name_t *w = &ses_names[i];
			const int at = (int)fi->start;
			if (!fi->ds_tvb || at + w->scope < 0 || !tvb_bytes_exist(fi->ds_tvb, at, 2)) break;
			uint32_t key = tvb_get_ntohs(fi->ds_tvb, at);
			if (w->scope) key |= (uint32_t)tvb_get_ntohs(fi->ds_tvb, at + w->scope) << 16;
			const int64_t seen = (int64_t)w->what << 32 | key;
			if (g_hash_table_contains(x->named, &seen)) break;
			g_hash_table_add(x->named, g_memdup2(&seen, sizeof seen));
			const char *name = fvalue_type_ftenum(fi->value) == FT_STRING ? fvalue_get_string(fi->value) : "";
			buf_t *b = sessions_part(x, req, PI_PART_NAME);
			put_u8(b, w->what);
			put_u32(b, key);
			put_str(b, name);
			break;
		}
		if (n->first_child) sessions_names(x, req, n);
	}
}

static void sessions_packet(sessions_t *x, uint32_t req, epan_dissect_t *edt, const frame_data *fd)
{
	packet_info *pinfo = &edt->pi;
	bool begun = false;
	for (const proto_node *n = edt->tree ? edt->tree->first_child : NULL; n; n = n->next) {
		const field_info *fi = PNODE_FINFO(n);
		if (!fi || !fi->ds_tvb) continue;
		int what = 0;
		while (what < SES_KINDS && fi->hfinfo->id != x->protos[what]) what++;
		if (what == SES_KINDS) continue;
		if (!begun) {
			const uint32_t from = sessions_end(x, req, pinfo, &pinfo->src, pinfo->srcport);
			const uint32_t to = sessions_end(x, req, pinfo, &pinfo->dst, pinfo->destport);
			buf_t *b = sessions_part(x, req, PI_PART_PACKET);
			put_u32(b, fd->num);
			put_u64(b, fd->has_ts ? (uint64_t)((int64_t)fd->abs_ts.secs * 1000000000 + fd->abs_ts.nsecs) : 0);
			put_u32(b, from);
			put_u32(b, to);
			begun = true;
		}
		sessions_names(x, req, n);
		const uint32_t len = (uint32_t)MAX(fi->length, 0);
		const int left = tvb_captured_length_remaining(fi->ds_tvb, (int)fi->start);
		const uint32_t most = MIN(MIN(len, (uint32_t)MAX(left, 0)), ses_most[what]);
		buf_t *b = sessions_part(x, req, PI_PART_MESSAGE);
		put_u8(b, (uint8_t)what);
		put_u32(b, len);
		put_bytes(b, most ? tvb_get_ptr(fi->ds_tvb, (int)fi->start, (int)most) : NULL, most);
	}
	if (x->b && x->b->len > SESSIONS_FLUSH) sessions_flush(x);
}

/* What is left, and when the capture begins and ends. */
static void sessions_send(sessions_t *x, uint32_t req)
{
	int64_t at[2] = { 0, 0 };
	const frame_data *fd = NULL;
	for (uint32_t i = 1; i <= cf.count && (!fd || !fd->has_ts); i++) fd = frame_data_sequence_find(cf.provider.frames, i);
	if (fd && fd->has_ts) at[0] = (int64_t)fd->abs_ts.secs * 1000000000 + fd->abs_ts.nsecs;
	fd = NULL;
	for (uint32_t i = cf.count; i >= 1 && (!fd || !fd->has_ts); i--) fd = frame_data_sequence_find(cf.provider.frames, i);
	if (fd && fd->has_ts) at[1] = (int64_t)fd->abs_ts.secs * 1000000000 + fd->abs_ts.nsecs;
	buf_t *b = sessions_part(x, req, PI_PART_TIMES);
	put_u64(b, (uint64_t)at[0]);
	put_u64(b, (uint64_t)at[1]);
	sessions_flush(x);
}
