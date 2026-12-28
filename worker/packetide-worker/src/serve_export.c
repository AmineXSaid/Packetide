/*
 * Export: part of serve.c, which includes this.
 *
 * Packets go to a capture file as Wireshark's "Export Specified Packets" writes them, or to text
 * as its "Export Packet Dissections" does, with the same routines of libwiretap and libwireshark.
 * Both are runs (fjob_t with `export`), so that the app is answered meanwhile. A file gets its
 * name only when it is complete: a run that fails or is stopped leaves what was there alone.
 */

#include <epan/export_object.h>
#include <epan/print_stream.h>
#include <epan/secrets.h>
#include <wiretap/merge.h>
#include <wiretap/secrets-types.h>
#include <wsutil/json_dumper.h>
#include <wsutil/utf8_entities.h>

/* ---------- a capture's objects ---------- */

/* Those of one protocol, while they are collected. It may ask for one again. */
typedef struct {
	export_object_list_t list;
	const char *protocol;
	GPtrArray *entries; /* export_object_entry_t */
} objects_t;

typedef struct {
	export_object_entry_t *entry;
	const char *protocol;
} object_t;

/* object_t: what was listed last, by packet; of all packets and of those displayed */
static GArray *g_objects[2];

static void objects_add(void *data, export_object_entry_t *entry) { g_ptr_array_add(((objects_t *)data)->entries, entry); }

static export_object_entry_t *objects_get(void *data, int row)
{
	const objects_t *o = data;
	return row >= 0 && (unsigned)row < o->entries->len ? g_ptr_array_index(o->entries, row) : NULL;
}

static void objects_free(gpointer p)
{
	objects_t *o = p;
	for (unsigned i = 0; i < o->entries->len; i++) eo_free_entry(g_ptr_array_index(o->entries, i));
	g_ptr_array_free(o->entries, TRUE);
	g_free(o);
}

#define OBJECTS_GONE "The objects have to be listed again first."

typedef struct { GPtrArray *all, *listeners; const void *owner; } objects_new_t;

static bool objects_new(const void *key _U_, void *value, void *data)
{
	const objects_new_t *n = data;
	register_eo_t *eo = value;
	const export_object_gui_reset_cb reset = get_eo_reset_func(eo);
	/* What an earlier run left behind, as when Wireshark opens the window again. */
	if (reset) reset();
	objects_t *o = g_new0(objects_t, 1);
	o->list = (export_object_list_t){ objects_add, objects_get, o };
	o->protocol = proto_get_protocol_short_name(find_protocol_by_id(get_eo_proto_id(eo)));
	o->entries = g_ptr_array_new();
	listen_t *l = listen_to(get_eo_tap_listener_name(eo), n->owner, get_eo_packet_func(eo), &o->list, NULL, 0, NULL);
	if (l) g_ptr_array_add(n->listeners, l);
	g_ptr_array_add(n->all, o);
	return false;
}

static void objects_forget(bool displayed)
{
	GArray *all = g_objects[displayed];
	g_objects[displayed] = NULL;
	for (unsigned i = 0; all && i < all->len; i++) eo_free_entry(g_array_index(all, object_t, i).entry);
	if (all) g_array_free(all, TRUE);
}

static int by_packet(const void *a, const void *b)
{
	const uint32_t x = ((const object_t *)a)->entry->pkt_num, y = ((const object_t *)b)->entry->pkt_num;
	return x < y ? -1 : x > y;
}

/* Sends the list, and keeps it for EXPORT. */
static void objects_send(uint32_t req, GPtrArray *all, bool displayed)
{
	objects_forget(displayed);
	GArray *list = g_objects[displayed] = g_array_new(FALSE, FALSE, sizeof(object_t));
	for (unsigned i = 0; i < all->len; i++) {
		objects_t *o = g_ptr_array_index(all, i);
		for (unsigned k = 0; k < o->entries->len; k++) {
			const object_t one = { g_ptr_array_index(o->entries, k), o->protocol };
			g_array_append_val(list, one);
		}
		g_ptr_array_set_size(o->entries, 0);
	}
	g_array_sort(list, by_packet); /* (stable) */
	static const char *const titles[] = { "Packet", "Protocol", "Host name", "Content type", "Size", "File name" };
	static const uint8_t kinds[] = { PI_CELL_NUMBER, PI_CELL_TEXT, PI_CELL_TEXT, PI_CELL_TEXT, PI_CELL_BYTES, PI_CELL_TEXT };
	table_t t = { .req = req, .id = "objects", .title = "Objects", .columns = titles, .kinds = kinds,
		      .n_columns = G_N_ELEMENTS(kinds), .all = list->len };
	table_begin(&t);
	for (unsigned i = 0; i < list->len && i < TABLE_ROWS; i++) {
		const object_t *o = &g_array_index(list, object_t, i);
		char *filter = g_strdup_printf("frame.number == %u", o->entry->pkt_num);
		table_row(&t, 0, filter, o->entry->pkt_num);
		g_free(filter);
		put_u64(t.b, o->entry->pkt_num);
		put_str(t.b, o->protocol);
		put_str(t.b, o->entry->hostname);
		put_str(t.b, o->entry->content_type);
		put_u64(t.b, o->entry->payload_len);
		put_str(t.b, o->entry->filename);
	}
	table_end(&t);
}

/* ---------- a file being written ---------- */

typedef struct {
	uint8_t what; /* PI_EXPORT_* */
	uint8_t format; /* PI_TEXT_* */
	uint8_t flags; /* PI_EXPORT_WITH_* */
	char *path, *temp;
	FILE *fh;
	uint32_t written, left_out;
	/* packets */
	int type;
	bool compress;
	wtap_dumper *dump;
	wtap_dump_params params;
	GArray *secrets; /* the file's and one with the keys in use, the last; or NULL */
	/* text */
	ts_type time, time_before;
	GList *col_list, *col_list_before; /* prefs has them while a column is written */
	unsigned num_cols, num_cols_before;
	column_info cinfo;
	bool cols;
	json_dumper json;
	print_stream_t *stream;
	int *widths;
	bool title, apart;
	/* objects */
	uint32_t next, *picked, n_picked;
	bool folder, of_displayed;
	GHashTable *names; /* the last number a name got */
} export_t;

static char *file_error(const char *doing, int err) { return g_strdup_printf("%s: %s", doing, g_strerror(err)); }

static char *dump_error(int err, char *err_info)
{
	char *m = err_info ? g_strdup_printf("%s: %s", wtap_strerror(err), err_info) : g_strdup(wtap_strerror(err));
	g_free(err_info);
	return m;
}

/* The text's columns and time format are the app's while it is written, and only then: Wireshark
 * looks both up in its preferences. */
static void export_enter(export_t *x)
{
	if (!x->cols) return;
	x->time_before = timestamp_get_type();
	timestamp_set_type(x->time);
	x->col_list_before = prefs.col_list;
	x->num_cols_before = prefs.num_cols;
	prefs.col_list = x->col_list;
	prefs.num_cols = x->num_cols;
}

static void export_leave(export_t *x)
{
	if (!x->cols) return;
	timestamp_set_type(x->time_before);
	prefs.col_list = x->col_list_before;
	prefs.num_cols = x->num_cols_before;
}

/* (Wireshark's own function for it is private.) */
static void columns_free(gpointer p)
{
	fmt_data *c = p;
	g_free(c->title);
	g_free(c->custom_fields);
	g_free(c);
}

static void export_free(export_t *x)
{
	int err = 0;
	char *err_info = NULL;
	if (x->dump && !wtap_dump_close(x->dump, NULL, &err, &err_info)) g_free(err_info);
	if (x->what == PI_EXPORT_PACKETS) wtap_dump_params_cleanup(&x->params);
	if (x->secrets) {
		wtap_block_unref(g_array_index(x->secrets, wtap_block_t, x->secrets->len - 1));
		g_array_free(x->secrets, TRUE);
	}
	if (x->stream) destroy_print_stream(x->stream); /* closes the file */
	else if (x->fh) fclose(x->fh);
	if (x->temp) ws_unlink(x->temp);
	if (x->cols) {
		col_cleanup(&x->cinfo);
		g_list_free_full(x->col_list, columns_free);
	}
	if (x->names) g_hash_table_destroy(x->names);
	g_free(x->widths);
	g_free(x->picked);
	g_free(x->temp);
	g_free(x->path);
	g_free(x);
}

/* The columns of `format` (as gui.column.format has them) for the text. */
static char *export_columns(export_t *x, const char *format)
{
	/* Not by setting the preference: that registers the fields for columns again, under filters
	 * that use them. */
	GList *parts = prefs_get_string_list(format);
	bool ok = parts != NULL && g_list_length(parts) % 2 == 0;
	for (const GList *l = parts; ok && l; l = l->next->next) {
		fmt_data *c = g_new0(fmt_data, 1);
		c->title = g_strdup(l->data);
		c->visible = true;
		x->col_list = g_list_append(x->col_list, c);
		ok = parse_column_format(c, l->next->data);
	}
	prefs_clear_string_list(parts);
	if (!ok) {
		g_list_free_full(x->col_list, columns_free);
		x->col_list = NULL;
		return g_strdup("These columns can't be written.");
	}
	x->num_cols = g_list_length(x->col_list);
	x->cols = true;
	export_enter(x);
	build_column_format_array(&x->cinfo, (int)x->num_cols, true);
	export_leave(x);
	return NULL;
}

static bool with_details(const export_t *x) { return (x->flags & PI_EXPORT_WITH_DETAILS) != 0; }
static bool with_bytes(const export_t *x) { return (x->flags & PI_EXPORT_WITH_BYTES) != 0; }
static bool with_summary(const export_t *x) { return (x->flags & PI_EXPORT_WITH_SUMMARY) != 0; }

/* Whether its packets are written as they are, and needn't be dissected. */
static bool export_raw(const export_t *x) { return x->what == PI_EXPORT_PACKETS; }

static bool export_wants_columns(const export_t *x)
{
	return x->format == PI_TEXT_CSV || x->format == PI_TEXT_PSML || (x->format == PI_TEXT_PLAIN && with_summary(x));
}

/* One line of text, its cells as wide as they usually are. */
static void text_line(export_t *x, bool titles)
{
	GString *line = g_string_new(NULL);
	for (unsigned i = 0; i < x->cinfo.num_cols; i++) {
		const char *cell = titles ? x->cinfo.columns[i].col_title : get_column_text(&x->cinfo, (int)i);
		const int fmt = x->cinfo.columns[i].col_fmt;
		const bool right = !titles && (fmt == COL_NUMBER || fmt == COL_NUMBER_DIS);
		const bool last = i + 1 == x->cinfo.num_cols;
		g_string_append_printf(line, right ? "%*s" : "%-*s", last ? 0 : x->widths[i], cell);
		if (!last) g_string_append_c(line, ' ');
	}
	print_line(x->stream, 0, line->str);
	g_string_free(line, TRUE);
}

/* What comes before the packets. */
static char *text_begin(export_t *x)
{
	switch (x->format) {
	case PI_TEXT_PLAIN:
		x->stream = print_stream_text_stdio_new(x->fh);
		x->title = true;
		x->widths = g_new0(int, x->cinfo.num_cols);
		for (unsigned i = 0; i < x->cinfo.num_cols; i++) {
			const int title = (int)strlen(x->cinfo.columns[i].col_title);
			x->widths[i] = MAX(title, get_column_char_width(x->cinfo.columns[i].col_fmt));
		}
		break;
	case PI_TEXT_CSV:
		/* So that Excel doesn't take it for the system's own code page. */
		fputs(UTF8_BOM, x->fh);
		write_csv_column_titles_with_args(&x->cinfo, x->fh, (print_args_csv_t){ .print_utf8 = true });
		break;
	case PI_TEXT_JSON: x->json = write_json_preamble(x->fh, false); break;
	case PI_TEXT_PDML: write_pdml_preamble(x->fh, cf.filename, get_doc_dir(application_configuration_environment_prefix())); break;
	case PI_TEXT_PSML: write_psml_preamble(&x->cinfo, x->fh); break;
	case PI_TEXT_C:
	case PI_TEXT_EK: break;
	default: return g_strdup("There is no such format.");
	}
	return NULL;
}

/* The packet just dissected. */
static void text_packet(export_t *x, epan_dissect_t *edt)
{
	switch (x->format) {
	case PI_TEXT_PLAIN:
		if (x->apart) print_line(x->stream, 0, "");
		if (with_summary(x)) {
			if (x->title) text_line(x, true);
			text_line(x, false);
			x->title = with_details(x) || with_bytes(x);
		}
		if (with_details(x)) {
			if (with_summary(x)) print_line(x->stream, 0, "");
			proto_tree_print(print_dissections_expanded, with_bytes(x), edt, NULL, x->stream);
		}
		if (with_bytes(x)) {
			if (with_summary(x) || with_details(x)) print_line(x->stream, 0, "");
			print_hex_data(x->stream, edt, HEXDUMP_SOURCE_MULTI);
		}
		x->apart = with_details(x) || with_bytes(x);
		break;
	case PI_TEXT_CSV:
		write_csv_columns_with_args(edt, x->fh, (print_args_csv_t){ .print_utf8 = true, .escape_formulas = true });
		break;
	case PI_TEXT_JSON:
		write_json_proto_tree(NULL, print_dissections_expanded, with_bytes(x), edt, &x->cinfo,
				      proto_node_group_children_by_unique, &x->json);
		break;
	case PI_TEXT_PDML:
		write_pdml_proto_tree(NULL, edt, &x->cinfo, x->fh, false);
		fputc('\n', x->fh);
		break;
	case PI_TEXT_PSML: write_psml_columns(edt, x->fh, false); break;
	case PI_TEXT_C: write_carrays_hex_data(edt->pi.num, x->fh, edt); break;
	case PI_TEXT_EK: write_ek_proto_tree(NULL, false, with_bytes(x), edt, &x->cinfo, x->fh); break;
	}
	x->written++;
}

static void text_end(export_t *x)
{
	switch (x->format) {
	case PI_TEXT_JSON:
		write_json_finale(&x->json);
		break;
	case PI_TEXT_PDML: write_pdml_finale(x->fh); break;
	case PI_TEXT_PSML: write_psml_finale(x->fh); break;
	default: break;
	}
}

/* The file's secrets and a block with the TLS keys that were used, so that whoever gets the
 * packets can read them. */
static char *export_add_keys(export_t *x)
{
	char *keys = NULL;
	size_t len = 0;
	unsigned n = 0;
	if (secrets_export("TLS", &keys, &len, &n) != SECRETS_EXPORT_SUCCESS || len == 0) {
		g_free(keys);
		return g_strdup("No TLS keys are in use in this capture.");
	}
	x->secrets = g_array_new(FALSE, FALSE, sizeof(wtap_block_t));
	const GArray *had = x->params.dsbs_growing;
	if (had && had->len) g_array_append_vals(x->secrets, had->data, had->len);
	wtap_block_t block = wtap_block_create(WTAP_BLOCK_DECRYPTION_SECRETS);
	wtapng_dsb_mandatory_t *dsb = wtap_block_get_mandatory_data(block);
	dsb->secrets_type = SECRETS_TYPE_TLS;
	dsb->secrets_len = (uint32_t)len;
	dsb->secrets_data = g_memdup2(keys, len);
	g_free(keys);
	g_array_append_val(x->secrets, block);
	x->params.dsbs_growing = x->secrets;
	return NULL;
}

/* Starts the file. Returns why it can't. */
static char *export_open(export_t *x)
{
	if (files_identical(x->path, cf.filename))
		return g_strdup("This is the capture that is open. Choose another name.");
	static uint32_t n;
	x->temp = g_strdup_printf("%s.%08x-%u.part", x->path, (uint32_t)(g_get_real_time() / 1000), ++n);
	if (x->what == PI_EXPORT_PACKETS) {
		int err = 0;
		char *err_info = NULL;
		wtap_dump_params_init(&x->params, cf.provider.wth);
		/* A file with a type for each interface keeps them, also those without packets, which
		 * a type for the whole file would replace. */
		const bool each = wtap_file_encap(cf.provider.wth) == WTAP_ENCAP_PER_PACKET &&
			wtap_dump_can_write_encap(x->type, WTAP_ENCAP_PER_PACKET);
		x->params.encap = each ? WTAP_ENCAP_PER_PACKET : wtap_dump_required_file_encap_type(cf.linktypes);
		x->params.snaplen = cf.snap;
		char *why = x->flags & PI_EXPORT_WITH_KEYS ? export_add_keys(x) : NULL;
		if (!why) {
			x->dump = wtap_dump_open(x->temp, x->type, x->compress ? WS_FILE_GZIP_COMPRESSED : WS_FILE_UNCOMPRESSED,
						 &x->params, &err, &err_info);
			if (!x->dump) why = dump_error(err, err_info);
		}
		g_free(x->params.idb_inf);
		x->params.idb_inf = NULL;
		if (!why) wtap_dump_set_addrinfo_list(x->dump, get_addrinfo_list());
		return why;
	}
	x->fh = ws_fopen(x->temp, "wb");
	if (!x->fh) return file_error("The file can't be written", errno);
	setvbuf(x->fh, NULL, _IOFBF, 1 << 20);
	return x->what == PI_EXPORT_TEXT ? text_begin(x) : NULL;
}

/* Gives the finished file its name. Returns why it can't. */
static char *export_close(export_t *x)
{
	char *why = NULL;
	if (x->dump) {
		int err = 0;
		char *err_info = NULL;
		if (!wtap_dump_close(x->dump, NULL, &err, &err_info)) why = dump_error(err, err_info);
		x->dump = NULL;
	} else {
		if (x->what == PI_EXPORT_TEXT) text_end(x);
		bool bad = ferror(x->fh) != 0 || fflush(x->fh) != 0;
		const int err = errno;
		if (x->stream) bad |= !destroy_print_stream(x->stream);
		else bad |= fclose(x->fh) != 0;
		x->stream = NULL;
		x->fh = NULL;
		if (bad) why = file_error("Writing the file failed", err ? err : EIO);
	}
	if (!why && ws_rename(x->temp, x->path) != 0) why = file_error("The file can't get its name", errno);
	if (!why) {
		g_free(x->temp);
		x->temp = NULL;
	}
	return why;
}

/* One packet as it is in the capture. */
static char *packet_write(export_t *x, const wtap_rec *rec, uint32_t fn)
{
	int err = 0;
	char *err_info = NULL;
	wtap_rec copy = *rec;
	copy.block_was_modified = false;
	if (wtap_dump(x->dump, &copy, &err, &err_info)) {
		x->written++;
		return NULL;
	}
	char *why = dump_error(err, err_info), *m = g_strdup_printf("Packet %u can't be written: %s", fn, why);
	g_free(why);
	return m;
}

/* The next object listed. Returns why it can't be written. */
static char *object_write(export_t *x)
{
	const uint32_t at = x->picked ? x->picked[x->next] : x->next;
	x->next++;
	const GArray *list = g_objects[x->of_displayed];
	if (!list || at >= list->len) return g_strdup(OBJECTS_GONE);
	const export_object_entry_t *e = g_array_index(list, object_t, at).entry;
	char *path = NULL;
	if (x->folder) {
		/* As tshark's --export-objects names them; what is there already stays. */
		char *name = e->filename && *e->filename ? g_strdup(e->filename) : NULL;
		if (!name) {
			const char *ext = eo_ct2ext(e->content_type);
			name = g_strdup_printf("object%u%s%s", e->pkt_num, ext ? "." : "", ext ? ext : "");
		}
		unsigned n = GPOINTER_TO_UINT(g_hash_table_lookup(x->names, name));
		do {
			g_free(path);
			GString *safe = eo_massage_str(name, EXPORT_OBJECT_MAXFILELEN, (int)n++);
			/* Neither the folder itself nor the one above. */
			if (strcmp(safe->str, ".") == 0 || strcmp(safe->str, "..") == 0) g_string_prepend_c(safe, '_');
			path = g_build_filename(x->path, safe->str, NULL);
			g_string_free(safe, TRUE);
		} while (g_file_test(path, G_FILE_TEST_EXISTS));
		g_hash_table_insert(x->names, name, GUINT_TO_POINTER(n));
	} else {
		path = g_strdup(x->path);
	}
	char *why = NULL;
	if (files_identical(path, cf.filename)) {
		why = g_strdup("This is the capture that is open. Choose another name.");
	} else {
		FILE *fh = ws_fopen(path, "wb");
		bool ok = fh != NULL;
		if (ok && e->payload_len) ok = fwrite(e->payload_data, 1, e->payload_len, fh) == e->payload_len;
		const int err = errno;
		if (fh && fclose(fh) != 0) ok = false;
		if (!ok) {
			char *doing = g_strdup_printf("%s can't be written", path);
			why = file_error(doing, err);
			g_free(doing);
		}
	}
	if (!why) x->written++;
	g_free(path);
	return why;
}

/* Writes the TLS keys that decrypted something. */
static char *keys_write(export_t *x)
{
	char *keys = NULL;
	size_t len = 0;
	unsigned n = 0;
	if (secrets_export("TLS", &keys, &len, &n) != SECRETS_EXPORT_SUCCESS || len == 0) {
		g_free(keys);
		return g_strdup("No TLS keys are in use in this capture.");
	}
	char *why = export_open(x);
	if (!why) {
		fwrite(keys, 1, len, x->fh);
		for (size_t i = 0; i < len; i++) x->written += keys[i] == '\n';
		why = export_close(x);
	}
	g_free(keys);
	return why;
}

/* The capture file formats this capture's packets can be written in, the best one first. */
static void send_formats(uint32_t req)
{
	static const char *const titles[] = { "Format", "Extension", "Can be compressed" };
	static const uint8_t kinds[] = { PI_CELL_TEXT, PI_CELL_TEXT, PI_CELL_NUMBER };
	GArray *all = wtap_get_savable_file_types_subtypes_for_file(cf.cd_t, cf.linktypes, 0, FT_SORT_BY_DESCRIPTION);
	table_t t = { .req = req, .id = "formats", .title = "Formats", .columns = titles, .kinds = kinds,
		      .n_columns = G_N_ELEMENTS(kinds), .all = all ? all->len : 0 };
	table_begin(&t);
	for (unsigned i = 0; all && i < all->len; i++) {
		const int type = g_array_index(all, int, i);
		const char *ext = wtap_default_file_extension(type);
		table_row(&t, 0, wtap_file_type_subtype_name(type), 0);
		put_str(t.b, wtap_file_type_subtype_description(type));
		put_str(t.b, ext ? ext : "");
		put_u64(t.b, wtap_dump_can_compress(type) ? 1 : 0);
	}
	table_end(&t);
	if (all) g_array_unref(all);
}

/* ---------- several captures as one ----------
 *
 * packetide-worker --serve --merge [--append] <out> <in> <in>...: a process of its own, as
 * mergecap is. What it writes to its output is why it couldn't. */

static GPtrArray *g_early_notices;

static int merge_failed(char *why)
{
	fputs(why, g_out);
	g_free(why);
	return WS_EXIT_INVALID_FILE;
}

static int merge(int argc, char *argv[])
{
	const bool append = argc > 0 && strcmp(argv[0], "--append") == 0;
	if (append) argc--, argv++;
	if (argc < 2) return merge_failed(g_strdup("There is nothing to merge."));
	const char *out = argv[0];
	for (int i = 1; i < argc; i++)
		if (files_identical(out, argv[i]))
			return merge_failed(g_strdup("This is one of the captures to merge. Choose another name."));
	const bool pcap = g_str_has_suffix(out, ".pcap");
	char *temp = g_strdup_printf("%s.%08x.part", out, (uint32_t)(g_get_real_time() / 1000));
	const bool ok = merge_files(temp, pcap ? wtap_pcap_file_type_subtype() : wtap_pcapng_file_type_subtype(),
				    (const char *const *)(argv + 1), (unsigned)(argc - 1), true, append, IDB_MERGE_MODE_ALL_SAME, 0,
				    "Packetide", application_configuration_environment_prefix(), NULL, WS_FILE_UNCOMPRESSED);
	int code = 0;
	if (!ok) {
		const bool said = g_early_notices && g_early_notices->len;
		code = merge_failed(g_strdup(said ? g_ptr_array_index(g_early_notices, 0) : "The captures can't be merged."));
	} else if (ws_rename(temp, out) != 0) {
		code = merge_failed(file_error("The file can't get its name", errno));
	}
	if (code) ws_unlink(temp);
	g_free(temp);
	return code;
}
