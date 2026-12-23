/*
 * packetide-worker --serve: one long-lived libwireshark session per capture.
 *
 * Pass 1 runs sequentially in 4,096-frame slices (visited = 0, like tshark's
 * single pass). Between slices the worker answers requests against the same
 * session (visited = 1, like Wireshark's GUI and tshark -2), so reassembly and
 * decryption state is always the full-file state.
 *
 * Protocol: packetide_ipc.h. stdout carries only protocol frames; anything
 * libwireshark prints goes to stderr.
 */
#include "config.h"
#define WS_LOG_DOMAIN LOG_DOMAIN_MAIN

#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <locale.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <signal.h>
#include <windows.h>
#else
#include <fcntl.h>
#include <signal.h>
#include <sys/mman.h>
#include <unistd.h>
#endif

#include <glib.h>

#include <ws_exit_codes.h>
#include <app/application_flavor.h>

#include <epan/addr_resolv.h>
#include <epan/cfile.h>
#include <epan/color_filters.h>
#include <epan/column-info.h>
#include <epan/column.h>
#include <epan/conversation.h>
#include <epan/conversation_filter.h>
#include <epan/dfilter/dfilter.h>
#include <epan/epan.h>
#include <epan/epan_dissect.h>
#include <epan/expert.h>
#include <epan/frame_data.h>
#include <epan/frame_data_sequence.h>
#include <epan/packet.h>
#include <epan/prefs.h>
#include <epan/prefs-int.h>
#include <epan/print.h>
#include <epan/proto.h>
#include <epan/register.h>
#include <epan/secrets.h>
#include <epan/timestamp.h>

#include <wiretap/wtap.h>
#include <wiretap/pcap-encap.h>

#include <wsutil/bits_ctz.h>
#include <wsutil/cmdarg_err.h>
#include <wsutil/file_util.h>
#include <wsutil/filesystem.h>
#include <wsutil/privileges.h>
#include <wsutil/report_message.h>
#include <wsutil/socket.h>
#include <wsutil/str_util.h>
#include <wsutil/strtoi.h>
#include <wsutil/time_util.h>
#include <wsutil/version_info.h>
#include <wsutil/wslog.h>

#include "packetide_dfilter_bridge.h"
#include "packetide_hook.h"
#include "packetide_ipc.h"

#define SLICE_FRAMES 4096u
#define FILTER_FLUSH_FRAMES 4096u

/* ---------- output ---------- */

static FILE *g_out;

typedef GByteArray buf_t;

static void put_u8(buf_t *b, uint8_t v) { g_byte_array_append(b, &v, 1); }
static void put_u16(buf_t *b, uint16_t v) { uint8_t x[2] = { (uint8_t)v, (uint8_t)(v >> 8) }; g_byte_array_append(b, x, 2); }
static void put_u32(buf_t *b, uint32_t v)
{
	uint8_t x[4] = { (uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16), (uint8_t)(v >> 24) };
	g_byte_array_append(b, x, 4);
}
static void put_bytes(buf_t *b, const void *p, uint32_t n) { put_u32(b, n); if (n) g_byte_array_append(b, p, n); }
static void put_str(buf_t *b, const char *s) { put_bytes(b, s ? s : "", s ? (uint32_t)strlen(s) : 0); }

static buf_t *msg_begin(uint8_t type)
{
	buf_t *b = g_byte_array_sized_new(256);
	put_u32(b, 0); /* patched in msg_send */
	put_u8(b, type);
	return b;
}

static void msg_send(buf_t *b)
{
	uint32_t len = b->len - 4;
	b->data[0] = (uint8_t)len;
	b->data[1] = (uint8_t)(len >> 8);
	b->data[2] = (uint8_t)(len >> 16);
	b->data[3] = (uint8_t)(len >> 24);
	if (fwrite(b->data, 1, b->len, g_out) != b->len || fflush(g_out) != 0) {
		/* The app went away: nothing left to serve. */
		exit(0);
	}
	g_byte_array_free(b, TRUE);
}

static void send_error(uint32_t req, const char *msg)
{
	buf_t *b = msg_begin(PI_MSG_ERROR);
	put_u32(b, req);
	put_str(b, msg);
	msg_send(b);
}

/* ---------- input (reader thread) ---------- */

typedef struct {
	uint8_t type;
	uint32_t req;
	uint32_t frame;
	uint64_t file_off;
	uint32_t node;
	uint32_t offset;
	char *expr;
} request_t;

static GAsyncQueue *g_requests;
static volatile gint g_cancel_req; /* req id of a cancelled ApplyFilter, or 0 */

/* Raw reads, not stdio: a thread parked in fread() holds stdin's lock and would
 * block exit()'s flush of all streams. */
static bool read_exact(void *p, size_t n)
{
	uint8_t *b = p;
	while (n > 0) {
#ifdef _WIN32
		int r = _read(0, b, n > INT_MAX ? INT_MAX : (unsigned)n);
#else
		ssize_t r = read(0, b, n);
		if (r < 0 && errno == EINTR) continue;
#endif
		if (r <= 0) return false;
		b += r;
		n -= (size_t)r;
	}
	return true;
}

static uint32_t rd_u32(const uint8_t *p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24); }
static uint64_t rd_u64(const uint8_t *p) { return (uint64_t)rd_u32(p) | ((uint64_t)rd_u32(p + 4) << 32); }

static gpointer reader_thread(gpointer data _U_)
{
	for (;;) {
		uint8_t hdr[4];
		if (!read_exact(hdr, 4)) break;
		uint32_t len = rd_u32(hdr);
		if (len == 0 || len > (64u << 20)) break;
		uint8_t *body = g_malloc(len);
		if (!read_exact(body, len)) { g_free(body); break; }
		request_t *r = g_new0(request_t, 1);
		r->type = body[0];
		const uint8_t *p = body + 1;
		size_t left = len - 1;
#define NEED(n) do { if (left < (n)) goto bad; } while (0)
		switch (r->type) {
		case PI_REQ_ADVANCE: NEED(4); r->frame = rd_u32(p); break;
		case PI_REQ_TREE:
		case PI_REQ_VALUE: {
			NEED(24); r->req = rd_u32(p); r->frame = rd_u32(p + 4); r->file_off = rd_u64(p + 8); r->node = rd_u32(p + 16);
			uint32_t n = rd_u32(p + 20); NEED(24 + (size_t)n);
			r->expr = g_strndup((const char *)p + 24, n); /* the parent's field name */
			break;
		}
		case PI_REQ_FIELD_AT:
			NEED(24); r->req = rd_u32(p); r->frame = rd_u32(p + 4); r->file_off = rd_u64(p + 8);
			r->node = rd_u32(p + 16); r->offset = rd_u32(p + 20);
			break;
		case PI_REQ_ABOUT:
		case PI_REQ_BYTES: NEED(16); r->req = rd_u32(p); r->frame = rd_u32(p + 4); r->file_off = rd_u64(p + 8); break;
		case PI_REQ_FIELDS: NEED(4); r->req = rd_u32(p); break;
		case PI_REQ_CANCEL: NEED(4); r->req = rd_u32(p); g_atomic_int_set(&g_cancel_req, (gint)r->req); break;
		case PI_REQ_CHECK_FILTER: {
			NEED(8); r->req = rd_u32(p); uint32_t n = rd_u32(p + 4); NEED(8 + (size_t)n);
			r->expr = g_strndup((const char *)p + 8, n);
			break;
		}
		case PI_REQ_APPLY_FILTER: {
			NEED(16); r->req = rd_u32(p); r->frame = rd_u32(p + 4); r->node = rd_u32(p + 8);
			uint32_t n = rd_u32(p + 12); NEED(16 + (size_t)n);
			r->expr = g_strndup((const char *)p + 16, n);
			break;
		}
		case PI_REQ_ROWS: NEED(12); r->req = rd_u32(p); r->frame = rd_u32(p + 4); r->node = rd_u32(p + 8); break;
		case PI_REQ_QUIT: break;
		default: goto bad;
		}
#undef NEED
		g_free(body);
		g_async_queue_push(g_requests, r);
		continue;
bad:
		g_free(body);
		g_free(r->expr);
		g_free(r);
		break;
	}
	/* EOF or a malformed request: the app is gone or confused; stop. */
	request_t *q = g_new0(request_t, 1);
	q->type = PI_REQ_QUIT;
	g_async_queue_push(g_requests, q);
	return NULL;
}

static void request_free(request_t *r)
{
	if (r) { g_free(r->expr); g_free(r); }
}

/* ---------- breadcrumb (crash quarantine) ---------- */

static volatile uint32_t *g_crumb;

static void breadcrumb_open(const char *path)
{
#ifdef _WIN32
	wchar_t *wpath = g_utf8_to_utf16(path, -1, NULL, NULL, NULL);
	HANDLE f = CreateFileW(wpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
			       NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
	g_free(wpath);
	if (f == INVALID_HANDLE_VALUE) return;
	HANDLE m = CreateFileMappingW(f, NULL, PAGE_READWRITE, 0, PI_BREADCRUMB_SIZE, NULL);
	CloseHandle(f);
	if (m == NULL) return;
	g_crumb = (volatile uint32_t *)MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, PI_BREADCRUMB_SIZE);
	CloseHandle(m);
#else
	int fd = open(path, O_RDWR | O_CREAT, 0600);
	if (fd < 0) return;
	if (ftruncate(fd, PI_BREADCRUMB_SIZE) != 0) { close(fd); return; }
	void *p = mmap(NULL, PI_BREADCRUMB_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	close(fd);
	if (p == MAP_FAILED) return;
	g_crumb = (volatile uint32_t *)p;
#endif
	if (g_crumb) {
		g_crumb[0] = PI_BREADCRUMB_MAGIC;
#ifdef _WIN32
		g_crumb[3] = (uint32_t)GetCurrentProcessId();
#else
		g_crumb[3] = (uint32_t)getpid();
#endif
	}
}

#ifdef _WIN32
/* abort() exits with code 3 on Windows, which is also WS_EXIT_INVALID_FILE; exit with an
 * unambiguous crash code instead (the app's is_crash knows it). */
static void abort_exit(int sig _U_) { _exit(PI_EXIT_ABORT); }
#endif

/* The capture is still being written: filters run on what's there (one pass). */
static bool g_live;

#ifdef PACKETIDE_TEST_HOOKS
/* PACKETIDE_TEST_CRASH_FRAME: crash in Pass 1 on this frame. Only in packetide-worker-test,
 * the build Packetide's tests use; the shipped worker has no such switch. */
static uint32_t g_test_crash_frame;
/* PACKETIDE_TEST_CRASH_VISIT: crash when this frame is dissected again for a tree or row. */
static uint32_t g_test_crash_visit;
/* PACKETIDE_TEST_CRASH_FROM: crash in Pass 1 on this frame and every one after it. */
static uint32_t g_test_crash_from;
#endif

static inline void breadcrumb(uint32_t phase, uint32_t frame)
{
	if (g_crumb) {
		g_crumb[2] = frame;
		g_crumb[1] = phase;
	}
#ifdef PACKETIDE_TEST_HOOKS
	if (G_UNLIKELY(frame != 0 && ((phase == 1 && (frame == g_test_crash_frame ||
						      (g_test_crash_from != 0 && frame >= g_test_crash_from))) ||
				      (phase == 2 && frame == g_test_crash_visit)))) {
		fprintf(stderr, "packetide-worker: test crash on frame %u\n", frame);
		fflush(stderr);
		abort();
	}
#endif
}

/* A deliberate stop (bad option, unreadable file): the app shouldn't restart us. */
static int deliberate_exit(int code)
{
	breadcrumb(5, 0);
	return code;
}

/* ---------- session ---------- */

static capture_file cf;
static int col_src = -1, col_dst = -1, col_proto = -1, col_info = -1;
static int hf_expert_severity = -1;
/* The fields that show the matching coloring rule, -1 when unknown. */
static const char *const COLOR_FIELDS[] = {
	"frame.coloring_rule.count", "frame.coloring_rule.name",
	"frame.coloring_rule.string", "frame.coloring_rule.disabled",
};
static int hf_color[G_N_ELEMENTS(COLOR_FIELDS)];

/* Makes the next dissection of `fd` with `edt` match the coloring rules again. A frame can
 * match another rule once the rest of the file is known (reassembly, protocols found later),
 * so Wireshark does this for the packet it shows (cf_select_packet). */
/* Which fields a dissection must build ("primed" ones) is marked in libwireshark's global
 * registry, and the mark of a field that no packet had stays there. Left alone, the fields one
 * filter asked for are built for the next one too, which can then match items it wouldn't
 * in a new process. So whoever dissects next starts with no marks. `who`: a filter's request
 * number, or one of these (no request has them). */
#define WANTS_PASS1 UINT32_MAX
#define WANTS_ROWS (UINT32_MAX - 1)
#define WANTS_TREE (UINT32_MAX - 2)

static void want_afresh(uint32_t who)
{
	static uint32_t last;
	if (who == last) return;
	last = who;
	const int n = proto_registrar_n();
	for (int i = 0; i < n; i++) {
		header_field_info *hf = proto_registrar_get_nth_or_null(i);
		if (hf) hf->ref_type = HF_REF_TYPE_NONE;
	}
}

static void recolor(epan_dissect_t *edt, frame_data *fd)
{
	if (!color_filters_used()) return;
	color_filters_prime_edt(edt);
	fd->need_colorize = 1;
}

static bool wants_color(const dfilter_t *df)
{
	for (size_t i = 0; i < G_N_ELEMENTS(COLOR_FIELDS); i++)
		if (hf_color[i] >= 0 && packetide_dfilter_tests_field(df, hf_color[i])) return true;
	return false;
}
static GHashTable *g_skip; /* quarantined frames (GUINT_TO_POINTER) */
/* Frames whose tree or filter dissection crashed: Pass 1 still dissects them (it didn't
 * crash there), but trees and filters don't. */
static GHashTable *g_skip_visited;

static bool skipped_visited(uint32_t frame)
{
	return (g_skip && g_hash_table_contains(g_skip, GUINT_TO_POINTER(frame))) ||
	       (g_skip_visited && g_hash_table_contains(g_skip_visited, GUINT_TO_POINTER(frame)));
}
/* --peek: no Pass 1; frames are dissected on their own from the offset the app sends.
 * Results lack cross-frame state and the app badges them Provisional. */
static bool g_peek;
static bool g_prune; /* --prune: skip frames Upper(F) rules out (see serve_apply) */
static bool g_index_only; /* --index-only: list the file's records, then exit */
static frame_data g_peek_fd;
static uint32_t g_emit_from = 1;
static uint32_t g_last_frame; /* --last-frame: the file ends here for us (0: at its end) */

/* Per-protocol frame bitmaps for Upper(F) pruning. */
static uint64_t **g_proto_bm;
static size_t g_bm_words;
static int g_num_protos;
static size_t g_proto_words;
static uint64_t *g_frame_bitset;

static uint32_t g_cum_bytes;
static frame_data g_ref_frame;

static epan_t *session_epan_new(void)
{
	static const struct packet_provider_funcs funcs = {
		cap_file_provider_get_frame_ts,
		cap_file_provider_get_start_ts,
		cap_file_provider_get_end_ts,
		cap_file_provider_get_interface_name,
		cap_file_provider_get_interface_description,
		NULL,
		cap_file_provider_get_process_id,
		cap_file_provider_get_process_name,
		cap_file_provider_get_process_uuid,
		cap_file_provider_get_process_path,
		cap_file_provider_get_process_cmdline,
		cap_file_provider_get_process_parent_id,
		cap_file_provider_get_process_user_id,
		cap_file_provider_get_process_user_name,
		cap_file_provider_get_process_start_time,
		cap_file_provider_find_process_info,
	};
	return epan_new(&cf.provider, &funcs);
}

static void bm_grow(size_t frame_idx)
{
	if ((frame_idx >> 6) < g_bm_words) return;
	size_t nw = g_bm_words ? g_bm_words * 2 : 1024;
	while ((frame_idx >> 6) >= nw) nw *= 2;
	for (int p = 0; p < g_num_protos; p++) {
		if (g_proto_bm[p]) {
			g_proto_bm[p] = g_renew(uint64_t, g_proto_bm[p], nw);
			memset(g_proto_bm[p] + g_bm_words, 0, (nw - g_bm_words) * sizeof(uint64_t));
		}
	}
	g_bm_words = nw;
}

static uint8_t severity_of(epan_dissect_t *edt)
{
	if (hf_expert_severity < 0 || edt->tree == NULL) return 0;
	GPtrArray *a = proto_get_finfo_ptr_array(edt->tree, hf_expert_severity);
	uint32_t best = 0;
	if (a) {
		for (unsigned i = 0; i < a->len; i++) {
			field_info *fi = g_ptr_array_index(a, i);
			uint32_t v = fvalue_get_uinteger(fi->value);
			if (v > best) best = v;
		}
	}
	return (uint8_t)((best & PI_SEVERITY_MASK) >> 20);
}

static void put_color(buf_t *b, const color_filter_t *c)
{
	put_u8(b, c ? 1 : 0);
	put_u16(b, c ? c->fg_color.red : 0); put_u16(b, c ? c->fg_color.green : 0); put_u16(b, c ? c->fg_color.blue : 0);
	put_u16(b, c ? c->bg_color.red : 0); put_u16(b, c ? c->bg_color.green : 0); put_u16(b, c ? c->bg_color.blue : 0);
}

/* The conversation of each packet of a live capture, for the marks beside its packet list: the
 * rows that say so (PI_MSG_ROWS) come once the file is complete. */
#define CONVERSATION_FRAMES 20000u
static GArray *g_live_conv; /* uint32_t per frame */

static uint32_t conversation_of(epan_dissect_t *edt, const conversation_t **c)
{
	*c = find_conversation_pinfo_ro(&edt->pi, 0);
	return *c ? (*c)->conv_index + 1 : 0;
}

static const char *col_text(int i)
{
	return i >= 0 ? cf.cinfo.columns[i].col_data : "";
}

/* Pass 1 state */
static wtap_rec g_p1_rec;
static epan_dissect_t *g_p1_edt;
static bool g_pass1_done;

/* Reads and dissects up to `limit` more frames. Returns false at end of file / error. */
static bool pass1_slice(uint32_t limit)
{
	buf_t *b = msg_begin(PI_MSG_SLICE);
	uint32_t first = cf.count + 1;
	uint32_t emit_first = 0, emitted = 0;
	size_t count_pos = 0;
	bool more = true;
	int err = 0;
	char *err_info = NULL;
	int64_t data_offset = 0;

	for (uint32_t n = 0; n < limit; n++) {
		if (g_last_frame != 0 && cf.count >= g_last_frame) {
			more = false;
			break;
		}
		/* A crash while reading isn't a frame's dissection: it can't be skipped. */
		breadcrumb(4, cf.count + 1);
		if (!wtap_read(cf.provider.wth, &g_p1_rec, &err, &err_info, &data_offset)) {
			more = false;
			break;
		}
		uint32_t framenum = cf.count + 1;
		size_t idx = framenum - 1;
		bm_grow(idx);

		frame_data fd;
		frame_data_init(&fd, framenum, &g_p1_rec, data_offset, g_cum_bytes);
		frame_data_set_before_dissect(&fd, &cf.elapsed_time, &cf.provider.ref, cf.provider.prev_dis);
		if (cf.provider.ref == &fd) {
			g_ref_frame = fd;
			cf.provider.ref = &g_ref_frame;
		}

		bool quarantined = g_skip && g_hash_table_contains(g_skip, GUINT_TO_POINTER(framenum));
		const color_filter_t *color = NULL;
		uint8_t sev = 0;
		memset(g_frame_bitset, 0, g_proto_words * sizeof(uint64_t));
		if (!quarantined) {
			breadcrumb(1, framenum);
			want_afresh(WANTS_PASS1);
			color_filters_prime_edt(g_p1_edt);
			if (hf_expert_severity >= 0) epan_dissect_prime_with_hfid(g_p1_edt, hf_expert_severity);
			fd.need_colorize = 1;
			packetide_dissect_run_captured(g_p1_edt, cf.cd_t, &g_p1_rec, &fd, &cf.cinfo,
						       g_frame_bitset, g_proto_words);
			epan_dissect_fill_in_columns(g_p1_edt, false, true);
			color = fd.color_filter;
			sev = severity_of(g_p1_edt);
		}
		if (g_live) {
			const conversation_t *c;
			uint32_t conv = quarantined ? 0 : conversation_of(g_p1_edt, &c);
			if (!g_live_conv) g_live_conv = g_array_new(FALSE, FALSE, sizeof(uint32_t));
			g_array_append_val(g_live_conv, conv);
		}

		if (framenum >= g_emit_from) {
			if (emitted == 0) {
				emit_first = framenum;
				count_pos = b->len;
				put_u32(b, emit_first);
				put_u32(b, 0);
			}
			emitted++;
			if (quarantined) {
				put_str(b, ""); put_str(b, "");
				put_str(b, "Quarantined");
				char *msg = g_strdup_printf("[Worker fault quarantined on frame #%u]", framenum);
				put_str(b, msg);
				g_free(msg);
			} else {
				put_str(b, col_text(col_src));
				put_str(b, col_text(col_dst));
				put_str(b, col_text(col_proto));
				put_str(b, col_text(col_info));
			}
			put_color(b, color);
			put_u8(b, quarantined ? (uint8_t)(PI_ERROR >> 20) : sev);
			put_u8(b, quarantined ? 1 : 0);
			size_t np_pos = b->len;
			put_u16(b, 0);
			uint16_t np = 0;
			for (size_t w = 0; w < g_proto_words; w++) {
				uint64_t word = g_frame_bitset[w];
				while (word) {
					unsigned bit = (unsigned)ws_ctz(word);
					int dense = (int)(w * 64 + bit);
					if (dense < g_num_protos) {
						put_u16(b, (uint16_t)dense);
						np++;
					}
					word &= word - 1;
				}
			}
			b->data[np_pos] = (uint8_t)np;
			b->data[np_pos + 1] = (uint8_t)(np >> 8);
		}

		for (size_t w = 0; w < g_proto_words; w++) {
			uint64_t word = g_frame_bitset[w];
			while (word) {
				unsigned bit = (unsigned)ws_ctz(word);
				int dense = (int)(w * 64 + bit);
				if (dense < g_num_protos) {
					if (!g_proto_bm[dense]) g_proto_bm[dense] = g_new0(uint64_t, g_bm_words);
					g_proto_bm[dense][idx >> 6] |= UINT64_C(1) << (idx & 63);
				}
				word &= word - 1;
			}
		}

		frame_data_set_after_dissect(&fd, &g_cum_bytes);
		cf.provider.prev_cap = cf.provider.prev_dis = frame_data_sequence_add(cf.provider.frames, &fd);
		cf.count++;
		/* A quarantined frame was never dissected: nothing to reset. */
		if (!quarantined) epan_dissect_reset(g_p1_edt);
	}
	breadcrumb(0, 0);
	(void)first;

	if (emitted > 0) {
		uint8_t *p = b->data + count_pos + 4;
		p[0] = (uint8_t)emitted; p[1] = (uint8_t)(emitted >> 8); p[2] = (uint8_t)(emitted >> 16); p[3] = (uint8_t)(emitted >> 24);
	} else {
		/* Nothing to show (replaying before --emit-from): still report progress. */
		put_u32(b, cf.count + 1);
		put_u32(b, 0);
	}
	msg_send(b);

	if (!more && err != 0) {
		char *m = g_strdup_printf("reading frame %u failed: %s%s%s", cf.count + 1, wtap_strerror(err),
					  err_info ? ": " : "", err_info ? err_info : "");
		send_error(0, m);
		g_free(m);
		g_free(err_info);
	}
	return more;
}

/* ---------- selected frame (tree + bytes) ---------- */

typedef struct {
	proto_node *node;
	uint32_t parent;
	bool has_children;
} tnode_t;

static struct {
	uint32_t frame; /* 0 = none */
	bool quarantined;
	epan_dissect_t *edt;
	wtap_rec rec;
	GArray *nodes; /* tnode_t, id = index + 1 */
} sel;

static char *read_error(uint32_t frame, int err, char *err_info)
{
	char *m = err != 0
		? g_strdup_printf("reading frame %u failed: %s%s%s", frame, wtap_strerror(err),
				  err_info ? ": " : "", err_info ? err_info : "")
		: g_strdup_printf("reading frame %u failed: no frame at that file offset", frame);
	g_free(err_info);
	return m;
}

static void flatten(proto_node *parent_node, uint32_t parent_id)
{
	for (proto_node *n = parent_node->first_child; n != NULL; n = n->next) {
		field_info *fi = PNODE_FINFO(n);
		if (fi == NULL) continue;
		if (proto_item_is_hidden(n) && !prefs.display_hidden_proto_items) continue;
		tnode_t t = { n, parent_id, false };
		g_array_append_val(sel.nodes, t);
		uint32_t id = sel.nodes->len;
		if (parent_id) g_array_index(sel.nodes, tnode_t, parent_id - 1).has_children = true;
		flatten(n, id);
	}
}

static void sel_clear(void)
{
	if (sel.edt) { epan_dissect_free(sel.edt); sel.edt = NULL; }
	if (sel.nodes) { g_array_free(sel.nodes, TRUE); sel.nodes = NULL; }
	sel.frame = 0;
}

/* Dissects `frame` with a visible tree (visited state). Returns an error message or NULL. */
static char *sel_load(uint32_t frame, uint64_t file_off)
{
	if (sel.frame == frame) return NULL;
	sel_clear();
	if (g_peek) {
		int err = 0;
		char *err_info = NULL;
		if (!wtap_seek_read(cf.provider.wth, (int64_t)file_off, &sel.rec, &err, &err_info))
			return read_error(frame, err, err_info);
		/* Each peek dissects one frame on its own: start from a fresh session so state
		 * from earlier peeks (conversations, analysis) doesn't leak into this one. The
		 * name and secrets callbacks replay what the file has given so far. */
		epan_free(cf.epan);
		cf.epan = session_epan_new();
		wtap_set_cb_new_ipv4(cf.provider.wth, add_ipv4_name);
		wtap_set_cb_new_ipv6(cf.provider.wth, (wtap_new_ipv6_callback_t)add_ipv6_name);
		wtap_set_cb_new_secrets(cf.provider.wth, secrets_wtap_callback);
		frame_data_destroy(&g_peek_fd);
		frame_data_init(&g_peek_fd, frame, &sel.rec, (int64_t)file_off, 0);
		nstime_t elapsed = NSTIME_INIT_ZERO;
		const frame_data *ref = NULL;
		frame_data_set_before_dissect(&g_peek_fd, &elapsed, &ref, NULL);
		sel.frame = frame;
		sel.quarantined = false;
		sel.nodes = g_array_new(FALSE, FALSE, sizeof(tnode_t));
		breadcrumb(2, frame);
		sel.edt = epan_dissect_new(cf.epan, true, true);
		recolor(sel.edt, &g_peek_fd);
		epan_dissect_run(sel.edt, cf.cd_t, &sel.rec, &g_peek_fd, NULL);
		breadcrumb(0, 0);
		if (sel.edt->tree) flatten((proto_node *)sel.edt->tree, 0);
		return NULL;
	}
	frame_data *fd = frame_data_sequence_find(cf.provider.frames, frame);
	if (fd == NULL) return g_strdup_printf("frame %u is not dissected yet", frame);
	sel.frame = frame;
	sel.nodes = g_array_new(FALSE, FALSE, sizeof(tnode_t));
	sel.quarantined = skipped_visited(frame);
	if (sel.quarantined) return NULL;
	int err = 0;
	char *err_info = NULL;
	if (!wtap_seek_read(cf.provider.wth, fd->file_off, &sel.rec, &err, &err_info)) {
		sel.frame = 0;
		return read_error(frame, err, err_info);
	}
	breadcrumb(2, frame);
	want_afresh(WANTS_TREE);
	sel.edt = epan_dissect_new(cf.epan, true, true);
	recolor(sel.edt, fd);
	epan_dissect_run(sel.edt, cf.cd_t, &sel.rec, fd, NULL);
	breadcrumb(0, 0);
	if (sel.edt->tree) flatten((proto_node *)sel.edt->tree, 0);
	return NULL;
}

/* Node ids come from an earlier dissection of this frame. If dissecting it again numbered
 * the tree differently, the id names another field now: say so rather than answer about the
 * wrong one. */
static bool same_node(const request_t *r)
{
	if (r->node == 0 || sel.quarantined || !r->expr || !r->expr[0]) return true;
	const char *now = NULL;
	if (r->node <= sel.nodes->len) {
		field_info *pf = PNODE_FINFO(g_array_index(sel.nodes, tnode_t, r->node - 1).node);
		now = pf && pf->hfinfo ? pf->hfinfo->abbrev : "";
	}
	if (now != NULL && strcmp(now, r->expr) == 0) return true;
	send_error(r->req, "the packet's tree changed since it was shown; select the packet again");
	return false;
}

/* The field's whole value, as Wireshark's Copy > Value gives it. A field that is only a
 * label (FT_NONE, text) gives its text. */
static void serve_value(const request_t *r)
{
	char *e = sel_load(r->frame, r->file_off);
	if (e) { send_error(r->req, e); g_free(e); return; }
	if (!same_node(r)) return;
	if (sel.quarantined || r->node == 0 || r->node > sel.nodes->len) { send_error(r->req, "no such field"); return; }
	field_info *fi = PNODE_FINFO(g_array_index(sel.nodes, tnode_t, r->node - 1).node);
	char *v = NULL;
	if (fi->hfinfo->type == FT_NONE) {
		if (fi->rep) {
			v = g_strdup(fi->rep->representation);
		} else {
			char label[ITEM_LABEL_LENGTH];
			proto_item_fill_label(fi, label, NULL);
			v = g_strdup(label);
		}
	} else {
		v = get_node_field_value(fi, sel.edt);
	}
	if (v == NULL) { send_error(r->req, "the field has no value"); return; }
	buf_t *b = msg_begin(PI_MSG_VALUE);
	put_u32(b, r->req);
	put_str(b, v);
	char *filter = proto_construct_match_selected_string(fi, sel.edt);
	put_str(b, filter);
	wmem_free(NULL, filter);
	msg_send(b);
	g_free(v);
}

/* The packets the tree refers to ("Response in", "ACK to"), hidden items included, as the
 * packet list of Wireshark marks them (ProtoTree's foreachTreeNode). */
static uint32_t put_related(buf_t *b, const proto_node *parent)
{
	uint32_t n = 0;
	for (const proto_node *c = parent->first_child; c != NULL; c = c->next) {
		const field_info *fi = PNODE_FINFO(c);
		if (fi && fi->hfinfo->type == FT_FRAMENUM) {
			put_u32(b, fvalue_get_uinteger(fi->value));
			put_u8(b, (uint8_t)GPOINTER_TO_INT(fi->hfinfo->strings));
			n++;
		}
		n += put_related(b, c);
	}
	return n;
}

/* The filter for a column's value: Wireshark's Apply as Filter on a cell. */
static void put_col_filter(buf_t *b, int col)
{
	const char *field = col >= 0 ? cf.cinfo.col_expr.col_expr[col] : NULL;
	const char *value = field && field[0] ? cf.cinfo.col_expr.col_expr_val[col] : NULL;
	if (value == NULL && (col == col_proto || col == col_info)) {
		field = col == col_proto ? "_ws.col.protocol" : "_ws.col.info";
		value = col_text(col);
	}
	if (value == NULL || value[0] == '\0') { put_str(b, ""); return; }
	const header_field_info *hf = proto_registrar_get_byname(field);
	char *v = !hf || FT_IS_STRING(hf->type) ? ws_escape_string(NULL, value, true) : wmem_strdup(NULL, value);
	char *f = g_strdup_printf("%s == %s", field, v);
	put_str(b, f);
	g_free(f);
	wmem_free(NULL, v);
}

static void put_u32_at(buf_t *b, size_t pos, uint32_t v)
{
	for (int i = 0; i < 4; i++) b->data[pos + i] = (uint8_t)(v >> (8 * i));
}

typedef struct { const char *name; char *text; dfilter_t *df; bool works; } conv_filter_t;

static void serve_about(const request_t *r)
{
	char *e = sel_load(r->frame, r->file_off);
	if (e) { send_error(r->req, e); g_free(e); return; }
	if (sel.quarantined) { send_error(r->req, "the packet was skipped"); return; }
	buf_t *b = msg_begin(PI_MSG_ABOUT);
	put_u32(b, r->req);
	put_u32(b, r->frame);
	const conversation_t *c;
	put_u32(b, conversation_of(sel.edt, &c));
	put_u32(b, c ? c->setup_frame : 0);
	put_u32(b, c ? c->last_frame : 0);
	size_t n_pos = b->len;
	put_u32(b, 0);
	uint32_t n = sel.edt->tree ? put_related(b, (const proto_node *)sel.edt->tree) : 0;
	put_u32_at(b, n_pos, n);
	/* Filters for its conversations. Wireshark's own don't all work on every packet (Ethernet's
	 * in a Linux cooked capture): only those that find this one are offered. */
	GPtrArray *convs = g_ptr_array_new();
	for (GList *l = packet_conv_filter_list; l != NULL; l = l->next) {
		const conversation_filter_t *f = l->data;
		if (!f->is_filter_valid(&sel.edt->pi, f->user_data)) continue;
		char *s = f->build_filter_string(&sel.edt->pi, f->user_data);
		if (s == NULL) continue;
		conv_filter_t *cv = g_new0(conv_filter_t, 1);
		cv->name = f->display_name;
		cv->text = s;
		df_error_t *df_err = NULL;
		if (!dfilter_compile(s, &cv->df, &df_err)) df_error_free(&df_err);
		g_ptr_array_add(convs, cv);
	}
	/* Columns need a dissection of their own: the tree's has none. */
	frame_data *fd = g_peek ? &g_peek_fd : frame_data_sequence_find(cf.provider.frames, r->frame);
	breadcrumb(2, r->frame);
	want_afresh(WANTS_ROWS);
	/* With a tree, as the rows are: a few columns read differently without one. */
	epan_dissect_t *edt = epan_dissect_new(cf.epan, true, false);
	for (unsigned i = 0; i < convs->len; i++) {
		conv_filter_t *cv = g_ptr_array_index(convs, i);
		if (cv->df) epan_dissect_prime_with_dfilter(edt, cv->df);
	}
	epan_dissect_run(edt, cf.cd_t, &sel.rec, fd, &cf.cinfo);
	for (unsigned i = 0; i < convs->len; i++) {
		conv_filter_t *cv = g_ptr_array_index(convs, i);
		cv->works = cv->df && dfilter_apply_edt(cv->df, edt);
	}
	col_fill_in(&edt->pi, true, true);
	breadcrumb(0, 0);
	put_col_filter(b, col_src);
	put_col_filter(b, col_dst);
	put_col_filter(b, col_proto);
	put_col_filter(b, col_info);
	epan_dissect_free(edt);
	n_pos = b->len;
	put_u32(b, 0);
	n = 0;
	for (unsigned i = 0; i < convs->len; i++) {
		conv_filter_t *cv = g_ptr_array_index(convs, i);
		if (cv->works) {
			put_str(b, cv->name);
			put_str(b, cv->text);
			n++;
		}
		dfilter_free(cv->df);
		g_free(cv->text);
		g_free(cv);
	}
	g_ptr_array_free(convs, true);
	put_u32_at(b, n_pos, n);
	n_pos = b->len;
	put_u32(b, 0);
	n = 0;
	if (c && g_live_conv && !g_pass1_done) {
		for (unsigned i = g_live_conv->len; i > 0 && i >= c->setup_frame && n < CONVERSATION_FRAMES; i--) {
			if (g_array_index(g_live_conv, uint32_t, i - 1) != c->conv_index + 1) continue;
			put_u32(b, i);
			n++;
		}
	}
	put_u32_at(b, n_pos, n);
	msg_send(b);
}

/* The field the byte belongs to: the last one, in tree order, that covers it, as
 * proto_find_field_from_offset has it. */
static void serve_field_at(const request_t *r)
{
	char *e = sel_load(r->frame, r->file_off);
	if (e) { send_error(r->req, e); g_free(e); return; }
	uint32_t id = 0;
	for (unsigned i = 0; !sel.quarantined && i < sel.nodes->len; i++) {
		const tnode_t *t = &g_array_index(sel.nodes, tnode_t, i);
		const field_info *fi = PNODE_FINFO(t->node);
		if (proto_item_is_hidden(t->node) || proto_item_is_generated(t->node) || !fi->ds_tvb) continue;
		if (fi->length <= 0 || r->offset < (uint32_t)fi->start ||
		    r->offset - (uint32_t)fi->start >= (uint32_t)fi->length) continue;
		if ((uint32_t)get_data_source_index_by_tvb(&sel.edt->pi, fi->ds_tvb) == r->node) id = i + 1;
	}
	uint32_t path[256];
	uint32_t n = 0;
	for (; id != 0 && n < G_N_ELEMENTS(path); id = g_array_index(sel.nodes, tnode_t, id - 1).parent)
		path[n++] = id;
	buf_t *b = msg_begin(PI_MSG_FIELD_AT);
	put_u32(b, r->req);
	put_u32(b, n);
	while (n > 0) put_u32(b, path[--n]);
	msg_send(b);
}

static void serve_tree(const request_t *r)
{
	char *e = sel_load(r->frame, r->file_off);
	if (e) { send_error(r->req, e); g_free(e); return; }
	if (!same_node(r)) return;
	buf_t *b = msg_begin(PI_MSG_TREE);
	put_u32(b, r->req);
	put_u32(b, r->frame);
	put_u32(b, r->node);
	size_t n_pos = b->len;
	put_u32(b, 0);
	uint32_t n = 0;
	if (sel.quarantined) {
		if (r->node == 0) {
			put_u32(b, 1); put_u8(b, 0); put_u8(b, (uint8_t)((PI_ERROR >> 20) << 4));
			char *m = g_strdup_printf("[Dissecting frame %u crashed the dissection engine; it was skipped]", r->frame);
			put_str(b, m); g_free(m);
			put_str(b, "_ws.quarantined");
			put_u16(b, (uint16_t)-1); put_u32(b, 0); put_u32(b, 0);
			n = 1;
		}
	} else {
		char label[ITEM_LABEL_LENGTH];
		for (unsigned i = 0; i < sel.nodes->len; i++) {
			tnode_t *t = &g_array_index(sel.nodes, tnode_t, i);
			if (t->parent != r->node) continue;
			field_info *fi = PNODE_FINFO(t->node);
			const char *lp;
			if (fi->rep) {
				lp = fi->rep->representation;
			} else {
				proto_item_fill_label(fi, label, NULL);
				lp = label;
			}
			char *gen = NULL;
			if (proto_item_is_generated(t->node)) lp = gen = g_strconcat("[", lp, "]", NULL);
			uint8_t flags = (proto_item_is_generated(t->node) ? 1 : 0) | (proto_item_is_hidden(t->node) ? 2 : 0);
			flags |= (uint8_t)(((FI_GET_FLAG(fi, PI_SEVERITY_MASK)) >> 20) << 4);
			put_u32(b, i + 1);
			put_u8(b, t->has_children ? 1 : 0);
			put_u8(b, flags);
			put_str(b, lp);
			put_str(b, fi->hfinfo ? fi->hfinfo->abbrev : "");
			int32_t ds = fi->ds_tvb ? get_data_source_index_by_tvb(&sel.edt->pi, fi->ds_tvb) : -1;
			put_u16(b, (uint16_t)(int16_t)ds);
			put_u32(b, (uint32_t)fi->start);
			put_u32(b, (uint32_t)fi->length);
			g_free(gen);
			n++;
		}
	}
	b->data[n_pos] = (uint8_t)n; b->data[n_pos + 1] = (uint8_t)(n >> 8);
	b->data[n_pos + 2] = (uint8_t)(n >> 16); b->data[n_pos + 3] = (uint8_t)(n >> 24);
	msg_send(b);
}

static void serve_bytes(const request_t *r)
{
	char *e = sel_load(r->frame, r->file_off);
	if (e) { send_error(r->req, e); g_free(e); return; }
	buf_t *b = msg_begin(PI_MSG_BYTES);
	put_u32(b, r->req);
	put_u32(b, r->frame);
	if (sel.quarantined || sel.edt == NULL) {
		/* Not dissected, but the packet's own bytes are still there to look at. */
		frame_data *fd = frame_data_sequence_find(cf.provider.frames, r->frame);
		int err = 0;
		char *err_info = NULL;
		if (fd && wtap_seek_read(cf.provider.wth, fd->file_off, &sel.rec, &err, &err_info)) {
			const uint32_t len = (uint32_t)ws_buffer_length(&sel.rec.data);
			put_u16(b, 1);
			put_str(b, "Frame");
			put_bytes(b, len ? ws_buffer_start_ptr(&sel.rec.data) : NULL, len);
		} else {
			g_free(err_info);
			put_u16(b, 0);
		}
		msg_send(b);
		return;
	}
	unsigned n = g_slist_length(sel.edt->pi.data_src);
	put_u16(b, (uint16_t)n);
	for (GSList *it = sel.edt->pi.data_src; it; it = it->next) {
		struct data_source *src = it->data;
		tvbuff_t *tvb = get_data_source_tvb(src);
		const char *name = get_data_source_name(src);
		put_str(b, name);
		unsigned len = tvb_captured_length(tvb);
		put_bytes(b, len ? tvb_get_ptr(tvb, 0, len) : NULL, len);
	}
	msg_send(b);
}

/* ---------- final rows ---------- */

/* `r->node` packet-list rows from `r->frame`, dissected with the whole file known. Pass 1
 * wrote the rows before later frames were read, so they lack what those add ("reply in",
 * reassembly, a protocol found later, another coloring rule). Wireshark dissects a row when
 * it shows it (PacketListRecord::dissect); so does this. */
static void serve_rows(const request_t *r)
{
	if (g_peek || !g_pass1_done) { send_error(r->req, "the file isn't fully dissected yet"); return; }
	if (r->frame == 0 || r->frame > cf.count) { send_error(r->req, "no such frame"); return; }
	uint32_t n = MIN(r->node, cf.count - r->frame + 1);
	n = MIN(n, SLICE_FRAMES);
	wtap_rec rec;
	wtap_rec_init(&rec, DEFAULT_INIT_BUFFER_SIZE_2048);
	epan_dissect_t *edt = epan_dissect_new(cf.epan, true, false);
	buf_t *b = msg_begin(PI_MSG_ROWS);
	put_u32(b, r->req);
	put_u32(b, r->frame);
	put_u32(b, n);
	for (uint32_t fn = r->frame; fn < r->frame + n; fn++) {
		frame_data *fd = skipped_visited(fn) ? NULL : frame_data_sequence_find(cf.provider.frames, fn);
		int err = 0;
		char *err_info = NULL;
		if (!fd || !wtap_seek_read(cf.provider.wth, fd->file_off, &rec, &err, &err_info)) {
			g_free(err_info);
			put_u8(b, 0);
			continue;
		}
		breadcrumb(2, fn);
		want_afresh(WANTS_ROWS);
		recolor(edt, fd);
		if (hf_expert_severity >= 0) epan_dissect_prime_with_hfid(edt, hf_expert_severity);
		epan_dissect_run(edt, cf.cd_t, &rec, fd, &cf.cinfo);
		epan_dissect_fill_in_columns(edt, false, true);
		put_u8(b, 1);
		put_str(b, col_text(col_src));
		put_str(b, col_text(col_dst));
		put_str(b, col_text(col_proto));
		put_str(b, col_text(col_info));
		put_color(b, fd->color_filter);
		put_u8(b, severity_of(edt));
		const conversation_t *conv;
		put_u32(b, conversation_of(edt, &conv));
		epan_dissect_reset(edt);
	}
	breadcrumb(0, 0);
	msg_send(b);
	epan_dissect_free(edt);
	wtap_rec_cleanup(&rec);
}

/* ---------- filters ---------- */

/* The first name in `df` that is only an alias of another (bootp, ssl), as a message, or
 * NULL. Wireshark shows such a filter in its "deprecated" state. */
static char *deprecated_name(dfilter_t *df)
{
	GPtrArray *a = dfilter_deprecated_tokens(df);
	if (a == NULL) return NULL;
	char *token = g_strdup(g_ptr_array_index(a, 0));
	char *dot = strchr(token, '.');
	if (dot) *dot = '\0';
	const header_field_info *hf = proto_registrar_get_byalias(token);
	char *m = hf ? g_strdup_printf("\"%s\" is an old name for \"%s\"", token, hf->abbrev)
		     : g_strdup_printf("\"%s\" is an old name", token);
	g_free(token);
	return m;
}

static void serve_check(const request_t *r)
{
	dfilter_t *df = NULL;
	df_error_t *err = NULL;
	buf_t *b = msg_begin(PI_MSG_FILTER_CHECK);
	put_u32(b, r->req);
	if (dfilter_compile(r->expr, &df, &err)) {
		put_u8(b, 1);
		put_str(b, "");
		put_u32(b, (uint32_t)-1);
		put_u32(b, 0);
		const char *warn = NULL;
		GSList *w = df ? dfilter_get_warnings(df) : NULL;
		if (w) warn = w->data;
		char *old = !warn && df ? deprecated_name(df) : NULL;
		put_str(b, old ? old : warn);
		g_free(old);
	} else {
		put_u8(b, 0);
		put_str(b, err && err->msg ? err->msg : "invalid filter");
		put_u32(b, err ? (uint32_t)(int32_t)err->loc.col_start : (uint32_t)-1);
		put_u32(b, err ? (uint32_t)err->loc.col_len : 0);
		put_str(b, "");
	}
	msg_send(b);
	if (df) dfilter_free(df);
	df_error_free(&err);
}

static void serve_fields(const request_t *r)
{
	buf_t *b = msg_begin(PI_MSG_FIELDS);
	put_u32(b, r->req);
	size_t n_pos = b->len;
	put_u32(b, 0);
	uint32_t n = 0;
	/* Large protocols register their fields when first needed. */
	proto_initialize_all_prefixes();
	void *pc = NULL;
	for (int i = proto_get_first_protocol(&pc); i != -1; i = proto_get_next_protocol(&pc)) {
		if (!proto_is_protocol_enabled(find_protocol_by_id(i))) continue;
		put_u8(b, 0);
		put_str(b, proto_get_protocol_filter_name(i));
		put_str(b, proto_get_protocol_long_name(find_protocol_by_id(i)));
		put_str(b, "Protocol");
		n++;
		void *fc = NULL;
		for (header_field_info *hf = proto_get_first_protocol_field(i, &fc); hf; hf = proto_get_next_protocol_field(i, &fc)) {
			if (hf->same_name_prev_id != -1) continue;
			put_u8(b, 1);
			put_str(b, hf->abbrev);
			put_str(b, hf->name);
			put_str(b, ftype_name(hf->type));
			n++;
		}
	}
	b->data[n_pos] = (uint8_t)n; b->data[n_pos + 1] = (uint8_t)(n >> 8);
	b->data[n_pos + 2] = (uint8_t)(n >> 16); b->data[n_pos + 3] = (uint8_t)(n >> 24);
	msg_send(b);
}

static void filter_flush(uint32_t req, GArray *matches, uint32_t scanned_to, bool caught_up)
{
	buf_t *b = msg_begin(PI_MSG_FILTER_MATCHES);
	put_u32(b, req);
	put_u32(b, scanned_to);
	put_u8(b, caught_up ? 1 : 0);
	put_u32(b, matches->len);
	for (unsigned i = 0; i < matches->len; i++) put_u32(b, g_array_index(matches, uint32_t, i));
	msg_send(b);
	g_array_set_size(matches, 0);
}

static void filter_done(uint32_t req, uint32_t scanned_to, uint32_t matched, bool cancelled, bool one_pass, const char *error)
{
	buf_t *b = msg_begin(PI_MSG_FILTER_DONE);
	put_u32(b, req);
	put_u32(b, scanned_to);
	put_u32(b, matched);
	/* bit0 cancelled; bit1 one pass: the file wasn't fully read yet (live capture), so
	 * frames were filtered without knowing what comes after them. */
	put_u8(b, (cancelled ? 1 : 0) | (one_pass ? 2 : 0));
	put_str(b, error);
	msg_send(b);
}

/*
 * A display filter run. Mirrors tshark -2 -Y: frames are visited in order; only frames
 * that pass update prev_dis / cum_bytes. It follows Pass 1: frames are filtered as soon
 * as they are dissected, and the run finishes when Pass 1 has read the whole file. In a
 * live capture it keeps following new packets until then; those were filtered in one pass,
 * so at the end the app runs the filter again over the finished file.
 *
 * What the run found out about each frame (the displayed frame before it, the bytes
 * displayed so far) goes into the frame list once the run is over, so that the packet
 * details agree with the filtered list, as in Wireshark: "Time delta from previous
 * displayed frame" is about this. An unfinished run leaves the list as it was.
 */
typedef struct {
	uint32_t req;
	dfilter_t *df;
	uint64_t *upper; /* Upper(F) frame bitmap (--prune, Pass 1 done), or NULL: no pruning */
	uint32_t upper_frames;
	bool need_cols;
	bool need_color; /* the filter tests the coloring rule */
	wtap_rec rec;
	epan_dissect_t *edt;
	frame_data ref_frame;
	const frame_data *ref;
	uint32_t ref_scan; /* frames searched for the first timestamped one */
	nstime_t elapsed;
	frame_data *prev_dis;
	uint32_t cum;
	uint32_t next; /* next frame to check */
	uint32_t selected; /* the packet ${field} references read, until they are loaded */
	bool one_pass; /* some frames were checked before the whole file was read */
	bool caught_up; /* the app knows every frame so far was checked */
	GArray *prev_nums, *cums; /* prev_dis_num and cum_bytes of frames 1.. under this filter */
	uint32_t committed; /* how many of those are in the frame list */
	uint32_t matched;
	GArray *matches;
} fjob_t;

static fjob_t *g_job;
static bool g_view_filtered; /* the frame list has a filter's prev_dis_num / cum_bytes */

/* Puts what the run knows about the frames it checked into the frame list. */
static void job_commit(fjob_t *j)
{
	if (j->df == NULL) {
		if (!g_view_filtered) return;
		uint32_t cum = 0;
		for (uint32_t fn = 1; fn <= cf.count; fn++) {
			frame_data *fd = frame_data_sequence_find(cf.provider.frames, fn);
			if (!fd) continue;
			if (fd->has_ts) fd->prev_dis_num = fn - 1;
			frame_data_set_after_dissect(fd, &cum);
		}
		g_view_filtered = false;
	} else {
		if (j->prev_nums == NULL || j->committed == j->prev_nums->len) return;
		for (; j->committed < j->prev_nums->len; j->committed++) {
			frame_data *fd = frame_data_sequence_find(cf.provider.frames, j->committed + 1);
			if (!fd) continue;
			fd->prev_dis_num = g_array_index(j->prev_nums, uint32_t, j->committed);
			fd->cum_bytes = g_array_index(j->cums, uint32_t, j->committed);
		}
		g_view_filtered = true;
	}
	sel_clear(); /* the open packet's tree may show it */
}

static void job_free(fjob_t *j)
{
	if (j->edt) epan_dissect_free(j->edt);
	wtap_rec_cleanup(&j->rec);
	g_free(j->upper);
	g_array_free(j->matches, TRUE);
	if (j->prev_nums) g_array_free(j->prev_nums, TRUE);
	if (j->cums) g_array_free(j->cums, TRUE);
	if (j->df) dfilter_free(j->df);
	g_free(j);
}

static void job_finish(fjob_t *j, bool cancelled, const char *error)
{
	if (!cancelled && !error) job_commit(j);
	if (j->matches->len) filter_flush(j->req, j->matches, j->next - 1, false);
	filter_done(j->req, j->next - 1, j->matched, cancelled, j->one_pass, error ? error : "");
	job_free(j);
}

static void serve_apply(const request_t *r)
{
	if (g_job) { /* one run at a time: a new filter replaces the old one */
		job_finish(g_job, true, NULL);
		g_job = NULL;
	}
	dfilter_t *df = NULL;
	df_error_t *derr = NULL;
	if (!dfilter_compile(r->expr, &df, &derr)) {
		filter_done(r->req, 0, 0, false, false, derr && derr->msg ? derr->msg : "invalid filter");
		df_error_free(&derr);
		return;
	}
	fjob_t *j = g_new0(fjob_t, 1);
	j->req = r->req;
	j->df = df;
	j->next = r->frame ? r->frame : 1;
	j->selected = r->node;
	if (df && j->next == 1) {
		j->prev_nums = g_array_new(FALSE, FALSE, sizeof(uint32_t));
		j->cums = g_array_new(FALSE, FALSE, sizeof(uint32_t));
	}
	j->matches = g_array_new(FALSE, FALSE, sizeof(uint32_t));
	nstime_set_zero(&j->elapsed);
	if (df) {
		/* Upper(F) comes from Pass 1 protocol bitmaps, but this run dissects frames as
		 * `tshark -2` does, where a protocol can appear only after the whole file is
		 * known (reassembly errors, out-of-order segments). Pruning is therefore opt-in
		 * (--prune) until M3 makes it sound against visited dissection. */
		if (g_prune && g_pass1_done && cf.count) {
			size_t words = (cf.count + 63) / 64;
			j->upper = g_new0(uint64_t, words);
			j->upper_frames = cf.count;
			packetide_upper_eval_bitmaps(dfilter_get_upper_spec(df), g_proto_bm, cf.count, j->upper);
		}
		j->need_cols = dfilter_requires_columns(df);
		j->need_color = wants_color(df);
		wtap_rec_init(&j->rec, DEFAULT_INIT_BUFFER_SIZE_2048);
		j->edt = epan_dissect_new(cf.epan, true, false);
	}
	g_job = j;
}

/* Gives ${field} references the values they have in the selected packet, as Wireshark does
 * when a filter is applied (cf_filter_packets) and tshark with --selected-frame. */
static void load_references(fjob_t *j)
{
	const uint32_t fn = j->selected;
	j->selected = 0;
	if (j->df == NULL || fn == 0 || fn > cf.count || skipped_visited(fn)) return;
	frame_data *fd = frame_data_sequence_find(cf.provider.frames, fn);
	int err = 0;
	char *err_info = NULL;
	if (!fd || !wtap_seek_read(cf.provider.wth, fd->file_off, &j->rec, &err, &err_info)) {
		g_free(err_info);
		return;
	}
	breadcrumb(3, fn);
	epan_dissect_prime_with_dfilter(j->edt, j->df);
	epan_dissect_run(j->edt, cf.cd_t, &j->rec, fd, j->need_cols ? &cf.cinfo : NULL);
	dfilter_load_field_references(j->df, j->edt->tree);
	epan_dissect_reset(j->edt);
	breadcrumb(0, 0);
}

static void job_note(fjob_t *j, uint32_t prev, uint32_t cum)
{
	if (j->prev_nums == NULL) return;
	g_array_append_val(j->prev_nums, prev);
	g_array_append_val(j->cums, cum);
}

/* Filters up to `budget` more dissected frames. Returns false once the run is over. */
static bool job_step(fjob_t *j, uint32_t budget)
{
	if (j->one_pass && g_pass1_done) {
		/* The capture has ended: the app starts over with the whole file known. */
		job_finish(j, false, NULL);
		return false;
	}
	if (j->df) want_afresh(j->req);
	if (j->selected) load_references(j);
	if (!g_pass1_done && j->next <= cf.count) j->one_pass = true;
	const uint32_t total = cf.count;
	if (j->df == NULL) { /* empty filter: everything matches */
		if ((uint32_t)g_atomic_int_get(&g_cancel_req) == j->req) {
			job_finish(j, true, NULL);
			return false;
		}
		for (; j->next <= total && budget > 0; j->next++, budget--) {
			g_array_append_val(j->matches, j->next);
			j->matched++;
			if (j->matches->len >= 65536) filter_flush(j->req, j->matches, j->next, false);
		}
	}
	if (!j->ref) {
		for (; j->ref_scan < total; j->ref_scan++) {
			frame_data *f0 = frame_data_sequence_find(cf.provider.frames, j->ref_scan + 1);
			if (f0 && f0->has_ts) { j->ref_frame = *f0; j->ref = &j->ref_frame; break; }
		}
	}
	frame_data *keep_prev_cap = cf.provider.prev_cap;
	char *error = NULL;
	bool cancelled = false;
	uint32_t done_here = 0;
	for (; j->df && j->next <= total && done_here < budget; j->next++, done_here++) {
		const uint32_t fn = j->next;
		const size_t idx = fn - 1;
		if ((done_here & 255) == 0 && (uint32_t)g_atomic_int_get(&g_cancel_req) == j->req) {
			cancelled = true;
			break;
		}
		if (j->upper && fn <= j->upper_frames && !((j->upper[idx >> 6] >> (idx & 63)) & 1)) {
			job_note(j, j->prev_dis ? j->prev_dis->num : 0, j->cum);
			continue;
		}
		frame_data *fd = skipped_visited(fn) ? NULL : frame_data_sequence_find(cf.provider.frames, fn);
		if (!fd) {
			job_note(j, j->prev_dis ? j->prev_dis->num : 0, j->cum);
			continue;
		}
		int err = 0;
		char *err_info = NULL;
		breadcrumb(4, fn);
		if (!wtap_seek_read(cf.provider.wth, fd->file_off, &j->rec, &err, &err_info)) {
			error = read_error(fn, err, err_info);
			break;
		}
		breadcrumb(3, fn);
		cf.provider.prev_cap = fn > 1 ? frame_data_sequence_find(cf.provider.frames, fn - 1) : NULL;
		epan_dissect_prime_with_dfilter(j->edt, j->df);
		if (j->need_color) recolor(j->edt, fd);
		/* This run sees only the frames it displays, as `tshark -2 -Y` does; the frame
		 * list keeps the unfiltered view the packet list and trees show. */
		const uint32_t keep_prev_dis = fd->prev_dis_num, keep_ref = fd->frame_ref_num;
		const uint32_t keep_cum = fd->cum_bytes;
		frame_data_set_before_dissect(fd, &j->elapsed, &j->ref, j->prev_dis);
		const uint32_t prev = fd->prev_dis_num;
		if (j->ref == fd) { j->ref_frame = *fd; j->ref = &j->ref_frame; }
		epan_dissect_run(j->edt, cf.cd_t, &j->rec, fd, j->need_cols ? &cf.cinfo : NULL);
		if (dfilter_apply_edt(j->df, j->edt)) {
			frame_data_set_after_dissect(fd, &j->cum);
			j->prev_dis = fd;
			g_array_append_val(j->matches, fn);
			j->matched++;
			if (j->matches->len >= FILTER_FLUSH_FRAMES) filter_flush(j->req, j->matches, fn, false);
		}
		job_note(j, prev, j->cum);
		epan_dissect_reset(j->edt);
		fd->prev_dis_num = keep_prev_dis;
		fd->frame_ref_num = keep_ref;
		fd->cum_bytes = keep_cum;
	}
	breadcrumb(0, 0);
	cf.provider.prev_cap = keep_prev_cap;
	if (cancelled || error || (j->next > cf.count && g_pass1_done)) {
		job_finish(j, cancelled, error);
		g_free(error);
		return false;
	}
	const bool caught_up = j->next > cf.count;
	if (caught_up) job_commit(j);
	filter_flush(j->req, j->matches, j->next - 1, caught_up);
	j->caught_up = caught_up;
	return true;
}

/* ---------- main ---------- */

static void serve_cmdarg_err(const char *fmt, va_list ap)
{
	fprintf(stderr, "packetide-worker: ");
	vfprintf(stderr, fmt, ap);
	fprintf(stderr, "\n");
}

static void serve_cmdarg_err_cont(const char *fmt, va_list ap)
{
	vfprintf(stderr, fmt, ap);
	fprintf(stderr, "\n");
}

/* ---------- what libwireshark reports to the user ----------
 *
 * It does so through a table of routines the program must register: without one, the first
 * warning (a coloring rule that no longer compiles, a bad line in a key table, a damaged
 * block in the file) is a call through NULL. */

#define MAX_NOTICES 32u
static bool g_said_hello; /* the app expects Hello first: notices before it wait */
static GPtrArray *g_early_notices;

static void send_notice(const char *text)
{
	buf_t *b = msg_begin(PI_MSG_NOTICE);
	put_str(b, text);
	msg_send(b);
}

static void notice(char *text)
{
	static unsigned n;
	fprintf(stderr, "packetide-worker: %s\n", text);
	/* The same trouble in every packet needs saying only so often. */
	if (n++ < MAX_NOTICES) {
		if (g_said_hello) {
			send_notice(text);
		} else {
			if (!g_early_notices) g_early_notices = g_ptr_array_new_with_free_func(g_free);
			g_ptr_array_add(g_early_notices, g_strdup(text));
		}
	}
	g_free(text);
}

static void report_v(const char *fmt, va_list ap)
{
	notice(ws_strdup_vprintf(fmt, ap));
}

static void report_open(const char *name, int err, bool for_writing)
{
	notice(ws_strdup_printf(file_open_error_message(err, for_writing), name));
}

static void report_read(const char *name, int err)
{
	notice(g_strdup_printf("Reading the file \"%s\" failed: %s", name, g_strerror(err)));
}

static void report_write(const char *name, int err)
{
	notice(g_strdup_printf("Writing the file \"%s\" failed: %s", name, g_strerror(err)));
}

static void report_rename(const char *from, const char *to, int err)
{
	notice(g_strdup_printf("Renaming the file \"%s\" to \"%s\" failed: %s", from, to, g_strerror(err)));
}

static void report_cfile(const char *name, int err, char *err_info)
{
	notice(g_strdup_printf("The capture file \"%s\" can't be used: %s%s%s", name, wtap_strerror(err),
			       err_info ? ": " : "", err_info ? err_info : ""));
	g_free(err_info);
}

static void report_cfile_dump_open(const char *name, int err, char *err_info, int file_type _U_)
{
	report_cfile(name, err, err_info);
}

static void report_cfile_write(const char *in _U_, const char *out, int err, char *err_info,
			       uint64_t framenum _U_, int file_type _U_)
{
	report_cfile(out, err, err_info);
}

static const struct report_message_routines REPORT_ROUTINES = {
	report_v, report_v, report_open, report_read, report_write, report_rename,
	report_cfile, report_cfile_dump_open, report_cfile, report_cfile_write, report_cfile,
};

/* The packet list's columns. The user's own (gui.column.format) may lack one of these or show
 * another kind of address in it; the app has its columns whatever the profile says. */
static char COLUMNS_PREF[] =
	"gui.column.format:\"No.\",\"%m\",\"Time\",\"%t\",\"Source\",\"%s\",\"Destination\",\"%d\","
	"\"Protocol\",\"%p\",\"Length\",\"%L\",\"Info\",\"%i\"";

/* kind: 0 the files in a folder, 1 everything below a folder, 2 one file */
typedef struct { uint8_t kind; const char *path; } config_input_t;

static unsigned pref_input(pref_t *pref, void *data)
{
	const int type = prefs_get_type(pref);
	if (type == PREF_OPEN_FILENAME || type == PREF_DIRNAME) {
		config_input_t c = { type == PREF_DIRNAME ? 0 : 2, prefs_get_string_value(pref, pref_current) };
		g_array_append_val((GArray *)data, c);
	}
	return 0;
}

static unsigned module_inputs(module_t *module, void *data)
{
	/* Not the folder the Open dialog starts in (the user's Documents) or the capture
	 * tools' temporary one: they have no part in dissection. */
	if (module != prefs_find_module("gui") && module != prefs_find_module("capture"))
		prefs_pref_foreach(module, pref_input, data);
	return 0;
}

static void send_hello(void)
{
	buf_t *b = msg_begin(PI_MSG_HELLO);
	put_u32(b, PACKETIDE_IPC_VERSION);
	char *abi = g_strdup_printf("wireshark-%s;protos=%d;ipc=%u", epan_get_version(), g_num_protos, PACKETIDE_IPC_VERSION);
	put_str(b, abi);
	g_free(abi);
	put_u32(b, (uint32_t)g_num_protos);
	for (int i = 0; i < g_num_protos; i++) put_str(b, packetide_dense_to_proto_name(i));

	/* What the session's results depend on besides the capture: the app fingerprints
	 * these for the cache key. */
	const char *env = application_configuration_environment_prefix();
	char *profile = get_profile_dir(env, get_profile_name(), false);
	config_input_t in[] = {
		/* The worker and its libraries: a rebuild invalidates the cache. */
		{ 0, get_progfile_dir() },
		{ 0, profile },
		{ 0, get_datafile_dir(env) },
		{ 1, get_plugins_pers_dir_with_version(env) },
		{ 1, get_plugins_dir_with_version(env) },
	};
	GArray *all = g_array_new(FALSE, FALSE, sizeof(config_input_t));
	g_array_append_vals(all, in, G_N_ELEMENTS(in));
	/* Files and folders the preferences name: key logs (TLS, WireGuard, SSH), key tables,
	 * dictionaries. */
	prefs_modules_foreach(prefs_get_module_tree(), module_inputs, all);
	const size_t n_pos = b->len;
	put_u32(b, 0);
	uint32_t n_in = 0;
	for (unsigned i = 0; i < all->len; i++) {
		const config_input_t *c = &g_array_index(all, config_input_t, i);
		if (!c->path || !*c->path) continue;
		put_u8(b, c->kind);
		put_str(b, c->path);
		n_in++;
	}
	b->data[n_pos] = (uint8_t)n_in; b->data[n_pos + 1] = (uint8_t)(n_in >> 8);
	g_array_free(all, TRUE);
	g_free(profile);
	msg_send(b);
	g_said_hello = true;
	for (unsigned i = 0; g_early_notices && i < g_early_notices->len; i++)
		send_notice(g_ptr_array_index(g_early_notices, i));
}

/* Requests for frames Pass 1 hasn't reached yet wait here. */
static GQueue g_pending = G_QUEUE_INIT;

static bool handle(request_t *r, uint32_t *available)
{
	switch (r->type) {
	case PI_REQ_ADVANCE:
		*available = r->frame;
		break;
	case PI_REQ_TREE:
	case PI_REQ_BYTES:
	case PI_REQ_VALUE:
	case PI_REQ_ABOUT:
	case PI_REQ_FIELD_AT:
		if (!g_peek && (r->frame == 0 || r->frame > cf.count)) {
			if (g_pass1_done || r->frame == 0) {
				send_error(r->req, "no such frame");
			} else {
				g_queue_push_tail(&g_pending, r);
				return true; /* keep */
			}
		} else if (r->type == PI_REQ_TREE) {
			serve_tree(r);
		} else if (r->type == PI_REQ_VALUE) {
			serve_value(r);
		} else if (r->type == PI_REQ_ABOUT) {
			serve_about(r);
		} else if (r->type == PI_REQ_FIELD_AT) {
			serve_field_at(r);
		} else {
			serve_bytes(r);
		}
		break;
	case PI_REQ_CHECK_FILTER: serve_check(r); break;
	case PI_REQ_FIELDS: serve_fields(r); break;
	case PI_REQ_APPLY_FILTER: serve_apply(r); break;
	case PI_REQ_ROWS: serve_rows(r); break;
	case PI_REQ_CANCEL: break; /* handled by the reader thread */
	case PI_REQ_QUIT: return false;
	}
	request_free(r);
	return true;
}

static void serve_pending(uint32_t *available)
{
	unsigned n = g_queue_get_length(&g_pending);
	for (unsigned i = 0; i < n; i++) {
		request_t *r = g_queue_pop_head(&g_pending);
		if (r->frame <= cf.count || g_pass1_done) {
			handle(r, available);
		} else {
			g_queue_push_tail(&g_pending, r);
		}
	}
}

static void le_u32(uint8_t *p, uint32_t v) { for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i)); }
static void le_u64(uint8_t *p, uint64_t v) { for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i)); }

/*
 * --index-only: the frame index of a file in a format Pass 0 doesn't read, through
 * libwiretap (packetide-core/src/wiretap_index.rs reads it). Writes "PIIDX001", then per
 * record 40 bytes, little-endian: u64 file offset (what wtap_seek_read takes), i64 secs,
 * u32 nsecs, u32 captured length, u32 length, u32 interface id, i32 link type (pcap
 * LINKTYPE_, -1 if none or not a packet), u8 flags (1 has time, 2 not a packet, 4 has an
 * interface id), u8 digits of its time's fraction, 2 zero.
 * Lengths and times are frame_data_init's, so they match what tshark shows. A read error
 * after some records ends the list with a message on stderr, as tshark keeps going.
 */
/* LINKTYPE_ for a wiretap encapsulation (libwiretap exports only the other direction). */
static int
pcap_link_type(int encap)
{
	static GHashTable *map;
	if (map == NULL) {
		map = g_hash_table_new(g_direct_hash, g_direct_equal);
		for (int dlt = 0; dlt < 512; dlt++) {
			int e = wtap_pcap_encap_to_wtap_encap(dlt);
			if (e > 0 && !g_hash_table_contains(map, GINT_TO_POINTER(e)))
				g_hash_table_insert(map, GINT_TO_POINTER(e), GINT_TO_POINTER(dlt + 1));
		}
	}
	return GPOINTER_TO_INT(g_hash_table_lookup(map, GINT_TO_POINTER(encap))) - 1;
}

static int
index_only(const char *path)
{
	int err = 0;
	char *err_info = NULL;
	wtap *wth = wtap_open_offline(path, WTAP_TYPE_AUTO, &err, &err_info, true,
				      application_configuration_environment_prefix());
	if (wth == NULL) {
		fprintf(stderr, "index error: %s%s%s\n", wtap_strerror(err), err_info ? ": " : "", err_info ? err_info : "");
		g_free(err_info);
		return deliberate_exit(WS_EXIT_INVALID_FILE);
	}
	fwrite("PIIDX001", 1, 8, g_out);
	wtap_rec rec;
	wtap_rec_init(&rec, DEFAULT_INIT_BUFFER_SIZE_2048);
	int64_t off = 0;
	uint32_t num = 0, cum = 0;
	while (wtap_read(wth, &rec, &err, &err_info, &off)) {
		frame_data fd;
		frame_data_init(&fd, ++num, &rec, off, cum);
		cum = fd.cum_bytes;
		bool packet = rec.rec_type == REC_TYPE_PACKET;
		int link = packet ? pcap_link_type(rec.rec_header.packet_header.pkt_encap) : -1;
		uint32_t iface = packet && (rec.presence_flags & WTAP_HAS_INTERFACE_ID)
			? rec.rec_header.packet_header.interface_id : 0;
		uint8_t r[40] = {0};
		le_u64(r, (uint64_t)off);
		le_u64(r + 8, (uint64_t)(int64_t)fd.abs_ts.secs);
		le_u32(r + 16, (uint32_t)fd.abs_ts.nsecs);
		le_u32(r + 20, fd.cap_len);
		le_u32(r + 24, fd.pkt_len);
		le_u32(r + 28, iface);
		le_u32(r + 32, (uint32_t)link);
		bool has_iface = packet && (rec.presence_flags & WTAP_HAS_INTERFACE_ID);
		r[36] = (uint8_t)((fd.has_ts ? 1 : 0) | (packet ? 0 : 2) | (has_iface ? 4 : 0));
		r[37] = (uint8_t)MIN(fd.tsprec, WS_TSPREC_MAX);
		if (fwrite(r, 1, sizeof r, g_out) != sizeof r) return deliberate_exit(WS_EXIT_INVALID_FILE);
		wtap_rec_reset(&rec);
	}
	wtap_rec_cleanup(&rec);
	if (err != 0) {
		fprintf(stderr, "index error: %s%s%s\n", wtap_strerror(err), err_info ? ": " : "", err_info ? err_info : "");
		g_free(err_info);
	}
	wtap_close(wth);
	if (fflush(g_out) != 0) return deliberate_exit(WS_EXIT_INVALID_FILE);
	return 0;
}

int packetide_serve_main(int argc, char *argv[]);

int
packetide_serve_main(int argc, char *argv[])
{
	const char *pcap_path = NULL;
	const char *crumb_path = NULL;
	GSList *prefs_o = NULL;
	g_skip = g_hash_table_new(g_direct_hash, g_direct_equal);
	g_skip_visited = g_hash_table_new(g_direct_hash, g_direct_equal);
	/* The breadcrumb first, so even an early failure leaves a deliberate-exit mark. */
	for (int i = 2; i + 1 < argc; i++)
		if (strcmp(argv[i], "--breadcrumb") == 0) breadcrumb_open(argv[i + 1]);

	for (int i = 2; i < argc; i++) {
		if (strcmp(argv[i], "--breadcrumb") == 0 && i + 1 < argc) {
			crumb_path = argv[++i];
			(void)crumb_path; /* opened above */
		} else if (strcmp(argv[i], "--skip") == 0 && i + 1 < argc) {
			uint32_t f;
			if (ws_strtou32(argv[++i], NULL, &f)) g_hash_table_add(g_skip, GUINT_TO_POINTER(f));
		} else if (strcmp(argv[i], "--skip-visited") == 0 && i + 1 < argc) {
			uint32_t f;
			if (ws_strtou32(argv[++i], NULL, &f)) g_hash_table_add(g_skip_visited, GUINT_TO_POINTER(f));
		} else if (strcmp(argv[i], "--live") == 0) {
			g_live = true;
		} else if (strcmp(argv[i], "--peek") == 0) {
			g_peek = true;
		} else if (strcmp(argv[i], "--prune") == 0) {
			g_prune = true;
		} else if (strcmp(argv[i], "--index-only") == 0) {
			g_index_only = true;
		} else if (strcmp(argv[i], "--emit-from") == 0 && i + 1 < argc) {
			if (!ws_strtou32(argv[++i], NULL, &g_emit_from) || g_emit_from == 0) g_emit_from = 1;
		} else if (strcmp(argv[i], "--last-frame") == 0 && i + 1 < argc) {
			if (!ws_strtou32(argv[++i], NULL, &g_last_frame)) g_last_frame = 0;
		} else if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) {
			prefs_o = g_slist_append(prefs_o, argv[++i]);
		} else if (pcap_path == NULL && argv[i][0] != '-') {
			pcap_path = argv[i];
		} else {
			fprintf(stderr, "packetide-worker --serve: unknown argument %s\n", argv[i]);
			return deliberate_exit(WS_EXIT_INVALID_OPTION);
		}
	}
	if (pcap_path == NULL) {
		fprintf(stderr, "usage: packetide-worker --serve <capture> [--breadcrumb <file>] [--skip N]... [--emit-from N] [-o pref:value]...\n");
		return deliberate_exit(WS_EXIT_INVALID_OPTION);
	}
#ifdef _WIN32
	signal(SIGABRT, abort_exit);
	_set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
#endif
#ifdef PACKETIDE_TEST_HOOKS
	const char *crash = g_getenv("PACKETIDE_TEST_CRASH_FRAME");
	if (crash) ws_strtou32(crash, NULL, &g_test_crash_frame);
	const char *visit = g_getenv("PACKETIDE_TEST_CRASH_VISIT");
	if (visit) ws_strtou32(visit, NULL, &g_test_crash_visit);
	const char *from = g_getenv("PACKETIDE_TEST_CRASH_FROM");
	if (from) ws_strtou32(from, NULL, &g_test_crash_from);
#endif

	/* Keep the protocol stream clean: stdout becomes a private fd, fd 1 -> stderr. */
#ifdef _WIN32
	_setmode(_fileno(stdin), _O_BINARY);
	int proto_fd = _dup(_fileno(stdout));
	_dup2(_fileno(stderr), _fileno(stdout));
	_setmode(proto_fd, _O_BINARY);
	g_out = _fdopen(proto_fd, "wb");
#else
	int proto_fd = dup(STDOUT_FILENO);
	dup2(STDERR_FILENO, STDOUT_FILENO);
	g_out = fdopen(proto_fd, "wb");
	signal(SIGPIPE, SIG_IGN);
#endif
	if (g_out == NULL) return deliberate_exit(WS_EXIT_INIT_FAILED);
	setvbuf(g_out, NULL, _IOFBF, 1 << 20);

#ifdef _WIN32
	setlocale(LC_ALL, ".UTF-8");
#else
	setlocale(LC_ALL, "");
#endif
	g_set_prgname("packetide-worker");
	ws_tzset();
	cmdarg_err_init(serve_cmdarg_err, serve_cmdarg_err_cont);
	ws_log_init(vcmdarg_err, "Packetide Worker");
	init_report_message("Packetide", &REPORT_ROUTINES);
	init_process_policies();
	relinquish_special_privs_perm();

	char *cfg_err = configuration_init(argv[0], "wireshark");
	if (cfg_err) { fprintf(stderr, "configuration_init: %s\n", cfg_err); g_free(cfg_err); }
	ws_init_version_info("PacketideWorker", application_flavor_name_proper(),
			     application_get_vcs_version_info, NULL, NULL);
	char *sock_err = ws_init_sockets();
	if (sock_err) { fprintf(stderr, "ws_init_sockets: %s\n", sock_err); g_free(sock_err); return deliberate_exit(WS_EXIT_INIT_FAILED); }

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	const struct file_extension_info *exts = NULL;
	unsigned n_exts = 0;
	application_file_extensions(&exts, &n_exts);
	wtap_init(true, application_configuration_environment_prefix(), exts, n_exts);
	if (g_index_only)
		return index_only(pcap_path);

	epan_app_data_t app_data;
	memset(&app_data, 0, sizeof(app_data));
	app_data.env_var_prefix = application_configuration_environment_prefix();
	app_data.col_fmt = application_columns();
	app_data.num_cols = application_num_columns();
	app_data.register_func = register_all_protocols;
	app_data.handoff_func = register_all_protocol_handoffs;
	if (!epan_init(NULL, NULL, true, &app_data)) { fprintf(stderr, "epan_init failed\n"); return deliberate_exit(WS_EXIT_INIT_FAILED); }

	e_prefs *prefs_p = epan_load_settings();
	prefs_o = g_slist_prepend(prefs_o, COLUMNS_PREF);
	for (GSList *it = prefs_o; it; it = it->next) {
		char *errmsg = NULL;
		if (prefs_set_pref((char *)it->data, &errmsg) != PREFS_SET_OK) {
			fprintf(stderr, "invalid -o %s%s%s\n", (char *)it->data, errmsg ? ": " : "", errmsg ? errmsg : "");
			g_free(errmsg);
			return deliberate_exit(WS_EXIT_INVALID_OPTION);
		}
	}
	prefs_apply_all();

	char *cerr = NULL;
	if (!color_filters_init(&cerr, NULL, application_configuration_environment_prefix())) {
		notice(g_strdup_printf("The coloring rules can't be read: %s", cerr ? cerr : "unavailable"));
		g_free(cerr);
	}
	if (!color_filters_used()) fprintf(stderr, "packetide-worker: no coloring rules loaded\n");

	packetide_hook_init();
	g_num_protos = packetide_num_protos();
	g_proto_words = packetide_bitset_words();
	g_frame_bitset = g_new0(uint64_t, g_proto_words ? g_proto_words : 1);
	g_proto_bm = g_new0(uint64_t *, g_num_protos > 0 ? g_num_protos : 1);
	hf_expert_severity = proto_registrar_get_id_byname("_ws.expert.severity");
	for (size_t i = 0; i < G_N_ELEMENTS(COLOR_FIELDS); i++)
		hf_color[i] = proto_registrar_get_id_byname(COLOR_FIELDS[i]);

	cap_file_init(&cf);
	build_column_format_array(&cf.cinfo, prefs_p->num_cols, true);
	for (unsigned i = 0; i < cf.cinfo.num_cols; i++) {
		switch (cf.cinfo.columns[i].col_fmt) {
		case COL_DEF_SRC: if (col_src < 0) col_src = (int)i; break;
		case COL_DEF_DST: if (col_dst < 0) col_dst = (int)i; break;
		case COL_PROTOCOL: if (col_proto < 0) col_proto = (int)i; break;
		case COL_INFO: if (col_info < 0) col_info = (int)i; break;
		default: break;
		}
	}

	int err = 0;
	char *err_info = NULL;
	wtap *wth = wtap_open_offline(pcap_path, WTAP_TYPE_AUTO, &err, &err_info, true,
				      application_configuration_environment_prefix());
	send_hello();
	if (wth == NULL) {
		char *m = g_strdup_printf("can't open %s: %s%s%s", pcap_path, wtap_strerror(err),
					  err_info ? ": " : "", err_info ? err_info : "");
		send_error(0, m);
		g_free(m);
		g_free(err_info);
		return deliberate_exit(WS_EXIT_INVALID_FILE);
	}
	cf.provider.wth = wth;
	cf.filename = g_strdup(pcap_path);
	cf.cd_t = wtap_file_type_subtype(wth);
	cf.open_type = WTAP_TYPE_AUTO;
	cf.snap = wtap_snapshot_length(wth);
	cf.count = 0;
	nstime_set_zero(&cf.elapsed_time);
	cf.provider.frames = new_frame_data_sequence();
	cf.epan = session_epan_new();
	/* As tshark/Wireshark do: name records and decryption secrets embedded in the file
	 * (pcapng NRB/DSB) reach the dissectors as they are read. Set after
	 * the epan session exists: setting them replays what the open already read. */
	wtap_set_cb_new_ipv4(wth, add_ipv4_name);
	wtap_set_cb_new_ipv6(wth, (wtap_new_ipv6_callback_t)add_ipv6_name);
	wtap_set_cb_new_secrets(wth, secrets_wtap_callback);

	wtap_rec_init(&g_p1_rec, DEFAULT_INIT_BUFFER_SIZE_2048);
	wtap_rec_init(&sel.rec, DEFAULT_INIT_BUFFER_SIZE_2048);
	if (!g_peek) g_p1_edt = epan_dissect_new(cf.epan, true, false); /* peek replaces cf.epan per request */

	g_requests = g_async_queue_new();
	g_thread_new("requests", reader_thread, NULL);

	uint32_t available = 0;
	bool running = true;
	while (running) {
		/* Names an external resolver has found meanwhile. */
		if (gbl_resolv_flags.network_name || gbl_resolv_flags.maxmind_geoip) host_name_lookup_process();
		/* Answer everything that's waiting before the next slice. */
		request_t *r;
		while (running && (r = g_async_queue_try_pop(g_requests)) != NULL) running = handle(r, &available);
		if (!running) break;

		const bool at_last = g_last_frame != 0 && cf.count >= g_last_frame && available != UINT32_MAX;
		const bool pass1_can_run = !g_peek && !g_pass1_done && cf.count < available && !at_last;
		if (g_job && (uint32_t)g_atomic_int_get(&g_cancel_req) == g_job->req) {
			job_finish(g_job, true, NULL);
			g_job = NULL;
		}
		/* A filter needs the whole file dissected first, as `tshark -2` does: reassembly
		 * and conversation state for a frame can come from frames after it. It waits for
		 * Pass 1, unless the capture is live and Pass 1 can't go further now:
		 * then it filters what there is and says it was one pass. */
		const bool job_may_run = g_pass1_done || (g_live && !pass1_can_run);
		/* A live run that has caught up has nothing to do until more frames come. */
		const bool job_idle = g_job && g_job->caught_up && g_job->next > cf.count && !g_pass1_done;
		if (g_job && job_may_run && !job_idle && !job_step(g_job, SLICE_FRAMES)) g_job = NULL;
		if (g_job && job_may_run && g_job->next <= cf.count) continue; /* more to filter now */

		if (pass1_can_run) {
			uint32_t want = available - cf.count;
			if (want > SLICE_FRAMES) want = SLICE_FRAMES;
			/* A live file grows: forget an earlier end-of-file before reading on. */
			wtap_cleareof(wth);
			bool more = pass1_slice(want);
			if (!more && available == UINT32_MAX) {
				g_pass1_done = true;
				/* A tree built during Pass 1 lacked what later frames add. */
				sel_clear();
				epan_dissect_free(g_p1_edt);
				g_p1_edt = NULL;
				postseq_cleanup_all_protocols();
				cf.provider.prev_dis = NULL;
				cf.provider.prev_cap = NULL;
				buf_t *b = msg_begin(PI_MSG_PASS1_DONE);
				put_u32(b, cf.count);
				msg_send(b);
			} else if (!more) {
				/* Live: the app said more frames exist but they aren't readable yet. */
				g_usleep(20000);
			}
			serve_pending(&available);
			continue;
		}
		r = g_async_queue_pop(g_requests);
		running = handle(r, &available);
	}

	if (g_job) job_free(g_job);
	sel_clear();
	if (g_p1_edt) epan_dissect_free(g_p1_edt);
	wtap_rec_cleanup(&g_p1_rec);
	wtap_rec_cleanup(&sel.rec);
	free_frame_data_sequence(cf.provider.frames);
	wtap_close(wth);
	epan_free(cf.epan);
	col_cleanup(&cf.cinfo);
	packetide_hook_cleanup();
	epan_cleanup();
	wtap_cleanup();
	free_progdirs();
	ws_cleanup_sockets();
	fflush(g_out);
	return 0;
}
