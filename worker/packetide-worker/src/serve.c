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
#include <epan/decode_as.h>
#include <epan/dfilter/dfilter.h>
#include <epan/epan.h>
#include <epan/epan_dissect.h>
#include <epan/expert.h>
#include <epan/follow.h>
#include <epan/frame_data.h>
#include <epan/frame_data_sequence.h>
#include <epan/packet.h>
#include <epan/prefs.h>
#include <epan/prefs-int.h>
#include <epan/print.h>
#include <epan/proto.h>
#include <epan/proto_data.h>
#include <epan/register.h>
#include <epan/secrets.h>
#include <epan/tap.h>
#include <epan/timestamp.h>
#include <epan/uat-int.h>

#include <ui/decode_as_utils.h>

#include <wiretap/wtap.h>
#include <wiretap/pcap-encap.h>

#include <wsutil/bits_count_ones.h>
#include <wsutil/bits_ctz.h>
#include <wsutil/cmdarg_err.h>
#include <wsutil/file_util.h>
#include <wsutil/filesystem.h>
#include <wsutil/privileges.h>
#include <wsutil/regex.h>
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
#define SLICE_LEAST 512u /* Pass 1 gets this far between requests */
/* How long filters and the index work before looking for requests, and how often a filter
 * reports (its first match goes out at once). In microseconds. */
#define STEP_US 4000
#define FLUSH_US 25000
#define FLUSH_MATCHES 65536u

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
	uint8_t *blob; /* PI_REQ_PROTOS: its protocol sets; PI_REQ_MARK: its runs of frames */
	uint32_t blob_len;
} request_t;

static GAsyncQueue *g_requests;
/* The runs cancelled last, by request number (0: none). Two can be under way, and the app may
 * cancel some that are over already. */
#define CANCELS 16
static volatile gint g_cancelled[CANCELS];

static bool cancelled(uint32_t req)
{
	for (int i = 0; i < CANCELS; i++)
		if ((uint32_t)g_atomic_int_get(&g_cancelled[i]) == req) return true;
	return false;
}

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
		case PI_REQ_DECODE_AS:
		case PI_REQ_BYTES: NEED(16); r->req = rd_u32(p); r->frame = rd_u32(p + 4); r->file_off = rd_u64(p + 8); break;
		case PI_REQ_FIELDS: NEED(4); r->req = rd_u32(p); break;
		case PI_REQ_CANCEL: NEED(4); {
			static unsigned at;
			r->req = rd_u32(p);
			g_atomic_int_set(&g_cancelled[at++ % CANCELS], (gint)r->req);
			break;
		}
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
		case PI_REQ_FIND: {
			NEED(22); r->req = rd_u32(p); r->frame = rd_u32(p + 4); r->file_off = rd_u32(p + 8);
			r->node = rd_u32(p + 12); r->offset = (uint32_t)p[16] | (uint32_t)p[17] << 8;
			uint32_t n = rd_u32(p + 18); NEED(22 + (size_t)n);
			r->expr = g_strndup((const char *)p + 22, n);
			break;
		}
		case PI_REQ_FIND_FIELD: {
			NEED(21); r->req = rd_u32(p); r->frame = rd_u32(p + 4); r->file_off = rd_u64(p + 8);
			r->offset = p[16];
			uint32_t n = rd_u32(p + 17); NEED(21 + (size_t)n);
			r->expr = g_strndup((const char *)p + 21, n);
			break;
		}
		case PI_REQ_FOLLOW: {
			NEED(20); r->req = rd_u32(p); r->frame = rd_u32(p + 4); r->node = rd_u32(p + 8);
			r->offset = rd_u32(p + 12);
			uint32_t n = rd_u32(p + 16); NEED(20 + (size_t)n);
			r->expr = g_strndup((const char *)p + 20, n);
			break;
		}
		case PI_REQ_STATS: {
			NEED(15); r->req = rd_u32(p); r->node = p[4]; r->offset = (uint32_t)p[5] | (uint32_t)p[6] << 8;
			r->frame = rd_u32(p + 7);
			uint32_t n = rd_u32(p + 11); NEED(19 + (size_t)n);
			r->expr = g_strndup((const char *)p + 15, n);
			uint32_t m = rd_u32(p + 15 + n); NEED(19 + (size_t)n + m);
			r->blob = (uint8_t *)g_strndup((const char *)p + 19 + n, m); /* a name */
			r->blob_len = m;
			break;
		}
		case PI_REQ_EXPORT: {
			/* node: what; offset: which, with, format and time; expr: path; blob: str name, runs */
			NEED(13); r->req = rd_u32(p); r->node = p[4]; r->offset = rd_u32(p + 5);
			uint32_t n = rd_u32(p + 9); NEED(17 + (size_t)n);
			r->expr = g_strndup((const char *)p + 13, n);
			r->blob_len = (uint32_t)(left - 13 - n);
			r->blob = g_memdup2(p + 13 + n, r->blob_len);
			uint32_t m = rd_u32(r->blob); NEED(13 + (size_t)n + 8 + m);
			r->frame = rd_u32(r->blob + 4 + m); NEED(13 + (size_t)n + 8 + m + 8 * (size_t)r->frame);
			break;
		}
		case PI_REQ_CELLS:
			NEED(5); r->req = rd_u32(p); r->node = p[4];
			r->blob_len = (uint32_t)(left - 5);
			r->blob = g_memdup2(p + 5, r->blob_len);
			break;
		case PI_REQ_MARK:
			NEED(6); r->node = p[0]; r->offset = p[1]; r->frame = rd_u32(p + 2);
			NEED(6 + 8 * (size_t)r->frame);
			r->blob_len = (uint32_t)(left - 6);
			r->blob = g_memdup2(p + 6, r->blob_len);
			break;
		case PI_REQ_ROWS: NEED(12); r->req = rd_u32(p); r->frame = rd_u32(p + 4); r->node = rd_u32(p + 8); break;
		case PI_REQ_PROTOS:
			NEED(12); r->frame = rd_u32(p); r->node = rd_u32(p + 4); r->offset = rd_u32(p + 8);
			r->blob_len = (uint32_t)(left - 12);
			r->blob = g_memdup2(p + 12, r->blob_len);
			break;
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
		g_free(r->blob);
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
	if (r) { g_free(r->expr); g_free(r->blob); g_free(r); }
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

/* Windows takes a program without a window for one nobody waits for: on a laptop it may run it
 * slower and on the slow cores to save power. `fast` tells it that somebody waits for this one.
 * Otherwise Windows decides. */
static void full_speed(bool fast)
{
#ifdef _WIN32
	static int now = -1;
	if (now == (int)fast) return;
	now = fast;
	PROCESS_POWER_THROTTLING_STATE s = {
		.Version = PROCESS_POWER_THROTTLING_CURRENT_VERSION,
		.ControlMask = fast ? PROCESS_POWER_THROTTLING_EXECUTION_SPEED : 0,
	};
	/* Windows older than 10 version 1709 can't, and doesn't slow it either. */
	SetProcessInformation(GetCurrentProcess(), ProcessPowerThrottling, &s, sizeof s);
#else
	(void)fast;
#endif
}

static bool on_battery(void)
{
#ifdef _WIN32
	static int64_t asked;
	static bool battery;
	const int64_t t = g_get_monotonic_time();
	if (asked == 0 || t - asked > G_USEC_PER_SEC) {
		SYSTEM_POWER_STATUS p;
		battery = GetSystemPowerStatus(&p) && p.ACLineStatus == 0;
		asked = t;
	}
	return battery;
#else
	return false;
#endif
}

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
/* PACKETIDE_TEST_CRASH_INDEX: crash when this frame's protocols are indexed. */
static uint32_t g_test_crash_index;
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
				      (phase == 2 && frame == g_test_crash_visit) ||
				      (phase == 6 && frame == g_test_crash_index)))) {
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
#define WANTS_INDEX (UINT32_MAX - 3)
#define WANTS_CELLS (UINT32_MAX - 4)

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

/* The columns, for a dissection that finds a packet's color but doesn't use them itself: a
 * coloring rule can test one (_ws.col.info). NULL if none does, which is quicker. */
static column_info *columns_for_rules(void)
{
	static int needed = -1;
	if (needed < 0) needed = color_filters_used() && packetide_color_filters_need_columns();
	return needed ? &cf.cinfo : NULL;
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

/* ---------- packets the user marked ----------
 *
 * Marks and time references are the app's to keep; it sends them here so that filters
 * (frame.marked) and packet details agree with them. Kept apart from the frame list, which
 * may not have got to those packets yet. */

static uint64_t *g_marked; /* a bit per frame, bit 0 is frame 1 */
static size_t g_marked_words;
static GArray *g_refs; /* the time references, uint32_t, in order; NULL: none */

static bool user_marked(uint32_t fn)
{
	const size_t w = (fn - 1) / 64;
	return w < g_marked_words && (g_marked[w] >> ((fn - 1) % 64) & 1);
}

/* How many time references are up to and including `fn`. */
static unsigned refs_until(uint32_t fn)
{
	unsigned lo = 0, hi = g_refs ? g_refs->len : 0;
	while (lo < hi) {
		const unsigned mid = lo + (hi - lo) / 2;
		if (g_array_index(g_refs, uint32_t, mid) <= fn) lo = mid + 1; else hi = mid;
	}
	return lo;
}

/* The time reference packet `fn` counts from: the last one up to it; 0 for the first packet. */
static uint32_t user_ref_at(uint32_t fn)
{
	const unsigned n = refs_until(fn);
	return n ? g_array_index(g_refs, uint32_t, n - 1) : 0;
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
/* --no-shortcuts: no protocol index, byte search or cached results: filters dissect every
 * packet (what the shortcuts are checked against). */
static bool g_shortcuts = true;
static bool g_index_only; /* --index-only: list the file's records, then exit */
static frame_data g_peek_fd;
static uint32_t g_emit_from = 1;
static uint32_t g_last_frame; /* --last-frame: the file ends here for us (0: at its end) */

/* Which frames have each protocol, for Upper(F): known for frames 1..g_indexed (see
 * index_step). */
static uint64_t **g_proto_bm;
static uint32_t g_indexed;
static bool g_index_on = true;
/* The whole index was made here: packetide_field_gates_work() has seen every packet. */
static bool g_gates_known;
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

/* Frees the list of all coloring rules the frame matches, about 100 bytes a frame, that
 * packet-frame.c keeps for its tree: whoever shows the tree colors the frame again (recolor),
 * and the rule the frame gets is in frame_data. */
static void drop_rule_list(packet_info *pinfo)
{
	static int proto = -2;
	if (proto == -2) proto = proto_get_id_by_filter_name("frame");
	wmem_list_t *rules = p_get_proto_data(wmem_file_scope(), pinfo, proto, 0);
	if (!rules) return;
	p_remove_proto_data(wmem_file_scope(), pinfo, proto, 0);
	wmem_destroy_list(rules);
	if (pinfo->fd->pfd && wmem_list_count(pinfo->fd->pfd) == 0) {
		wmem_destroy_list(pinfo->fd->pfd);
		pinfo->fd->pfd = NULL;
	}
}

/* A capture file has to be able to hold each of the capture's link types. */
static void add_link_type(int encap)
{
	for (unsigned i = 0; i < cf.linktypes->len; i++)
		if (g_array_index(cf.linktypes, int, i) == encap) return;
	g_array_append_val(cf.linktypes, encap);
}

/* Reads and dissects up to `limit` more frames. Returns false at end of file / error.
 *
 * As Wireshark does when it loads a file, this builds no protocol tree (unless a plugin asks for
 * fields) and matches no coloring rules: that would take longer than all the rest. The rows on
 * screen get their color from serve_rows, all of them from index_step. */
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
		/* Someone is waiting (rows scrolled to, a packet selected). */
		if (n >= SLICE_LEAST && n % 64 == 0 && g_async_queue_length(g_requests) > 0) break;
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

		frame_data fd;
		frame_data_init(&fd, framenum, &g_p1_rec, data_offset, g_cum_bytes);
		frame_data_set_before_dissect(&fd, &cf.elapsed_time, &cf.provider.ref, cf.provider.prev_dis);
		if (cf.provider.ref == &fd) {
			g_ref_frame = fd;
			cf.provider.ref = &g_ref_frame;
		}

		bool quarantined = g_skip && g_hash_table_contains(g_skip, GUINT_TO_POINTER(framenum));
		if (!quarantined) {
			breadcrumb(1, framenum);
			want_afresh(WANTS_PASS1);
			epan_dissect_run(g_p1_edt, cf.cd_t, &g_p1_rec, &fd, &cf.cinfo);
			epan_dissect_fill_in_columns(g_p1_edt, false, true);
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
			put_u8(b, quarantined ? 1 : 0);
		}

		if (g_p1_rec.rec_type == REC_TYPE_PACKET) add_link_type(g_p1_rec.rec_header.packet_header.pkt_encap);
		frame_data_set_after_dissect(&fd, &g_cum_bytes);
		if (user_marked(framenum)) fd.marked = 1;
		if (user_ref_at(framenum) == framenum && fd.has_ts) fd.ref_time = 1;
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

/*
 * What the last filter displayed: the "previous displayed" packet and the bytes displayed so
 * far depend on it. Kept as the list of its matches and looked up when a packet is dissected;
 * the frame list itself always has the unfiltered values.
 */
static struct {
	GArray *frames; /* uint32_t, in order; NULL: no filter */
	GArray *cums; /* uint32_t, bytes displayed up to and including each */
	unsigned len; /* a live filter's lists still grow: how much of them counts */
} g_view;

typedef struct { uint32_t prev_dis_num, cum_bytes, frame_ref_num; } fd_view_t;

static void view_apply(frame_data *fd);

/* The bytes displayed before `fn`, which is a time reference. */
static uint32_t bytes_before(uint32_t fn)
{
	if (g_view.frames == NULL) {
		const frame_data *fd = frame_data_sequence_find(cf.provider.frames, fn);
		return fd ? fd->cum_bytes - fd->pkt_len : 0;
	}
	unsigned lo = 0, hi = g_view.len;
	while (lo < hi) {
		const unsigned mid = lo + (hi - lo) / 2;
		if (g_array_index(g_view.frames, uint32_t, mid) < fn) lo = mid + 1; else hi = mid;
	}
	return lo > 0 ? g_array_index(g_view.cums, uint32_t, lo - 1) : 0;
}

/* Gives `fd` its values under the current filter and time references; fd_view_leave takes them
 * back. */
static fd_view_t fd_view_enter(frame_data *fd)
{
	const fd_view_t keep = { fd->prev_dis_num, fd->cum_bytes, fd->frame_ref_num };
	const uint32_t ref = fd->has_ts ? user_ref_at(fd->num) : 0;
	/* Before the values below replace the reference's own, if it is `fd`. */
	const uint32_t before = ref ? bytes_before(ref) : 0;
	view_apply(fd);
	if (ref) {
		fd->frame_ref_num = ref;
		fd->cum_bytes -= before;
	}
	return keep;
}

static void view_apply(frame_data *fd)
{
	if (g_view.frames == NULL) return;
	/* The number of matches before this frame. */
	unsigned lo = 0, hi = g_view.len;
	while (lo < hi) {
		const unsigned mid = lo + (hi - lo) / 2;
		if (g_array_index(g_view.frames, uint32_t, mid) < fd->num) lo = mid + 1; else hi = mid;
	}
	if (fd->has_ts) fd->prev_dis_num = lo > 0 ? g_array_index(g_view.frames, uint32_t, lo - 1) : 0;
	const bool itself = lo < g_view.len && g_array_index(g_view.frames, uint32_t, lo) == fd->num;
	fd->cum_bytes = itself ? g_array_index(g_view.cums, uint32_t, lo)
			       : lo > 0 ? g_array_index(g_view.cums, uint32_t, lo - 1) : 0;
}

static void fd_view_leave(frame_data *fd, fd_view_t keep)
{
	fd->prev_dis_num = keep.prev_dis_num;
	fd->cum_bytes = keep.cum_bytes;
	fd->frame_ref_num = keep.frame_ref_num;
}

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
		epan_dissect_run(sel.edt, cf.cd_t, &sel.rec, &g_peek_fd, columns_for_rules());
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
	const fd_view_t keep = fd_view_enter(fd);
	epan_dissect_run(sel.edt, cf.cd_t, &sel.rec, fd, columns_for_rules());
	fd_view_leave(fd, keep);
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

typedef struct { register_follow_t *f; const char *proto; int depth; } follower_t;

static bool add_follower(const void *key _U_, void *value, void *data)
{
	register_follow_t *f = value;
	const char *proto = proto_get_protocol_filter_name(get_follow_proto_id(f));
	const wmem_list_t *layers = sel.edt->pi.layers;
	int depth = 0;
	for (wmem_list_frame_t *l = wmem_list_head(layers); l; l = wmem_list_frame_next(l), depth++) {
		if (GPOINTER_TO_INT(wmem_list_frame_data(l)) != get_follow_proto_id(f)) continue;
		const follower_t t = { f, proto, depth };
		g_array_append_val((GArray *)data, t);
		break;
	}
	return false;
}

static int by_depth(const void *a, const void *b)
{
	return ((const follower_t *)a)->depth - ((const follower_t *)b)->depth;
}

/* The streams the packet is part of that can be followed, the lowest protocol first. As in
 * Wireshark: QUIC carries TLS handshakes, but no TLS stream. */
static void put_follows(buf_t *b)
{
	GArray *all = g_array_new(FALSE, FALSE, sizeof(follower_t));
	follow_iterate_followers(add_follower, all);
	g_array_sort(all, by_depth);
	const bool quic = proto_is_frame_protocol(sel.edt->pi.layers, "quic");
	const size_t n_pos = b->len;
	uint32_t n = 0;
	put_u32(b, 0);
	for (unsigned i = 0; i < all->len; i++) {
		const follower_t *t = &g_array_index(all, follower_t, i);
		if (quic && strcmp(t->proto, "tls") == 0) continue;
		unsigned stream = 0, sub_stream = 0;
		char *filter = get_follow_conv_func(t->f)(sel.edt, &sel.edt->pi, &stream, &sub_stream);
		if (filter == NULL) continue;
		put_str(b, t->proto);
		put_str(b, proto_get_protocol_short_name(find_protocol_by_id(get_follow_proto_id(t->f))));
		put_str(b, filter);
		g_free(filter);
		n++;
	}
	put_u32_at(b, n_pos, n);
	g_array_free(all, TRUE);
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
	put_follows(b);
	msg_send(b);
}

/* ---------- text searches ---------- */

typedef struct {
	char *text; /* looked for as it is, or NULL */
	ws_regex_t *re;
} needle_t;

static needle_t g_field_needle;

static void needle_clear(needle_t *n)
{
	g_free(n->text);
	if (n->re) ws_regex_free(n->re);
	n->text = NULL;
	n->re = NULL;
}

/* `how`: PI_FIND_* flags. Returns an error message or NULL. */
static char *needle_set(needle_t *n, const char *text, uint32_t how)
{
	needle_clear(n);
	const bool any_case = !(how & PI_FIND_CASE);
	if (!(how & PI_FIND_REGEX) && !any_case) {
		n->text = g_strdup(text);
		return NULL;
	}
	/* Text in any case is a regular expression too: that knows every letter's cases. */
	char *pattern = how & PI_FIND_REGEX ? g_strdup(text) : g_regex_escape_string(text, -1);
	char *err = NULL;
	n->re = ws_regex_compile_ex(pattern, -1, &err, any_case ? WS_REGEX_CASELESS : 0);
	g_free(pattern);
	if (n->re) return NULL;
	return err ? err : g_strdup("invalid regular expression");
}

static bool needle_in(const needle_t *n, const char *s)
{
	return n->re ? ws_regex_matches(n->re, s) : strstr(s, n->text) != NULL;
}

static bool needle_in_label(const needle_t *n, field_info *fi)
{
	if (fi == NULL) return false;
	if (fi->rep) return needle_in(n, fi->rep->representation);
	char label[ITEM_LABEL_LENGTH];
	proto_item_fill_label(fi, label, NULL);
	return needle_in(n, label);
}

/* In the fields the details show. */
static bool needle_in_tree(const needle_t *n, const proto_node *parent)
{
	for (proto_node *c = parent->first_child; c != NULL; c = c->next) {
		if (PNODE_FINFO(c) == NULL) continue;
		if (proto_item_is_hidden(c) && !prefs.display_hidden_proto_items) continue;
		if (needle_in_label(n, PNODE_FINFO(c)) || needle_in_tree(n, c)) return true;
	}
	return false;
}

static void put_path(uint32_t req, uint32_t id);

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
	put_path(r->req, id);
}

/* The first field whose text has what was searched for. */
static void serve_find_field(const request_t *r)
{
	char *e = sel_load(r->frame, r->file_off);
	if (!e) e = needle_set(&g_field_needle, r->expr, r->offset);
	if (e) { send_error(r->req, e); g_free(e); return; }
	uint32_t id = 0;
	for (unsigned i = 0; !sel.quarantined && i < sel.nodes->len && id == 0; i++)
		if (needle_in_label(&g_field_needle, PNODE_FINFO(g_array_index(sel.nodes, tnode_t, i).node))) id = i + 1;
	needle_clear(&g_field_needle);
	put_path(r->req, id);
}

static void put_path(uint32_t req, uint32_t id)
{
	uint32_t path[256];
	uint32_t n = 0;
	for (; id != 0 && n < G_N_ELEMENTS(path); id = g_array_index(sel.nodes, tnode_t, id - 1).parent)
		path[n++] = id;
	buf_t *b = msg_begin(PI_MSG_FIELD_AT);
	put_u32(b, req);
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

/* `r->node` packet-list rows from `r->frame`, dissected with all of the file known that has
 * been read. Pass 1 wrote the rows before later frames were read, so they lack what those add
 * ("reply in", reassembly, a protocol found later), and they have no color. Wireshark dissects
 * a row when it shows it (PacketListRecord::dissect); so does this. */
static void serve_rows(const request_t *r)
{
	if (g_peek || r->frame == 0 || r->frame > cf.count) {
		send_error(r->req, g_peek || g_pass1_done ? "no such frame" : "the frame is not dissected yet");
		return;
	}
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
		const fd_view_t keep = fd_view_enter(fd);
		epan_dissect_run(edt, cf.cd_t, &rec, fd, &cf.cinfo);
		epan_dissect_fill_in_columns(edt, false, true);
		fd_view_leave(fd, keep);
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

/* The text of custom columns, as tshark's %Cus: shows it. */
static void serve_cells(const request_t *r)
{
	const uint8_t *p = r->blob, *end = r->blob + r->blob_len;
#define LEFT(n) ((size_t)(end - p) >= (size_t)(n))
	const uint32_t n = LEFT(4) ? rd_u32(p) : 0;
	if (g_peek || !LEFT(8 + 4 * (size_t)n) || n > SLICE_FRAMES) {
		send_error(r->req, "these packets can't have more columns");
		return;
	}
	const uint8_t *frames = p + 4;
	p = frames + 4 * (size_t)n;
	const uint32_t m = MIN(rd_u32(p), 256);
	p += 4;
	GRegex *parts = g_regex_new(COL_CUSTOM_PRIME_REGEX, G_REGEX_RAW, (GRegexMatchFlags)0, NULL);
	GSList **cols = g_new0(GSList *, m ? m : 1);
	for (uint32_t i = 0; i < m && LEFT(4); i++) {
		const uint32_t len = rd_u32(p);
		p += 4;
		if (!LEFT(len)) break;
		char *text = g_strndup((const char *)p, len);
		p += len;
		/* As col_finalize does it. */
		dfilter_t *all = NULL;
		const bool valid = dfilter_compile(text, &all, NULL);
		dfilter_free(all);
		char **fields = g_regex_split(parts, valid ? text : "", (GRegexMatchFlags)0);
		for (char **f = fields; *f; f++) {
			dfilter_t *df = NULL;
			if (!**f || !dfilter_compile_full(*f, &df, NULL, DF_EXPAND_MACROS | DF_OPTIMIZE | DF_RETURN_VALUES, __func__) || !df)
				continue;
			col_custom_t *c = g_new0(col_custom_t, 1);
			c->dftext = g_strdup(*f);
			c->dfilter = df;
			const header_field_info *hf = proto_registrar_get_byname(*f);
			if (hf) c->field_id = hf->id;
			cols[i] = g_slist_append(cols[i], c);
		}
		g_strfreev(fields);
		g_free(text);
	}
#undef LEFT
	g_regex_unref(parts);

	wtap_rec rec;
	wtap_rec_init(&rec, DEFAULT_INIT_BUFFER_SIZE_2048);
	epan_dissect_t *edt = epan_dissect_new(cf.epan, true, false);
	buf_t *b = msg_begin(PI_MSG_CELLS);
	put_u32(b, r->req);
	put_u32(b, n);
	put_u32(b, m);
	char text[COL_MAX_LEN];
	for (uint32_t k = 0; k < n; k++) {
		const uint32_t fn = rd_u32(frames + 4 * (size_t)k);
		frame_data *fd = fn == 0 || fn > cf.count || skipped_visited(fn) ? NULL
			: frame_data_sequence_find(cf.provider.frames, fn);
		int err = 0;
		char *err_info = NULL;
		if (!fd || !wtap_seek_read(cf.provider.wth, fd->file_off, &rec, &err, &err_info)) {
			g_free(err_info);
			for (uint32_t i = 0; i < m; i++) put_str(b, "");
			continue;
		}
		breadcrumb(2, fn);
		want_afresh(WANTS_CELLS);
		recolor(edt, fd);
		for (uint32_t i = 0; i < m; i++)
			for (GSList *l = cols[i]; l; l = l->next)
				epan_dissect_prime_with_dfilter(edt, ((col_custom_t *)l->data)->dfilter);
		const fd_view_t keep = fd_view_enter(fd);
		epan_dissect_run(edt, cf.cd_t, &rec, fd, columns_for_rules());
		for (uint32_t i = 0; i < m; i++) {
			text[0] = '\0';
			if (cols[i] && r->node) {
				char *filter = packetide_custom_filter(edt, cols[i]);
				put_str(b, filter);
				g_free(filter);
				continue;
			}
			if (cols[i]) packetide_custom_text(edt, cols[i], text, (int)sizeof text);
			put_str(b, text);
		}
		fd_view_leave(fd, keep);
		epan_dissect_reset(edt);
	}
	breadcrumb(0, 0);
	msg_send(b);
	epan_dissect_free(edt);
	wtap_rec_cleanup(&rec);
	for (uint32_t i = 0; i < m; i++) {
		for (GSList *l = cols[i]; l; l = l->next) {
			col_custom_t *c = l->data;
			g_free(c->dftext);
			dfilter_free(c->dfilter);
			g_free(c);
		}
		g_slist_free(cols[i]);
	}
	g_free(cols);
}

/* ---------- Decode As ---------- */

static void put_choice(const char *table _U_, void *handle, void *data)
{
	const int id = dissector_handle_get_protocol_index((dissector_handle_t)handle);
	if (id == -1) return;
	void **d = data;
	put_str(d[0], proto_get_protocol_filter_name(id));
	put_str(d[0], proto_get_protocol_name(id));
	(*(uint32_t *)d[1])++;
}

/* The values of `e` in the packet, each once. */
static uint32_t put_values(buf_t *b, const decode_as_t *e, int kind)
{
	packet_info *pi = &sel.edt->pi;
	GHashTable *had = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
	const uint8_t layer = pi->curr_layer_num;
	uint8_t at = 0;
	uint32_t n = 0;
	for (wmem_list_frame_t *l = wmem_list_head(pi->layers); l; l = wmem_list_frame_next(l)) {
		at++;
		if (g_strcmp0(proto_get_protocol_filter_name(GPOINTER_TO_INT(wmem_list_frame_data(l))), e->name) != 0) continue;
		pi->curr_layer_num = at;
		for (unsigned i = 0; i < e->num_items; i++) {
			if (e->values[i].num_values != 1) continue; /* "both" */
			const void *v = e->values[i].build_values[0](pi);
			if (kind != 0 && v == NULL) continue;
			dissector_handle_t now = NULL;
			char *text;
			if (kind == 1) {
				text = g_strdup_printf("%u", GPOINTER_TO_UINT(v));
				now = dissector_get_uint_handle(find_dissector_table(e->table_name), GPOINTER_TO_UINT(v));
			} else if (kind == 2) {
				text = g_strdup(v);
				now = dissector_get_string_handle(find_dissector_table(e->table_name), v);
			} else {
				text = g_strdup("");
				now = dissector_get_payload_handle(find_dissector_table(e->table_name));
			}
			if (!g_hash_table_add(had, text)) continue;
			char label[MAX_DECODE_AS_PROMPT_LEN] = "";
			if (e->values[i].label_func) e->values[i].label_func(pi, label);
			const int id = now ? dissector_handle_get_protocol_index(now) : -1;
			put_str(b, text);
			put_str(b, label);
			put_str(b, id == -1 ? "" : proto_get_protocol_filter_name(id));
			n++;
		}
	}
	pi->curr_layer_num = layer;
	g_hash_table_destroy(had);
	return n;
}

static void serve_decode_as(const request_t *r)
{
	char *err = sel_load(r->frame, r->file_off);
	if (err) { send_error(r->req, err); g_free(err); return; }
	if (sel.quarantined) { send_error(r->req, "the packet was skipped"); return; }
	buf_t *b = msg_begin(PI_MSG_DECODE_AS);
	put_u32(b, r->req);
	const size_t n_pos = b->len;
	put_u32(b, 0);
	uint32_t n = 0;
	for (GList *l = decode_as_list; l; l = l->next) {
		const decode_as_t *e = l->data;
		if (!find_dissector_table(e->table_name)) continue;
		int kind;
		switch (get_dissector_table_selector_type(e->table_name)) {
		case FT_NONE: kind = 0; break;
		case FT_UINT8: case FT_UINT16: case FT_UINT24: case FT_UINT32: kind = 1; break;
		case FT_STRING: case FT_STRINGZ: case FT_UINT_STRING: case FT_STRINGZPAD: case FT_STRINGZTRUNC: kind = 2; break;
		default: continue; /* -d can't name these either */
		}
		const size_t start = b->len;
		put_str(b, e->table_name);
		put_str(b, get_dissector_table_ui_name(e->table_name));
		put_u8(b, (uint8_t)kind);
		size_t pos = b->len;
		put_u32(b, 0);
		const uint32_t values = put_values(b, e, kind);
		if (values == 0) {
			g_byte_array_set_size(b, (guint)start);
			continue;
		}
		put_u32_at(b, pos, values);
		pos = b->len;
		put_u32(b, 0);
		uint32_t choices = 0;
		void *data[] = { b, &choices };
		dissector_table_foreach_handle(e->table_name, put_choice, data);
		put_u32_at(b, pos, choices);
		n++;
	}
	put_u32_at(b, n_pos, n);
	msg_send(b);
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

/* ---------- the protocol index ----------
 *
 * Which protocols a filter could find in each packet. Not what Pass 1 saw: with the rest of
 * the file known a packet can have more of them (a reassembly that fails later, a stream found
 * to be out of order), and dissectors do more when a filter asks for their fields. So once
 * Pass 1 is over, and whenever there is nothing else to do, the worker dissects the packets
 * again as a filter would, with every field asked for. A filter then skips the packets that
 * lack the protocols it needs; those not indexed yet it looks at as before.
 *
 * The same dissection finds each packet's coloring rule and expert severity, for the marks
 * beside the scroll bar and for the rows when the file is opened again.
 */
static epan_dissect_t *g_ix_edt;
static wtap_rec g_ix_rec;
static uint32_t g_ix_sent; /* frames the app knows about */
static bool g_ix_whole = true; /* nothing of it came from the app */

/* The coloring rule and expert severity of the packets indexed since index_send: how many
 * packets in a row have the same. */
typedef struct { uint32_t frames; const color_filter_t *color; uint8_t severity; } mark_t;
static GArray *g_marks;

static void mark(const color_filter_t *color, uint8_t severity)
{
	if (!g_marks) g_marks = g_array_new(FALSE, FALSE, sizeof(mark_t));
	mark_t *last = g_marks->len ? &g_array_index(g_marks, mark_t, g_marks->len - 1) : NULL;
	if (last && last->color == color && last->severity == severity) {
		last->frames++;
		return;
	}
	const mark_t m = { 1, color, severity };
	g_array_append_val(g_marks, m);
}

static void marks_send(void)
{
	buf_t *b = msg_begin(PI_MSG_MARKS);
	put_u32(b, g_ix_sent + 1);
	put_u32(b, g_marks->len);
	for (unsigned i = 0; i < g_marks->len; i++) {
		const mark_t *m = &g_array_index(g_marks, mark_t, i);
		put_u32(b, m->frames);
		put_color(b, m->color);
		put_u8(b, m->severity);
	}
	msg_send(b);
	g_array_set_size(g_marks, 0);
}

static void index_forget(void)
{
	if (g_marks) g_array_set_size(g_marks, 0);
	for (int p = 0; p < g_num_protos; p++) { g_free(g_proto_bm[p]); g_proto_bm[p] = NULL; }
	g_indexed = g_ix_sent = 0;
	g_ix_whole = true;
}

static void index_stop(void)
{
	if (!g_ix_edt) return;
	epan_dissect_free(g_ix_edt);
	g_ix_edt = NULL;
	wtap_rec_cleanup(&g_ix_rec);
}

/* PI_REQ_PROTOS: what an earlier session of this file found. */
static void index_load(const request_t *r)
{
	const uint32_t first = r->frame, frames = r->node, n = r->offset;
	const size_t words = ((size_t)frames + 63) / 64;
	if (!g_shortcuts || frames == 0 || first != g_indexed + 1 || (first - 1) % 64 != 0 ||
	    (g_pass1_done && (uint64_t)g_indexed + frames > cf.count) ||
	    r->blob_len != (uint64_t)n * (2 + 8 * words))
		return;
	bm_grow((size_t)first - 1 + frames - 1);
	const uint8_t *p = r->blob;
	for (uint32_t i = 0; i < n; i++) {
		const int dense = p[0] | (p[1] << 8);
		p += 2;
		if (dense < g_num_protos) {
			if (!g_proto_bm[dense]) g_proto_bm[dense] = g_new0(uint64_t, g_bm_words);
			uint64_t *to = g_proto_bm[dense] + (first - 1) / 64;
			for (size_t w = 0; w < words; w++) to[w] |= rd_u64(p + 8 * w);
		}
		p += 8 * words;
	}
	g_indexed += frames;
	g_ix_sent = g_indexed;
	g_ix_whole = false;
}

static void index_send(void)
{
	marks_send();
	const uint32_t frames = g_indexed - g_ix_sent;
	const size_t at = g_ix_sent / 64, words = ((size_t)frames + 63) / 64;
	buf_t *b = msg_begin(PI_MSG_PROTOS);
	put_u32(b, g_ix_sent + 1);
	put_u32(b, frames);
	const size_t n_pos = b->len;
	put_u32(b, 0);
	uint32_t n = 0;
	for (int p = 0; p < g_num_protos; p++) {
		if (!g_proto_bm[p]) continue;
		bool any = false;
		for (size_t w = 0; w < words && !any; w++) any = g_proto_bm[p][at + w] != 0;
		if (!any) continue;
		put_u16(b, (uint16_t)p);
		for (size_t w = 0; w < words; w++) {
			const uint64_t v = g_proto_bm[p][at + w];
			put_u32(b, (uint32_t)v);
			put_u32(b, (uint32_t)(v >> 32));
		}
		n++;
	}
	for (int i = 0; i < 4; i++) b->data[n_pos + i] = (uint8_t)(n >> (8 * i));
	msg_send(b);
	g_ix_sent = g_indexed;
}

/* Indexes packets for a few milliseconds. False: nothing to do (any more). */
static bool index_step(void)
{
	if (!g_index_on || g_indexed >= cf.count) return false;
	if (!g_ix_edt) {
		wtap_rec_init(&g_ix_rec, DEFAULT_INIT_BUFFER_SIZE_2048);
		g_ix_edt = epan_dissect_new(cf.epan, true, false);
		bm_grow(cf.count - 1);
	}
	want_afresh(WANTS_INDEX);
	/* Every packet wants the same fields. Asked for again in each step, as what is done between
	 * two of them can take the marks away (freeing the tree of the packet shown does). */
	if (color_filters_used()) color_filters_prime_edt(g_ix_edt);
	if (hf_expert_severity >= 0) epan_dissect_prime_with_hfid(g_ix_edt, hf_expert_severity);
	packetide_tree_keep_primed(g_ix_edt->tree, true);
	frame_data *keep_prev_cap = cf.provider.prev_cap;
	const int64_t until = g_get_monotonic_time() + STEP_US;
	packetide_capture_every_field(true);
	while (g_indexed < cf.count && g_async_queue_length(g_requests) <= 0 && g_get_monotonic_time() < until) {
		const uint32_t fn = g_indexed + 1;
		frame_data *fd = skipped_visited(fn) ? NULL : frame_data_sequence_find(cf.provider.frames, fn);
		if (!fd) {
			mark(NULL, 0);
		} else {
			int err = 0;
			char *err_info = NULL;
			if (!wtap_seek_read(cf.provider.wth, fd->file_off, &g_ix_rec, &err, &err_info)) {
				g_free(err_info);
				g_index_on = false;
				break;
			}
			breadcrumb(6, fn);
			cf.provider.prev_cap = fn > 1 ? frame_data_sequence_find(cf.provider.frames, fn - 1) : NULL;
			if (color_filters_used()) fd->need_colorize = 1;
			packetide_dissect_run_captured(g_ix_edt, cf.cd_t, &g_ix_rec, fd, columns_for_rules(), g_frame_bitset, g_proto_words);
			mark(fd->color_filter, severity_of(g_ix_edt));
			drop_rule_list(&g_ix_edt->pi);
			epan_dissect_reset(g_ix_edt);
			const size_t idx = fn - 1;
			for (size_t w = 0; w < g_proto_words; w++) {
				for (uint64_t word = g_frame_bitset[w]; word; word &= word - 1) {
					const int dense = (int)(w * 64 + (unsigned)ws_ctz(word));
					if (dense >= g_num_protos) continue;
					if (!g_proto_bm[dense]) g_proto_bm[dense] = g_new0(uint64_t, g_bm_words);
					g_proto_bm[dense][idx >> 6] |= UINT64_C(1) << (idx & 63);
				}
			}
		}
		g_indexed = fn;
		if (fn % SLICE_FRAMES == 0 || fn == cf.count) index_send();
	}
	packetide_capture_every_field(false);
	breadcrumb(0, 0);
	cf.provider.prev_cap = keep_prev_cap;
	if (!g_index_on || g_indexed >= cf.count) {
		g_gates_known = g_index_on && g_ix_whole;
		index_stop();
	}
	return true;
}

/* ---------- results kept ----------
 *
 * The matches of recent filters over the whole file: applying one again answers at once, and
 * a filter that adds conditions to one ("... && x") only looks at the packets that one matched.
 */
typedef struct {
	char *key; /* the filter's text, less outer spaces and parentheses */
	GPtrArray *terms; /* what it is an "and" of (texts like key) */
	GArray *frames, *cums; /* as in g_view */
	int *fields; /* what it made the dissectors look for */
	int n_fields;
	bool narrows; /* its matches depend on nothing but the packet */
} result_t;

#define RESULTS 16
#define RESULT_MATCHES (8u << 20) /* matches kept in all, 8 bytes each */
static GPtrArray *g_results; /* result_t, the oldest first */

static void result_free(gpointer p)
{
	result_t *c = p;
	g_free(c->key);
	g_ptr_array_free(c->terms, TRUE);
	g_array_unref(c->frames);
	g_array_unref(c->cums);
	g_free(c->fields);
	g_free(c);
}

static void cache_clear(void)
{
	if (g_results) g_ptr_array_free(g_results, TRUE);
	g_results = NULL;
}

static bool word_char(char c)
{
	return g_ascii_isalnum(c) || (c != '\0' && strchr("_.:-/@$\\", c) != NULL) || (unsigned char)c >= 0x80;
}

/* Finds the top-level "and"s of s[0..n): adds the positions and lengths to `at`. False if the
 * text isn't a plain "and" of terms, or has quoting this doesn't follow. */
static bool find_ands(const char *s, size_t n, GArray *at, bool *wrapped)
{
	int depth = 0;
	*wrapped = n >= 2 && s[0] == '(' && s[n - 1] == ')';
	for (size_t i = 0; i < n; i++) {
		const char c = s[i];
		const char next = i + 1 < n ? s[i + 1] : '\0';
		if (c == '"') {
			if (i > 0 && (s[i - 1] == 'r' || s[i - 1] == 'R')) return false;
			for (i++; i < n && s[i] != '"'; i++)
				if (s[i] == '\\') i++;
			if (i >= n) return false;
		} else if (c == '\'' || c == '$') {
			return false;
		} else if (c == '(' || c == '[' || c == '{') {
			depth++;
		} else if (c == ')' || c == ']' || c == '}') {
			if (--depth < 0) return false;
			if (depth == 0 && i + 1 < n) *wrapped = false;
		} else if (depth == 0 && ((c == '|' && next == '|') || (c == '^' && next == '^'))) {
			return false;
		} else if (depth == 0 && c == '&' && next == '&') {
			const size_t op[2] = { i, 2 };
			g_array_append_val(at, op);
			i++;
		} else if (word_char(c)) {
			size_t e = i;
			while (e < n && word_char(s[e])) e++;
			const size_t len = e - i;
			if (depth == 0 && ((len == 2 && g_ascii_strncasecmp(s + i, "or", 2) == 0) ||
					   (len == 3 && g_ascii_strncasecmp(s + i, "xor", 3) == 0)))
				return false;
			if (depth == 0 && len == 3 && strncmp(s + i, "and", 3) == 0) {
				const size_t op[2] = { i, 3 };
				g_array_append_val(at, op);
			}
			i = e - 1;
		}
	}
	return depth == 0;
}

/* Adds the terms of s[0..n) to `terms` and returns the text without outer parentheses. */
static char *split_terms(const char *s, size_t n, GPtrArray *terms)
{
	for (;;) {
		while (n > 0 && g_ascii_isspace(s[0])) { s++; n--; }
		while (n > 0 && g_ascii_isspace(s[n - 1])) n--;
		GArray *at = g_array_new(FALSE, FALSE, 2 * sizeof(size_t));
		bool wrapped = false;
		const bool plain = find_ands(s, n, at, &wrapped);
		if (plain && wrapped) {
			g_array_free(at, TRUE);
			s++;
			n -= 2;
			continue;
		}
		if (terms && plain && at->len > 0) {
			size_t from = 0;
			for (unsigned i = 0; i <= at->len; i++) {
				const size_t *op = i < at->len ? &g_array_index(at, size_t, 2 * i) : NULL;
				g_free(split_terms(s + from, (op ? op[0] : n) - from, terms));
				if (op) from = op[0] + op[1];
			}
		} else if (terms) {
			g_ptr_array_add(terms, g_strndup(s, n));
		}
		g_array_free(at, TRUE);
		return g_strndup(s, n);
	}
}

static bool has_term(const GPtrArray *terms, const char *t)
{
	for (unsigned i = 0; i < terms->len; i++)
		if (strcmp(g_ptr_array_index(terms, i), t) == 0) return true;
	return false;
}

/* Results can be kept: they depend on the file alone, not on the selected packet (${field}).
 * Names and places looked up in the background can still change them: see names_changed. */
static bool results_last(const char *expr)
{
	return g_shortcuts && g_pass1_done && strchr(expr, '$') == NULL;
}

static bool narrows(const dfilter_t *df)
{
	static int hf_displayed = -2;
	if (hf_displayed == -2) hf_displayed = proto_registrar_get_id_byname("frame.time_delta_displayed");
	return !dfilter_requires_columns(df) && !wants_color(df) &&
	       (hf_displayed < 0 || !packetide_dfilter_tests_field(df, hf_displayed));
}

/* Whether the packets `df` matches are among those of `c`: all of c's terms are in it, and what
 * it asks for besides doesn't switch on dissection that c's run was without. */
static bool within(const dfilter_t *df, const GPtrArray *terms, const result_t *c)
{
	if (!c->narrows || !g_gates_known) return false;
	for (unsigned i = 0; i < c->terms->len; i++)
		if (!has_term(terms, g_ptr_array_index(c->terms, i))) return false;
	int n = 0;
	const int *fields = packetide_dfilter_fields(df, &n);
	for (int i = 0; i < n; i++) {
		bool had = false;
		for (int k = 0; k < c->n_fields && !had; k++) had = c->fields[k] == fields[i];
		if (had) continue;
		const header_field_info *hf = proto_registrar_get_nth_or_null(fields[i]);
		if (!hf || packetide_field_gates_work(fields[i]) ||
		    (hf->parent >= 0 && packetide_field_gates_work(hf->parent)))
			return false;
	}
	return true;
}

/* ---------- reading ahead ----------
 *
 * A filter that looks at a few packets spread over a big file waits for the disk at each of
 * them, one after the other. Which ones it will look at is known, so threads read them into the
 * system's file cache in parallel (what an SSD is good at), and the filter finds them there.
 * What the threads read is thrown away: they never touch what the filter works with.
 *
 * They start once the filter has waited for the disk: reading what is in memory already would
 * only take time away from it.
 */
#define AHEAD 4096 /* packets known to the threads at a time */
#define AHEAD_THREADS 32
#define AHEAD_WAIT_US 60 /* a read that takes longer came from the disk */
#define AHEAD_GAP 65536 /* bytes between packets from which it pays: nearer ones come along */

typedef struct { int64_t off; uint32_t len; } ahead_t;

static struct {
	GMutex lock;
	GCond more;
	ahead_t ring[AHEAD];
	int head, tail; /* atomic; tail - head packets wait to be read. `head` moves by whoever takes
			 * one, `tail` by the filter */
	unsigned asleep; /* under `lock` */
	int state; /* 0: not started; 1: running; -1: the file can't be opened again */
#ifdef _WIN32
	HANDLE file;
#else
	int file;
#endif
} g_ahead;

static void ahead_read(ahead_t a, uint8_t *buf, size_t size)
{
	while (a.len > 0) {
		const uint32_t want = MIN(a.len, (uint32_t)size);
#ifdef _WIN32
		OVERLAPPED at = { .Offset = (DWORD)a.off, .OffsetHigh = (DWORD)(a.off >> 32) };
		DWORD got = 0;
		if (!ReadFile(g_ahead.file, buf, want, &got, &at) || got == 0) return;
#else
		const ssize_t got = pread(g_ahead.file, buf, want, a.off);
		if (got <= 0) return;
#endif
		a.off += got;
		a.len -= MIN((uint32_t)got, a.len);
	}
}

static unsigned ahead_waiting(void)
{
	const unsigned head = (unsigned)g_atomic_int_get(&g_ahead.head);
	return (unsigned)g_atomic_int_get(&g_ahead.tail) - head;
}

static bool ahead_take(ahead_t *a)
{
	for (;;) {
		const int head = g_atomic_int_get(&g_ahead.head);
		if (head == g_atomic_int_get(&g_ahead.tail)) return false;
		*a = g_ahead.ring[(unsigned)head % AHEAD];
		/* Its place is used again only after `head` has moved: then this fails. */
		if (g_atomic_int_compare_and_exchange(&g_ahead.head, head, (int)((unsigned)head + 1))) return true;
	}
}

static gpointer ahead_thread(gpointer data _U_)
{
	const size_t size = 65536;
	uint8_t *buf = g_malloc(size);
	for (;;) {
		ahead_t a;
		if (ahead_take(&a)) {
			ahead_read(a, buf, size);
			continue;
		}
		g_mutex_lock(&g_ahead.lock);
		g_ahead.asleep++;
		while (ahead_waiting() == 0) g_cond_wait(&g_ahead.more, &g_ahead.lock);
		g_ahead.asleep--;
		g_mutex_unlock(&g_ahead.lock);
	}
	return NULL;
}

static bool ahead_start(void)
{
	if (g_ahead.state != 0) return g_ahead.state > 0;
	g_ahead.state = -1;
#ifdef _WIN32
	wchar_t *path = g_utf8_to_utf16(cf.filename, -1, NULL, NULL, NULL);
	if (!path) return false;
	g_ahead.file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
				   OPEN_EXISTING, FILE_FLAG_RANDOM_ACCESS, NULL);
	g_free(path);
	if (g_ahead.file == INVALID_HANDLE_VALUE) return false;
#else
	g_ahead.file = open(cf.filename, O_RDONLY | O_CLOEXEC);
	if (g_ahead.file < 0) return false;
#ifdef POSIX_FADV_RANDOM
	posix_fadvise(g_ahead.file, 0, 0, POSIX_FADV_RANDOM);
#endif
#endif
	for (int i = 0; i < AHEAD_THREADS; i++) {
		GThread *t = g_thread_try_new("read-ahead", ahead_thread, NULL, NULL);
		if (!t) break;
		g_thread_unref(t);
		g_ahead.state = 1;
	}
	return g_ahead.state > 0;
}

/* The run the packets were for is over. */
static void ahead_drop(void)
{
	if (g_ahead.state > 0) g_atomic_int_set(&g_ahead.head, g_atomic_int_get(&g_ahead.tail));
}

#include "serve_stats.c"
#include "serve_export.c"

/* ---------- filter runs ----------
 *
 * A display filter run. Mirrors tshark -2 -Y: frames are visited in order; only frames
 * that pass update prev_dis / cum_bytes. It follows Pass 1: frames are filtered as soon
 * as they are dissected, and the run finishes when Pass 1 has read the whole file. In a
 * live capture it keeps following new packets until then; those were filtered in one pass,
 * so at the end the app runs the filter again over the finished file.
 *
 * What the run displayed becomes g_view once the run is over, so that the packet details agree
 * with the filtered list, as in Wireshark: "Time delta from previous displayed frame" is about
 * this. An unfinished run leaves the view as it was.
 */
typedef struct {
	uint32_t req;
	dfilter_t *df;
	char *expr;
	uint64_t *upper; /* the frames that can match (Pass 1 done), or NULL: all */
	const packetide_upper_spec_t *bytes; /* its byte searches, or NULL */
	bool sparse; /* reading its packets ahead pays, if they aren't in memory */
	bool ahead; /* they are read ahead */
	uint32_t ahead_next; /* the next frame to read ahead */
	unsigned ahead_left; /* packets read ahead that the run hasn't got to, roughly */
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
	uint32_t read; /* the last frame read into `rec` */
	uint32_t selected; /* the packet ${field} references read, until they are loaded */
	bool mixed; /* names were found meanwhile: the next run could match other packets */
	bool one_pass; /* some frames were checked before the whole file was read */
	bool caught_up; /* the app knows every frame so far was checked */
	GArray *frames, *cums; /* as in g_view; NULL if the run doesn't start at frame 1 */
	uint32_t matched;
	GArray *matches; /* not sent yet */
	int64_t flushed; /* when the app last heard from the run; 0: not yet */
	/* What only a search or a followed stream has. */
	bool aside; /* it leaves what is displayed alone */
	uint32_t until; /* its last frame */
	uint8_t in; /* PI_FIND_IN_* */
	needle_t needle;
	register_follow_t *follower;
	follow_info_t *follow;
	listen_t *listener;
	stats_t *stats;
	export_t *export;
} fjob_t;

static fjob_t *g_job; /* the display filter's run */
static fjob_t *g_side; /* a search or a followed stream, which don't wait for it */
static fjob_t *g_stat_job; /* statistics, nor do they */
static GQueue g_stats = G_QUEUE_INIT; /* requests for more of them */

/* What is displayed from now on (NULL: everything). */
static void view_set(GArray *frames, GArray *cums)
{
	if (frames == NULL && g_view.frames == NULL) return;
	if (frames) { g_array_ref(frames); g_array_ref(cums); }
	if (g_view.frames) { g_array_unref(g_view.frames); g_array_unref(g_view.cums); }
	g_view.frames = frames;
	g_view.cums = cums;
	g_view.len = frames ? frames->len : 0;
	sel_clear(); /* the open packet's tree may show it */
}

static void job_commit(fjob_t *j)
{
	if (j->df == NULL) view_set(NULL, NULL);
	else if (j->frames) view_set(j->frames, j->cums);
}

/* A name or place looked up in the background has arrived: fields that show it change. */
static void names_changed(void)
{
	cache_clear();
	if (g_job) g_job->mixed = true;
}

static void job_free(fjob_t *j)
{
	needle_clear(&j->needle);
	listen_stop(j->listener);
	if (j->follow) follow_info_free(j->follow);
	if (j->stats) stats_free(j->stats);
	if (j->export) export_free(j->export);
	if (j->ahead) ahead_drop();
	if (j->edt) epan_dissect_free(j->edt);
	wtap_rec_cleanup(&j->rec);
	g_free(j->upper);
	g_free(j->expr);
	g_array_free(j->matches, TRUE);
	if (j->frames) { g_array_unref(j->frames); g_array_unref(j->cums); }
	if (j->df) dfilter_free(j->df);
	g_free(j);
}

static void follow_flush(fjob_t *j);

static void job_flush(fjob_t *j, uint32_t scanned_to, bool caught_up)
{
	if (j->follow) {
		follow_flush(j);
		g_array_set_size(j->matches, 0);
		filter_flush(j->req, j->matches, scanned_to, caught_up);
	} else {
		filter_flush(j->req, j->matches, scanned_to, caught_up);
	}
	j->flushed = g_get_monotonic_time();
}

static void job_keep(fjob_t *j)
{
	if (j->df == NULL || j->frames == NULL || j->one_pass || j->mixed || !results_last(j->expr) ||
	    j->frames->len > RESULT_MATCHES)
		return;
	if (!g_results) g_results = g_ptr_array_new_with_free_func(result_free);
	result_t *c = g_new0(result_t, 1);
	c->terms = g_ptr_array_new_with_free_func(g_free);
	c->key = split_terms(j->expr, strlen(j->expr), c->terms);
	c->frames = g_array_ref(j->frames);
	c->cums = g_array_ref(j->cums);
	const int *fields = packetide_dfilter_fields(j->df, &c->n_fields);
	c->fields = g_memdup2(fields, (size_t)c->n_fields * sizeof(int));
	c->narrows = narrows(j->df);
	g_ptr_array_add(g_results, c);
	size_t total = 0;
	for (unsigned i = 0; i < g_results->len; i++)
		total += ((result_t *)g_ptr_array_index(g_results, i))->frames->len;
	while (g_results->len > RESULTS || total > RESULT_MATCHES) {
		total -= ((result_t *)g_ptr_array_index(g_results, 0))->frames->len;
		g_ptr_array_remove_index(g_results, 0);
	}
}

/* The stream so far: its filter, number and ends. */
static void follow_about(const fjob_t *j)
{
	const follow_info_t *f = j->follow;
	const follow_stream_count_func count = get_follow_stream_count_func(j->follower);
	const follow_sub_stream_id_func sub_id = get_follow_sub_stream_id_func(j->follower);
	const bool has_sub = sub_id != NULL && f->substream_id != SUBSTREAM_UNUSED;
	unsigned before = 0, after = 0;
	const unsigned stream = (unsigned)f->stream_id, sub = (unsigned)f->substream_id;
	const bool is_before = has_sub && sub > 0 && sub_id(stream, sub - 1, true, &before) && before < sub;
	const bool is_after = has_sub && sub_id(stream, sub + 1, false, &after) && after > sub;
	buf_t *b = msg_begin(PI_MSG_STREAM);
	put_u32(b, j->req);
	put_str(b, j->expr);
	put_u32(b, stream);
	put_u32(b, count ? count() : 0);
	put_u32(b, has_sub ? sub : UINT32_MAX);
	put_u32(b, is_before ? before : UINT32_MAX);
	put_u32(b, is_after ? after : UINT32_MAX);
	const address *ends[2] = { &f->client_ip, &f->server_ip };
	const unsigned ports[2] = { f->client_port, f->server_port };
	for (int i = 0; i < 2; i++) {
		char *a = ends[i]->type == AT_NONE ? g_strdup("") : address_to_str(NULL, ends[i]);
		char *s = g_strdup_printf(ends[i]->type == AT_IPv6 ? "[%s]:%u" : "%s:%u", a, ports[i]);
		put_str(b, ports[i] ? s : a);
		g_free(s);
		wmem_free(NULL, a);
	}
	msg_send(b);
}

/* Sends what the stream has gained; the app keeps it. */
static void follow_flush(fjob_t *j)
{
	if (j->follow->payload == NULL) return;
	GList *all = g_list_reverse(j->follow->payload); /* the newest comes first */
	j->follow->payload = NULL;
	buf_t *b = NULL;
	size_t n_pos = 0;
	uint32_t n = 0;
	for (GList *l = all; l; l = l->next) {
		follow_record_t *rec = l->data;
		if (!b) {
			b = msg_begin(PI_MSG_STREAM_DATA);
			put_u32(b, j->req);
			n_pos = b->len;
			n = 0;
			put_u32(b, 0);
		}
		put_u8(b, rec->is_server ? 1 : 0);
		put_u32(b, rec->packet_num);
		put_bytes(b, rec->data->data, rec->data->len);
		n++;
		if (b->len > 1u << 20 || !l->next) {
			put_u32_at(b, n_pos, n);
			msg_send(b);
			b = NULL;
		}
		g_byte_array_free(rec->data, TRUE);
		g_free(rec);
	}
	g_list_free(all);
}

static void notice(char *text);

static void job_finish(fjob_t *j, bool cancelled, const char *error)
{
	char *why = NULL;
	if (j->export) {
		export_t *x = j->export;
		export_enter(x);
		if (!cancelled && !error && x->what != PI_EXPORT_OBJECTS) error = why = export_close(x);
		export_leave(x);
		if (x->left_out && !error && !cancelled)
			notice(g_strdup_printf("%u packets that can't be dissected aren't in %s.", x->left_out, x->path));
		j->matched = x->written;
	}
	if (j->follow) {
		follow_flush(j);
		if (!cancelled && !error) follow_about(j);
	} else if (j->stats) {
		if (j->stats->overflow && !error) error = "The interval is too short for so long a capture.";
		if (!cancelled && !error) stats_send(j->req, j->stats);
	} else if (!cancelled && !error && !j->aside) {
		job_commit(j);
		if (j->next > cf.count) job_keep(j);
	}
	if (j->matches->len) job_flush(j, j->next - 1, false);
	filter_done(j->req, j->next - 1, j->matched, cancelled, j->one_pass, error ? error : "");
	g_free(why);
	job_free(j);
}

/* Answers from a kept result, if there is one. */
static bool serve_kept(const request_t *r)
{
	if (r->frame > 1 || !g_results || !results_last(r->expr)) return false;
	char *key = split_terms(r->expr, strlen(r->expr), NULL);
	result_t *c = NULL;
	for (unsigned i = 0; i < g_results->len && !c; i++) {
		result_t *e = g_ptr_array_index(g_results, i);
		if (strcmp(e->key, key) == 0) {
			c = e;
			/* Used last: thrown away last. */
			g_ptr_array_steal_index(g_results, i);
			g_ptr_array_add(g_results, c);
		}
	}
	g_free(key);
	if (!c) return false;
	view_set(c->frames, c->cums);
	GArray *part = g_array_new(FALSE, FALSE, sizeof(uint32_t));
	for (unsigned at = 0; at < c->frames->len; at += FLUSH_MATCHES) {
		const unsigned n = MIN(FLUSH_MATCHES, c->frames->len - at);
		g_array_append_vals(part, &g_array_index(c->frames, uint32_t, at), n);
		filter_flush(r->req, part, at + n < c->frames->len ? g_array_index(c->frames, uint32_t, at + n - 1) : cf.count, false);
	}
	g_array_free(part, TRUE);
	filter_done(r->req, cf.count, c->frames->len, false, false, "");
	return true;
}

/* The frames `df` can match, or NULL if nothing narrows them down. */
static uint64_t *candidates(const char *expr, const dfilter_t *df)
{
	const size_t words = ((size_t)cf.count + 63) / 64;
	uint64_t *upper = NULL;
	const packetide_upper_spec_t *spec = dfilter_get_upper_spec(df);
	if (g_indexed > 0 && !packetide_upper_spec_is_universe(spec)) {
		upper = g_new(uint64_t, words);
		memset(upper, 0xff, words * sizeof(uint64_t));
		/* Frames that aren't indexed keep their bits. */
		const uint64_t rest = g_indexed % 64 ? ~UINT64_C(0) << (g_indexed % 64) : 0;
		packetide_upper_eval_bitmaps(spec, g_proto_bm, g_indexed, upper);
		if (rest) upper[g_indexed / 64] |= rest;
	}
	if (g_results && results_last(expr) && narrows(df)) {
		GPtrArray *terms = g_ptr_array_new_with_free_func(g_free);
		g_free(split_terms(expr, strlen(expr), terms));
		for (unsigned i = 0; i < g_results->len; i++) {
			const result_t *c = g_ptr_array_index(g_results, i);
			if (!within(df, terms, c)) continue;
			uint64_t *bm = g_new0(uint64_t, words);
			for (unsigned k = 0; k < c->frames->len; k++) {
				const uint32_t idx = g_array_index(c->frames, uint32_t, k) - 1;
				bm[idx >> 6] |= UINT64_C(1) << (idx & 63);
			}
			if (upper) {
				for (size_t w = 0; w < words; w++) upper[w] &= bm[w];
				g_free(bm);
			} else {
				upper = bm;
			}
		}
		g_ptr_array_free(terms, TRUE);
	}
	return upper;
}

/* Reading its packets ahead pays if they are few and far between. */
static void job_spread(fjob_t *j)
{
	if (!j->upper) return;
	uint64_t n = 0;
	for (size_t w = 0; w < ((size_t)cf.count + 63) / 64; w++) n += (unsigned)ws_count_ones(j->upper[w]);
	int err = 0;
	const int64_t size = wtap_file_size(cf.provider.wth, &err);
	j->sparse = n > 1 && size / (int64_t)n > AHEAD_GAP &&
		    wtap_get_compression_type(cf.provider.wth) == WS_FILE_UNCOMPRESSED;
}

static fjob_t *job_new(uint32_t req, const char *expr, dfilter_t *df, uint32_t from, uint32_t selected);

static void serve_apply(const request_t *r)
{
	if (g_job) { /* one run at a time: a new filter replaces the old one */
		job_finish(g_job, true, NULL);
		g_job = NULL;
	}
	if (serve_kept(r)) return;
	dfilter_t *df = NULL;
	df_error_t *derr = NULL;
	if (!dfilter_compile(r->expr, &df, &derr)) {
		filter_done(r->req, 0, 0, false, false, derr && derr->msg ? derr->msg : "invalid filter");
		df_error_free(&derr);
		return;
	}
	fjob_t *j = job_new(r->req, r->expr, df, r->frame, r->node);
	if (df && j->next == 1) {
		j->frames = g_array_new(FALSE, FALSE, sizeof(uint32_t));
		j->cums = g_array_new(FALSE, FALSE, sizeof(uint32_t));
	}
	g_job = j;
}

/* A run of `df` (NULL: every frame passes) from frame `from` on. */
static fjob_t *job_new(uint32_t req, const char *expr, dfilter_t *df, uint32_t from, uint32_t selected)
{
	fjob_t *j = g_new0(fjob_t, 1);
	j->req = req;
	j->df = df;
	j->expr = g_strdup(expr);
	j->next = from ? from : 1;
	j->until = UINT32_MAX;
	j->selected = selected;
	j->matches = g_array_new(FALSE, FALSE, sizeof(uint32_t));
	nstime_set_zero(&j->elapsed);
	if (df) {
		if (g_shortcuts) {
			const packetide_upper_spec_t *spec = dfilter_get_upper_spec(df);
			if (spec && spec->has_bytes) j->bytes = spec;
			if (g_pass1_done && cf.count) j->upper = candidates(expr, df);
			job_spread(j);
		}
		j->need_color = wants_color(df);
		j->need_cols = dfilter_requires_columns(df) || (j->need_color && columns_for_rules());
		wtap_rec_init(&j->rec, DEFAULT_INIT_BUFFER_SIZE_2048);
		j->edt = epan_dissect_new(cf.epan, true, false);
	}
	return j;
}

static void side_stop(void)
{
	if (g_side) job_finish(g_side, true, NULL);
	g_side = NULL;
}

/* Only what is displayed: a list of matches, so the rest needn't be looked at. */
static void job_only_displayed(fjob_t *j)
{
	if (!g_view.frames || !g_pass1_done || !cf.count) return;
	const size_t words = ((size_t)cf.count + 63) / 64;
	uint64_t *bm = g_new0(uint64_t, words);
	for (unsigned k = 0; k < g_view.len; k++) {
		const uint32_t idx = g_array_index(g_view.frames, uint32_t, k) - 1;
		if (idx < cf.count) bm[idx >> 6] |= UINT64_C(1) << (idx & 63);
	}
	for (size_t w = 0; j->upper && w < words; w++) bm[w] &= j->upper[w];
	g_free(j->upper);
	j->upper = bm;
	job_spread(j);
}

/* A search: which packets from `r->frame` to `r->file_off` have it. What is displayed stays. */
static void serve_find(const request_t *r)
{
	side_stop();
	const uint8_t in = r->offset & 0xff;
	const uint32_t how = r->offset >> 8;
	dfilter_t *df = NULL;
	char *error = NULL;
	needle_t needle = { 0 };
	if (in == PI_FIND_IN_FILTER) {
		df_error_t *derr = NULL;
		if (!dfilter_compile(r->expr, &df, &derr)) {
			error = g_strdup(derr && derr->msg ? derr->msg : "invalid filter");
			df_error_free(&derr);
		}
	} else if (in > PI_FIND_IN_DETAILS) {
		error = g_strdup("unknown kind of search");
	} else {
		error = needle_set(&needle, r->expr, how);
	}
	if (error) {
		filter_done(r->req, 0, 0, false, false, error);
		g_free(error);
		return;
	}
	fjob_t *j = job_new(r->req, r->expr, df, r->frame, r->node);
	j->aside = true;
	j->until = (uint32_t)r->file_off;
	j->in = in;
	j->needle = needle;
	if (in != PI_FIND_IN_FILTER) {
		wtap_rec_init(&j->rec, DEFAULT_INIT_BUFFER_SIZE_2048);
		j->need_cols = in == PI_FIND_IN_LIST;
		/* As the rows and the details are dissected. */
		j->edt = epan_dissect_new(cf.epan, true, in == PI_FIND_IN_DETAILS);
	}
	if (how & PI_FIND_DISPLAYED) job_only_displayed(j);
	g_side = j;
}

/* Collects the bytes of a stream: `r->node` and `r->offset` are its number and sub-stream, or
 * UINT32_MAX for the one packet `r->frame` is in. As tshark's -z follow. */
static void serve_follow(const request_t *r)
{
	side_stop();
	register_follow_t *f = get_follow_by_proto_id(proto_get_id_by_filter_name(r->expr));
	char *error = f ? NULL : g_strdup("this protocol has no streams to follow");
	unsigned stream = r->node, sub_stream = r->offset == UINT32_MAX ? 0 : r->offset;
	char *filter = NULL;
	if (!error && r->node == UINT32_MAX) {
		error = sel_load(r->frame, 0);
		if (!error && sel.quarantined) error = g_strdup("the packet was skipped");
		stream = sub_stream = 0;
		if (!error) filter = get_follow_conv_func(f)(sel.edt, &sel.edt->pi, &stream, &sub_stream);
	} else if (!error) {
		filter = get_follow_index_func(f)(stream, sub_stream);
	}
	if (!error && !filter) error = g_strdup("the packet isn't part of such a stream");
	dfilter_t *df = NULL;
	df_error_t *derr = NULL;
	if (!error && !dfilter_compile(filter, &df, &derr)) {
		error = g_strdup(derr && derr->msg ? derr->msg : "invalid filter");
		df_error_free(&derr);
	}
	if (!error) {
		follow_info_t *info = g_new0(follow_info_t, 1);
		info->stream_id = stream;
		info->substream_id = get_follow_sub_stream_id_func(f) ? sub_stream : SUBSTREAM_UNUSED;
		fjob_t *j = job_new(r->req, filter, df, 1, 0);
		j->listener = listen_to(get_follow_tap_string(f), j, get_follow_tap_handler(f), info, df, 0, &error);
		if (!j->listener) {
			g_free(info);
			job_free(j);
		} else {
			j->aside = true;
			j->follower = f;
			j->follow = info;
			g_side = j;
			follow_about(j);
		}
	}
	g_free(filter);
	if (error) {
		filter_done(r->req, 0, 0, false, false, error);
		g_free(error);
	}
}

/* Starts one kind of statistics, or answers at once if no packet has to be dissected. */
static void stats_start(const request_t *r)
{
	const uint8_t what = (uint8_t)r->node;
	const bool displayed = (r->offset & 0xff) != 0;
	if (what == PI_STATS_PROPERTIES || what == PI_STATS_KINDS || what == PI_STATS_FORMATS) {
		if (what == PI_STATS_KINDS) send_kinds(r->req);
		else if (what == PI_STATS_FORMATS) send_formats(r->req);
		else send_properties(r->req);
		filter_done(r->req, cf.count, 0, false, false, "");
		return;
	}
	char *error = NULL;
	dfilter_t *df = NULL;
	stats_t *s = g_new0(stats_t, 1);
	s->what = what;
	s->listeners = g_ptr_array_new();
	s->hf_index = -1;
	s->last_item = -1;
	fjob_t *j = NULL;
	const char *name = (const char *)r->blob;
	if (what == PI_STATS_SERIES) {
		s->unit = (io_graph_item_unit_t)(r->offset >> 8);
		s->interval = r->frame;
		if (s->interval == 0 || s->interval > INT_MAX || s->unit >= NUM_IOG_ITEM_UNITS) {
			error = g_strdup("There is no such graph.");
		} else {
			GString *e = check_field_unit(name, &s->hf_index, s->unit, "Packets");
			if (e) error = g_string_free(e, FALSE);
		}
		const bool field = s->hf_index >= 0;
		const bool any = r->expr[strspn(r->expr, " \t\r\n")] == '\0';
		if (!error && !field && any) {
			series_quick(s, displayed);
			if (!s->overflow) send_series(r->req, s);
			filter_done(r->req, cf.count, 0, false, false,
				    s->overflow ? "The interval is too short for so long a capture." : "");
			stats_free(s);
			return;
		}
		/* As Wireshark's graphs: only packets with the field count. */
		char *expr = !field ? g_strdup(r->expr) : any ? g_strdup(name) : g_strdup_printf("(%s) && (%s)", r->expr, name);
		df_error_t *derr = NULL;
		if (!error && !dfilter_compile(expr, &df, &derr)) {
			error = g_strdup(derr && derr->msg ? derr->msg : "invalid filter");
			df_error_free(&derr);
		}
		if (!error) j = job_new(r->req, expr, df, 1, 0);
		g_free(expr);
	}
	if (what == PI_STATS_SESSIONS) {
		static const char expr[] = "doip || someip || someipsd";
		s->sessions = sessions_new();
		s->req = r->req;
		if (dfilter_compile(expr, &df, NULL)) j = job_new(r->req, expr, df, 1, 0);
		else error = g_strdup("This Wireshark can't read DoIP and SOME/IP.");
	}
	if (!error && !j) {
		j = job_new(r->req, "", NULL, 1, 0);
		wtap_rec_init(&j->rec, DEFAULT_INIT_BUFFER_SIZE_2048);
	}
	switch (error ? PI_STATS_SERIES : what) {
	case PI_STATS_SERIES:
	case PI_STATS_SESSIONS: break;
	case PI_STATS_HIERARCHY:
		s->layers = g_node_new(NULL);
		s->tree = true;
		break;
	case PI_STATS_TALKERS: {
		s->talkers = g_ptr_array_new_with_free_func(talkers_free);
		talkers_new_t n = { s, j };
		conversation_table_iterate_tables(talkers_new, &n);
		break;
	}
	case PI_STATS_EXPERT: {
		s->experts = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
		s->expert_list = g_ptr_array_new_with_free_func(expert_free);
		s->tree = s->cols = true; /* as the packets are colored; some say more when it is made */
		listen_t *l = listen_to("expert", j, expert_packet, s, NULL, 0, &error);
		if (l) g_ptr_array_add(s->listeners, l);
		break;
	}
	case PI_STATS_TREE: {
		stats_tree_cfg *c = stats_tree_get_cfg_by_abbr(name);
		if (!c) {
			error = g_strdup("There are no such statistics.");
			break;
		}
		s->st = stats_tree_new(c, NULL, NULL);
		listen_t *l = listen_to(c->tapname, j, stats_tree_packet, s->st, NULL, c->flags, &error);
		if (!l) break;
		g_ptr_array_add(s->listeners, l);
		if (c->init) c->init(s->st);
		s->tree = (c->flags & TL_REQUIRES_PROTO_TREE) != 0;
		s->cols = (c->flags & TL_REQUIRES_COLUMNS) != 0;
		break;
	}
	case PI_STATS_OBJECTS: {
		s->objects = g_ptr_array_new_with_free_func(objects_free);
		objects_new_t n = { s->objects, s->listeners, j };
		eo_iterate_tables(objects_new, &n);
		s->tree = true; /* some protocols only say what a file is called when it is made */
		break;
	}
	default: error = g_strdup("There are no such statistics.");
	}
	if (error) {
		filter_done(r->req, 0, 0, false, false, error);
		g_free(error);
		if (j) job_free(j);
		stats_free(s);
		return;
	}
	j->aside = true;
	j->stats = s;
	s->displayed = displayed;
	if (!j->edt) {
		j->need_cols = s->cols;
		j->edt = epan_dissect_new(cf.epan, s->tree, false);
	}
	if (displayed) job_only_displayed(j);
	g_stat_job = j;
}

/* The packets to export: a bit for each. */
static uint64_t *export_frames(uint8_t which, uint8_t with, const uint8_t *runs, uint32_t n)
{
	const size_t words = ((size_t)cf.count + 63) / 64;
	uint64_t *bm = g_new0(uint64_t, words + 1);
	if (n == 0) {
		for (uint32_t i = 0; i < cf.count; i++) bm[i >> 6] |= UINT64_C(1) << (i & 63);
	}
	for (uint32_t k = 0; k < n; k++) {
		const uint32_t first = MAX(rd_u32(runs + 8 * (size_t)k), 1), last = MIN(rd_u32(runs + 8 * (size_t)k + 4), cf.count);
		for (uint64_t fn = first; fn <= last; fn++) bm[(fn - 1) >> 6] |= UINT64_C(1) << ((fn - 1) & 63);
	}
	if (which & PI_EXPORT_ONLY_MARKED)
		for (size_t w = 0; w < words; w++) bm[w] &= w < g_marked_words ? g_marked[w] : 0;
	if ((which & PI_EXPORT_ONLY_DISPLAYED) && g_view.frames) {
		uint64_t *shown = g_new0(uint64_t, words + 1);
		for (unsigned k = 0; k < g_view.len; k++) {
			const uint32_t i = g_array_index(g_view.frames, uint32_t, k) - 1;
			if (i < cf.count) shown[i >> 6] |= UINT64_C(1) << (i & 63);
		}
		for (size_t w = 0; w < words; w++) bm[w] &= shown[w];
		g_free(shown);
	}
	if (with & PI_EXPORT_WITH_NEEDED) {
		/* Those need others in turn, before them or (out of order) after them. */
		GArray *todo = g_array_new(FALSE, FALSE, sizeof(uint32_t));
		for (uint32_t i = 0; i < cf.count; i++)
			if (bm[i >> 6] >> (i & 63) & 1) {
				const frame_data *fd = frame_data_sequence_find(cf.provider.frames, i + 1);
				if (fd && fd->dependent_frames) g_array_append_val(todo, i);
			}
		while (todo->len) {
			const uint32_t i = g_array_index(todo, uint32_t, todo->len - 1);
			g_array_set_size(todo, todo->len - 1);
			const frame_data *fd = frame_data_sequence_find(cf.provider.frames, i + 1);
			if (!fd || !fd->dependent_frames) continue;
			GHashTableIter it;
			gpointer key;
			g_hash_table_iter_init(&it, fd->dependent_frames);
			while (g_hash_table_iter_next(&it, &key, NULL)) {
				const uint32_t at = GPOINTER_TO_UINT(key) - 1;
				if (at >= cf.count || (bm[at >> 6] >> (at & 63) & 1)) continue;
				bm[at >> 6] |= UINT64_C(1) << (at & 63);
				g_array_append_val(todo, at);
			}
		}
		g_array_free(todo, TRUE);
	}
	return bm;
}

static void export_start(const request_t *r)
{
	static const ts_type times[] = { TS_ABSOLUTE_WITH_YMD, TS_ABSOLUTE, TS_UTC_WITH_YMD, TS_UTC, TS_EPOCH, TS_RELATIVE,
		TS_DELTA, TS_DELTA_DIS };
	const uint8_t which = (uint8_t)r->offset, with = (uint8_t)(r->offset >> 8);
	const uint32_t name_len = rd_u32(r->blob);
	const uint8_t *runs = r->blob + 8 + name_len;
	const uint32_t n = r->frame;
	export_t *x = g_new0(export_t, 1);
	x->what = (uint8_t)r->node;
	x->flags = with;
	x->format = (uint8_t)(r->offset >> 16);
	x->time = times[(r->offset >> 24) % G_N_ELEMENTS(times)];
	x->path = g_strdup(r->expr);
	char *name = g_strndup((const char *)r->blob + 4, name_len), *why = NULL;
	fjob_t *j = NULL;
	if (!g_pass1_done) {
		why = g_strdup("Packets are still coming in. Stop the capture first.");
	} else if (x->what == PI_EXPORT_KEYS) {
		why = keys_write(x);
		filter_done(r->req, cf.count, why ? 0 : x->written, false, false, why ? why : "");
		goto over;
	} else if (x->what == PI_EXPORT_OBJECTS) {
		x->folder = (which & PI_EXPORT_INTO_FOLDER) != 0;
		x->of_displayed = (which & PI_EXPORT_ONLY_DISPLAYED) != 0;
		const GArray *list = g_objects[x->of_displayed];
		const uint32_t listed = list ? list->len : 0;
		if (!list) why = g_strdup(OBJECTS_GONE);
		x->names = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
		if (n > 0) {
			GArray *all = g_array_new(FALSE, FALSE, sizeof(uint32_t));
			for (uint32_t k = 0; k < n; k++) {
				const uint64_t last = MIN((uint64_t)rd_u32(runs + 8 * (size_t)k + 4) + 1, listed);
				for (uint64_t i = rd_u32(runs + 8 * (size_t)k); i < last; i++) {
					const uint32_t at = (uint32_t)i;
					g_array_append_val(all, at);
				}
			}
			x->n_picked = all->len;
			x->picked = (uint32_t *)(void *)g_array_free(all, FALSE);
		} else {
			x->n_picked = listed;
		}
	} else if (x->what == PI_EXPORT_PACKETS) {
		x->compress = x->format != 0;
		x->type = wtap_name_to_file_type_subtype(name);
		if (x->type < 0) why = g_strdup("There is no such format.");
	} else if (x->what == PI_EXPORT_TEXT) {
		why = export_columns(x, name);
	} else {
		why = g_strdup("There is no such export.");
	}
	if (!why && x->what != PI_EXPORT_OBJECTS) {
		export_enter(x);
		why = export_open(x);
		export_leave(x);
	}
	if (why) {
		filter_done(r->req, 0, 0, false, false, why);
		goto over;
	}
	j = job_new(r->req, "", NULL, 1, 0);
	j->aside = true;
	j->export = x;
	x = NULL;
	if (j->export->what != PI_EXPORT_OBJECTS) {
		j->upper = export_frames(which, with, runs, n);
		wtap_rec_init(&j->rec, DEFAULT_INIT_BUFFER_SIZE_2048);
		if (!export_raw(j->export)) {
			/* Some dissectors say more in a column when there is a tree: always one, as in the list
			 * with its coloring rules. */
			const export_t *w = j->export;
			const bool lines = w->format == PI_TEXT_CSV || w->format == PI_TEXT_PSML ||
				(w->format == PI_TEXT_PLAIN && !with_details(w));
			j->edt = epan_dissect_new(cf.epan, true, !lines);
			j->need_cols = export_wants_columns(j->export);
		}
		job_spread(j);
	}
	g_stat_job = j;
over:
	g_free(why);
	g_free(name);
	if (x) export_free(x);
}

static void job_drop_cancelled_stats(void)
{
	for (GList *l = g_stats.head, *next; l; l = next) {
		request_t *r = l->data;
		next = l->next;
		if (!cancelled(r->req)) continue;
		filter_done(r->req, 0, 0, true, false, "");
		request_free(r);
		g_queue_delete_link(&g_stats, l);
	}
}

/* Marks packets, or makes them time references (`r->node`: 0 or 1), or takes that back
 * (`r->offset` 0). A run of frames may go past the end of the file: to its end, then. */
static void serve_mark(const request_t *r)
{
	const bool on = r->offset != 0;
	for (uint32_t i = 0; i < r->frame; i++) {
		const uint32_t first = MAX(rd_u32(r->blob + 8 * i), 1), last = rd_u32(r->blob + 8 * i + 4);
		if (r->node == 1) {
			if (!g_refs) g_refs = g_array_new(FALSE, FALSE, sizeof(uint32_t));
			unsigned at = refs_until(first - 1);
			unsigned end = refs_until(last);
			for (unsigned k = at; !on && k < end; k++) {
				frame_data *fd = frame_data_sequence_find(cf.provider.frames, g_array_index(g_refs, uint32_t, k));
				if (fd) fd->ref_time = 0;
			}
			if (!on && end > at) g_array_remove_range(g_refs, at, end - at);
			if (on && last == first && at == end) {
				frame_data *fd = first <= cf.count ? frame_data_sequence_find(cf.provider.frames, first) : NULL;
				if (fd && !fd->has_ts) continue; /* nothing to count from */
				if (fd) fd->ref_time = 1;
				g_array_insert_val(g_refs, at, first);
			}
			continue;
		}
		const size_t words = MIN(((size_t)last + 63) / 64, on ? SIZE_MAX : g_marked_words);
		if (on && words > g_marked_words) {
			g_marked = g_renew(uint64_t, g_marked, words);
			memset(g_marked + g_marked_words, 0, (words - g_marked_words) * sizeof(uint64_t));
			g_marked_words = words;
		}
		for (size_t w = (first - 1) / 64; w < words; w++) {
			uint64_t bits = ~UINT64_C(0);
			if (w == (first - 1) / 64) bits &= ~UINT64_C(0) << ((first - 1) % 64);
			if (w == (last - 1) / 64) bits &= ~UINT64_C(0) >> (63 - (last - 1) % 64);
			bits &= on ? ~g_marked[w] : g_marked[w];
			g_marked[w] ^= bits;
			for (; bits; bits &= bits - 1) {
				const uint64_t fn = (uint64_t)w * 64 + (unsigned)ws_ctz(bits) + 1;
				frame_data *fd = fn <= cf.count ? frame_data_sequence_find(cf.provider.frames, (uint32_t)fn) : NULL;
				if (fd) fd->marked = on;
			}
		}
	}
	/* Filters and the open packet's tree can show it. */
	names_changed();
	sel_clear();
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
	const fd_view_t keep = fd_view_enter(fd);
	epan_dissect_run(j->edt, cf.cd_t, &j->rec, fd, j->need_cols ? &cf.cinfo : NULL);
	fd_view_leave(fd, keep);
	dfilter_load_field_references(j->df, j->edt->tree);
	epan_dissect_reset(j->edt);
	breadcrumb(0, 0);
}

static bool job_cancelled(const fjob_t *j)
{
	return cancelled(j->req);
}

/* The next frame from `from` on that can match, total + 1 if none. */
static uint32_t next_candidate(const fjob_t *j, uint32_t from, uint32_t total)
{
	if (!j->upper || from > total) return from;
	const size_t words = ((size_t)total + 63) / 64;
	size_t w = (from - 1) / 64;
	uint64_t word = j->upper[w] & (~UINT64_C(0) << ((from - 1) % 64));
	while (word == 0) {
		if (++w >= words) return total + 1;
		word = j->upper[w];
	}
	const uint64_t fn = (uint64_t)w * 64 + (unsigned)ws_ctz(word) + 1;
	return fn > total ? total + 1 : (uint32_t)fn;
}

/* Tells the threads about the next packets the run will look at. */
static void job_read_ahead(fjob_t *j, uint32_t total)
{
	if (j->ahead_left > AHEAD / 2) return;
	if (j->ahead_next < j->next) j->ahead_next = j->next;
	unsigned tail = (unsigned)g_atomic_int_get(&g_ahead.tail);
	const unsigned end = tail + (AHEAD - ahead_waiting());
	while (tail != end && j->ahead_left < AHEAD) {
		j->ahead_next = next_candidate(j, j->ahead_next, total);
		if (j->ahead_next > total) break;
		const frame_data *fd = frame_data_sequence_find(cf.provider.frames, j->ahead_next++);
		/* With room for the record's header, and what wiretap reads at a time. */
		if (fd) g_ahead.ring[tail++ % AHEAD] = (ahead_t){ fd->file_off, MAX(fd->cap_len + 64, 4096) };
		j->ahead_left++;
	}
	/* Nothing new, as at the end of the file: waking the threads for each packet costs more
	 * than the packet. */
	if (tail == (unsigned)g_atomic_int_get(&g_ahead.tail)) return;
	g_atomic_int_set(&g_ahead.tail, (int)tail);
	g_mutex_lock(&g_ahead.lock);
	if (g_ahead.asleep) g_cond_broadcast(&g_ahead.more);
	g_mutex_unlock(&g_ahead.lock);
}

/* Whether the run can't look at the frame. Dissecting it crashes; copying it doesn't. */
static bool job_skips(const fjob_t *j, uint32_t fn) { return !(j->export && export_raw(j->export)) && skipped_visited(fn); }

static bool job_read(fjob_t *j, uint32_t fn, int *err, char **err_info)
{
	const frame_data *fd = job_skips(j, fn) ? NULL : frame_data_sequence_find(cf.provider.frames, fn);
	return !fd || wtap_seek_read(cf.provider.wth, fd->file_off, &j->rec, err, err_info);
}

/* Reads frame `fn` as a run over every frame would. wiretap leaves in a record what the one
 * before it had and it doesn't set itself: a pcapng custom block after a packet has that
 * packet's interface. So for anything but a packet, the skipped ones since the last packet
 * are read first. */
static bool job_read_in_order(fjob_t *j, uint32_t fn, int *err, char **err_info)
{
	bool ok = job_read(j, fn, err, err_info);
	if (ok && j->rec.rec_type != REC_TYPE_PACKET && j->read + 1 < fn) {
		const uint32_t first = MAX(j->read, 1);
		uint32_t from = fn;
		do ok = job_read(j, --from, err, err_info);
		while (ok && from > first && (j->rec.rec_type != REC_TYPE_PACKET || job_skips(j, from)));
		if (from == 1) { /* nothing before it */
			wtap_rec_cleanup(&j->rec);
			wtap_rec_init(&j->rec, DEFAULT_INIT_BUFFER_SIZE_2048);
			from = 0;
		}
		while (ok && from < fn) ok = job_read(j, ++from, err, err_info);
	}
	j->read = fn;
	return ok;
}

/* Whether the packet just dissected has what a search looks for. */
static bool job_found(fjob_t *j)
{
	if (j->df) return dfilter_apply_edt(j->df, j->edt);
	if (j->stats) return true;
	if (j->in == PI_FIND_IN_DETAILS)
		return j->edt->tree && needle_in_tree(&j->needle, (const proto_node *)j->edt->tree);
	epan_dissect_fill_in_columns(j->edt, false, true);
	return needle_in(&j->needle, col_text(col_src)) || needle_in(&j->needle, col_text(col_dst)) ||
	       needle_in(&j->needle, col_text(col_proto)) || needle_in(&j->needle, col_text(col_info));
}

/* Writes objects for a few milliseconds. */
static bool objects_step(fjob_t *j)
{
	export_t *x = j->export;
	const int64_t until = g_get_monotonic_time() + STEP_US;
	char *error = NULL;
	bool stopped = false;
	while (!error && !stopped && x->next < x->n_picked && g_get_monotonic_time() < until) {
		error = object_write(x);
		stopped = job_cancelled(j);
	}
	if (!error && !stopped && x->next < x->n_picked) return true;
	j->next = cf.count + 1;
	job_finish(j, stopped, error);
	g_free(error);
	return false;
}

/* Filters for a few milliseconds. Returns false once the run is over. */
static bool job_step(fjob_t *j)
{
	if (j->one_pass && g_pass1_done) {
		/* The capture has ended: the app starts over with the whole file known. */
		job_finish(j, false, NULL);
		return false;
	}
	if (j->export && j->export->what == PI_EXPORT_OBJECTS) return objects_step(j);
	if (j->edt) want_afresh(j->req);
	if (j->selected) load_references(j);
	if (!g_pass1_done && j->next <= cf.count) j->one_pass = true;
	const uint32_t total = MIN(cf.count, j->until);
	const int64_t until = g_get_monotonic_time() + STEP_US;
	if (j->edt == NULL && !j->export) { /* empty filter: everything matches */
		if (job_cancelled(j)) {
			job_finish(j, true, NULL);
			return false;
		}
		for (uint32_t n = 0; j->next <= total && n < FLUSH_MATCHES; j->next++, n++) {
			g_array_append_val(j->matches, j->next);
			j->matched++;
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
	bool stopped = false;
	if (j->export) export_enter(j->export);
	for (; (j->edt || j->export) && (j->next = next_candidate(j, j->next, total)) <= total; j->next++) {
		const uint32_t fn = j->next;
		if (job_cancelled(j)) {
			stopped = true;
			break;
		}
		const int64_t now = g_get_monotonic_time();
		if (now >= until) break;
		if (j->ahead) {
			if (j->ahead_left > 0) j->ahead_left--;
			job_read_ahead(j, total);
		}
		/* The first match at once, the rest a screenful at a time. */
		if (j->matches->len >= FLUSH_MATCHES ||
		    (j->matches->len > 0 && (j->matched == j->matches->len || now - j->flushed >= FLUSH_US)))
			job_flush(j, fn - 1, false);
		frame_data *fd = job_skips(j, fn) ? NULL : frame_data_sequence_find(cf.provider.frames, fn);
		if (!fd) {
			if (j->export) j->export->left_out++;
			continue;
		}
		int err = 0;
		char *err_info = NULL;
		breadcrumb(4, fn);
		const int64_t asked = j->sparse ? g_get_monotonic_time() : 0;
		if (!job_read_in_order(j, fn, &err, &err_info)) {
			error = read_error(fn, err, err_info);
			break;
		}
		if (j->sparse && g_get_monotonic_time() - asked > AHEAD_WAIT_US) {
			j->sparse = false;
			j->ahead = ahead_start();
		}
		if (j->export && export_raw(j->export)) {
			if ((error = packet_write(j->export, &j->rec, fn))) break;
			continue;
		}
		if (j->bytes && j->rec.rec_type == REC_TYPE_PACKET &&
		    !packetide_upper_test(j->bytes, g_proto_bm, fn <= g_indexed ? fn - 1 : SIZE_MAX,
					  ws_buffer_start_ptr(&j->rec.data), fd->cap_len))
			continue;
		breadcrumb(3, fn);
		cf.provider.prev_cap = fn > 1 ? frame_data_sequence_find(cf.provider.frames, fn - 1) : NULL;
		if (j->df) epan_dissect_prime_with_dfilter(j->edt, j->df);
		if (j->need_color) recolor(j->edt, fd);
		if (j->aside) {
			/* A search sees the packets as they are shown. */
			const fd_view_t keep = fd_view_enter(fd);
			if (j->stats && j->stats->hf_index >= 0) epan_dissect_prime_with_hfid(j->edt, j->stats->hf_index);
			if (j->export) {
				export_t *x = j->export;
				if (j->need_cols) col_custom_prime_edt(j->edt, &x->cinfo);
				if (j->edt->tree) recolor(j->edt, fd); /* the details can say the packet's rule */
				epan_dissect_run(j->edt, cf.cd_t, &j->rec, fd, j->need_cols ? &x->cinfo : columns_for_rules());
				if (j->need_cols) epan_dissect_fill_in_columns(j->edt, false, true);
				text_packet(x, j->edt);
				fd_view_leave(fd, keep);
				epan_dissect_reset(j->edt);
				if (ferror(x->fh)) {
					error = file_error("Writing the file failed", errno);
					break;
				}
				continue;
			}
			/* Its protocols must be there, and not only be said to be. */
			if (j->stats && j->stats->layers) epan_dissect_fake_protocols(j->edt, false);
			if (j->stats && j->stats->sessions) sessions_prime(j->stats->sessions, j->edt);
			if (j->listener || (j->stats && j->stats->listeners->len)) {
				g_tapping = j;
				epan_dissect_run_with_taps(j->edt, cf.cd_t, &j->rec, fd, j->need_cols ? &cf.cinfo : NULL);
				g_tapping = NULL;
			} else {
				epan_dissect_run(j->edt, cf.cd_t, &j->rec, fd, j->need_cols ? &cf.cinfo : NULL);
			}
			if (job_found(j)) {
				if (j->stats) stats_packet(j->stats, j->edt, fd);
				else g_array_append_val(j->matches, fn);
				j->matched++;
			}
			fd_view_leave(fd, keep);
			epan_dissect_reset(j->edt);
			continue;
		}
		/* This run sees only the frames it displays, as `tshark -2 -Y` does; the frame
		 * list keeps the unfiltered view the packet list and trees show. */
		const uint32_t keep_prev_dis = fd->prev_dis_num, keep_ref = fd->frame_ref_num;
		const uint32_t keep_cum = fd->cum_bytes;
		frame_data_set_before_dissect(fd, &j->elapsed, &j->ref, j->prev_dis);
		if (j->ref == fd) { j->ref_frame = *fd; j->ref = &j->ref_frame; }
		/* The run may have passed over the time reference. */
		if (fd->has_ts && user_ref_at(fn)) fd->frame_ref_num = user_ref_at(fn);
		epan_dissect_run(j->edt, cf.cd_t, &j->rec, fd, j->need_cols ? &cf.cinfo : NULL);
		if (dfilter_apply_edt(j->df, j->edt)) {
			j->cum += fd->pkt_len; /* from the first packet on; see bytes_before */
			j->prev_dis = fd;
			g_array_append_val(j->matches, fn);
			j->matched++;
			if (j->frames) {
				g_array_append_val(j->frames, fn);
				g_array_append_val(j->cums, j->cum);
			}
		}
		epan_dissect_reset(j->edt);
		fd->prev_dis_num = keep_prev_dis;
		fd->frame_ref_num = keep_ref;
		fd->cum_bytes = keep_cum;
	}
	if (j->export) export_leave(j->export);
	breadcrumb(0, 0);
	cf.provider.prev_cap = keep_prev_cap;
	if (stopped || error || (j->next > total && (g_pass1_done || j->aside))) {
		if (!stopped && !error && j->aside) j->next = total + 1;
		job_finish(j, stopped, error);
		g_free(error);
		return false;
	}
	const bool caught_up = j->next > cf.count;
	if (caught_up) job_commit(j);
	if (caught_up || j->edt == NULL || (j->matches->len > 0 && j->matched == j->matches->len) ||
	    g_get_monotonic_time() - j->flushed >= FLUSH_US)
		job_flush(j, j->next - 1, caught_up);
	j->caught_up = caught_up;
	return true;
}

/* Lets a run go on for a few milliseconds, if it can. True: it has more to do at once. */
static bool job_turn(fjob_t **pj, bool may_run)
{
	fjob_t *j = *pj;
	if (j && job_cancelled(j)) {
		job_finish(j, true, NULL);
		j = *pj = NULL;
	}
	if (!j || !may_run) return false;
	/* A live run that has caught up has nothing to do until more frames come. */
	const bool idle = j->caught_up && j->next > cf.count && !g_pass1_done;
	if (!idle && !job_step(j)) *pj = NULL;
	return *pj && (*pj)->next <= cf.count;
}

/* ---------- main ---------- */

/* The first thing said since this was cleared. */
static char *g_cmdarg_said;

static void serve_cmdarg_err(const char *fmt, va_list ap)
{
	fprintf(stderr, "packetide-worker: ");
	va_list again;
	va_copy(again, ap);
	vfprintf(stderr, fmt, again);
	va_end(again);
	fprintf(stderr, "\n");
	if (!g_cmdarg_said) g_cmdarg_said = g_strdup_vprintf(fmt, ap);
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

/* ---------- the user's options ---------- */

typedef struct { uint8_t kind; char *text; } option_t;

/* Applies one of the app's options. NULL, or why it can't be. */
static char *option_apply(const option_t *o)
{
	if (o->kind == PI_OPTION_DECODE_AS) {
		g_clear_pointer(&g_cmdarg_said, g_free);
		if (decode_as_command_option(o->text)) return NULL;
		return g_cmdarg_said ? g_steal_pointer(&g_cmdarg_said) : g_strdup("it isn't a Decode As rule");
	}
	char *err = NULL, *text = g_strdup(o->text); /* it writes in it */
	const prefs_set_pref_e r = prefs_set_pref(text, &err);
	g_free(text);
	if (r == PREFS_SET_OK) { g_free(err); return NULL; }
	if (err) return err;
	return g_strdup(r == PREFS_SET_NO_SUCH_PREF ? "there is no such preference" :
			r == PREFS_SET_OBSOLETE ? "this preference no longer exists" : "it can't have this value");
}

/* What OPTIONS says; false if it isn't there. */
static bool options_read(GArray *out)
{
	uint8_t hdr[4];
	if (!read_exact(hdr, 4)) return false;
	const uint32_t len = rd_u32(hdr);
	if (len < 5 || len > (64u << 20)) return false;
	uint8_t *body = g_malloc(len);
	bool ok = read_exact(body, len) && body[0] == PI_REQ_OPTIONS;
	size_t at = 5;
	const uint32_t n = ok ? rd_u32(body + 1) : 0;
	for (uint32_t i = 0; ok && i < n; i++) {
		ok = len - at >= 5;
		if (!ok) break;
		option_t o = { body[at], NULL };
		const uint32_t l = rd_u32(body + at + 1);
		at += 5;
		ok = len - at >= l;
		if (!ok) break;
		o.text = g_strndup((const char *)body + at, l);
		at += l;
		g_array_append_val(out, o);
	}
	g_free(body);
	return ok;
}

static void put_enum(buf_t *b, const enum_val_t *v)
{
	const size_t pos = b->len;
	uint32_t n = 0;
	put_u32(b, 0);
	for (; v && v->name; v++, n++) {
		put_str(b, v->name);
		put_str(b, v->description);
	}
	put_u32_at(b, pos, n);
}

static void put_table(buf_t *b, uat_t *u)
{
	put_u32(b, u->ncols);
	for (unsigned i = 0; i < u->ncols; i++) {
		const uat_field_t *f = &u->fields[i];
		put_str(b, f->title);
		put_str(b, f->desc);
		put_u8(b, (uint8_t)f->mode);
		const size_t pos = b->len;
		uint32_t n = 0;
		put_u32(b, 0);
		/* A row says the string, not the number. */
		for (const value_string *v = f->mode == PT_TXTMOD_ENUM ? f->fld_data : NULL; v && v->strptr; v++, n++) {
			put_str(b, v->strptr);
			put_str(b, v->strptr);
		}
		put_u32_at(b, pos, n);
	}
	put_u32(b, u->raw_data->len);
	for (unsigned k = 0; k < u->raw_data->len; k++)
		for (unsigned i = 0; i < u->ncols; i++) {
			char *s = uat_fld_tostr(UAT_INDEX_PTR(u, k), &u->fields[i]);
			put_str(b, s);
			g_free(s);
		}
}

typedef struct { buf_t *b; const module_t *module; uint32_t n; } describe_t;

static unsigned describe_pref(pref_t *pref, void *data)
{
	describe_t *d = data;
	const int type = prefs_get_type(pref);
	uat_t *u = NULL;
	switch (type) {
	case PREF_STATIC_TEXT: case PREF_COLOR: case PREF_CUSTOM: return 0;
	case PREF_UAT:
		u = prefs_get_uat_value(pref);
		if (!u || !u->fields) return 0;
		break;
	default: break;
	}
	char *name = u ? g_strdup_printf("uat:%s", u->filename)
		       : g_strdup_printf("%s.%s", d->module->name, prefs_get_name(pref));
	put_str(d->b, name);
	g_free(name);
	put_str(d->b, prefs_get_title(pref));
	put_str(d->b, prefs_get_description(pref));
	put_u8(d->b, (uint8_t)type);
	const pref_source_t of[] = { pref_current, pref_default };
	for (int i = 0; i < 2; i++) {
		char *s = u || type == PREF_PASSWORD ? NULL : prefs_pref_to_str(pref, of[i]);
		put_str(d->b, s);
		g_free(s);
	}
	put_enum(d->b, type == PREF_ENUM || type == PREF_PROTO_TCP_SNDAMB_ENUM ? prefs_get_enumvals(pref) : NULL);
	if (u) put_table(d->b, u);
	d->n++;
	return 0;
}

static unsigned describe_module(module_t *m, void *data)
{
	describe_t *all = data;
	/* These are of Wireshark's own windows. */
	static const char *const OWN[] = { "gui", "capture", "console", "extcap" };
	for (size_t i = 0; i < G_N_ELEMENTS(OWN); i++)
		if (m == prefs_find_module(OWN[i])) return 0;
	buf_t *b = all->b;
	const size_t start = b->len;
	put_str(b, m->name);
	put_str(b, m->title);
	put_str(b, m->parent ? m->parent->title : "");
	const size_t pos = b->len;
	put_u32(b, 0);
	describe_t d = { b, m, 0 };
	prefs_pref_foreach(m, describe_pref, &d);
	if (d.n == 0) {
		g_byte_array_set_size(b, (guint)start);
		return 0;
	}
	put_u32_at(b, pos, d.n);
	all->n++;
	return 0;
}

/* --describe: which of the options can't be, and every preference there is. */
static void describe(const GArray *options)
{
	buf_t *b = msg_begin(PI_MSG_PREFS);
	size_t pos = b->len;
	uint32_t n = 0;
	put_u32(b, 0);
	for (unsigned i = 0; i < options->len; i++) {
		char *why = option_apply(&g_array_index(options, option_t, i));
		if (!why) continue;
		put_u32(b, i);
		put_str(b, why);
		g_free(why);
		n++;
	}
	put_u32_at(b, pos, n);
	prefs_apply_all();
	pos = b->len;
	put_u32(b, 0);
	describe_t d = { b, NULL, 0 };
	prefs_modules_foreach(prefs_get_module_tree(), describe_module, &d);
	put_u32_at(b, pos, d.n);
	msg_send(b);
}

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
	case PI_REQ_DECODE_AS:
	case PI_REQ_FIELD_AT:
	case PI_REQ_FIND_FIELD:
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
		} else if (r->type == PI_REQ_DECODE_AS) {
			serve_decode_as(r);
		} else if (r->type == PI_REQ_FIELD_AT) {
			serve_field_at(r);
		} else if (r->type == PI_REQ_FIND_FIELD) {
			serve_find_field(r);
		} else {
			serve_bytes(r);
		}
		break;
	case PI_REQ_CHECK_FILTER: serve_check(r); break;
	case PI_REQ_FIELDS: serve_fields(r); break;
	case PI_REQ_APPLY_FILTER: serve_apply(r); break;
	case PI_REQ_FIND: serve_find(r); break;
	case PI_REQ_FOLLOW: serve_follow(r); break;
	case PI_REQ_STATS:
		if (r->node == PI_STATS_KINDS) {
			stats_start(r);
			break;
		}
		g_queue_push_tail(&g_stats, r);
		return true; /* keep */
	case PI_REQ_EXPORT: g_queue_push_tail(&g_stats, r); return true; /* keep */
	case PI_REQ_MARK: serve_mark(r); break;
	case PI_REQ_ROWS: serve_rows(r); break;
	case PI_REQ_CELLS: serve_cells(r); break;
	case PI_REQ_PROTOS: index_load(r); break;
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
	bool with_options = false, describing = false;
	int merge_from = 0; /* --merge: the rest of the command line is about it */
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
		} else if (strcmp(argv[i], "--merge") == 0) {
			merge_from = i + 1;
			break;
		} else if (strcmp(argv[i], "--live") == 0) {
			g_live = true;
		} else if (strcmp(argv[i], "--options") == 0) {
			with_options = true;
		} else if (strcmp(argv[i], "--describe") == 0) {
			describing = true;
		} else if (strcmp(argv[i], "--peek") == 0) {
			g_peek = true;
		} else if (strcmp(argv[i], "--no-shortcuts") == 0) {
			g_shortcuts = g_index_on = false;
		} else if (strcmp(argv[i], "--no-index") == 0) {
			g_index_on = false;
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
	if (pcap_path == NULL && !describing && !merge_from) {
		fprintf(stderr, "usage: packetide-worker --serve <capture> [--breadcrumb <file>] [--skip N]... [--emit-from N] [-o pref:value]... [--options]\n"
				"       packetide-worker --serve --describe [--options]\n");
		return deliberate_exit(WS_EXIT_INVALID_OPTION);
	}
#ifdef _WIN32
	signal(SIGABRT, abort_exit);
	_set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
#endif
	full_speed(true);
#ifdef PACKETIDE_TEST_HOOKS
	const char *crash = g_getenv("PACKETIDE_TEST_CRASH_FRAME");
	if (crash) ws_strtou32(crash, NULL, &g_test_crash_frame);
	const char *visit = g_getenv("PACKETIDE_TEST_CRASH_VISIT");
	if (visit) ws_strtou32(visit, NULL, &g_test_crash_visit);
	const char *from = g_getenv("PACKETIDE_TEST_CRASH_FROM");
	if (from) ws_strtou32(from, NULL, &g_test_crash_from);
	const char *index = g_getenv("PACKETIDE_TEST_CRASH_INDEX");
	if (index) ws_strtou32(index, NULL, &g_test_crash_index);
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

	/* Not on the command line, where every program could read the user's keys. */
	GArray *options = g_array_new(FALSE, FALSE, sizeof(option_t));
	if (with_options && !options_read(options)) {
		fprintf(stderr, "packetide-worker: the options didn't come\n");
		return deliberate_exit(WS_EXIT_INVALID_OPTION);
	}

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	const struct file_extension_info *exts = NULL;
	unsigned n_exts = 0;
	application_file_extensions(&exts, &n_exts);
	wtap_init(true, application_configuration_environment_prefix(), exts, n_exts);
	if (merge_from) {
		const int code = merge(argc - merge_from, argv + merge_from);
		fflush(g_out);
		return deliberate_exit(code);
	}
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
	if (describing) {
		describe(options);
		return deliberate_exit(0);
	}
	/* One that can't be is said, and the rest are used. */
	for (unsigned i = 0; i < options->len; i++) {
		const option_t *o = &g_array_index(options, option_t, i);
		char *why = option_apply(o);
		if (!why) continue;
		/* Its value may be a secret. */
		const char *colon = o->kind == PI_OPTION_PREF ? strchr(o->text, ':') : NULL;
		if (colon && g_str_has_prefix(o->text, "uat:")) colon = strchr(colon + 1, ':');
		notice(g_strdup_printf("%s %.*s isn't used: %s", o->kind == PI_OPTION_PREF ? "The preference" : "The Decode As rule",
				       colon ? (int)(colon - o->text) : (int)strlen(o->text), o->text, why));
		g_free(why);
	}
	prefs_apply_all();

	/* Before the coloring rules are compiled, so that each knows which protocols it needs. */
	packetide_hook_init();
	const int n_fields = proto_registrar_n();
	char *cerr = NULL;
	if (!color_filters_init(&cerr, NULL, application_configuration_environment_prefix())) {
		notice(g_strdup_printf("The coloring rules can't be read: %s", cerr ? cerr : "unavailable"));
		g_free(cerr);
	}
	if (!color_filters_used()) fprintf(stderr, "packetide-worker: no coloring rules loaded\n");
	if (proto_registrar_n() != n_fields) {
		/* A rule made a protocol register its fields. The rules before it don't know them. */
		packetide_hook_init();
		cerr = NULL;
		if (!color_filters_reload(&cerr, NULL, application_configuration_environment_prefix())) g_free(cerr);
	}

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
	cf.linktypes = g_array_new(FALSE, FALSE, sizeof(int));
	cf.epan = session_epan_new();
	/* As tshark/Wireshark do: name records and decryption secrets embedded in the file
	 * (pcapng NRB/DSB) reach the dissectors as they are read. Set after
	 * the epan session exists: setting them replays what the open already read. */
	wtap_set_cb_new_ipv4(wth, add_ipv4_name);
	wtap_set_cb_new_ipv6(wth, (wtap_new_ipv6_callback_t)add_ipv6_name);
	wtap_set_cb_new_secrets(wth, secrets_wtap_callback);

	wtap_rec_init(&g_p1_rec, DEFAULT_INIT_BUFFER_SIZE_2048);
	wtap_rec_init(&sel.rec, DEFAULT_INIT_BUFFER_SIZE_2048);
	if (!g_peek) g_p1_edt = epan_dissect_new(cf.epan, postdissectors_want_hfids(), false); /* peek replaces cf.epan per request */

	g_requests = g_async_queue_new();
	g_thread_new("requests", reader_thread, NULL);

	uint32_t available = 0;
	bool running = true;
	while (running) {
		/* Names an external resolver has found meanwhile. */
		if (gbl_resolv_flags.network_name || gbl_resolv_flags.maxmind_geoip) {
			if (host_name_lookup_process()) names_changed();
		}
		/* Answer everything that's waiting before the next slice. */
		request_t *r;
		while (running && (r = g_async_queue_try_pop(g_requests)) != NULL) {
			full_speed(true);
			running = handle(r, &available);
		}
		if (!running) break;

		const bool at_last = g_last_frame != 0 && cf.count >= g_last_frame && available != UINT32_MAX;
		const bool pass1_can_run = !g_peek && !g_pass1_done && cf.count < available && !at_last;
		/* A filter needs the whole file dissected first, as `tshark -2` does: reassembly
		 * and conversation state for a frame can come from frames after it. It waits for
		 * Pass 1, unless the capture is live and Pass 1 can't go further now:
		 * then it filters what there is and says it was one pass. */
		const bool job_may_run = g_pass1_done || (g_live && !pass1_can_run);
		const bool side_waits = job_turn(&g_side, job_may_run);
		job_drop_cancelled_stats();
		if (!g_stat_job && job_may_run && !g_queue_is_empty(&g_stats)) {
			request_t *next = g_queue_pop_head(&g_stats);
			if (next->type == PI_REQ_EXPORT) export_start(next);
			else stats_start(next);
			request_free(next);
		}
		const bool stat_waits = job_turn(&g_stat_job, job_may_run) || (job_may_run && !g_queue_is_empty(&g_stats));
		if (job_turn(&g_job, job_may_run) || side_waits || stat_waits) continue; /* more to filter now */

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
				/* Not this file's after all (it can't be read to the same end now). */
				if (g_indexed > cf.count) index_forget();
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
		/* Nobody waits for the index: on battery it may take longer. */
		if (g_pass1_done && !g_job && !g_side && !g_stat_job) {
			full_speed(!on_battery());
			if (index_step()) continue;
		}
		full_speed(true);
		r = g_async_queue_pop(g_requests);
		running = handle(r, &available);
	}

	if (g_job) job_free(g_job);
	if (g_side) job_free(g_side);
	if (g_stat_job) job_free(g_stat_job);
	g_queue_clear_full(&g_stats, (GDestroyNotify)request_free);
	objects_forget(false);
	objects_forget(true);
	cache_clear();
	view_set(NULL, NULL);
	if (g_p1_edt) epan_dissect_free(g_p1_edt);
	index_stop();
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
