/*
 * Packetide worker <-> app wire protocol. Mirrors crates/packetide-ipc/src/lib.rs;
 * bump PACKETIDE_IPC_VERSION on any change to either side.
 *
 * Framing (both directions, little-endian):
 *   u32 len   -- bytes that follow (type + body)
 *   u8  type
 *   body
 * Strings are u32 byte length + UTF-8 bytes (no NUL).
 */
#ifndef PACKETIDE_IPC_H
#define PACKETIDE_IPC_H

#define PACKETIDE_IPC_VERSION 17u

/* app -> worker */
enum {
	PI_REQ_ADVANCE = 0x01,      /* u32 frames_available (UINT32_MAX = read to end of file) */
	PI_REQ_TREE = 0x02,         /* u32 req, u32 frame, u64 file_off, u32 parent_node (0 = roots),
	                               str parent_abbrev (the field that id named; checked) */
	PI_REQ_BYTES = 0x03,        /* u32 req, u32 frame, u64 file_off */
	PI_REQ_CHECK_FILTER = 0x04, /* u32 req, str expr */
	PI_REQ_FIELDS = 0x05,       /* u32 req */
	PI_REQ_APPLY_FILTER = 0x06, /* u32 req, u32 from_frame, u32 selected_frame (0 = none; what
	                               ${field} references read), str expr */
	PI_REQ_CANCEL = 0x07,       /* u32 req */
	PI_REQ_QUIT = 0x08,
	PI_REQ_ROWS = 0x09,         /* u32 req, u32 first_frame, u32 count: frames that SLICEs have covered */
	PI_REQ_VALUE = 0x0A,        /* as PI_REQ_TREE, for one node: its whole value (a label is cut at
	                               ITEM_LABEL_LENGTH) and the filter that selects it */
	PI_REQ_ABOUT = 0x0B,        /* u32 req, u32 frame, u64 file_off: what the packet belongs to */
	PI_REQ_FIELD_AT = 0x0C,     /* u32 req, u32 frame, u64 file_off, u32 data source, u32 offset:
	                               the field that byte belongs to */
	PI_REQ_PROTOS = 0x0D,       /* as PI_MSG_PROTOS: what an earlier session found, in order from
	                               frame 1, before the first ADVANCE */
	PI_REQ_FIND = 0x0E,         /* u32 req, u32 from_frame, u32 to_frame, u32 selected_frame, u8 where
	                               (PI_FIND_IN_*), u8 flags (PI_FIND_*), str what. Answered like
	                               APPLY_FILTER, but what is displayed stays, and it doesn't stop a
	                               filter's run; a new FIND or FOLLOW stops this one */
	PI_REQ_FIND_FIELD = 0x0F,   /* u32 req, u32 frame, u64 file_off, u8 flags (PI_FIND_*), str text:
	                               the first field of the details that has it, as FIELD_AT */
	PI_REQ_FOLLOW = 0x10,       /* u32 req, u32 frame, u32 stream (UINT32_MAX: the one the frame is in),
	                               u32 sub-stream, str protocol: STREAM, STREAM_DATA..., STREAM, then
	                               FILTER_DONE */
	PI_REQ_MARK = 0x11,         /* u8 what (0 marks, 1 time references), u8 on, u32 n, n x (u32 first,
	                               u32 last frame); references are set one at a time (first == last) */
	PI_REQ_CELLS = 0x12,        /* u32 req, u8 1 for filters that find the packet by what the
	                               columns show, instead of that; u32 n, n x u32 frame (that SLICEs have covered), u32 n,
	                               n x str field or expression: what custom columns show */
	PI_REQ_DECODE_AS = 0x13,    /* u32 req, u32 frame, u64 file_off: what Decode As can change about it */
	PI_REQ_OPTIONS = 0x14,      /* u32 n, n x (u8 kind (PI_OPTION_*), str): the first message, and only
	                               if the worker was started with --options */
	PI_REQ_STATS = 0x15,        /* u32 req, u8 what (PI_STATS_*), u8 1 for only what is displayed, u8 unit
	                               (SERIES: io_graph_item_unit_t), u32 interval (SERIES: us), str filter
	                               (SERIES: of the packets counted), str the field (SERIES) or the name
	                               (TREE). STATS_TABLE..., STATS_SERIES or PROPERTIES, then FILTER_DONE.
	                               They run one after the other, beside filters and searches */
	PI_REQ_EXPORT = 0x16,       /* u32 req, u8 what (PI_EXPORT_*), u8 which (PI_EXPORT_ONLY_*), u8 with
	                               (PI_EXPORT_WITH_*), u8 format (PI_TEXT_*; PACKETS: 1 to compress),
	                               u8 time (PI_TIME_*), str path, str name (PACKETS: the format, by the
	                               name FORMATS gives; TEXT: the columns, as gui.column.format), u32 n,
	                               n x (u32 first, u32 last frame; none: all of them. OBJECTS: places in
	                               the list, from 0). FILTER_DONE says how many were written; it runs as
	                               STATS do. The file is there once it is complete */
};

enum {
	PI_EXPORT_PACKETS = 0, /* to a capture file */
	PI_EXPORT_TEXT = 1,
	PI_EXPORT_OBJECTS = 2, /* of those that STATS listed last */
	PI_EXPORT_KEYS = 3,    /* the TLS keys that decrypted something */
};
enum {
	PI_EXPORT_ONLY_DISPLAYED = 1,
	PI_EXPORT_ONLY_MARKED = 2,
	PI_EXPORT_INTO_FOLDER = 4, /* OBJECTS: the path is a folder, and each gets its own name */
};
enum {
	PI_EXPORT_WITH_NEEDED = 1, /* PACKETS: also those that the others are put together from */
	PI_EXPORT_WITH_KEYS = 2,   /* PACKETS: the TLS keys that are in use */
	PI_EXPORT_WITH_SUMMARY = 4, /* TEXT: a packet's line, details and bytes */
	PI_EXPORT_WITH_DETAILS = 8,
	PI_EXPORT_WITH_BYTES = 16,
};
enum {
	PI_TEXT_PLAIN = 0,
	PI_TEXT_CSV = 1,
	PI_TEXT_JSON = 2,
	PI_TEXT_PDML = 3,
	PI_TEXT_PSML = 4,
	PI_TEXT_C = 5,
	PI_TEXT_EK = 6, /* a line of JSON per packet, as Elasticsearch takes them */
};
enum {
	PI_TIME_DATE = 0,
	PI_TIME_DAY = 1,
	PI_TIME_UTC_DATE = 2,
	PI_TIME_UTC_DAY = 3,
	PI_TIME_EPOCH = 4,
	PI_TIME_START = 5,
	PI_TIME_CAPTURED = 6,
	PI_TIME_DISPLAYED = 7,
};

enum {
	PI_STATS_PROPERTIES = 0,
	PI_STATS_HIERARCHY = 1,
	PI_STATS_TALKERS = 2, /* conversations and endpoints of every protocol that has them */
	PI_STATS_SERIES = 3,  /* an I/O graph */
	PI_STATS_EXPERT = 4,
	PI_STATS_TREE = 5,    /* what a protocol counts itself, by the name KINDS gives */
	PI_STATS_KINDS = 6,   /* those there are; answered at once */
	PI_STATS_OBJECTS = 7, /* files that were transferred, of ONLY_DISPLAYED packets if so; EXPORT writes them */
	PI_STATS_FORMATS = 8, /* what EXPORT can write packets as: the name for it is the row's filter */
	PI_STATS_SESSIONS = 9, /* messages of DoIP, UDS, SOME/IP and its service discovery: SESSIONS */
};

/* What a table's cells are: str for TEXT and NUMERAL (a number as text), u64 for COUNT, BYTES and
 * NUMBER (UINT64_MAX: none), f64 for the rest (NaN: none). */
enum {
	PI_CELL_TEXT = 0,
	PI_CELL_NUMERAL = 1,
	PI_CELL_COUNT = 2,
	PI_CELL_BYTES = 3,
	PI_CELL_NUMBER = 4,
	PI_CELL_SECONDS = 5,
	PI_CELL_PERCENT = 6,
	PI_CELL_BITRATE = 7,
};

enum { PI_OPTION_PREF = 0 /* as tshark's -o */, PI_OPTION_DECODE_AS = 1 /* as its -d */ };
enum { PI_FIND_IN_FILTER = 0, PI_FIND_IN_LIST = 1, PI_FIND_IN_DETAILS = 2 };
enum {
	PI_FIND_CASE = 1,      /* upper and lower case differ */
	PI_FIND_REGEX = 2,
	PI_FIND_DISPLAYED = 4, /* only packets the applied filter displays */
};

/* worker -> app */
enum {
	PI_MSG_HELLO = 0x81,        /* u32 ipc_version, str abi, u32 n_protos, n x str proto_filter_name,
	                               u32 n_config, n x (u8 kind: 0 dir, 1 tree, 2 file; str path) */
	PI_MSG_SLICE = 0x82,        /* u32 first_frame, u32 count, rows (see below). Sent after every
	                               slice; first_frame - 1 + count = frames dissected so far */
	PI_MSG_PASS1_DONE = 0x83,   /* u32 frames */
	PI_MSG_TREE = 0x84,         /* u32 req, u32 frame, u32 parent, u32 n, nodes */
	PI_MSG_BYTES = 0x85,        /* u32 req, u32 frame, u16 n, n x (str name, u32 len, bytes) */
	PI_MSG_FILTER_CHECK = 0x86, /* u32 req, u8 ok, str message, i32 loc_start, u32 loc_len, str warning */
	PI_MSG_FIELDS = 0x87,       /* u32 req, u32 n, n x (u8 kind, str abbrev, str name, str type) */
	PI_MSG_FILTER_MATCHES = 0x88, /* u32 req, u32 scanned_to, u8 caught_up (a live capture: every
	                               packet so far was checked; more may follow), u32 n, n x u32 frame */
	PI_MSG_FILTER_DONE = 0x89,  /* u32 req, u32 scanned_to, u32 matched,
	                               u8 flags (bit0 cancelled, bit1 one pass), str error */
	PI_MSG_ERROR = 0x8A,        /* u32 req, str message */
	PI_MSG_ROWS = 0x8B,         /* u32 req, u32 first_frame, u32 n, n x (u8 ok (0: not dissected, keep
	                               the Pass 1 row; nothing follows); str src, str dst, str protocol,
	                               str info, u8 has_color, u16 fg r,g,b, u16 bg r,g,b, u8 severity,
	                               u32 conversation (0 = none)) */
	PI_MSG_VALUE = 0x8C,        /* u32 req, str value, str filter ("": none) */
	PI_MSG_ABOUT = 0x8D,        /* u32 req, u32 frame, u32 conversation (0 = none), u32 its first
	                               frame, u32 its last, u32 n, n x (u32 related frame, u8
	                               ft_framenum_type), 4 x str filter (source, destination, protocol,
	                               info; "": none), u32 n, n x (str name, str filter), u32 n,
	                               n x u32 frame (a live capture: the conversation's packets so
	                               far, the last CONVERSATION_FRAMES of them), u32 n, n x (str
	                               protocol, str its short name, str filter): the streams it is part
	                               of that FOLLOW takes */
	PI_MSG_FIELD_AT = 0x8F,     /* u32 req, u32 n, n x u32 node id: from the root to the field
	                               (n = 0: none) */
	PI_MSG_NOTICE = 0x8E,       /* str text: a warning of libwireshark's for the user (a bad line in
	                               the profile, a damaged part of the file); the session goes on */
	PI_MSG_PROTOS = 0x90,       /* u32 first_frame (1, 65, ...), u32 frames, u32 n, n x (u16 dense
	                               protocol id, ceil(frames / 64) x u64: bit i = frame first + i has
	                               it): the protocols a filter could find in each packet, sent in
	                               order while the worker has nothing else to do */
	PI_MSG_MARKS = 0x91,        /* u32 first_frame, u32 n, n x (u32 frames, u8 has_color, u16 fg
	                               r,g,b, u16 bg r,g,b, u8 severity (PI_SEVERITY >> 20; 0 = none)):
	                               the coloring rule and severity of runs of packets, for the packets
	                               of the PROTOS message that follows */
	PI_MSG_STREAM = 0x92,       /* u32 req, str filter, u32 stream, u32 how many streams, u32 sub-stream
	                               (UINT32_MAX: none, as in the next two), u32 the one before, u32 the
	                               one after, str client, str server (empty until it has data) */
	PI_MSG_STREAM_DATA = 0x93,  /* u32 req, u32 n, n x (u8 from the server, u32 frame, u32 len, bytes) */
	PI_MSG_CELLS = 0x94,        /* u32 req, u32 n frames, u32 n columns, n frames x n columns x str */
	PI_MSG_DECODE_AS = 0x95,    /* u32 req, u32 n, n x (str table, str its name, u8 kind (0 no value,
	                               1 number, 2 text), u32 n, n x (str value, str label, str protocol
	                               it is decoded as now), u32 n, n x (str protocol, str its name)) */
	PI_MSG_PREFS = 0x96,        /* what --describe answers with: u32 n, n x (u32 option of OPTIONS that
	                               can't be, str why), u32 n modules, n x (str name, str title, str the
	                               title of what it is under, u32 n, n x (str name for OPTIONS, str
	                               title, str description, u8 type (pref_type_e), str value, str
	                               default, u32 n choices, n x (str value, str label); for a table (6):
	                               u32 n columns, n x (str title, str description, u8 mode
	                               (uat_text_mode_t), u32 n choices, n x (str value, str label)),
	                               u32 n rows, n x n columns x str)) */
	PI_MSG_STATS_TABLE = 0x97,  /* u32 req, str id, str title, u32 how many rows there are (not all are
	                               sent if they are too many), u32 n columns, n x (str title, u8 PI_CELL_*),
	                               u32 n rows, n x (u16 depth, str filter ("": none), u32 frame (0: none),
	                               n columns x cell). The same id again: more of its rows */
	PI_MSG_STATS_SERIES = 0x98, /* u32 req, u32 interval, u32 n intervals, u32 n, n x (u32 interval no.,
	                               f64 value, u32 its first frame): those with packets */
	PI_MSG_PROPERTIES = 0x99,   /* u32 req, str file type, str link type, str compression ("": none), u64
	                               size, u32 snapshot length, 3 x (all, displayed, marked: u32 packets,
	                               u64 bytes, u8 has times, u64 first, u64 last (ns since 1970, signed)),
	                               u32 n sections, n x (str hardware, str system, str program, u32 n, n x
	                               str comment), u32 n interfaces, n x (str name, str description, str
	                               capture filter, str link type, u32 snapshot length, u64 packets lost
	                               (UINT64_MAX: unknown)) */
	PI_MSG_SESSIONS = 0x9A,     /* u32 req, u32 n, n x (u8 PI_PART_*, what it has) */
};

/* The parts of SESSIONS. Each run numbers the ends itself. */
enum {
	PI_PART_NAME = 0,    /* u8 PI_NAME_*, u32 of what number, str name: the first time it is seen */
	PI_PART_END = 1,     /* u32 its number, str address, u16 port: before the first packet that has it */
	PI_PART_PACKET = 2,  /* u32 frame, i64 time (ns since 1970), u32 from end, u32 to end; its messages follow */
	PI_PART_MESSAGE = 3, /* u8 protocol (0 doip, 1 uds, 2 someip, 3 someipsd), u32 length, bytes: how it starts */
	PI_PART_TIMES = 4,   /* i64 of the capture's first packet, i64 of its last; at the end */
};

enum {
	PI_NAME_ECU = 0, /* or a tester: the logical address */
	PI_NAME_SERVICE = 1,
	PI_NAME_METHOD = 2, /* service << 16 | method; so are the next two */
	PI_NAME_CLIENT = 3,
	PI_NAME_EVENTGROUP = 4,
};

/*
 * SLICE row: str src, str dst, str protocol, str info,
 *            u8 flags (bit0 = quarantined)
 *
 * TREE node: u32 id, u8 has_children, u8 flags (bit0 generated, bit1 hidden-but-shown,
 *            bits4..7 = expert severity >> 20), str label, str abbrev,
 *            i16 data_source, u32 start, u32 length
 */

/* Breadcrumb file layout (64 bytes, shared memory). */
#define PI_BREADCRUMB_SIZE 64
/* u32 magic, u32 phase (0 idle/request, 1 pass1, 2 tree, 3 filter, 4 reading,
 *   5 deliberate exit, 6 indexing protocols), u32 frame, u32 pid.
 * Only phases 1-3 and 6 name a frame whose dissection can be skipped. */
#define PI_BREADCRUMB_MAGIC 0x50494243u /* "PIBC" */

/* Windows: the worker's exit code after abort(). */
#define PI_EXIT_ABORT 134

#endif
