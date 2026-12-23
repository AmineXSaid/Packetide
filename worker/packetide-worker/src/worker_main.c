#include "config.h"
#define WS_LOG_DOMAIN LOG_DOMAIN_MAIN

#include <errno.h>
#include <inttypes.h>
#include <locale.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <glib.h>

#include <ws_exit_codes.h>
#include <app/application_flavor.h>

#include <epan/cfile.h>
#include <epan/column-info.h>
#include <epan/column.h>
#include <epan/dfilter/dfilter.h>
#include <epan/disabled_protos.h>
#include <epan/epan.h>
#include <epan/epan_dissect.h>
#include <epan/frame_data.h>
#include <epan/frame_data_sequence.h>
#include <epan/packet.h>
#include <epan/prefs.h>
#include <epan/register.h>
#include <epan/timestamp.h>

#include <wiretap/wtap.h>

#include <wsutil/bits_ctz.h>
#include <wsutil/cmdarg_err.h>
#include <wsutil/file_util.h>
#include <wsutil/filesystem.h>
#include <wsutil/privileges.h>
#include <wsutil/report_message.h>
#include <wsutil/socket.h>
#include <wsutil/strtoi.h>
#include <wsutil/time_util.h>
#include <wsutil/version_info.h>
#include <wsutil/wslog.h>

#include "packetide_dfilter_bridge.h"
#include "packetide_hook.h"

static void
worker_cmdarg_err(const char *msg_format, va_list ap)
{
	fprintf(stderr, "packetide-worker: ");
	vfprintf(stderr, msg_format, ap);
	fprintf(stderr, "\n");
}

static void
worker_cmdarg_err_cont(const char *msg_format, va_list ap)
{
	vfprintf(stderr, msg_format, ap);
	fprintf(stderr, "\n");
}

static epan_t *
worker_epan_new(capture_file *cf)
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

	return epan_new(&cf->provider, &funcs);
}

static void
print_usage(FILE *fp)
{
	fprintf(fp,
		"Usage: packetide-worker --pcap <file> --filter <expr> "
		"[--ref-frame <N>] [-o <pref:value>]... [--enable-protocol <name>]... [--verbose]\n");
}

static void
print_frame_list(const char *label, const uint32_t *frames, size_t count)
{
	printf("%s: [", label);
	for (size_t i = 0; i < count; i++) {
		if (i > 0) {
			printf(", ");
		}
		printf("%u", frames[i]);
	}
	printf("]\n");
}

static bool
bitmap_get(const uint64_t *bm, size_t idx)
{
	return ((bm[idx >> 6] >> (idx & 63U)) & UINT64_C(1)) != 0;
}

static void
bitmap_set(uint64_t *bm, size_t idx)
{
	bm[idx >> 6] |= (UINT64_C(1) << (idx & 63U));
}

int packetide_serve_main(int argc, char *argv[]);

int
main(int argc, char *argv[])
{
#ifdef _WIN32
	/* As UTF-8: main()'s are in the system's code page, which can't hold every file name.
	 * No DLLs from the current folder, and those of the plugins from ours. */
	argv = g_win32_get_command_line();
	argc = (int)g_strv_length(argv);
	ws_init_dll_search_path();
#endif
	if (argc > 1 && strcmp(argv[1], "--serve") == 0) {
		return packetide_serve_main(argc, argv);
	}

	const char *pcap_path = NULL;
	const char *filter_expr = NULL;
	uint32_t ref_frame_num = 0;
	GSList *pref_overrides = NULL;
	GSList *enable_protos = NULL;
	bool verbose = false;
	int exit_status = EXIT_SUCCESS;

	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--pcap") == 0 && i + 1 < argc) {
			pcap_path = argv[++i];
		} else if (strcmp(argv[i], "--filter") == 0 && i + 1 < argc) {
			filter_expr = argv[++i];
		} else if (strcmp(argv[i], "--ref-frame") == 0 && i + 1 < argc) {
			const char *ref_arg = argv[++i];
			if (!ws_strtou32(ref_arg, NULL, &ref_frame_num)) {
				fprintf(stderr, "Invalid --ref-frame value: \"%s\"\n", ref_arg);
				g_slist_free_full(pref_overrides, g_free);
				g_slist_free_full(enable_protos, g_free);
				return WS_EXIT_INVALID_OPTION;
			}
		} else if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) {
			pref_overrides = g_slist_append(pref_overrides, g_strdup(argv[++i]));
		} else if (strncmp(argv[i], "-o", 2) == 0 && argv[i][2] != '\0') {
			pref_overrides = g_slist_append(pref_overrides, g_strdup(argv[i] + 2));
		} else if (strcmp(argv[i], "--enable-protocol") == 0 && i + 1 < argc) {
			enable_protos = g_slist_append(enable_protos, g_strdup(argv[++i]));
		} else if (strcmp(argv[i], "--verbose") == 0 || strcmp(argv[i], "-v") == 0) {
			verbose = true;
		} else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
			print_usage(stdout);
			g_slist_free_full(pref_overrides, g_free);
			g_slist_free_full(enable_protos, g_free);
			return EXIT_SUCCESS;
		} else {
			fprintf(stderr, "Unknown or incomplete argument: %s\n", argv[i]);
			print_usage(stderr);
			g_slist_free_full(pref_overrides, g_free);
			g_slist_free_full(enable_protos, g_free);
			return WS_EXIT_INVALID_OPTION;
		}
	}

	if (pcap_path == NULL || filter_expr == NULL) {
		print_usage(stderr);
		g_slist_free_full(pref_overrides, g_free);
		g_slist_free_full(enable_protos, g_free);
		return WS_EXIT_INVALID_OPTION;
	}

#ifdef _WIN32
	setlocale(LC_ALL, ".UTF-8");
#else
	setlocale(LC_ALL, "");
#endif
	g_set_prgname("packetide-worker");
	ws_tzset();
	cmdarg_err_init(worker_cmdarg_err, worker_cmdarg_err_cont);
	ws_log_init(vcmdarg_err, "Packetide Worker");

	init_process_policies();
	relinquish_special_privs_perm();

	char *cfg_err = configuration_init(argv[0], "wireshark");
	if (cfg_err != NULL) {
		fprintf(stderr, "configuration_init warning: %s\n", cfg_err);
		g_free(cfg_err);
	}

	ws_init_version_info("PacketideWorker", application_flavor_name_proper(),
			     application_get_vcs_version_info, NULL, NULL);

	char *sock_err = ws_init_sockets();
	if (sock_err != NULL) {
		fprintf(stderr, "ws_init_sockets failed: %s\n", sock_err);
		g_free(sock_err);
		free_progdirs();
		g_slist_free_full(pref_overrides, g_free);
		g_slist_free_full(enable_protos, g_free);
		return WS_EXIT_INIT_FAILED;
	}

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	const struct file_extension_info *file_extensions = NULL;
	unsigned num_extensions = 0;
	application_file_extensions(&file_extensions, &num_extensions);
	wtap_init(true, application_configuration_environment_prefix(), file_extensions, num_extensions);

	epan_app_data_t app_data;
	memset(&app_data, 0, sizeof(app_data));
	app_data.env_var_prefix = application_configuration_environment_prefix();
	app_data.col_fmt = application_columns();
	app_data.num_cols = application_num_columns();
	app_data.register_func = register_all_protocols;
	app_data.handoff_func = register_all_protocol_handoffs;

	if (!epan_init(NULL, NULL, true, &app_data)) {
		fprintf(stderr, "epan_init failed\n");
		wtap_cleanup();
		free_progdirs();
		ws_cleanup_sockets();
		g_slist_free_full(pref_overrides, g_free);
		g_slist_free_full(enable_protos, g_free);
		return WS_EXIT_INIT_FAILED;
	}

	e_prefs *prefs_p = epan_load_settings();
	for (GSList *it = pref_overrides; it != NULL; it = it->next) {
		char *prefarg = (char *)it->data;
		char *errmsg = NULL;
		switch (prefs_set_pref(prefarg, &errmsg)) {
			case PREFS_SET_OK:
				break;
			case PREFS_SET_SYNTAX_ERR:
				fprintf(stderr, "Invalid -o flag \"%s\"%s%s\n",
					prefarg, errmsg ? ": " : "", errmsg ? errmsg : "");
				g_free(errmsg);
				exit_status = WS_EXIT_INVALID_OPTION;
				goto cleanup_early;
			case PREFS_SET_NO_SUCH_PREF:
				fprintf(stderr, "-o flag \"%s\" specifies unknown preference\n", prefarg);
				exit_status = WS_EXIT_INVALID_OPTION;
				goto cleanup_early;
			case PREFS_SET_OBSOLETE:
				fprintf(stderr, "-o flag \"%s\" specifies obsolete preference\n", prefarg);
				exit_status = WS_EXIT_INVALID_OPTION;
				goto cleanup_early;
		}
	}
	for (GSList *it = enable_protos; it != NULL; it = it->next) {
		char **parts = g_strsplit((const char *)it->data, ",", -1);
		for (char **p = parts; p != NULL && *p != NULL; p++) {
			if (**p != '\0' && !proto_enable_proto_by_name(*p)) {
				fprintf(stderr, "No such protocol \"%s\"\n", *p);
				g_strfreev(parts);
				exit_status = WS_EXIT_INVALID_OPTION;
				goto cleanup_early;
			}
		}
		g_strfreev(parts);
	}
	prefs_apply_all();

	/* Build dense protocol mapping table after preferences are loaded and applied. */
	packetide_hook_init();

	capture_file cf;
	cap_file_init(&cf);
	build_column_format_array(&cf.cinfo, prefs_p->num_cols, true);

	int err = 0;
	char *err_info = NULL;
	wtap *wth = wtap_open_offline(pcap_path, WTAP_TYPE_AUTO, &err, &err_info,
				      true, application_configuration_environment_prefix());
	if (wth == NULL) {
		fprintf(stderr, "Failed to open %s: err=%d (%s)\n",
			pcap_path, err, err_info ? err_info : "unknown");
		g_free(err_info);
		exit_status = WS_EXIT_INVALID_FILE;
		goto cleanup_cf;
	}

	cf.provider.wth = wth;
	cf.filename = g_strdup(pcap_path);
	cf.cd_t = wtap_file_type_subtype(wth);
	cf.open_type = WTAP_TYPE_AUTO;
	cf.snap = wtap_snapshot_length(wth);
	cf.count = 0;
	nstime_set_zero(&cf.elapsed_time);
	cf.provider.frames = new_frame_data_sequence();
	cf.epan = worker_epan_new(&cf);

	/* Compile display filter (triggers dfwork_build -> AST Upper(F) pruner). */
	dfilter_t *dfcode = NULL;
	df_error_t *df_err = NULL;
	if (!dfilter_compile(filter_expr, &dfcode, &df_err)) {
		fprintf(stderr, "Display filter compile error: %s\n",
			df_err && df_err->msg ? df_err->msg : "unknown");
		df_error_free(&df_err);
		exit_status = WS_EXIT_INVALID_FILTER;
		goto cleanup;
	}

	int num_protos = packetide_num_protos();
	size_t proto_words = packetide_bitset_words();
	uint64_t *frame_bitset = g_new0(uint64_t, proto_words);

	/* Per-protocol frame bitmaps dynamically grown as packets are read in Pass 1. */
	uint64_t **proto_frame_bitmaps = g_new0(uint64_t *, (size_t)(num_protos > 0 ? num_protos : 1));
	size_t frame_bitmap_words = 16; /* grows geometrically */

	/* Pass 1: create_proto_tree=true, proto_tree_visible=false on unprimed frames. */
	{
		wtap_rec rec;
		wtap_rec_init(&rec, DEFAULT_INIT_BUFFER_SIZE_2048);
		epan_dissect_t *edt = epan_dissect_new(cf.epan, true, false);
		int64_t data_offset = 0;
		uint32_t cum_bytes = 0;
		frame_data pass1_ref_frame;

		while (wtap_read(cf.provider.wth, &rec, &err, &err_info, &data_offset)) {
			uint32_t framenum = cf.count + 1;
			size_t frame_idx = (size_t)(framenum - 1);

			if ((frame_idx >> 6) >= frame_bitmap_words) {
				size_t new_words = frame_bitmap_words * 2U;
				while ((frame_idx >> 6) >= new_words) {
					new_words *= 2U;
				}
				for (int p = 0; p < num_protos; p++) {
					if (proto_frame_bitmaps[p] != NULL) {
						proto_frame_bitmaps[p] = g_renew(uint64_t, proto_frame_bitmaps[p], new_words);
						memset(proto_frame_bitmaps[p] + frame_bitmap_words, 0,
						       (new_words - frame_bitmap_words) * sizeof(uint64_t));
					}
				}
				frame_bitmap_words = new_words;
			}

			frame_data fdlocal;
			frame_data_init(&fdlocal, framenum, &rec, data_offset, cum_bytes);
			frame_data_set_before_dissect(&fdlocal, &cf.elapsed_time,
						      &cf.provider.ref, cf.provider.prev_dis);
			if (cf.provider.ref == &fdlocal) {
				pass1_ref_frame = fdlocal;
				cf.provider.ref = &pass1_ref_frame;
			}

			packetide_dissect_run_captured(edt, cf.cd_t, &rec, &fdlocal, NULL,
						       frame_bitset, proto_words);

			for (size_t w = 0; w < proto_words; w++) {
				uint64_t word = frame_bitset[w];
				while (word != 0) {
					unsigned b = (unsigned)ws_ctz(word);
					int dense = (int)(w * 64U + b);
					if (dense < num_protos) {
						if (proto_frame_bitmaps[dense] == NULL) {
							proto_frame_bitmaps[dense] = g_new0(uint64_t, frame_bitmap_words);
						}
						bitmap_set(proto_frame_bitmaps[dense], frame_idx);
					}
					word &= (word - 1);
				}
			}

			frame_data_set_after_dissect(&fdlocal, &cum_bytes);
			cf.provider.prev_cap = cf.provider.prev_dis =
				frame_data_sequence_add(cf.provider.frames, &fdlocal);
			cf.count++;

			epan_dissect_reset(edt);
		}

		if (err != 0) {
			fprintf(stderr, "Pass 1 read error: err=%d (%s)\n",
				err, err_info ? err_info : "unknown");
			g_free(err_info);
			err_info = NULL;
			epan_dissect_free(edt);
			wtap_rec_cleanup(&rec);
			exit_status = WS_EXIT_INVALID_FILE;
			goto cleanup_bitmaps;
		}

		epan_dissect_free(edt);
		wtap_rec_cleanup(&rec);
	}

	wtap_sequential_close(cf.provider.wth);
	postseq_cleanup_all_protocols();
	cf.provider.ref = NULL;
	cf.provider.prev_dis = NULL;
	cf.provider.prev_cap = NULL;
	nstime_set_zero(&cf.elapsed_time);

	/* Compute Upper(F) against Pass 1 per-protocol bitmaps. */
	size_t num_frames = (size_t)cf.count;
	size_t out_frame_words = num_frames > 0 ? (num_frames + 63U) / 64U : 1U;
	uint64_t *upper_bitmap = g_new0(uint64_t, out_frame_words);

	if (verbose) {
		fprintf(stderr, "Fake proto_nodes reused after reset in Pass 1: %" PRIu64 "\n",
			packetide_fake_nodes_reused());
	}

	if (num_frames > 0) {
		const packetide_upper_spec_t *spec = dfcode ? dfilter_get_upper_spec(dfcode) : NULL;
		if (verbose) {
			char *desc = packetide_upper_spec_describe(spec);
			fprintf(stderr, "Upper(F) spec: %s\n", desc);
			g_free(desc);
		}
		packetide_upper_eval_bitmaps(spec, proto_frame_bitmaps, num_frames, upper_bitmap);
	}

	GArray *upper_frames = g_array_new(FALSE, FALSE, sizeof(uint32_t));
	GArray *match_frames = g_array_new(FALSE, FALSE, sizeof(uint32_t));

	for (size_t idx = 0; idx < num_frames; idx++) {
		if (bitmap_get(upper_bitmap, idx)) {
			uint32_t fnum = (uint32_t)(idx + 1);
			g_array_append_val(upper_frames, fnum);
		}
	}

	/* Pass 2: evaluate dfilter_apply_edt() ONLY on frames in Upper(F). */
	if (num_frames > 0) {
		if (dfcode == NULL) {
			/* Empty filter matches all frames. */
			for (size_t idx = 0; idx < num_frames; idx++) {
				uint32_t fnum = (uint32_t)(idx + 1);
				g_array_append_val(match_frames, fnum);
			}
		} else {
			wtap_rec rec;
			wtap_rec_init(&rec, DEFAULT_INIT_BUFFER_SIZE_2048);
			bool need_cols = dfilter_requires_columns(dfcode);

			/* Pre-seed Pass 2 time reference frame from first timestamped frame. */
			frame_data pass2_ref_frame;
			memset(&pass2_ref_frame, 0, sizeof(pass2_ref_frame));
			bool has_pass2_ref = false;
			for (uint32_t fn = 1; fn <= cf.count; fn++) {
				frame_data *f0 = frame_data_sequence_find(cf.provider.frames, fn);
				if (f0 != NULL && f0->has_ts) {
					pass2_ref_frame = *f0;
					has_pass2_ref = true;
					break;
				}
			}

			/* If --ref-frame is given, dissect it using isolated locals without mutating Pass 2 state. */
			if (ref_frame_num >= 1 && ref_frame_num <= cf.count) {
				frame_data *rfdata = frame_data_sequence_find(cf.provider.frames, ref_frame_num);
				if (rfdata != NULL) {
					if (!wtap_seek_read(cf.provider.wth, rfdata->file_off, &rec, &err, &err_info)) {
						fprintf(stderr, "Ref-frame seek_read error on frame %u: err=%d (%s)\n",
							ref_frame_num, err, err_info ? err_info : "unknown");
						g_free(err_info);
						err_info = NULL;
						wtap_rec_cleanup(&rec);
						g_array_free(upper_frames, TRUE);
						g_array_free(match_frames, TRUE);
						g_free(upper_bitmap);
						exit_status = WS_EXIT_INVALID_FILE;
						goto cleanup_bitmaps;
					}
					epan_dissect_t *ref_edt = epan_dissect_new(cf.epan, true, false);
					frame_data rf_local = *rfdata;
					const frame_data *local_ref = has_pass2_ref ? &pass2_ref_frame : NULL;
					frame_data *local_prev_dis = (ref_frame_num > 1)
						? frame_data_sequence_find(cf.provider.frames, ref_frame_num - 1)
						: NULL;
					nstime_t local_elapsed = NSTIME_INIT_ZERO;
					uint32_t local_cum_bytes = (rfdata->cum_bytes >= rfdata->pkt_len)
						? (rfdata->cum_bytes - rfdata->pkt_len)
						: 0;

					cf.provider.prev_cap = local_prev_dis;
					epan_dissect_prime_with_dfilter(ref_edt, dfcode);
					col_custom_prime_edt(ref_edt, &cf.cinfo);
					frame_data_set_before_dissect(&rf_local, &local_elapsed,
								      &local_ref, local_prev_dis);
					epan_dissect_run(ref_edt, cf.cd_t, &rec, &rf_local,
							 need_cols ? &cf.cinfo : NULL);
					frame_data_set_after_dissect(&rf_local, &local_cum_bytes);
					rfdata->pfd = rf_local.pfd;
					dfilter_load_field_references(dfcode, ref_edt->tree);
					epan_dissect_free(ref_edt);
				}
			}

			cf.provider.ref = has_pass2_ref ? &pass2_ref_frame : NULL;
			cf.provider.prev_dis = NULL;
			cf.provider.prev_cap = NULL;
			uint32_t pass2_cum_bytes = 0;

			epan_dissect_t *edt = epan_dissect_new(cf.epan, true, false);
			for (unsigned ui = 0; ui < upper_frames->len; ui++) {
				uint32_t framenum = g_array_index(upper_frames, uint32_t, ui);
				frame_data *fdata = frame_data_sequence_find(cf.provider.frames, framenum);
				if (fdata == NULL) {
					continue;
				}
				if (!wtap_seek_read(cf.provider.wth, fdata->file_off, &rec, &err, &err_info)) {
					fprintf(stderr, "Pass 2 seek_read error on frame %u: err=%d (%s)\n",
						framenum, err, err_info ? err_info : "unknown");
					g_free(err_info);
					err_info = NULL;
					exit_status = WS_EXIT_INVALID_FILE;
					break;
				}

				cf.provider.prev_cap = (framenum > 1)
					? frame_data_sequence_find(cf.provider.frames, framenum - 1)
					: NULL;

				epan_dissect_prime_with_dfilter(edt, dfcode);
				col_custom_prime_edt(edt, &cf.cinfo);

				frame_data_set_before_dissect(fdata, &cf.elapsed_time,
							      &cf.provider.ref, cf.provider.prev_dis);
				if (cf.provider.ref == fdata) {
					pass2_ref_frame = *fdata;
					cf.provider.ref = &pass2_ref_frame;
				}

				epan_dissect_run(edt, cf.cd_t, &rec, fdata, need_cols ? &cf.cinfo : NULL);

				bool passed = dfilter_apply_edt(dfcode, edt);
				if (passed) {
					frame_data_set_after_dissect(fdata, &pass2_cum_bytes);
					cf.provider.prev_dis = fdata;
					g_array_append_val(match_frames, framenum);
				}

				epan_dissect_reset(edt);
			}

			epan_dissect_free(edt);
			wtap_rec_cleanup(&rec);
		}
	}

	if (exit_status == EXIT_SUCCESS) {
		print_frame_list("UPPER_FRAMES", (const uint32_t *)upper_frames->data, upper_frames->len);
		print_frame_list("MATCH_FRAMES", (const uint32_t *)match_frames->data, match_frames->len);
	}

	g_array_free(upper_frames, TRUE);
	g_array_free(match_frames, TRUE);
	g_free(upper_bitmap);

cleanup_bitmaps:
	for (int p = 0; p < num_protos; p++) {
		g_free(proto_frame_bitmaps[p]);
	}
	g_free(proto_frame_bitmaps);
	g_free(frame_bitset);

cleanup:
	if (dfcode != NULL) {
		dfilter_free(dfcode);
	}
	if (cf.provider.frames != NULL) {
		free_frame_data_sequence(cf.provider.frames);
	}
	if (cf.provider.wth != NULL) {
		wtap_close(cf.provider.wth);
	}
	if (cf.epan != NULL) {
		epan_free(cf.epan);
	}
	g_free(cf.filename);
cleanup_cf:
	col_cleanup(&cf.cinfo);
	packetide_hook_cleanup();
cleanup_early:
	epan_cleanup();
	wtap_cleanup();
	free_progdirs();
	ws_cleanup_sockets();
	g_slist_free_full(pref_overrides, g_free);
	g_slist_free_full(enable_protos, g_free);
	return exit_status;
}
