#include "types.h"
#include "stream_file.h"
#include "tpi.h"

// CodeView symbol record kinds carrying a procedure/thunk start (verified
// against the leaf types actually emitted by MSVC's link.exe /debug PDBs).
#define S_LPROC32    0x110Fu
#define S_GPROC32    0x1110u
#define S_LPROC32_ID 0x1146u
#define S_GPROC32_ID 0x1147u
#define S_THUNK32    0x1102u

static bool is_proc_leaf(ut16 leaf_type) {
	switch (leaf_type) {
	case S_LPROC32:
	case S_GPROC32:
	case S_LPROC32_ID:
	case S_GPROC32_ID:
	case S_THUNK32:
		return true;
	default:
		return false;
	}
}

// CV_LPROC32/CV_GPROC32 fixed header, before the (possibly _ID) name string:
// parent(4) end(4) next(4) len(4) dbgStart(4) dbgEnd(4) typind_or_id(4) offset(4) segment(2) flags(1)
static int parse_proc32(const ut8 *data, ut32 data_size, SProc32 *proc) {
	const ut32 fixed_size = 4 + 4 + 4 + 4 + 4 + 4 + 4 + 4 + 2 + 1;
	if (!can_read (0, fixed_size, data_size)) {
		return 0;
	}
	proc->len = r_read_le32 (data + 12);
	proc->offset = r_read_le32 (data + 28);
	proc->segment = r_read_le16 (data + 32);
	// S_LPROC32/S_GPROC32/S_*PROC32_ID (the leaf types we match) all carry a
	// null-terminated name; the legacy Pascal-string _ST variants use older,
	// unmatched leaf types, so there is no ambiguity here.
	ut32 read_bytes = fixed_size;
	parse_sctring (&proc->name, (ut8 *)(data + read_bytes), &read_bytes, data_size);
	return read_bytes;
}

// S_THUNK32 header is shorter: parent(4) end(4) next(4) offset(4) segment(2) len(2) ord(1)
static int parse_thunk32(const ut8 *data, ut32 data_size, SProc32 *proc) {
	const ut32 fixed_size = 4 + 4 + 4 + 4 + 2 + 2 + 1;
	if (!can_read (0, fixed_size, data_size)) {
		return 0;
	}
	proc->offset = r_read_le32 (data + 12);
	proc->segment = r_read_le16 (data + 16);
	proc->len = r_read_le16 (data + 18);
	ut32 read_bytes = fixed_size;
	parse_sctring (&proc->name, (ut8 *)(data + read_bytes), &read_bytes, data_size);
	return read_bytes;
}

static void free_proc32(void *ptr) {
	SProc32 *proc = (SProc32 *)ptr;
	free (proc->name.name);
	free (proc);
}

static void parse_modsym_stream(STpiStream *ss, void *stream, R_STREAM_FILE *stream_file) {
	SModSymStream *mod_stream = (SModSymStream *)stream;
	mod_stream->procs_list = r_list_newf (free_proc32);
	if (mod_stream->sym_size < 4) {
		return;
	}
	// module private streams open with a 4-byte signature (typically CV_SIGNATURE_C13)
	// before the symbol records begin.
	stream_file_read_le32 (stream_file);
	ut32 consumed = 4;
	while (consumed + 2 <= mod_stream->sym_size) {
		ut16 len = stream_file_read_le16 (stream_file);
		consumed += 2;
		if (len == 0 || consumed + len > mod_stream->sym_size) {
			break;
		}
		ut8 *data = malloc (len);
		if (!data) {
			return;
		}
		stream_file_read (stream_file, len, (char *)data);
		consumed += len;

		ut16 leaf_type = r_read_le16 (data);
		if (is_proc_leaf (leaf_type)) {
			SProc32 *proc = R_NEW0 (SProc32);
			proc->leaf_type = leaf_type;
			proc->is_thunk = leaf_type == S_THUNK32;
			int ok = proc->is_thunk
				? parse_thunk32 (data + 2, len - 2, proc)
				: parse_proc32 (data + 2, len - 2, proc);
			if (ok > 0 && proc->name.name) {
				r_list_append (mod_stream->procs_list, proc);
			} else {
				free_proc32 (proc);
			}
		}
		free (data);
	}
}

static void free_modsym_stream(STpiStream *ss, void *stream) {
	SModSymStream *mod_stream = (SModSymStream *)stream;
	r_list_free (mod_stream->procs_list);
	free (mod_stream->mod_name);
}
