/*
 *  Rover -- Filesystem browser for Windows
 *  Copyright (C) 2026  A1ive
 *
 *  This program is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 3 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#include "../common/plugin/isolation.h"
#include <windows.h>

#include <algorithm>
#include <climits>
#include <cstring>
#include <regex>
#include <string>
#include <utility>
#include <vector>

#include <rover.h>

#include "../common/fs_encoding.h"
#include "../common/natural_sort.h"
#include "../common/optparse.h"
#include "extract.h"
#include "../common/blocklist.h"
#include "../common/plugin/inspect.h"
#include "../common/lostpart.h"

namespace
{

enum class mount_kind
{
	image,
	loop,
	lost,
};

struct mount_options
{
	mount_kind kind;
	std::wstring file;
	bool decompress;
};

struct command_options
{
	std::vector<mount_options> mounts;
	bool no_plugins = false;
	plugins::inspection inspect;
	bool list = false;
	bool blocklist = false;
	std::wstring blocklist_path;
	bool scan_lost = false;
	std::wstring scan_lost_device;
	unsigned int scan_lost_flags = 0;
	bool preserve_times = true;
	unsigned int fs_encoding = ROVER_FS_ENCODING_UTF8;
	bool efivars = false;
	std::wstring list_path;
	std::vector<std::wstring> extracts;
	std::wstring output;
};

struct dir_entry
{
	std::string name;
	bool is_dir;
};

enum
{
	OPT_FILE,
	OPT_FILE_DEC,
	OPT_LOOP,
	OPT_LOOP_DEC,
	OPT_LOST,
	OPT_EXTRACT,
	OPT_OUTPUT,
	OPT_LIST,
	OPT_BLOCKLIST,
	OPT_SCAN_LOST,
	OPT_SCAN_EXT_BACKUP,
	OPT_SCAN_DEEP,
	OPT_NO_TIMES,
	OPT_FS_ENCODING,
	OPT_EFIVARS,
	OPT_NO_PLUGINS,
	OPT_INSPECT,
	OPT_JSON,
	OPT_ALLOW_DEVICE,
	OPT_HELP,
};

const struct optparse_option OPTIONS[] =
{
	{ L"file", L'f', OPTPARSE_REQUIRED },
	{ L"file-dec", L'd', OPTPARSE_REQUIRED },
	{ L"loop", L'p', OPTPARSE_REQUIRED },
	{ L"loop-dec", 0, OPTPARSE_REQUIRED },
	{ L"lost", L'w', OPTPARSE_REQUIRED },
	{ L"extract", L'e', OPTPARSE_REQUIRED },
	{ L"output", L'o', OPTPARSE_REQUIRED },
	{ L"list", L'l', OPTPARSE_OPTIONAL },
	{ L"blocklist", L'b', OPTPARSE_REQUIRED },
	{ L"scan-lost", L's', OPTPARSE_REQUIRED },
	{ L"scan-ext-backup", 0, OPTPARSE_NONE },
	{ L"scan-deep", 0, OPTPARSE_NONE },
	{ L"no-times", L'n', OPTPARSE_NONE },
	{ L"fs-encoding", L'c', OPTPARSE_REQUIRED },
	/* Long form only: it runs firmware code, see rover_efivars_enable. */
	{ L"efivars", 0, OPTPARSE_NONE },
	{ L"no-plugins", 0, OPTPARSE_NONE },
	{ L"inspect", 0, OPTPARSE_REQUIRED },
	{ L"json", 0, OPTPARSE_NONE },
	{ L"allow-device", 0, OPTPARSE_REQUIRED },
	{ L"help", L'h', OPTPARSE_NONE },
	{ nullptr, 0, OPTPARSE_NONE },
};

const char USAGE[] =
	"Usage: CliRover [OPTIONS]\r\n"
	"\r\n"
	"  -f, --file=FILE       Mount a host image as (imgN).\r\n"
	"  -d, --file-dec=FILE   Mount an image after decompression.\r\n"
	"  -p, --loop=PATH       Mount a GRUB file as (loopN).\r\n"
	"      --loop-dec=PATH   Mount a GRUB file after decompression.\r\n"
	"  -w, --lost=DEV:OFFSET:SIZE[:REMAPS]\r\n"
	"                        Mount SIZE bytes at byte OFFSET of device DEV\r\n"
	"                         as (lostN), e.g. a --scan-lost window.\r\n"
	"      --no-plugins         Disable plugin inspection.\r\n"
	"      --inspect=ID/HANDLER PATH  Run a bundled report on one GRUB path or (hdN).\r\n"
	"      --json               Emit a complete JSON report on success.\r\n"
	"      --allow-device=ID    Allow direct disk access for this plugin only.\r\n"
	"  -l, --list[=PATH]     List devices, a directory, or a file.\r\n"
	"  -b, --blocklist=PATH  Enumerate metadata mappings as byte-based TSV.\r\n"
	"  -s, --scan-lost=DEV   Search device DEV for lost partitions; results\r\n"
	"                         are printed as TSV.\r\n"
	"      --scan-ext-backup Also look for ext backup superblocks (slower).\r\n"
	"      --scan-deep       Examine every sector, also inside volumes found\r\n"
	"                         (much slower).\r\n"
	"  -e, --extract=PATH    Extract a GRUB file or directory.\r\n"
	"  -o, --output=DIR      Destination directory for --extract.\r\n"
	"  -n, --no-times        Do not preserve extracted timestamps.\r\n"
	"  -c, --fs-encoding=X   File name encoding: UTF-8, GBK, Big5,\r\n"
	"                         Shift-JIS, or EUC-KR.\r\n"
	"      --efivars         Expose UEFI variables as (efivars), laid out\r\n"
	"                         like Linux efivarfs (administrator only).\r\n"
	"                         Reading them runs firmware code in the\r\n"
	"                         kernel, which can hang faulty systems.\r\n"
	"  -h, --help            Show this help.\r\n"
	"\r\n"
	"Mount options may be repeated and are processed in command-line order.\r\n";

std::string
narrow (const std::wstring &wide)
{
	if (wide.empty ())
		return {};
	if (wide.size () > INT_MAX)
		return {};
	int len = WideCharToMultiByte (CP_UTF8, WC_ERR_INVALID_CHARS,
		wide.data (), static_cast<int> (wide.size ()), nullptr, 0, nullptr, nullptr);
	if (!len)
		return {};
	std::string text (static_cast<size_t> (len), '\0');
	WideCharToMultiByte (CP_UTF8, WC_ERR_INVALID_CHARS,
		wide.data (), static_cast<int> (wide.size ()), text.data (), len, nullptr, nullptr);
	return text;
}

std::wstring
widen (const std::string &text)
{
	if (text.empty ())
		return {};
	if (text.size () > INT_MAX)
		return {};
	int len = MultiByteToWideChar (CP_UTF8, MB_ERR_INVALID_CHARS,
		text.data (), static_cast<int> (text.size ()), nullptr, 0);
	if (!len)
		return {};
	std::wstring wide (static_cast<size_t> (len), L'\0');
	MultiByteToWideChar (CP_UTF8, MB_ERR_INVALID_CHARS,
		text.data (), static_cast<int> (text.size ()), wide.data (), len);
	return wide;
}

bool
write_stream (DWORD stream, const std::string &text)
{
	HANDLE out = GetStdHandle (stream);
	DWORD mode;

	if (!out || out == INVALID_HANDLE_VALUE || text.empty ())
		return text.empty ();
	if (GetConsoleMode (out, &mode))
	{
		std::wstring wide = widen (text);
		size_t offset = 0;
		while (offset < wide.size ())
		{
			DWORD chunk = static_cast<DWORD> (std::min<size_t> (wide.size () - offset, 32767));
			DWORD written = 0;
			if (!WriteConsoleW (out, wide.data () + offset, chunk, &written, nullptr)
				|| !written)
				return false;
			offset += written;
		}
		return true;
	}

	size_t offset = 0;
	while (offset < text.size ())
	{
		DWORD chunk = static_cast<DWORD> (std::min<size_t> (text.size () - offset, MAXDWORD));
		DWORD written = 0;
		if (!WriteFile (out, text.data () + offset, chunk, &written, nullptr) || !written)
			return false;
		offset += written;
	}
	return true;
}

int
report_error (const std::string &error)
{
	write_stream (STD_ERROR_HANDLE, "CliRover: " + error + "\r\n");
	return 1;
}

std::wstring
full_path (const wchar_t *arg)
{
	DWORD len = GetFullPathNameW (arg, 0, nullptr, nullptr);
	std::wstring path;

	if (!len)
		return arg;
	path.resize (len);
	len = GetFullPathNameW (arg, len, path.data (), nullptr);
	if (!len || len >= path.size ())
		return arg;
	path.resize (len);
	return path;
}

bool
parse_options (int argc, wchar_t **argv, command_options *options,
	bool *show_help, std::string *error)
{
	struct optparse parser;
	bool list_seen = false;
	bool output_seen = false;
	int opt;

	*show_help = false;
	optparse_init (&parser, argv);
	while ((opt = optparse (&parser, OPTIONS, nullptr)) != OPTPARSE_DONE)
	{
		if (opt == OPTPARSE_ERR)
		{
			*error = narrow (parser.errmsg);
			return false;
		}
		switch (opt)
		{
		case OPT_FILE:
		case OPT_FILE_DEC:
			options->mounts.push_back ({ mount_kind::image, full_path (parser.optarg),
				opt == OPT_FILE_DEC });
			break;
		case OPT_LOOP:
		case OPT_LOOP_DEC:
			options->mounts.push_back ({ mount_kind::loop, parser.optarg, opt == OPT_LOOP_DEC });
			break;
		case OPT_LOST:
		{
			rover_lostpart::window window;
			if (!rover_lostpart::parse_window (narrow (parser.optarg), &window))
			{
				*error = "invalid --lost '" + narrow (parser.optarg)
					+ "' (expected DEVICE:OFFSET:SIZE[:TARGET=SOURCE+LENGTH,...] in bytes)";
				return false;
			}
			options->mounts.push_back ({ mount_kind::lost, parser.optarg, false });
			break;
		}
		case OPT_EXTRACT:
			options->extracts.push_back (parser.optarg);
			break;
		case OPT_OUTPUT:
			if (output_seen)
			{
				*error = "--output may only be specified once";
				return false;
			}
			output_seen = true;
			options->output = full_path (parser.optarg);
			break;
		case OPT_LIST:
			if (list_seen)
			{
				*error = "--list may only be specified once";
				return false;
			}
			list_seen = true;
			options->list = true;
			if (parser.optarg)
				options->list_path = parser.optarg;
			break;
		case OPT_BLOCKLIST:
			if (options->blocklist || !parser.optarg[0])
			{
				*error = "--blocklist requires one nonempty path and may only be specified once";
				return false;
			}
			options->blocklist = true;
			options->blocklist_path = parser.optarg;
			break;
		case OPT_SCAN_LOST:
			if (options->scan_lost || !parser.optarg[0])
			{
				*error = "--scan-lost requires one nonempty device and may only be specified once";
				return false;
			}
			options->scan_lost = true;
			options->scan_lost_device = parser.optarg;
			break;
		case OPT_SCAN_EXT_BACKUP:
			options->scan_lost_flags |= ROVER_LOST_SCAN_EXT_BACKUP;
			break;
		case OPT_SCAN_DEEP:
			options->scan_lost_flags |= ROVER_LOST_SCAN_DEEP;
			break;
		case OPT_NO_TIMES:
			options->preserve_times = false;
			break;
		case OPT_FS_ENCODING:
		{
			const rover_fs_encoding::option *encoding
				= rover_fs_encoding::find (parser.optarg);
			if (!encoding)
			{
				*error = "invalid file name encoding '" + narrow (parser.optarg)
					+ "' (expected UTF-8, GBK, Big5, Shift-JIS, or EUC-KR)";
				return false;
			}
			options->fs_encoding = encoding->code_page;
			break;
		}
		case OPT_EFIVARS:
			options->efivars = true;
			break;
		case OPT_NO_PLUGINS:
			options->no_plugins = true;
			break;
		case OPT_INSPECT:
			if (!options->inspect.handler.empty () || !parser.optarg[0])
			{
				*error = "empty or repeated inspection option";
				return false;
			}
			options->inspect.handler = narrow (parser.optarg);
			break;
		case OPT_JSON:
			if (options->inspect.json)
			{
				*error = "empty or repeated inspection option";
				return false;
			}
			options->inspect.json = true;
			break;
		case OPT_ALLOW_DEVICE:
			if (!options->inspect.approval.empty () || !parser.optarg[0])
			{
				*error = "empty or repeated inspection option";
				return false;
			}
			options->inspect.approval = narrow (parser.optarg);
			break;
		case OPT_HELP:
			*show_help = true;
			return true;
		}
	}

	/* An optional optparse argument is attached with '=' or to its short
	   option.  Accept the familiar separated form, "-l (hd0)/dir", as
	   the one remaining positional argument too.  */
	wchar_t *arg = optparse_arg (&parser);
	if (!options->inspect.handler.empty () && arg)
	{
		options->inspect.path = narrow (arg);
		arg = optparse_arg (&parser);
	}
	if (arg && options->list && options->list_path.empty ())
	{
		options->list_path = arg;
		arg = optparse_arg (&parser);
	}
	if (arg)
	{
		*error = "unexpected argument '" + narrow (arg) + "'";
		return false;
	}
	if (argc == 1)
	{
		*show_help = true;
		return true;
	}
	if (int (options->list) + int (options->blocklist) + int (options->scan_lost)
		+ int (!options->extracts.empty ()) + int (!options->inspect.handler.empty ()) > 1)
	{
		*error = "--list, --blocklist, --scan-lost, --inspect and --extract are mutually exclusive";
		return false;
	}
	if (options->scan_lost_flags && !options->scan_lost)
	{
		*error = "--scan-ext-backup and --scan-deep require --scan-lost";
		return false;
	}
	if (!options->extracts.empty () && options->output.empty ())
	{
		*error = "--output is required with --extract";
		return false;
	}
	if (options->extracts.empty () && !options->output.empty ())
	{
		*error = "--output requires --extract";
		return false;
	}
	if (options->no_plugins && !options->inspect.handler.empty ())
	{
		*error = "--no-plugins excludes --inspect";
		return false;
	}
	if (options->inspect.handler.empty ()
		? options->inspect.json || !options->inspect.approval.empty ()
		: options->inspect.path.empty () || (!options->inspect.approval.empty ()
			&& (!options->mounts.empty () || options->efivars)))
	{
		*error = "--inspect requires one PATH. --json and --allow-device require --inspect. Direct access excludes mounts and --efivars";
		return false;
	}
	if (options->inspect.handler.empty () && !options->list && !options->blocklist && !options->scan_lost && options->extracts.empty ())
	{
		*error = "no operation specified; use --list, --blocklist, --inspect, --scan-lost or --extract";
		return false;
	}
	return true;
}

int
collect_device (const struct rover_disk_info *info, void *data)
{
	auto *devices = static_cast<std::vector<std::string> *> (data);

	devices->push_back ("(" + std::string (info->name) + ")");
	return 0;
}

std::vector<std::string>
enumerate_devices ()
{
	std::vector<std::string> devices;

	rover_enum_disks (collect_device, &devices);
	std::sort (devices.begin (), devices.end (), rover_sort::natural_less);
	return devices;
}

int
collect_dir_entry (const struct rover_dirent *entry, void *data)
{
	auto *entries = static_cast<std::vector<dir_entry> *> (data);

	entries->push_back ({ entry->name, entry->is_dir != 0 });
	return 0;
}

bool
list_directory (const std::string &path, std::vector<dir_entry> *entries,
	std::string *error)
{
	if (rover_dir_list (path.c_str (), collect_dir_entry, entries))
	{
		const char *message = rover_last_error ();
		*error = message ? message : "cannot list directory";
		entries->clear ();
		return false;
	}
	std::sort (entries->begin (), entries->end (),
		[] (const dir_entry &left, const dir_entry &right)
		{
			if (left.is_dir != right.is_dir)
				return left.is_dir;
			return rover_sort::natural_less (left.name, right.name);
		});
	return true;
}

bool
has_wildcard (const std::string &text)
{
	return text.find_first_of ("*?") != std::string::npos;
}

std::regex
wildcard_regex (const std::string &pattern)
{
	std::string expression = "^";

	for (char ch : pattern)
	{
		if (ch == '*')
			expression += ".*";
		else if (ch == '?')
			expression += '.';
		else
		{
			if (std::strchr ("\\.^$|()[]{}+", ch))
				expression += '\\';
			expression += ch;
		}
	}
	expression += '$';
	return std::regex (expression, std::regex::ECMAScript);
}

std::string
join_path (const std::string &directory, const std::string &name)
{
	if (!directory.empty () && directory.back () == '/')
		return directory + name;
	return directory + '/' + name;
}

bool
expand_wildcard (const std::string &pattern, std::vector<std::string> *matches,
	std::string *error)
{
	if (pattern.empty () || pattern.front () != '(')
	{
		*error = "no device in path '" + pattern + "'";
		return false;
	}
	size_t close = pattern.find (')');
	if (close == std::string::npos)
	{
		*error = "missing ')' in '" + pattern + "'";
		return false;
	}
	std::string device_pattern = pattern.substr (0, close + 1);
	std::string tail = pattern.substr (close + 1);
	if (!tail.empty () && tail.front () != '/')
	{
		*error = "invalid path '" + pattern + "'";
		return false;
	}
	bool directory_only = !tail.empty () && tail.back () == '/';

	std::vector<std::string> devices = enumerate_devices ();
	if (has_wildcard (device_pattern))
	{
		std::regex matcher = wildcard_regex (device_pattern);
		for (const std::string &device : devices)
			if (std::regex_match (device, matcher))
				matches->push_back (device);
	}
	else
		/* GRUB accepts partition shorthand such as (img0,3), while
		   enumeration includes the map name, e.g. (img0,gpt3).
		   Leave exact device parsing to rover_dir_list/rover_stat.  */
		matches->push_back (device_pattern);

	size_t start = 0;
	while (start < tail.size ())
	{
		while (start < tail.size () && tail[start] == '/')
			start++;
		if (start == tail.size ())
			break;
		size_t end = tail.find ('/', start);
		if (end == std::string::npos)
			end = tail.size ();
		std::string component = tail.substr (start, end - start);
		std::vector<std::string> next;

		if (!has_wildcard (component))
		{
			for (const std::string &path : *matches)
				next.push_back (join_path (path, component));
		}
		else
		{
			std::regex matcher = wildcard_regex (component);
			for (const std::string &path : *matches)
			{
				std::vector<dir_entry> entries;
				std::string ignored;

				if (!list_directory (path, &entries, &ignored))
					continue;
				for (const dir_entry &entry : entries)
					if (std::regex_match (entry.name, matcher))
						next.push_back (join_path (path, entry.name));
			}
		}
		*matches = std::move (next);
		if (matches->empty ())
			break;
		start = end;
	}

	std::vector<std::string> valid;
	for (std::string &path : *matches)
	{
		/* A wildcard device with no filesystem path names the device
		   itself.  Otherwise stat determines existence and output type.  */
		if (!tail.empty ())
		{
			rover_stat_t status;
			if (rover_stat (path.c_str (), &status))
				continue;
			if (directory_only && !status.is_dir)
				continue;
			if (status.is_dir && (path.empty () || path.back () != '/'))
				path += '/';
		}
		valid.push_back (std::move (path));
	}
	std::sort (valid.begin (), valid.end (), rover_sort::natural_less);
	valid.erase (std::unique (valid.begin (), valid.end ()), valid.end ());
	*matches = std::move (valid);
	if (matches->empty ())
	{
		*error = "no matches for '" + pattern + "'";
		return false;
	}
	return true;
}

bool
run_list (const std::string &path, std::string *error)
{
	if (path.empty ())
	{
		std::vector<std::string> devices = enumerate_devices ();
		std::string output;
		for (size_t i = 0; i < devices.size (); i++)
		{
			if (i)
				output += ' ';
			output += devices[i];
		}
		output += "\r\n";
		write_stream (STD_OUTPUT_HANDLE, output);
		return true;
	}

	if (has_wildcard (path))
	{
		std::vector<std::string> matches;
		if (!expand_wildcard (path, &matches, error))
			return false;
		for (const std::string &match : matches)
			write_stream (STD_OUTPUT_HANDLE, match + "\r\n");
		return true;
	}

	rover_stat_t status;
	if (rover_stat (path.c_str (), &status))
	{
		const char *message = rover_last_error ();
		*error = message ? message : "cannot stat path";
		return false;
	}
	if (!status.is_dir)
	{
		write_stream (STD_OUTPUT_HANDLE, path + "\r\n");
		return true;
	}

	std::vector<dir_entry> entries;
	if (!list_directory (path, &entries, error))
		return false;
	for (const dir_entry &entry : entries)
		write_stream (STD_OUTPUT_HANDLE,
			entry.name + (entry.is_dir ? "/\r\n" : "\r\n"));
	return true;
}

/* Percentage on the console only, so redirected stderr stays clean.  */
void
scan_progress (unsigned long long done, unsigned long long total)
{
	DWORD mode;

	if (!total || !GetConsoleMode (GetStdHandle (STD_ERROR_HANDLE), &mode))
		return;
	write_stream (STD_ERROR_HANDLE, "\rScanning " + std::to_string (done * 100 / total)
		+ "%" + (done >= total ? "\r\n" : ""));
}

} // namespace

int
wmain (int argc, wchar_t **argv)
{
	if (argc == 2 && !wcscmp (argv[1], L"--rover-parser"))
		return plugins::parser_main ();

	command_options options;
	bool show_help;
	std::string error;

	if (!parse_options (argc, argv, &options, &show_help, &error))
	{
		report_error (error);
		write_stream (STD_ERROR_HANDLE, "\r\n" + std::string (USAGE));
		return 2;
	}
	if (show_help)
	{
		write_stream (STD_OUTPUT_HANDLE, USAGE);
		return 0;
	}

	bool has_host_mount = std::any_of (options.mounts.begin (), options.mounts.end (),
		[] (const mount_options &mount) { return mount.kind == mount_kind::image; });
	rover_init (has_host_mount ? ROVER_INIT_NO_WINDISK : 0);
	int result = 0;
	if (rover_set_fs_char_encoding (options.fs_encoding))
	{
		const char *message = rover_last_error ();
		result = report_error (message ? message : "cannot set file name encoding");
		rover_fini ();
		return result;
	}
	if (options.efivars && rover_efivars_enable ())
	{
		const char *message = rover_last_error ();
		result = report_error (std::string ("cannot enable (efivars): ")
			+ (message ? message : "unknown error"));
		rover_fini ();
		return result;
	}
	size_t img_seq = 0;
	size_t loop_seq = 0;
	size_t lost_seq = 0;
	for (size_t i = 0; i < options.mounts.size (); i++)
	{
		const mount_options &mount = options.mounts[i];
		std::string name = mount.kind == mount_kind::loop ? "loop" + std::to_string (loop_seq)
			: mount.kind == mount_kind::lost ? "lost" + std::to_string (lost_seq)
			: "img" + std::to_string (img_seq);
		std::string file = narrow (mount.file);
		rover_lostpart::window window;
		int error_code = 1;
		if (file.empty ())
			;
		else if (mount.kind == mount_kind::loop)
			error_code = rover_loopback_add (name.c_str (), file.c_str (), mount.decompress ? 1 : 0);
		else if (mount.kind == mount_kind::image)
			error_code = rover_winfile_add (name.c_str (), file.c_str (), mount.decompress ? 1 : 0);
		else if (rover_lostpart::parse_window (file, &window))
			error_code = rover_lostpart::add_window (name, window);
		if (error_code)
		{
			const char *message = rover_last_error ();
			error = "cannot mount '" + file + "' as (" + name + "): "
				+ (message ? message : "unknown error");
			result = report_error (error);
			goto out;
		}
		if (mount.kind == mount_kind::loop)
			loop_seq++;
		else if (mount.kind == mount_kind::lost)
			lost_seq++;
		else
			img_seq++;
	}

	if (!options.inspect.handler.empty ())
	{
		rp_job_impl job;
		auto report = plugins::run_inspection (options.inspect, job);
		if (!report.error.empty ())
			result = report_error (report.error);
		else if (!write_stream (STD_OUTPUT_HANDLE, report.format (options.inspect.json)))
			result = report_error ("cannot write report");
	}
	else if (options.scan_lost)
	{
		if (!rover_lostpart::run (narrow (options.scan_lost_device), options.scan_lost_flags,
			[] (const std::string &line) { return write_stream (STD_OUTPUT_HANDLE, line); },
			scan_progress, &error))
			result = report_error (error);
	}
	else if (options.blocklist)
	{
		if (!rover_blocklist::run (narrow (options.blocklist_path),
			[] (const std::string &line) { return write_stream (STD_OUTPUT_HANDLE, line); }, &error))
			result = report_error (error);
	}
	else if (options.list)
	{
		if (!run_list (narrow (options.list_path), &error))
			result = report_error (error);
	}
	else
	{
		std::vector<std::string> sources;
		for (const std::wstring &source : options.extracts)
			sources.push_back (narrow (source));
		extract_result stats;
		bool extracted = extract_paths (sources, options.output,
			options.preserve_times, &stats, &error);
		for (const std::string &item_error : stats.errors)
			result = report_error (item_error);
		if (!extracted && !error.empty ())
			result = report_error (error);
		if (extracted || stats.files || stats.links || !stats.errors.empty ())
		{
			std::string summary = "Extracted " + std::to_string (stats.files)
				+ " file(s), " + std::to_string (stats.bytes) + " bytes";
			if (stats.links)
				summary += "; skipped " + std::to_string (stats.links) + " symlink(s)";
			if (!stats.errors.empty ())
				summary += "; failed " + std::to_string (stats.errors.size ()) + " file(s)";
			write_stream (STD_ERROR_HANDLE, summary + ".\r\n");
		}
	}
out:
	rover_fini ();
	return result;
}
