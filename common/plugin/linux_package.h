// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "registration.h"
#include <dlfcn.h>
#include <fcntl.h>
#include <filesystem>
#include <openssl/sha.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

namespace plugins
{
namespace
{
struct bundle
{
	const char *folder, *json, *image;
};

constexpr bundle bundled[] = {
#include <bundled_plugins.inc>
	{ nullptr, nullptr, nullptr }
};

struct descriptor
{
	int fd;
	explicit descriptor (int file) : fd (file)
	{
		if (fd < 0)
			throw std::runtime_error ("Missing or inaccessible plugin file");
	}
	descriptor (const descriptor &) = delete;
	~descriptor () { close (fd); }
};

std::string verified (int dir, const char *name, size_t limit, const char *digest)
{
	descriptor source (openat (dir, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
	struct stat st {};
	if (fstat (source.fd, &st) || !S_ISREG (st.st_mode) || st.st_size <= 0 || uint64_t (st.st_size) > limit)
		throw std::runtime_error ("Invalid package file");
	std::string bytes (st.st_size, '\0');
	unsigned char hash[SHA256_DIGEST_LENGTH];
	if (read (source.fd, bytes.data (), bytes.size ()) != st.st_size
		|| !SHA256 (reinterpret_cast<const unsigned char *> (bytes.data ()), bytes.size (), hash))
		throw std::runtime_error ("Cannot read or hash package");
	constexpr char hex[] = "0123456789abcdef";
	for (auto b : hash)
		if (*digest++ != hex[b >> 4] || *digest++ != hex[b & 15])
			throw std::runtime_error ("Bundled plugin SHA-256 mismatch");
	return bytes;
}

struct native_package
{
	static constexpr int directory = O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW;
	descriptor root { open ((std::filesystem::read_symlink ("/proc/self/exe").parent_path ()
		/ "plugins").c_str (), directory) };
	descriptor dir;
	const bundle &item;
	std::string json;
	manifest info;
	void *library = nullptr;

	bool available () const
	{
		struct stat st {};
		return !fstatat (dir.fd, info.module.c_str (), &st, AT_SYMLINK_NOFOLLOW) && S_ISREG (st.st_mode);
	}

	explicit native_package (const bundle &b) : dir (openat (root.fd, b.folder, directory)), item (b),
		json (verified (dir.fd, "plugin.json", 65536, b.json)), info (parse_manifest (json))
	{
		if (info.target != "linux-x64" || info.module != std::string (b.folder) + ".so"
			|| info.id != std::string ("org.fsrover.") + b.folder)
			throw std::runtime_error ("Wrong bundled plugin target or ID");
	}

	descriptor seal ()
	{
		auto bytes = verified (dir.fd, info.module.c_str (), 16 << 20, item.image);
		// dlopen reopens by name. Load an immutable copy of exactly the
		// verified bytes, even when the installation directory is writable.
		descriptor image (memfd_create (item.folder, MFD_CLOEXEC | MFD_ALLOW_SEALING));
		if (write (image.fd, bytes.data (), bytes.size ()) != ssize_t (bytes.size ())
			|| fcntl (image.fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL))
			throw std::runtime_error ("Cannot seal plugin image");
		return descriptor (fcntl (image.fd, F_DUPFD_CLOEXEC, 3));
	}

	rp_init_fn load ()
	{
		auto image = seal ();
		library = dlopen (("/proc/self/fd/" + std::to_string (image.fd)).c_str (), RTLD_NOW | RTLD_LOCAL);
		if (!library)
			throw std::runtime_error ("Cannot load plugin or dependencies");
		return reinterpret_cast<rp_init_fn> (dlsym (library, "rover_plugin_init"));
	}

	~native_package () { if (library) dlclose (library); }
};
}
}
