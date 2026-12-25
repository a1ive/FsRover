// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <dlfcn.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <spawn.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

namespace plugins::ipc
{
inline void channel::transfer (bool writing, char *data, size_t count)
{
	while (count)
	{
		auto n = writing ? ::send (fd, data, count, MSG_NOSIGNAL) : recv (fd, data, count, 0);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			throw failure (RP_E_INTERNAL, "Parser disconnected");
		count -= n;
		data += n;
	}
}

inline void setup (bool ok, const char *operation, int code = 0)
{
	if (ok)
		return;
	if (!code)
		code = errno;
	const char *name = code == ENOSYS ? "ENOSYS" : code == EOPNOTSUPP ? "EOPNOTSUPP"
		: code == EPERM ? "EPERM" : code == EACCES ? "EACCES" : nullptr;
	throw failure (RP_E_DENIED, std::string (operation) + " failed (" +
		(name ? name : std::to_string (code)) + ")");
}

struct process : channel
{
	pid_t pid = -1;
	uint8_t *buffer = nullptr;

	void launch (const parser_package &package, bool bitmap, packet &)
	{
		int pair[2];
		setup (!socketpair (AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair), "socketpair");
		fd = pair[0];
		struct files
		{
			int peer, image, mapping;
			~files () { close (peer); close (image); close (mapping); }
		} child { pair[1], fcntl (package.image, F_DUPFD_CLOEXEC, 3), -1 };
		setup (child.image >= 3, "Duplicate module descriptor");
		if (bitmap)
		{
			child.mapping = memfd_create ("tile", MFD_ALLOW_SEALING | MFD_CLOEXEC);
			setup (child.mapping >= 3 && !ftruncate (child.mapping, pixels)
				&& !fcntl (child.mapping, F_ADD_SEALS, F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL), "Create shared bitmap");
			void *p = mmap (nullptr, pixels, PROT_READ, MAP_SHARED, child.mapping, 0);
			setup (p != MAP_FAILED, "Map shared bitmap");
			buffer = static_cast<uint8_t *> (p);
		}
		posix_spawn_file_actions_t actions;
		int rc = posix_spawn_file_actions_init (&actions);
		setup (!rc, "Initialize parser spawn", rc);
		struct cleanup
		{
			posix_spawn_file_actions_t *a;
			~cleanup () { posix_spawn_file_actions_destroy (a); }
		} guard { &actions };
		auto action = [] (int status) { setup (!status, "Configure parser descriptors", status); };
		action (posix_spawn_file_actions_adddup2 (&actions, child.peer, 0));
		action (posix_spawn_file_actions_adddup2 (&actions, child.image, 1));
		if (bitmap)
			action (posix_spawn_file_actions_adddup2 (&actions, child.mapping, 2));
		action (posix_spawn_file_actions_addclosefrom_np (&actions, bitmap ? 3 : 2));
		char name[] = "RoverParser", option[] = "--rover-parser";
		char *argv[] = { name, option, nullptr };
		std::string libs = "LD_LIBRARY_PATH=";
		if (auto path = std::getenv ("LD_LIBRARY_PATH"))
			libs += path;
		char *env[] = { libs.data (), nullptr };
		pid_t spawned;
		rc = posix_spawn (&spawned, "/proc/self/exe", &actions, nullptr, argv, env);
		setup (!rc, "Start parser", rc);
		pid = spawned;
	}
	void terminate () const
	{
		if (pid > 0)
		{
			shutdown (fd, SHUT_RDWR);
			kill (pid, SIGKILL);
		}
	}
	bool wait ()
	{
		for (int i = 0; i <= 200; ++i)
		{
			siginfo_t info {};
			if (waitid (P_PID, pid, &info, WEXITED | WNOHANG | WNOWAIT) || info.si_pid)
				break;
			if (i == 200)
				terminate ();
			else
				usleep (10000);
		}
		int status;
		pid_t done;
		do { done = waitpid (pid, &status, 0); } while (done < 0 && errno == EINTR);
		pid = -1;
		return done > 0 && WIFEXITED (status) && !WEXITSTATUS (status);
	}
	~process ()
	{
		terminate ();
		if (pid > 0)
			wait ();
		if (fd >= 0)
			close (fd);
		if (buffer)
			munmap (buffer, pixels);
	}
};

struct child_image
{
	void *library = nullptr;
	uint8_t *buffer = nullptr;

	void connect (channel &link)
	{
		link.fd = 0;
		rlimit memory { 512 << 20, 512 << 20 }, core {};
		setup (!setrlimit (RLIMIT_AS, &memory) && !setrlimit (RLIMIT_CORE, &core), "Set parser limits");
		setup (!prctl (PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), "Set no_new_privs");
		if (!geteuid ())
			setup (!setgroups (0, nullptr) && !setresgid (65534, 65534, 65534)
				&& !setresuid (65534, 65534, 65534), "Drop parser privileges");
		setup (getuid () == geteuid () && getgid () == getegid () && geteuid (), "Verify parser identity", EPERM);
		setup (!prctl (PR_SET_DUMPABLE, 0) && !prctl (PR_SET_PDEATHSIG, SIGKILL), "Restrict parser process");
	}

	rp_init_fn load (packet &, bool bitmap, const std::string &)
	{
#if defined(__x86_64__)
		if (bitmap)
		{
			void *p = mmap (nullptr, pixels, PROT_READ | PROT_WRITE, MAP_SHARED, 2, 0);
			setup (p != MAP_FAILED, "Map shared bitmap");
			buffer = static_cast<uint8_t *> (p);
			close (2);
		}
		// No filesystem grants. The sealed, anonymous memfd is the only
		// module. Its dependencies (libm and libc) must already be mapped.
		landlock_ruleset_attr rules {};
		rules.handled_access_fs = (LANDLOCK_ACCESS_FS_MAKE_SYM << 1) - 1;
		int policy = int (syscall (SYS_landlock_create_ruleset, &rules, sizeof (rules), 0));
		setup (policy >= 0, "Landlock create_ruleset");
		setup (!syscall (SYS_landlock_restrict_self, policy, 0), "Landlock restrict_self");
		close (policy);
		if (fcntl (1, F_GET_SEALS) != (F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL))
			throw failure (RP_E_DENIED, "Cannot verify sealed parser module");
		// Filter before dlopen so module constructors also run without
		// socket creation, process creation or process-control syscalls.
#define ALLOW(n) BPF_JUMP (BPF_JMP | BPF_JEQ | BPF_K, SYS_##n, 0, 1), BPF_STMT (BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
		auto restrict_calls = [] (bool loading)
		{
			sock_filter code[] = {
				BPF_STMT (BPF_LD | BPF_W | BPF_ABS, offsetof (seccomp_data, arch)),
				BPF_JUMP (BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
				BPF_STMT (BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
				BPF_STMT (BPF_LD | BPF_W | BPF_ABS, offsetof (seccomp_data, nr)),
				ALLOW (sendto), ALLOW (recvfrom), ALLOW (brk), ALLOW (mmap), ALLOW (munmap),
				ALLOW (mremap), ALLOW (madvise), ALLOW (mprotect), ALLOW (futex), ALLOW (getrandom),
				ALLOW (clock_gettime), ALLOW (rt_sigreturn), ALLOW (exit), ALLOW (exit_group),
				BPF_STMT (BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM)
			};
			sock_filter loader[] = {
				ALLOW (openat), ALLOW (newfstatat), ALLOW (fstat), ALLOW (read), ALLOW (pread64),
				ALLOW (close), ALLOW (prctl), ALLOW (statx)
			};
#undef ALLOW
			std::vector<sock_filter> program (std::begin (code), std::end (code));
			if (loading)
				program.insert (program.end () - 1, std::begin (loader), std::end (loader));
			sock_fprog filter { uint16_t (program.size ()), program.data () };
			setup (!prctl (PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &filter), "Install seccomp filter");
		};
		restrict_calls (true);
		library = dlopen ("/proc/self/fd/1", RTLD_NOW | RTLD_LOCAL);
		if (!library)
		{
			auto detail = dlerror ();
			throw failure (RP_E_IO, std::string ("dlopen: ") + (detail ? detail : "module load failed"));
		}
		close (1);
		auto init = reinterpret_cast<rp_init_fn> (dlsym (library, "rover_plugin_init"));
		restrict_calls (false);
		return init;
#else
		(void) bitmap;
		throw failure (RP_E_DENIED, "Unsupported parser isolation architecture");
#endif
	}
};
}
