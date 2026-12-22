/* os_win32/vc17/[smartmon_]config.h.  Generated from [smartmon_]config.h by Makefile.  */
/* smartmon/smartmon_config.h.  Generated from config.h by Makefile.  */
#ifndef _SMARTMON_CONFIG_H
#define _SMARTMON_CONFIG_H
/* config.h.  Generated from config.h.in by configure.  */
/* config.h.in.  Generated from configure.ac by autoheader.  */

/* Define if building universal (internal helper macro) */
/* #undef SMARTMON_AC_APPLE_UNIVERSAL_BUILD */

/* freebsd ciss header location */
/* #undef SMARTMON_CISS_LOCATION */

/* Define to 1 if C++ compiler supports __attribute__((packed)) */
/* #undef SMARTMON_HAVE_ATTR_PACKED */ /* VC17 */

/* Define to 1 if you have the <byteswap.h> header file. */
/* #undef SMARTMON_HAVE_BYTESWAP_H */

/* Define to 1 if you have the <cap-ng.h> header file. */
/* #undef SMARTMON_HAVE_CAP_NG_H */

/* Define to 1 if you have the 'close_range' function. */
/* #undef SMARTMON_HAVE_CLOSE_RANGE */

/* Define to 1 if you have the <dev/ata/atavar.h> header file. */
/* #undef SMARTMON_HAVE_DEV_ATA_ATAVAR_H */

/* Define to 1 if you have the <dev/ciss/cissio.h> header file. */
/* #undef SMARTMON_HAVE_DEV_CISS_CISSIO_H */

/* Define to 1 if you have the <dlfcn.h> header file. */
/* #undef SMARTMON_HAVE_DLFCN_H */

/* Define to 1 if you have the 'getopt_long' function. */
#define SMARTMON_HAVE_GETOPT_LONG 1

/* Define to 1 if you have the <inttypes.h> header file. */
#define SMARTMON_HAVE_INTTYPES_H 1

/* Define to 1 if you have the `cap-ng' library (-lcap-ng). */
/* #undef SMARTMON_HAVE_LIBCAP_NG */

/* Define to 1 if you have the 'selinux' library (-lselinux). */
/* #undef SMARTMON_HAVE_LIBSELINUX */

/* Define to 1 if you have the `systemd' library (-lsystemd). */
/* #undef SMARTMON_HAVE_LIBSYSTEMD */

/* Define to 1 if you have the <linux/cciss_ioctl.h> header file. */
/* #undef SMARTMON_HAVE_LINUX_CCISS_IOCTL_H */

/* Define to 1 if you have the <linux/compiler.h> header file. */
/* #undef SMARTMON_HAVE_LINUX_COMPILER_H */

/* Define to 1 if you have the <locale.h> header file. */
#define SMARTMON_HAVE_LOCALE_H 1

/* Define to 1 if the type 'long double' works and has more range or precision
   than 'double'. */
/* #undef SMARTMON_HAVE_LONG_DOUBLE_WIDER */ /* VC17 */

/* Define to 1 if the OS provides a POSIX API */
/* #undef SMARTMON_HAVE_POSIX_API */

/* Define to 1 if you have the 'regcomp' function. */
/* #undef SMARTMON_HAVE_REGCOMP */

/* Define to 1 if you have the <selinux/selinux.h> header file. */
/* #undef SMARTMON_HAVE_SELINUX_SELINUX_H */

/* Define to 1 if you have the <stdint.h> header file. */
#define SMARTMON_HAVE_STDINT_H 1

/* Define to 1 if you have the <stdio.h> header file. */
#define SMARTMON_HAVE_STDIO_H 1

/* Define to 1 if you have the <stdlib.h> header file. */
#define SMARTMON_HAVE_STDLIB_H 1

/* Define to 1 if you have the <strings.h> header file. */
/* #undef SMARTMON_HAVE_STRINGS_H */ /* VC17 */

/* Define to 1 if you have the <string.h> header file. */
#define SMARTMON_HAVE_STRING_H 1

/* Define to 1 if you have the <systemd/sd-daemon.h> header file. */
/* #undef SMARTMON_HAVE_SYSTEMD_SD_DAEMON_H */

/* Define to 1 if you have the <sys/stat.h> header file. */
#define SMARTMON_HAVE_SYS_STAT_H 1

/* Define to 1 if you have the <sys/sysmacros.h> header file. */
/* #undef SMARTMON_HAVE_SYS_SYSMACROS_H */

/* Define to 1 if you have the <sys/tweio.h> header file. */
/* #undef SMARTMON_HAVE_SYS_TWEIO_H */

/* Define to 1 if you have the <sys/twereg.h> header file. */
/* #undef SMARTMON_HAVE_SYS_TWEREG_H */

/* Define to 1 if you have the <sys/tw_osl_ioctl.h> header file. */
/* #undef SMARTMON_HAVE_SYS_TW_OSL_IOCTL_H */

/* Define to 1 if you have the <sys/types.h> header file. */
#define SMARTMON_HAVE_SYS_TYPES_H 1

/* Define to 1 if you have the <unistd.h> header file. */
/* #undef SMARTMON_HAVE_UNISTD_H */ /* VC17 */

/* Define to 1 if the system has the type '__int128'. */
/* #undef SMARTMON_HAVE___INT128 */ /* VC17 */

/* Define to 1 to use generic LE/BE code instead */
/* #undef SMARTMON_IGNORE_FAST_LEBE */

/* Define to the sub-directory where libtool stores uninstalled libraries. */
#define SMARTMON_LT_OBJDIR ".libs/"

/* Name of package */
#define SMARTMON_PACKAGE "smartmontools"

/* Define to the address where bug reports for this package should be sent. */
#define SMARTMON_PACKAGE_BUGREPORT "smartmontools-support@listi.jpberlin.de"

/* Define to the full name of this package. */
#define SMARTMON_PACKAGE_NAME "smartmontools"

/* Define to the full name and version of this package. */
#define SMARTMON_PACKAGE_STRING "smartmontools 8.0"

/* Define to the one symbol short name of this package. */
#define SMARTMON_PACKAGE_TARNAME "smartmontools"

/* Define to the home page for this package. */
#define SMARTMON_PACKAGE_URL "https://www.smartmontools.org/"

/* Define to the version of this package. */
#define SMARTMON_PACKAGE_VERSION "8.0"

/* Define to 1 to enable check on each SCSI cdb */
/* #undef SMARTMON_SCSI_CDB_CHECK */

/* smartmontools Build Host */
#define SMARTMONTOOLS_BUILD_HOST "unknown-pc-w32vc"

/* smartmontools Configure Arguments */
#define SMARTMONTOOLS_CONFIGURE_ARGS ""

/* Reproducible build timestamp */
/* #undef SMARTMON_SOURCE_DATE_EPOCH */

/* Define to 1 if all of the C89 standard headers exist (not just the ones
   required in a freestanding environment). This macro is provided for
   backward compatibility; new code need not use it. */
#define SMARTMON_STDC_HEADERS 1

/* Version number of package */
#define SMARTMON_VERSION "8.0"

/* Define to 1 to use C++11 std::regex instead of POSIX regex(3) */
#define SMARTMON_WITH_CXX11_REGEX 1

/* Define WORDS_BIGENDIAN to 1 if your processor stores words with the most
   significant byte first (like Motorola and SPARC, unlike Intel). */
#if defined SMARTMON_AC_APPLE_UNIVERSAL_BUILD
# if defined __BIG_ENDIAN__
#  define SMARTMON_WORDS_BIGENDIAN 1
# endif
#else
# ifndef SMARTMON_WORDS_BIGENDIAN
/* #  undef SMARTMON_WORDS_BIGENDIAN */
# endif
#endif
#endif // _SMARTMON_CONFIG_H
