// SPDX-License-Identifier: GPL-3.0-or-later
#ifdef __cplusplus
#include <type_traits>
#define ABI_CHECK(expr) static_assert(expr, #expr)
#define ABI_ALIGN(type) alignof(type)
#define ABI_TYPE(expr, type) static_assert(std::is_same_v<decltype(expr), type>, #expr)
#else
#define ABI_CHECK(expr) _Static_assert(expr, #expr)
#define ABI_ALIGN(type) _Alignof(type)
#define ABI_TYPE(expr, type) _Static_assert(_Generic((expr), type: 1, default: 0), #expr)
#endif

#include <stdint.h>
struct before_sdk { uint64_t word; };
#include <rover_plugin.h>
struct after_sdk { uint64_t word; };
ABI_CHECK (ABI_ALIGN (struct before_sdk) == ABI_ALIGN (struct after_sdk));

#define ABI_FIELD(t, field, type) ABI_TYPE(((t *)0)->field, type)
#define ABI_STRUCT(t, size, alignment) \
	ABI_CHECK(sizeof(t) == (size)); \
	ABI_CHECK(ABI_ALIGN(t) == (alignment)); \
	ABI_FIELD(t, struct_size, uint32_t); \
	ABI_FIELD(t, abi_version, uint32_t)
#define ABI_OFFSET(t, field, offset, bytes) \
	ABI_CHECK(offsetof(t, field) == (offset)); \
	ABI_CHECK(sizeof(((t *)0)->field) == (bytes)); \
	ABI_CHECK(RP_END(t, field) == (offset) + (bytes))

#include "contract.h"
#include "offsets.inc"
