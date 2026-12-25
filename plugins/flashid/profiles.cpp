// SPDX-License-Identifier: GPL-3.0-or-later
#include "transport/identify.h"

namespace flashid
{
std::span<const profile> approved ()
{
	// No exact model + firmware pair has independent evidence for 0x127.
	// The simulated profile is linked only into the transport test module.
	return {};
}
}
