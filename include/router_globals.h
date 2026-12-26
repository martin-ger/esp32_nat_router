/* Umbrella header — includes every per-module header for convenience.
 *
 * Existing source files that include "router_globals.h" continue to work
 * unchanged. New code should prefer including only the specific headers
 * it actually needs.
 *
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include "router_config.h"
#include "net_roles.h"
#include "client_stats.h"
#include "dhcp_reservations.h"
#include "portmap.h"
#include "wifi_config.h"
#include "vpn_config.h"
#include "acl.h"
#include "web_password.h"
