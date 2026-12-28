/* Runtime roles of the network interfaces.
 *
 * WAN: uplink. The router gets its own address there and does NAT towards it.
 * LAN: clients. The access point always has this role while it is enabled.
 * OFF: interface unused, its driver is not started.
 *
 * At most one interface is WAN. With a WAN the device is a router, and all LAN
 * interfaces share one subnet. Without a WAN it is a transparent bridge between
 * the LAN interfaces. Roles are read from NVS at boot ("role_sta", "role_eth"),
 * so a change takes effect after a restart.
 *
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"
#include "sdkconfig.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    NET_ROLE_OFF = 0,
    NET_ROLE_WAN = 1,
    NET_ROLE_LAN = 2,
} net_role_t;

typedef enum {
    NET_IF_STA = 0,     // WiFi client
    NET_IF_ETH = 1,     // Ethernet
} net_if_t;

/* Active roles. Without an Ethernet interface eth_role is a constant that lets
 * the compiler drop the Ethernet branches. */
extern net_role_t sta_role;
#if CONFIG_ETH_INTERFACE
extern net_role_t eth_role;
#else
#define eth_role NET_ROLE_OFF
#endif

/* Set when a bridge without a connection was restarted as a router, so that
 * its settings can be reached over the AP. The stored roles are unchanged. */
extern bool net_recovery;

static inline bool uplink_is_eth(void) { return eth_role == NET_ROLE_WAN; }
static inline bool uplink_is_sta(void) { return sta_role == NET_ROLE_WAN; }

/* Transparent bridge, no NAT and no own subnet */
static inline bool net_is_bridge(void) { return !uplink_is_eth() && !uplink_is_sta(); }

/* The LAN side is the software bridge (net_bridge.c) instead of the plain AP */
static inline bool net_lan_is_bridged(void) { return eth_role == NET_ROLE_LAN || sta_role == NET_ROLE_LAN; }

static inline const char *uplink_name(void)
{
    return uplink_is_eth() ? "ETH" : uplink_is_sta() ? "STA" : "BR";
}

const char *net_role_name(net_role_t role);

/* Describe a combination of roles, e.g. "Router (uplink: Ethernet, LAN: AP)" */
const char *net_mode_name(net_role_t sta, net_role_t eth);

/* Read the roles from NVS into sta_role/eth_role (once, at boot).
 * can_bridge_sta: the WiFi client has an SSID configured. */
void net_roles_load(bool can_bridge_sta);

/* Restart as a router until the interface that connects the bridge is back */
void net_recovery_restart(void) __attribute__((noreturn));

/* Read the stored roles, which differ from the active ones until the restart */
void net_roles_get_saved(net_role_t *sta, net_role_t *eth);

/* Store both roles. Returns ESP_ERR_NOT_SUPPORTED if the combination is not
 * available. */
esp_err_t net_roles_save(net_role_t sta, net_role_t eth);

/* Store one role and adapt the other one if both can't be combined */
esp_err_t net_role_set(net_if_t netif, net_role_t role);

#ifdef __cplusplus
}
#endif
