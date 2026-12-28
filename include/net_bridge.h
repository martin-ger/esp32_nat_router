/* Software bridge between the access point, Ethernet and the WiFi client.
 *
 * The ports work at driver level and have no esp_netif of their own. The device
 * itself is attached through one virtual esp_netif.
 *
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_netif.h"
#include "sdkconfig.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    BR_PORT_AP = 0,
    BR_PORT_ETH,
    BR_PORT_STA,
    BR_PORT_COUNT,
} br_port_t;

/* Create the bridge's esp_netif for the active roles (net_roles.h): with the
 * DHCP server as the router's LAN, or with a DHCP client as a pure bridge. */
esp_netif_t *net_bridge_create(void);

/* Bring the esp_netif up. mac: address of the device in the bridged network;
 * must be the WiFi client's address if that is bridged. */
void net_bridge_start(const uint8_t mac[6]);

#if CONFIG_ETH_INTERFACE
/* Route the frames of an installed, not yet started driver (esp_eth_handle_t)
 * into the bridge */
void net_bridge_attach_eth(void *eth);
#endif

/* Link state of a port. In a pure bridge, the trunk coming up (re)starts the
 * DHCP client. Call from the event loop task. */
void net_bridge_port_up(br_port_t port);
void net_bridge_port_down(br_port_t port);
bool net_bridge_port_is_up(br_port_t port);

/* A client joined or left the access point */
void net_bridge_ap_client(const uint8_t mac[6], bool joined);

/* Hosts seen on the ports other than the trunk */
typedef struct {
    uint8_t mac[6];
    br_port_t port;
    uint32_t ip;        // Network byte order, 0 if unknown
} br_host_t;
int net_bridge_get_hosts(br_host_t *out, int max);
const char *net_bridge_port_name(br_port_t port);

/* IP address of a host behind the bridge, 0 if unknown (network byte order) */
uint32_t net_bridge_lookup_ip(const uint8_t mac[6]);

/* Whether a host that is connected to the device itself is behind the access
 * point (ip in network byte order). Not for the tcpip task. */
bool net_bridge_is_ap_host(uint32_t ip);

#ifdef __cplusplus
}
#endif
