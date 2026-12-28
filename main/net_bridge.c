/* Software bridge between the access point, Ethernet and the WiFi client.
 *
 * One port is the "trunk": the way to all addresses the bridge does not know.
 * Hosts are learned on the other ports only, so the table does not have to hold
 * the whole network. In a router, the bridge joins the LAN interfaces only and
 * has no trunk: it learns on all ports and floods frames to unknown addresses.
 *
 * A WiFi client can only send frames with its own MAC address. If it is bridged
 * (always as the trunk), all hosts behind the bridge therefore appear under that
 * one address: it replaces the source address on the way out, including the one
 * inside ARP, and on the way back the destination is found by IP address. This
 * works for IPv4 only, so IPv6 is not bridged over the WiFi client.
 *
 * Frames are handled in the driver's receive task (Ethernet, WiFi) or in the
 * tcpip task (sent by the device itself). The drivers' transmit functions copy
 * the data, so the received buffer can be passed to the device afterwards.
 *
 * SPDX-License-Identifier: MIT
 */
#include "net_bridge.h"
#include <stdlib.h>
#include <string.h>
#include "esp_log.h"
#include "esp_check.h"
#include "esp_netif_net_stack.h"
#include "lwip/esp_netif_net_stack.h"
#include "esp_private/wifi.h"
#include "esp_wifi.h"
#if CONFIG_ESP_WIFI_REMOTE_LIBRARY_HOSTED
#include "esp_hosted_wifi_remote_glue.h"
#include "eh_common_interface.h"
#endif
#if CONFIG_ETH_INTERFACE
#include "esp_eth_driver.h"
#endif
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/etharp.h"
#include "lwip/netif.h"
#include "acl.h"
#include "net_roles.h"
#include "router_config.h"

static const char *TAG = "bridge";

#define MAX_HOSTS       64
#define PORT_HOST       BR_PORT_COUNT   // The device itself
#define BIT_OF(port)    (1u << (port))
#define NO_TRUNK        BR_PORT_COUNT

#define ETH_HLEN        14
#define TYPE_IPV4       0x0800
#define TYPE_ARP        0x0806
#define TYPE_IPV6       0x86DD

/* Offsets in an ARP frame */
#define ARP_LEN         (ETH_HLEN + 28)
#define ARP_SHA         (ETH_HLEN + 8)
#define ARP_SPA         (ETH_HLEN + 14)
#define ARP_THA         (ETH_HLEN + 18)
#define ARP_TPA         (ETH_HLEN + 24)

typedef struct {
    uint32_t seen;      // Tick of the last frame
    uint8_t mac[6];
    uint8_t port;
    bool associated;    // Client of the AP, never dropped from the table
} mac_entry_t;

typedef struct {
    uint32_t ip;
    uint32_t seen;
    uint8_t mac[6];
} ip_entry_t;

typedef struct {
    esp_netif_driver_base_t base;       // Must be first
    mac_entry_t macs[MAX_HOSTS];
    ip_entry_t ips[MAX_HOSTS];
    int num_macs;
    int num_ips;
} bridge_t;

static bridge_t *br;
static struct netif *br_lwip;
static uint8_t br_mac[6];
static br_port_t trunk = NO_TRUNK;
static volatile uint32_t ports_up;
static bool netif_connected;
static portMUX_TYPE lock = portMUX_INITIALIZER_UNLOCKED;
#if CONFIG_ETH_INTERFACE
static esp_eth_handle_t eth_port;
#endif

static inline uint16_t get16(const uint8_t *p) { return (p[0] << 8) | p[1]; }
static inline uint32_t get_ip(const uint8_t *p) { uint32_t ip; memcpy(&ip, p, 4); return ip; }
static inline bool mac_eq(const uint8_t *a, const uint8_t *b) { return memcmp(a, b, 6) == 0; }

/* ---- Tables (call with the lock held) ---- */

static mac_entry_t *find_mac(const uint8_t *mac)
{
    for (int i = 0; i < br->num_macs; i++) {
        if (mac_eq(br->macs[i].mac, mac)) return &br->macs[i];
    }
    return NULL;
}

/* Ports to reach an address through */
static uint32_t ports_to(const uint8_t *mac)
{
    const mac_entry_t *e = find_mac(mac);
    if (e != NULL) return BIT_OF(e->port);
    return trunk == NO_TRUNK ? ~0u : BIT_OF(trunk);
}

static mac_entry_t *learn_mac(const uint8_t *mac, br_port_t port)
{
    uint32_t now = xTaskGetTickCount();
    mac_entry_t *e = find_mac(mac);
    if (e == NULL) {
        if (br->num_macs < MAX_HOSTS) {
            e = &br->macs[br->num_macs++];
        } else {
            for (int i = 0; i < MAX_HOSTS; i++) {
                mac_entry_t *c = &br->macs[i];
                if (!c->associated && (e == NULL || now - c->seen > now - e->seen)) e = c;
            }
            if (e == NULL) return NULL;
        }
        memcpy(e->mac, mac, 6);
        e->associated = false;
    }
    e->port = port;
    e->seen = now;
    return e;
}

static void forget_mac(mac_entry_t *e)
{
    *e = br->macs[--br->num_macs];
}

static ip_entry_t *find_ip(uint32_t ip)
{
    for (int i = 0; i < br->num_ips; i++) {
        if (br->ips[i].ip == ip) return &br->ips[i];
    }
    return NULL;
}

static inline bool is_own_ip(uint32_t ip)
{
    return ip != 0 && ip == ip4_addr_get_u32(netif_ip4_addr(br_lwip));
}

static void learn_ip(uint32_t ip, const uint8_t *mac)
{
    if (ip == 0 || is_own_ip(ip)) return;

    uint32_t now = xTaskGetTickCount();
    ip_entry_t *e = find_ip(ip);
    if (e == NULL) {
        if (br->num_ips < MAX_HOSTS) {
            e = &br->ips[br->num_ips++];
        } else {
            e = &br->ips[0];
            for (int i = 1; i < MAX_HOSTS; i++) {
                if (now - br->ips[i].seen > now - e->seen) e = &br->ips[i];
            }
        }
        e->ip = ip;
    }
    memcpy(e->mac, mac, 6);
    e->seen = now;
}

/* ---- WiFi client: many hosts behind one MAC address ---- */

/* Locate the BOOTP header of a DHCP message, NULL if the frame is none */
static uint8_t *find_dhcp(uint8_t *f, size_t len, uint16_t dst_port)
{
    if (len < ETH_HLEN + 20 + 8 + 44 || get16(f + 12) != TYPE_IPV4) return NULL;
    uint8_t *ip = f + ETH_HLEN;
    size_t ihl = (ip[0] & 0x0F) * 4;
    if (ihl < 20 || ip[9] != 17 || (get16(ip + 6) & 0x3FFF) != 0) return NULL;
    uint8_t *udp = ip + ihl;
    if (udp + 8 + 44 > f + len || get16(udp + 2) != dst_port) return NULL;
    return udp + 8;
}

/* Ask the server to broadcast its reply: a unicast one would be addressed to
 * the real MAC of the client, which the upstream AP does not know. */
static void dhcp_request_broadcast(uint8_t *f, size_t len)
{
    uint8_t *dhcp = find_dhcp(f, len, 67);
    if (dhcp == NULL || dhcp[0] != 1 || (dhcp[10] & 0x80)) return;
    dhcp[10] |= 0x80;

    uint8_t *csum = dhcp - 2;
    if (get16(csum) != 0) {     // RFC 1624, the changed word grew by 0x8000
        uint32_t sum = (uint16_t)~get16(csum) + 0x8000u;
        uint16_t c = ~((sum & 0xFFFF) + (sum >> 16));
        if (c == 0) c = 0xFFFF;
        csum[0] = c >> 8;
        csum[1] = c & 0xFF;
    }
}

/* Give a frame that arrived for our WiFi client address back its real
 * destination. Returns false if it is for the device itself. */
static bool restore_destination(uint8_t *f, size_t len)
{
    uint16_t type = get16(f + 12);
    uint32_t ip;

    if (type == TYPE_IPV4 && len >= ETH_HLEN + 20) {
        ip = get_ip(f + ETH_HLEN + 16);
    } else if (type == TYPE_ARP && len >= ARP_LEN) {
        ip = get_ip(f + ARP_TPA);
    } else {
        return false;
    }
    if (is_own_ip(ip)) return false;

    uint8_t mac[6];
    taskENTER_CRITICAL(&lock);
    ip_entry_t *e = find_ip(ip);
    if (e != NULL) memcpy(mac, e->mac, 6);
    taskEXIT_CRITICAL(&lock);

    if (e == NULL) {
        /* DHCP reply to an address that is just being assigned */
        const uint8_t *dhcp = find_dhcp(f, len, 68);
        if (dhcp == NULL || mac_eq(dhcp + 28, br_mac)) return false;
        memcpy(mac, dhcp + 28, 6);
    }
    memcpy(f, mac, 6);
    if (type == TYPE_ARP) memcpy(f + ARP_THA, mac, 6);
    return true;
}

static esp_err_t send_as_sta(int from, uint8_t *f, size_t len)
{
    if (from == PORT_HOST) {    // Already has the right address
        return esp_wifi_internal_tx(WIFI_IF_STA, f, len);
    }

    uint16_t type = get16(f + 12);
    if (type == TYPE_IPV6) return ESP_OK;

    uint8_t src[6], sha[6];
    bool arp = type == TYPE_ARP && len >= ARP_LEN;
    memcpy(src, f + 6, 6);
    memcpy(f + 6, br_mac, 6);
    if (arp) {
        memcpy(sha, f + ARP_SHA, 6);
        memcpy(f + ARP_SHA, br_mac, 6);
    } else {
        dhcp_request_broadcast(f, len);
    }
    esp_err_t err = esp_wifi_internal_tx(WIFI_IF_STA, f, len);
    memcpy(f + 6, src, 6);
    if (arp) memcpy(f + ARP_SHA, sha, 6);
    return err;
}

/* ---- Forwarding ---- */

static esp_err_t send_to(br_port_t port, int from, uint8_t *f, size_t len)
{
    /* In a router, frames between LAN ports don't pass the firewall, like
     * those between two clients of the AP */
    if (net_is_bridge() && !bridge_frame_filter(port == trunk ? ACL_FROM_ESP : ACL_FROM_AP, f, len)) {
        return ESP_OK;
    }
    switch (port) {
#if CONFIG_ETH_INTERFACE
        case BR_PORT_ETH: return esp_eth_transmit(eth_port, f, len);
#endif
        case BR_PORT_STA: return send_as_sta(from, f, len);
        default:          return esp_wifi_internal_tx(WIFI_IF_AP, f, len);
    }
}

static esp_err_t send_to_ports(uint32_t ports, int from, uint8_t *f, size_t len)
{
    esp_err_t err = ESP_OK;
    ports &= ports_up;
    for (br_port_t port = 0; ports != 0; port++, ports >>= 1) {
        if (ports & 1) {
            esp_err_t e = send_to(port, from, f, len);
            if (e != ESP_OK) err = e;
        }
    }
    return err;
}

/* Forward a received frame. Returns true if the device itself needs it too. */
static bool forward(br_port_t from, uint8_t *f, size_t len)
{
    if (len < ETH_HLEN || !(ports_up & BIT_OF(from))) return false;

    const uint8_t *src = f + 6;
    /* Our own address (a loop, or the upstream AP repeating our broadcast) or
     * an invalid one */
    if ((src[0] & 1) || mac_eq(src, br_mac)) return false;
    /* Link-local frames of the attached switch, except spanning tree: passing
     * that on lets switches find a loop through the bridge */
    static const uint8_t link_local[5] = { 0x01, 0x80, 0xC2, 0x00, 0x00 };
    if (memcmp(f, link_local, 5) == 0 && (f[5] & 0xF0) == 0 && f[5] != 0) return false;

    if (net_is_bridge() && !bridge_frame_filter(from == trunk ? ACL_TO_ESP : ACL_TO_AP, f, len)) {
        return false;
    }

    uint16_t type = get16(f + 12);
    bool for_us = mac_eq(f, br_mac);
    if (for_us && from == BR_PORT_STA) {
        for_us = !restore_destination(f, len);
    }

    uint32_t ports;
    taskENTER_CRITICAL(&lock);
    if (from != trunk) {
        learn_mac(src, from);
        if (type == TYPE_ARP && len >= ARP_LEN) {
            learn_ip(get_ip(f + ARP_SPA), src);
        } else if (trunk == BR_PORT_STA && type == TYPE_IPV4 && len >= ETH_HLEN + 20) {
            learn_ip(get_ip(f + ETH_HLEN + 12), src);
        }
    } else {
        /* The host moved to the other side */
        mac_entry_t *moved = find_mac(src);
        if (moved != NULL) forget_mac(moved);
    }

    if (for_us) {
        ports = 0;
    } else if (f[0] & 1) {
        ports = ~BIT_OF(from);
    } else {
        ports = ports_to(f) & ~BIT_OF(from);
    }
    taskEXIT_CRITICAL(&lock);

    if (from == BR_PORT_STA && type == TYPE_IPV6) {
        ports = 0;
    }
    if (ports != 0) {
        send_to_ports(ports, from, f, len);
    }
    return for_us || (f[0] & 1);
}

/* The device's network stack sends a frame */
static esp_err_t host_transmit(void *h, void *buffer, size_t len)
{
    uint8_t *f = buffer;
    uint32_t ports = ~0u;
    if (!(f[0] & 1)) {
        taskENTER_CRITICAL(&lock);
        ports = ports_to(f);
        taskEXIT_CRITICAL(&lock);
    }
    return send_to_ports(ports, PORT_HOST, f, len);
}

/* ---- Receive buffers ---- */

/* The stack frees a buffer through one function for all ports. Ethernet buffers
 * come from malloc() and are marked with bit 0, WiFi ones belong to its driver. */
#define ETH_BUFFER_MARK 1u

static void free_rx_buffer(void *h, void *buffer)
{
    uintptr_t b = (uintptr_t)buffer;
    if (b & ETH_BUFFER_MARK) {
        free((void *)(b & ~(uintptr_t)ETH_BUFFER_MARK));
    } else {
        esp_wifi_internal_free_rx_buffer(buffer);
    }
}

static esp_err_t wifi_input(br_port_t port, void *buffer, uint16_t len, void *eb)
{
    if (forward(port, buffer, len)) {
        esp_netif_receive(br->base.netif, buffer, len, eb);
    } else if (eb != NULL) {
        esp_wifi_internal_free_rx_buffer(eb);
    }
    return ESP_OK;
}

static esp_err_t ap_input(void *buffer, uint16_t len, void *eb)
{
    return wifi_input(BR_PORT_AP, buffer, len, eb);
}

static esp_err_t sta_input(void *buffer, uint16_t len, void *eb)
{
    return wifi_input(BR_PORT_STA, buffer, len, eb);
}

#if CONFIG_ETH_INTERFACE
static esp_err_t eth_input(esp_eth_handle_t eth, uint8_t *buffer, uint32_t len, void *priv)
{
    if (forward(BR_PORT_ETH, buffer, len)) {
        esp_netif_receive(br->base.netif, buffer, len, (void *)((uintptr_t)buffer | ETH_BUFFER_MARK));
    } else {
        free(buffer);
    }
    return ESP_OK;
}

void net_bridge_attach_eth(void *eth)
{
    eth_port = eth;
    ESP_ERROR_CHECK(esp_eth_update_input_path(eth, eth_input, NULL));
}
#endif

/* ---- Setup and events ---- */

#if CONFIG_ESP_WIFI_REMOTE_LIBRARY_HOSTED
/* esp_hosted withholds received frames until the default interface (WIFI_AP_DEF,
 * WIFI_STA_DEF) exists, which it doesn't here. A channel of our own passes them
 * directly to the function registered with esp_wifi_internal_reg_rxcb(). */
static void take_hosted_channel(wifi_interface_t ifx)
{
    struct esp_remote_channel_config cfg = {
        .if_type = ifx == WIFI_IF_STA ? ESP_STA_IF : ESP_AP_IF,
    };
    esp_remote_channel_tx_fn_t tx = NULL;
    esp_remote_channel_t ch = esp_hosted_add_channel(&cfg, &tx, esp_wifi_remote_channel_rx);
    ESP_ERROR_CHECK(ch != NULL ? esp_wifi_remote_channel_set(ifx, ch, tx) : ESP_ERR_NO_MEM);
}
#endif

static esp_err_t post_attach(esp_netif_t *netif, void *args)
{
    bridge_t *b = args;
    b->base.netif = netif;
    const esp_netif_driver_ifconfig_t ifconfig = {
        .handle = b,
        .transmit = host_transmit,
        .driver_free_rx_buffer = free_rx_buffer,
    };
    return esp_netif_set_driver_config(netif, &ifconfig);
}

esp_netif_t *net_bridge_create(void)
{
    /* The default Ethernet interface doesn't exist next to the bridge, so its
     * key is free, and mDNS finds it. Not the AP's key: with an interface of that
     * name already up, esp_hosted does not report the start of the AP. */
    static const esp_netif_inherent_config_t lan_config = {
        .flags = ESP_NETIF_DHCP_SERVER | ESP_NETIF_FLAG_AUTOUP,
        .if_key = "ETH_DEF",
        .if_desc = "lan",
        .route_prio = 10,
    };
    static const esp_netif_inherent_config_t bridge_config = {
        .flags = ESP_NETIF_DHCP_CLIENT | ESP_NETIF_FLAG_GARP | ESP_NETIF_FLAG_EVENT_IP_MODIFIED,
        .get_ip_event = IP_EVENT_ETH_GOT_IP,
        .lost_ip_event = IP_EVENT_ETH_LOST_IP,
        .if_key = "ETH_DEF",
        .if_desc = "bridge",
        .route_prio = 50,
    };
    /* wlanif_input() passes on the buffer to free separately from the data,
     * which ethernetif_input() does not */
    static const struct esp_netif_netstack_config netstack = {
        .lwip = { .init_fn = ethernetif_init, .input_fn = wlanif_input },
    };
    const esp_netif_config_t cfg = {
        .base = net_is_bridge() ? &bridge_config : &lan_config,
        .stack = &netstack,
    };

    br = calloc(1, sizeof(*br));
    esp_netif_t *netif = esp_netif_new(&cfg);
    if (br == NULL || netif == NULL) {
        ESP_LOGE(TAG, "Out of memory");
        abort();
    }
    br->base.post_attach = post_attach;
    ESP_ERROR_CHECK(esp_netif_attach(netif, br));

    br_lwip = esp_netif_get_netif_impl(netif);

    if (net_is_bridge()) {
        trunk = sta_role == NET_ROLE_LAN ? BR_PORT_STA : BR_PORT_ETH;
    }
    return netif;
}

void net_bridge_start(const uint8_t mac[6])
{
    memcpy(br_mac, mac, 6);
#if CONFIG_ESP_WIFI_REMOTE_LIBRARY_HOSTED
    take_hosted_channel(WIFI_IF_AP);
    if (sta_role == NET_ROLE_LAN) take_hosted_channel(WIFI_IF_STA);
#endif
    ESP_ERROR_CHECK(esp_netif_set_mac(br->base.netif, br_mac));
    esp_netif_action_start(br->base.netif, NULL, 0, NULL);
}

const char *net_bridge_port_name(br_port_t port)
{
    static const char *const names[] = { "AP", "ETH", "STA" };
    return names[port];
}

bool net_bridge_port_is_up(br_port_t port)
{
    return ports_up & BIT_OF(port);
}

void net_bridge_port_up(br_port_t port)
{
    esp_err_t err = ESP_OK;
    if (port == BR_PORT_AP) {
        err = esp_wifi_internal_reg_rxcb(WIFI_IF_AP, ap_input);
    } else if (port == BR_PORT_STA) {
        err = esp_wifi_internal_reg_rxcb(WIFI_IF_STA, sta_input);
    }
#if CONFIG_ETH_INTERFACE
    else {
        bool on = true;
        err = esp_eth_ioctl(eth_port, ETH_CMD_S_PROMISCUOUS, &on);
    }
#endif
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Port %s: %s", net_bridge_port_name(port), esp_err_to_name(err));
        return;
    }

    taskENTER_CRITICAL(&lock);
    ports_up |= BIT_OF(port);
    taskEXIT_CRITICAL(&lock);
    ESP_LOGI(TAG, "Port %s up%s", net_bridge_port_name(port), port == trunk && net_is_bridge() ? " (uplink)" : "");

    if (net_is_bridge() && port == trunk) {
        if (netif_connected) {  // Maybe another network: get a new address
            esp_netif_action_disconnected(br->base.netif, NULL, 0, NULL);
        }
        netif_connected = true;
        esp_netif_action_connected(br->base.netif, NULL, 0, NULL);
    }
}

void net_bridge_port_down(br_port_t port)
{
    if (!net_bridge_port_is_up(port)) return;

    taskENTER_CRITICAL(&lock);
    ports_up &= ~BIT_OF(port);
    for (int i = br->num_macs - 1; i >= 0; i--) {
        if (br->macs[i].port == port) forget_mac(&br->macs[i]);
    }
    taskEXIT_CRITICAL(&lock);

    if (port == BR_PORT_AP) {
        esp_wifi_internal_reg_rxcb(WIFI_IF_AP, NULL);
    } else if (port == BR_PORT_STA) {
        esp_wifi_internal_reg_rxcb(WIFI_IF_STA, NULL);
    }
    ESP_LOGI(TAG, "Port %s down", net_bridge_port_name(port));
}

void net_bridge_ap_client(const uint8_t mac[6], bool joined)
{
    taskENTER_CRITICAL(&lock);
    if (joined) {
        mac_entry_t *e = learn_mac(mac, BR_PORT_AP);
        if (e != NULL) e->associated = true;
    } else {
        mac_entry_t *e = find_mac(mac);
        if (e != NULL && e->port == BR_PORT_AP) forget_mac(e);
    }
    taskEXIT_CRITICAL(&lock);
}

/* Most recently seen address of a host (lock held) */
static uint32_t ip_of(const uint8_t *mac)
{
    const ip_entry_t *best = NULL;
    uint32_t now = xTaskGetTickCount();
    for (int i = 0; i < br->num_ips; i++) {
        const ip_entry_t *e = &br->ips[i];
        if (mac_eq(e->mac, mac) && (best == NULL || now - e->seen < now - best->seen)) best = e;
    }
    return best ? best->ip : 0;
}

uint32_t net_bridge_lookup_ip(const uint8_t mac[6])
{
    if (br == NULL) return 0;
    taskENTER_CRITICAL(&lock);
    uint32_t ip = ip_of(mac);
    taskEXIT_CRITICAL(&lock);
    return ip;
}

typedef struct {
    ip4_addr_t ip;
    uint8_t mac[6];
} arp_query_t;

static esp_err_t arp_query(void *arg)
{
    arp_query_t *q = arg;
    struct eth_addr *mac;
    const ip4_addr_t *ip;
    if (etharp_find_addr(br_lwip, &q->ip, &mac, &ip) < 0) return ESP_ERR_NOT_FOUND;
    memcpy(q->mac, mac, 6);
    return ESP_OK;
}

bool net_bridge_is_ap_host(uint32_t ip)
{
    /* The ARP table tells where our replies go. The bridge's own IP table may
     * lack a host or hold an old address. Hosts behind a gateway aren't in the
     * ARP table, they count as not on the AP. */
    arp_query_t q = { .ip.addr = ip };
    if (br == NULL || esp_netif_tcpip_exec(arp_query, &q) != ESP_OK) return false;

    taskENTER_CRITICAL(&lock);
    const mac_entry_t *e = find_mac(q.mac);
    bool on_ap = e != NULL && e->port == BR_PORT_AP;
    taskEXIT_CRITICAL(&lock);
    return on_ap;
}

int net_bridge_get_hosts(br_host_t *out, int max)
{
    int n = 0;
    if (br == NULL) return 0;
    for (int i = 0; n < max; i++) {
        taskENTER_CRITICAL(&lock);  // Per entry, to keep the forwarding going
        bool more = i < br->num_macs;
        if (more) {
            memcpy(out[n].mac, br->macs[i].mac, 6);
            out[n].port = br->macs[i].port;
            out[n].ip = ip_of(out[n].mac);
        }
        taskEXIT_CRITICAL(&lock);
        if (!more) break;
        n++;
    }
    return n;
}
