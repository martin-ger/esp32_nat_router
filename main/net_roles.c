/* Runtime roles of the network interfaces, see net_roles.h.
 *
 * SPDX-License-Identifier: MIT
 */
#include "net_roles.h"
#include "wifi_config.h"
#include "esp_attr.h"
#include "esp_log.h"
#include "esp_system.h"

static const char *TAG = "net_roles";

#if CONFIG_ETH_INTERFACE && CONFIG_DEFAULT_WAN_ETH
#define DEFAULT_STA_ROLE NET_ROLE_OFF
#define DEFAULT_ETH_ROLE NET_ROLE_WAN
#else
#define DEFAULT_STA_ROLE NET_ROLE_WAN
#define DEFAULT_ETH_ROLE NET_ROLE_OFF
#endif

net_role_t sta_role = DEFAULT_STA_ROLE;
#if CONFIG_ETH_INTERFACE
net_role_t eth_role = DEFAULT_ETH_ROLE;
#endif

bool net_recovery = false;

/* Survives a software restart, random after power-on */
#define RECOVERY_MAGIC 0x5EC0B21D
static RTC_NOINIT_ATTR uint32_t recovery_request;

const char *net_role_name(net_role_t role)
{
    switch (role) {
        case NET_ROLE_WAN: return "wan";
        case NET_ROLE_LAN: return "lan";
        default:           return "off";
    }
}

const char *net_mode_name(net_role_t sta, net_role_t eth)
{
    if (sta == NET_ROLE_WAN) {
        return eth == NET_ROLE_LAN ? "Router (uplink: WiFi, LAN: Ethernet + AP)" : "Router (uplink: WiFi, LAN: AP)";
    }
    if (eth == NET_ROLE_WAN) {
        return "Router (uplink: Ethernet, LAN: AP)";
    }
    if (sta == NET_ROLE_LAN) {
        return eth == NET_ROLE_LAN ? "Bridge (WiFi client + Ethernet + AP)" : "Bridge (WiFi client + AP)";
    }
    return "Bridge (Ethernet + AP)";
}

static bool roles_supported(net_role_t sta, net_role_t eth)
{
#if !CONFIG_ETH_INTERFACE
    if (eth != NET_ROLE_OFF) return false;
#endif
    switch (sta) {
        case NET_ROLE_WAN:
        case NET_ROLE_LAN: return eth == NET_ROLE_OFF || eth == NET_ROLE_LAN;
        case NET_ROLE_OFF: return eth == NET_ROLE_WAN || eth == NET_ROLE_LAN;
        default:           return false;
    }
}

void net_roles_get_saved(net_role_t *sta, net_role_t *eth)
{
    int sta_val = DEFAULT_STA_ROLE, eth_val = DEFAULT_ETH_ROLE;
    get_config_param_int("role_sta", &sta_val);
#if CONFIG_ETH_INTERFACE
    get_config_param_int("role_eth", &eth_val);
#endif
    if (!roles_supported(sta_val, eth_val)) {
        ESP_LOGW(TAG, "Unsupported roles in NVS (sta=%d, eth=%d), using defaults", sta_val, eth_val);
        sta_val = DEFAULT_STA_ROLE;
        eth_val = DEFAULT_ETH_ROLE;
    }
    *sta = (net_role_t)sta_val;
    *eth = (net_role_t)eth_val;
}

void net_roles_load(bool can_bridge_sta)
{
    net_role_t sta, eth;
    net_roles_get_saved(&sta, &eth);

    bool requested = esp_reset_reason() == ESP_RST_SW && recovery_request == RECOVERY_MAGIC;
    recovery_request = 0;
    bool bridge = sta != NET_ROLE_WAN && eth != NET_ROLE_WAN;
    if (bridge && (requested || (sta == NET_ROLE_LAN && !can_bridge_sta))) {
        /* The interface that should connect the bridge becomes the WAN. The
         * other one stays off: no DHCP server on an unknown network. */
        net_recovery = true;
        eth = sta == NET_ROLE_LAN ? NET_ROLE_OFF : NET_ROLE_WAN;
        sta = sta == NET_ROLE_LAN ? NET_ROLE_WAN : NET_ROLE_OFF;
        ESP_LOGW(TAG, "Bridge has no connection, running as router until it is back");
    }

    sta_role = sta;
#if CONFIG_ETH_INTERFACE
    eth_role = eth;
#endif
    ESP_LOGI(TAG, "%s", net_mode_name(sta, eth));
}

void net_recovery_restart(void)
{
    recovery_request = RECOVERY_MAGIC;
    esp_restart();
}

esp_err_t net_roles_save(net_role_t sta, net_role_t eth)
{
    if (!roles_supported(sta, eth)) {
        return ESP_ERR_NOT_SUPPORTED;
    }
    esp_err_t err = set_config_param_int("role_sta", sta);
#if CONFIG_ETH_INTERFACE
    if (err == ESP_OK) {
        err = set_config_param_int("role_eth", eth);
    }
#endif
    return err;
}

esp_err_t net_role_set(net_if_t netif, net_role_t role)
{
    net_role_t sta, eth;
    net_roles_get_saved(&sta, &eth);

    if (netif == NET_IF_ETH) {
        eth = role;
        if (role == NET_ROLE_WAN) sta = NET_ROLE_OFF;   // Only one WAN, and no LAN on the WiFi client
    } else {
        sta = role;
        if (eth == NET_ROLE_WAN) {
            if (role == NET_ROLE_WAN) eth = NET_ROLE_OFF;
            else if (role == NET_ROLE_LAN) eth = NET_ROLE_LAN;
        }
    }
    return net_roles_save(sta, eth);
}
