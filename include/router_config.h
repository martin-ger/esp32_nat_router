/* Core router configuration constants, byte counters, LED state,
 * TTL/MSS/PMTU tuning, uptime, and netif hooks.
 *
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PARAM_NAMESPACE "esp32_nat"

#define DEFAULT_HOSTNAME "esp32-nat-router"

#if CONFIG_ETH_PHY_TYPE_IP101
#define ETH_PHY_NAME "IP101"
#elif CONFIG_ETH_PHY_TYPE_W5500
#define ETH_PHY_NAME "W5500"
#elif CONFIG_ETH_PHY_TYPE_DM9051
#define ETH_PHY_NAME "DM9051"
#else
#define ETH_PHY_NAME "LAN8720"
#endif

#define PROTO_TCP 6
#define PROTO_UDP 17

// One active connection uses about 5kB RAM
#if CONFIG_IDF_TARGET_ESP32C3 || CONFIG_IDF_TARGET_ESP32C5
// Unified SRAM: IRAM and heap share the same pool, leaving ~135 KB free
#define AP_MAX_CONNECTIONS 5
#else
#define AP_MAX_CONNECTIONS 8
#endif

// Byte counting variables for STA interface
extern uint64_t sta_bytes_sent;
extern uint64_t sta_bytes_received;

// LED GPIO configuration (-1 means disabled/none)
extern int led_gpio;

// LED low-active mode (0 = active-high, 1 = active-low/inverted)
extern uint8_t led_lowactive;

// Shared LED toggle state (packet-driven flicker)
extern uint8_t led_toggle;

// Addressable LED strip GPIO (-1 = disabled/none)
extern int led_strip_gpio;

/* Antenna (RF) switch — boards with an on-board/external antenna switch drive
 * it from a GPIO.  All three values are persisted in NVS as "ant_gpio",
 * "ant_en" and "ant_sel".
 *
 * Known boards:
 *   Waveshare ESP32-C5-Zero : select GPIO 26, no enable pin
 *                             (low = on-board, high = external IPEX-1)
 *   XIAO ESP32-C6           : select GPIO 14, enable GPIO 3
 *                             (low = on-board ceramic, high = external)
 *
 * ANTENNA_BOARD_HINT is the wiring hint the console command and the web UI
 * show for the target's best-known board, so the right pin is one copy/paste
 * away.
 */
#if defined(CONFIG_IDF_TARGET_ESP32C5)
#define ANTENNA_BOARD_HINT "Waveshare ESP32-C5-Zero: control GPIO 26, no enable pin (0 = on-board, 1 = external IPEX-1)."
#elif defined(CONFIG_IDF_TARGET_ESP32C6)
#define ANTENNA_BOARD_HINT "XIAO ESP32-C6: control GPIO 14 with enable GPIO 3 (0 = on-board ceramic, 1 = external)."
#else
#define ANTENNA_BOARD_HINT "Check the board schematic for the GPIO that drives the RF switch."
#endif

// Antenna select GPIO (-1 = antenna switching disabled, pins left alone)
extern int antenna_gpio;

// Optional RF-switch enable GPIO, driven low while the switch is in use
// (-1 = board has no enable pin)
extern int antenna_en_gpio;

// Level driven on antenna_gpio: 0 = on-board antenna, 1 = external antenna
extern uint8_t antenna_state;

// Drive the configured pins from the current antenna_* values (no NVS write).
// Does nothing when antenna_gpio is negative.
esp_err_t antenna_switch_apply(void);

// Persist and apply an antenna switch configuration. A negative gpio disables
// the switch and releases the previously used pins; en_gpio may be negative.
esp_err_t antenna_switch_set(int gpio, int state, int en_gpio);

// TTL override for STA upstream and downstream (0 = disabled/no change, 1-255 = fixed TTL;
// downstream rewrite only for values >= 2)
extern uint8_t sta_ttl_override;

// Reconnect watchdog timeout in seconds (0 = disabled)
extern uint16_t reconnect_watchdog_s;

// MSS clamp for AP interface (0 = disabled, otherwise max MSS in bytes)
extern uint16_t ap_mss_clamp;

// Path MTU for AP clients (0 = disabled, otherwise send ICMP Frag Needed when DF packets exceed this)
extern uint16_t ap_pmtu;

// Byte counting functions
void init_byte_counter(void);
uint64_t get_sta_bytes_sent(void);
uint64_t get_sta_bytes_received(void);
void reset_sta_byte_counts(void);
void resync_connect_count(void);

// Uptime functions
uint32_t get_uptime_seconds(void);
void format_uptime(uint32_t seconds, char *buf, size_t buf_len);
void format_boot_time(char *buf, size_t buf_len);

// AP netif hook functions (for future use)
void init_ap_netif_hooks(void);

/* Firewall, packet capture and traffic counters for a frame passing a port of
 * the transparent bridge. acl_list: ACL_TO_ESP/ACL_FROM_ESP on the uplink port,
 * ACL_TO_AP/ACL_FROM_AP on the others. Returns false if it must be dropped. */
bool bridge_frame_filter(uint8_t acl_list, void *frame, uint16_t len);

#ifdef __cplusplus
}
#endif
