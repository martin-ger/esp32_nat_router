/* ESP32 NAT Router - Main application
 *
 * Entry point, global variable definitions, WiFi/Ethernet initialization,
 * event handlers, LED status thread, and console REPL.
 *
 * Modular source files:
 *   portmap.c       - Port mapping (NAPT) table management
 *   dhcp_manager.c  - DHCP reservation management
 *   acl_nvs.c       - ACL firewall rule persistence
 *   vpn_manager.c   - WireGuard VPN connection management
 *   netif_hooks.c   - Network interface hooks (byte counting, ACL, PCAP, MSS/PMTU)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <time.h>
#include <pthread.h>
#include "esp_system.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_console.h"
#include "esp_vfs_dev.h"
#include "driver/gpio.h"
#include "driver/uart.h"
#include "driver/uart_vfs.h"
#include "driver/usb_serial_jtag.h"
#include "driver/usb_serial_jtag_vfs.h"
#include "linenoise/linenoise.h"
#include "argtable3/argtable3.h"
#if CONFIG_STORE_HISTORY
#include "esp_vfs_fat.h"
#else
#include "esp_partition.h"
#endif
#include "nvs.h"
#include "nvs_flash.h"
#include "esp_ota_ops.h"

#include "freertos/event_groups.h"
#include "esp_wifi.h"
#include "esp_eap_client.h"
#include "esp_private/wifi.h"
#include "esp_mac.h"
#if CONFIG_ETH_INTERFACE
#include "esp_eth.h"
#if CONFIG_ETH_USES_SPI
#include "driver/spi_master.h"
#endif
#if CONFIG_ETH_PHY_TYPE_DM9051
#include "dm9051_spi.h"
#endif
#endif

#include "lwip/opt.h"
#include "lwip/err.h"
#include "lwip/sys.h"

#include "dhcpserver/dhcpserver.h"
#include "dhcpserver/dhcpserver_options.h"

#include "cmd_system.h"
#include "cmd_router.h"
#include <esp_http_server.h>

#if !IP_NAPT
#error "IP_NAPT must be defined"
#endif
#include "lwip/lwip_napt.h"

#include "router_globals.h"
#include "net_bridge.h"
#include "lwip/ip_addr.h"
#include "esp_netif.h"
#include "client_stats.h"
#include "pcap_capture.h"
#include "remote_console.h"
#include "syslog_client.h"
#include "oled_display.h"
#include "led_strip_status.h"
#if !defined(CONFIG_IDF_TARGET_ESP32C5)
#include "mdns.h"
#endif
#if CONFIG_MQTT_HOMEASSISTANT
#include "mqtt_ha.h"
#endif

// Byte counting variables
uint64_t sta_bytes_sent = 0;
uint64_t sta_bytes_received = 0;

// TTL override for STA upstream/downstream (0 = disabled/no change)
uint8_t sta_ttl_override = 0;

// Reconnect watchdog timeout in seconds (0 = disabled)
uint16_t reconnect_watchdog_s = 0;

// MSS clamp for AP interface (0 = disabled, otherwise max MSS in bytes)
uint16_t ap_mss_clamp = 0;

// Path MTU for AP clients: send ICMP Fragmentation Needed when a DF-flagged packet
// from a client exceeds this size (0 = disabled).
uint16_t ap_pmtu = 0;

// AP SSID hidden (0 = visible, 1 = hidden)
uint8_t ap_ssid_hidden = 0;

// Allow only known clients (1 = MACs without a fixed-IP reservation are blocked)
uint8_t ap_known_only = 0;

// WiFi regulatory country code ("01" = world-safe default)
char wifi_country_code[3] = "01";

// AP auth mode (0 = WPA2/WPA3, 1 = WPA2 only, 2 = WPA3 only)
uint8_t ap_authmode = 0;

#if CONFIG_ETH_INTERFACE
// AP WiFi channel (0 = auto, otherwise a fixed channel; used while the WiFi client is off)
uint8_t ap_channel = 0;
#endif

// WPA2-Enterprise settings
int32_t eap_method = 0;          // 0=Auto, 1=PEAP, 2=TTLS, 3=TLS
int32_t ttls_phase2 = 0;         // 0=MSCHAPv2, 1=MSCHAP, 2=PAP, 3=CHAP
int32_t use_cert_bundle = 0;     // 0=off, 1=on
int32_t disable_time_check = 0;  // 0=off, 1=on

#if WIFI_HAS_5GHZ
// STA band preference (0=auto, 1=2.4GHz, 2=5GHz)
uint8_t sta_band = STA_BAND_AUTO;
#endif

// WireGuard VPN settings
int32_t vpn_enabled = 0;
int32_t vpn_port = 51820;
int32_t vpn_keepalive = 0;
int32_t vpn_mtu = VPN_MTU_DEFAULT;
char* vpn_private_key = NULL;
char* vpn_public_key = NULL;
char* vpn_preshared_key = NULL;
char* vpn_endpoint = NULL;
char* vpn_address = NULL;
char* vpn_netmask = NULL;
char* vpn_dns = NULL;
bool vpn_connected = false;
uint32_t vpn_tunnel_ip = 0;         // Cached VPN tunnel IP (network byte order)
int32_t vpn_killswitch = 1;         // Kill switch default on
int32_t vpn_route_all = 1;          // Route all traffic through VPN (default on)

/* FreeRTOS event group to signal when we are connected*/
static EventGroupHandle_t wifi_event_group;

/* The event group allows multiple bits for each event, but we only care about one event
 * - are we connected to the AP with an IP? */
const int WIFI_CONNECTED_BIT = BIT0;

#define DEFAULT_DNS "8.8.8.8"

/* Effective DNS for AP clients: VPN DNS (while VPN enabled) overrides the
 * manual ap_dns override, which in turn overrides the upstream-supplied DNS.
 * Returns NULL when neither override is set so callers fall back to upstream. */
static const char* effective_ap_dns(void)
{
    if (vpn_enabled && vpn_dns && vpn_dns[0]) return vpn_dns;
    if (ap_dns && ap_dns[0]) return ap_dns;
    return NULL;
}

/* STA reconnect backoff */
#define STA_RECONNECT_INITIAL_MS  250
#define STA_RECONNECT_MAX_MS     16000
static esp_timer_handle_t sta_reconnect_timer;
static uint32_t sta_reconnect_delay_ms = STA_RECONNECT_INITIAL_MS;

/* Global vars */
uint16_t connect_count = 0;
bool ap_connect = false;
bool wifi_scan_active = false;
bool has_static_ip = false;
int led_gpio = -1;  // -1 means LED disabled (none)
uint8_t led_lowactive = 0;  // 0 = active-high (default), 1 = active-low (inverted)
uint8_t led_toggle = 0;  // Shared toggle state for packet-driven LED flicker

int antenna_gpio = -1;      // -1 means antenna switching disabled (pins untouched)
int antenna_en_gpio = -1;   // Optional RF-switch enable pin, driven low
uint8_t antenna_state = 0;  // 0 = on-board antenna, 1 = external antenna

uint32_t my_ip;
uint32_t my_ap_ip;

struct portmap_table_entry portmap_tab[IP_PORTMAP_MAX];
struct dhcp_reservation_entry dhcp_reservations[MAX_DHCP_RESERVATIONS];

esp_netif_t* lanNetif = NULL;       // The LAN: access point or bridge. NULL in a pure bridge
bool ap_disabled = false;
uint8_t ap_nat_enabled = 1;
esp_netif_t* wifiSTA = NULL;        // NULL unless the WiFi client is the WAN
esp_netif_t* uplinkNetif = NULL;    // The WAN interface: wifiSTA or ethNetif. In a pure bridge, the bridge
#if CONFIG_ETH_INTERFACE
esp_netif_t* ethNetif = NULL;       // NULL unless Ethernet is the WAN
static esp_eth_handle_t eth_handle = NULL;
#endif

uint8_t* mac = NULL;
char* ssid = NULL;
char* ent_username = NULL;
char* ent_identity = NULL;
char* passwd = NULL;
char* static_ip = NULL;
char* subnet_mask = NULL;
char* gateway_addr = NULL;
uint8_t* ap_mac = NULL;
char* ap_ssid = NULL;
char* ap_passwd = NULL;
char* ap_ip = NULL;
char* ap_dns = NULL;
char* hostname = NULL;

#include "http_server.h"

static const char *TAG = "ESP32 NAT router";

/* Console command history can be stored to and loaded from a file.
 * The easiest way to do this is to use FATFS filesystem on top of
 * wear_levelling library.
 */
#if CONFIG_STORE_HISTORY

#define MOUNT_PATH "/data"
#define HISTORY_PATH MOUNT_PATH "/history.txt"

static void initialize_filesystem(void)
{
    static wl_handle_t wl_handle;
    const esp_vfs_fat_mount_config_t mount_config = {
            .max_files = 4,
            .format_if_mount_failed = true
    };
    esp_err_t err = esp_vfs_fat_spiflash_mount_rw_wl(MOUNT_PATH, "storage", &mount_config, &wl_handle);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Failed to mount FATFS (%s)", esp_err_to_name(err));
        return;
    }
}
#else
/* Older firmware stored the console history (incl. passwords and keys typed
 * on the serial console) in a FAT on the "storage" partition. Nothing uses
 * that partition now, so erase it once: if it is already blank, this is just
 * a quick read scan at boot. */
static void erase_stale_history(void)
{
    const esp_partition_t *p = esp_partition_find_first(ESP_PARTITION_TYPE_DATA,
                                                        ESP_PARTITION_SUBTYPE_DATA_FAT, "storage");
    if (!p) {
        return;
    }
    uint32_t buf[64];
    for (size_t off = 0; off < p->size; off += sizeof(buf)) {
        if (esp_partition_read(p, off, buf, sizeof(buf)) != ESP_OK) {
            return;
        }
        for (size_t i = 0; i < sizeof(buf) / sizeof(buf[0]); i++) {
            if (buf[i] != 0xFFFFFFFF) {
                esp_err_t err = esp_partition_erase_range(p, 0, p->size);
                if (err == ESP_OK) {
                    ESP_LOGI(TAG, "Old command history in '%s' erased", p->label);
                } else {
                    ESP_LOGW(TAG, "Erasing '%s' failed: 0x%x", p->label, err);
                }
                return;
            }
        }
    }
}
#endif // CONFIG_STORE_HISTORY

static void initialize_nvs(void)
{
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK( nvs_flash_erase() );
        err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(err);
}

static void initialize_console(void)
{
    /* Disable buffering on stdin */
    setvbuf(stdin, NULL, _IONBF, 0);

#if CONFIG_ESP_CONSOLE_UART_DEFAULT || CONFIG_ESP_CONSOLE_UART_CUSTOM
    /* Drain stdout before reconfiguring it */
    fflush(stdout);
    fsync(fileno(stdout));

    /* Minicom, screen, idf_monitor send CR when ENTER key is pressed */
    uart_vfs_dev_port_set_rx_line_endings(0, ESP_LINE_ENDINGS_CR);
    /* Move the caret to the beginning of the next line on '\n' */
    uart_vfs_dev_port_set_tx_line_endings(0, ESP_LINE_ENDINGS_CRLF);

    /* Configure UART. Note that REF_TICK is used so that the baud rate remains
     * correct while APB frequency is changing in light sleep mode.
     */
    const uart_config_t uart_config = {
            .baud_rate = CONFIG_ESP_CONSOLE_UART_BAUDRATE,
            .data_bits = UART_DATA_8_BITS,
            .parity = UART_PARITY_DISABLE,
            .stop_bits = UART_STOP_BITS_1,
            .source_clk = UART_SCLK_DEFAULT,
    };
    /* Install UART driver for interrupt-driven reads and writes */
    ESP_ERROR_CHECK( uart_driver_install(CONFIG_ESP_CONSOLE_UART_NUM,
            256, 0, 0, NULL, 0) );
    ESP_ERROR_CHECK( uart_param_config(CONFIG_ESP_CONSOLE_UART_NUM, &uart_config) );

    /* Tell VFS to use UART driver */
    uart_vfs_dev_use_driver(CONFIG_ESP_CONSOLE_UART_NUM);
#endif

#if CONFIG_ESP_CONSOLE_USB_SERIAL_JTAG
    /* Enable non-blocking mode on stdin and stdout */
    fcntl(fileno(stdout), F_SETFL, O_NONBLOCK);
    fcntl(fileno(stdin), F_SETFL, O_NONBLOCK);

    /* Minicom, screen, idf_monitor send CR when ENTER key is pressed */
    usb_serial_jtag_vfs_set_rx_line_endings(ESP_LINE_ENDINGS_CR);

    /* Move the caret to the beginning of the next line on '\n' */
    usb_serial_jtag_vfs_set_tx_line_endings(ESP_LINE_ENDINGS_CRLF);
    usb_serial_jtag_driver_config_t usb_serial_jtag_config = {
        .tx_buffer_size = 256,
        .rx_buffer_size = 256,
    };

    /* Install USB-SERIAL-JTAG driver for interrupt-driven reads and writes */
    usb_serial_jtag_driver_install(&usb_serial_jtag_config);

    /* Tell vfs to use usb-serial-jtag driver */
    usb_serial_jtag_vfs_use_driver();
#endif

    /* Initialize the console */
    esp_console_config_t console_config = {
            .max_cmdline_args = 32,
            .max_cmdline_length = 256,
#if CONFIG_LOG_COLORS
            .hint_color = atoi(LOG_COLOR_CYAN)
#endif
    };
    ESP_ERROR_CHECK( esp_console_init(&console_config) );

    /* Configure linenoise line completion library */
    /* Enable multiline editing. If not set, long commands will scroll within
     * single line.
     */
    linenoiseSetMultiLine(1);

    /* Tell linenoise where to get command completions and hints */
    linenoiseSetCompletionCallback(&esp_console_get_completion);
    linenoiseSetHintsCallback((linenoiseHintsCallback*) &esp_console_get_hint);

    /* Set command history size */
    linenoiseHistorySetMaxLen(100);

#if CONFIG_STORE_HISTORY
    /* Load command history from filesystem */
    linenoiseHistoryLoad(HISTORY_PATH);
#endif
}

// BOOT button GPIO: GPIO28 on ESP32-C5 board, GPIO35 on P4, GPIO9 on C3/C2/C6, GPIO0 on ESP32/S2/S3
#if defined(CONFIG_IDF_TARGET_ESP32C5)
#define BOOT_BUTTON_GPIO      28
#elif defined(CONFIG_IDF_TARGET_ESP32P4)
#define BOOT_BUTTON_GPIO      35
#elif defined(CONFIG_IDF_TARGET_ESP32C3) || defined(CONFIG_IDF_TARGET_ESP32C2) || defined(CONFIG_IDF_TARGET_ESP32C6)
#define BOOT_BUTTON_GPIO      9
#else
#define BOOT_BUTTON_GPIO      0
#endif
// The button can't be used where its GPIO belongs to the Ethernet interface: GPIO0 is the
// ETH clock on WT32-ETH01, GPIO35 is RMII TXD1 on the ESP32-P4, GPIO9 is the DM9051 chip
// select on WT32-ETH01 EVO.
#if CONFIG_ETH_USES_EMAC
#define HAS_BOOT_BUTTON       0
#elif CONFIG_ETH_USES_SPI
#define HAS_BOOT_BUTTON       (CONFIG_ETH_SPI_MISO_GPIO != BOOT_BUTTON_GPIO && \
                               CONFIG_ETH_SPI_MOSI_GPIO != BOOT_BUTTON_GPIO && \
                               CONFIG_ETH_SPI_SCLK_GPIO != BOOT_BUTTON_GPIO && \
                               CONFIG_ETH_SPI_CS_GPIO != BOOT_BUTTON_GPIO && \
                               CONFIG_ETH_SPI_INT_GPIO != BOOT_BUTTON_GPIO && \
                               CONFIG_ETH_PHY_RESET_GPIO != BOOT_BUTTON_GPIO)
#else
#define HAS_BOOT_BUTTON       1
#endif
#define FACTORY_RESET_HOLD_MS 5000
#define POLL_INTERVAL_MS      50
#define BRIDGE_RECOVERY_S     120   // Bridge without uplink: restart as router
#define BRIDGE_RETURN_S       10    // Uplink back: restart as bridge

/* Link or association of the interface that leads to the main network */
static bool uplink_linked = false;

void * led_status_thread(void * p)
{
#if HAS_BOOT_BUTTON
    // Init boot button for factory reset detection
    gpio_reset_pin(BOOT_BUTTON_GPIO);
    gpio_set_direction(BOOT_BUTTON_GPIO, GPIO_MODE_INPUT);
    gpio_set_pull_mode(BOOT_BUTTON_GPIO, GPIO_PULLUP_ONLY);
#endif

    bool led_enabled = (led_gpio >= 0);
    if (led_enabled) {
        ESP_LOGI(TAG, "LED status on GPIO %d%s", led_gpio, led_lowactive ? " (low-active)" : "");
        gpio_reset_pin(led_gpio);
        gpio_set_direction(led_gpio, GPIO_MODE_OUTPUT);
    } else {
        ESP_LOGI(TAG, "LED status disabled (no GPIO configured)");
    }

    int held_ms = 0;
    uint32_t wd_disconnected_s = 0;
    uint32_t recovery_s = 0;

    bool strip_active = led_strip_is_active();

    while (true)
    {
        // --- LED status: OFF=disconnected, ON=connected (packet hooks flicker it off) ---
        if (led_enabled && held_ms == 0) {
            gpio_set_level(led_gpio, ap_connect ^ led_lowactive);
        }

        // --- Poll interval with button polling ---
        for (int t = 0; t < 1000 / POLL_INTERVAL_MS; t++) {
            vTaskDelay(pdMS_TO_TICKS(POLL_INTERVAL_MS));

            // Update addressable LED strip colour each tick
            if (strip_active) {
                led_strip_status_update();
            }

#if HAS_BOOT_BUTTON
            if (gpio_get_level(BOOT_BUTTON_GPIO) == 0) {
                held_ms += POLL_INTERVAL_MS;
                // Rapid LED toggle for visual feedback during hold
                if (led_enabled) {
                    gpio_set_level(led_gpio, ((held_ms / POLL_INTERVAL_MS) % 2) ^ led_lowactive);
                }
                if (strip_active) {
                    led_strip_set_factory_reset(true);
                }
                if (held_ms >= FACTORY_RESET_HOLD_MS) {
                    ESP_LOGW(TAG, "BOOT button held %d ms - factory reset!", held_ms);
                    nvs_handle_t nvs;
                    if (nvs_open(PARAM_NAMESPACE, NVS_READWRITE, &nvs) == ESP_OK) {
                        nvs_erase_all(nvs);
                        nvs_commit(nvs);
                        nvs_close(nvs);
                    }
                    esp_wifi_restore();
                    esp_restart();
                }
            } else {
                if (held_ms > 0 && strip_active) {
                    led_strip_set_factory_reset(false);
                }
                held_ms = 0;
            }
#endif
        }

        /* Without its uplink, a bridge has no address and its clients get none
         * either. Run as a router then, so the settings stay reachable over
         * the AP, and go back once the uplink is there again. */
        if (net_is_bridge()) {
            recovery_s = (uplink_linked || ap_disabled) ? 0 : recovery_s + 1;
            if (recovery_s >= BRIDGE_RECOVERY_S) {
                ESP_LOGW(TAG, "No uplink for %d s, restarting as router", BRIDGE_RECOVERY_S);
                net_recovery_restart();
            }
        } else if (net_recovery) {
            recovery_s = uplink_linked ? recovery_s + 1 : 0;
            if (recovery_s >= BRIDGE_RETURN_S) {
                ESP_LOGI(TAG, "Uplink is back, restarting as bridge");
                esp_restart();
            }
        }

        /* Reconnect watchdog: restart if uplink has been down too long */
        if (reconnect_watchdog_s > 0 &&
            (sta_role == NET_ROLE_OFF || (ssid != NULL && ssid[0] != '\0'))) {
            if (ap_connect) {
                wd_disconnected_s = 0;
            } else if (++wd_disconnected_s >= reconnect_watchdog_s) {
                ESP_LOGW(TAG, "Watchdog: no uplink for %"PRIu32" s, restarting", wd_disconnected_s);
                esp_restart();
            }
        }
    }
}

/* Event handlers */

/* The WAN interface lost its link or association */
static void uplink_down(void)
{
    uplink_linked = false;
    if (vpn_connected) {
        vpn_disconnect();
    }
    ap_connect = false;
    xEventGroupClearBits(wifi_event_group, WIFI_CONNECTED_BIT);
}

/* The WAN interface got an address (by DHCP or static) */
static void uplink_got_ip(const ip_event_got_ip_t* event)
{
    esp_netif_dns_info_t dns;

    ESP_LOGI(TAG, "%s got ip:" IPSTR, uplink_name(), IP2STR(&event->ip_info.ip));
    ap_connect = true;
    my_ip = event->ip_info.ip.addr;

    if (net_is_bridge()) {
        if (sta_role == NET_ROLE_LAN) {
            esp_wifi_internal_set_sta_ip();     // Done by the default handler of a STA netif
        }
        init_sntp_if_needed();
        syslog_notify_connected();
        xEventGroupSetBits(wifi_event_group, WIFI_CONNECTED_BIT);
        return;
    }

    /* Re-enable NAPT here in case the AP cycled (channel change from
     * band-aware scan) after the initial ip_napt_enable in app_main.
     * Must precede the portmap restore: ip_portmap_add() is a silent
     * no-op until NAPT has allocated its tables. */
    if (ap_nat_enabled)
        ip_napt_enable(my_ap_ip, 1);
    delete_portmap_tab();
    apply_portmap_tab();
    // Copy the uplink's DNS to the AP (or use the effective override: VPN DNS / ap_dns)
    const char *eff_dns = effective_ap_dns();
    if (eff_dns) {
        dns.ip.u_addr.ip4.addr = esp_ip4addr_aton(eff_dns);
        dns.ip.type = ESP_IPADDR_TYPE_V4;
        esp_netif_set_dns_info(lanNetif, ESP_NETIF_DNS_MAIN, &dns);
        ESP_LOGI(TAG, "AP DNS set to %s", eff_dns);
    } else if (esp_netif_get_dns_info(uplinkNetif, ESP_NETIF_DNS_MAIN, &dns) == ESP_OK) {
        esp_netif_set_dns_info(lanNetif, ESP_NETIF_DNS_MAIN, &dns);
        ESP_LOGI(TAG, "set dns to:" IPSTR, IP2STR(&(dns.ip.u_addr.ip4)));
    }

    // esp_netif just (re)set netif_default to the uplink on this GOT_IP. If
    // the VPN is up in route-all mode, restore the tunnel as the default
    // route so forwarded traffic keeps going through WireGuard across DHCP
    // lease renewals and uplink reconnects.
    vpn_reassert_default_route();

    // Initialize byte counter after getting IP (interface is ready)
    init_byte_counter();

    // Start SNTP time synchronization
    init_sntp_if_needed();

    // Re-resolve syslog server now that network is up
    syslog_notify_connected();

    // Start VPN connection if enabled
    if (vpn_enabled) {
        vpn_connect_task_start();
    }

    xEventGroupSetBits(wifi_event_group, WIFI_CONNECTED_BIT);
}

#if CONFIG_ETH_INTERFACE
/* Ethernet leads to the main network: as the WAN or as uplink of the bridge */
static bool eth_is_trunk(void)
{
    return sta_role == NET_ROLE_OFF;
}

static void eth_event_handler(void* arg, esp_event_base_t event_base,
                               int32_t event_id, void* event_data)
{
    if (event_base == ETH_EVENT) {
        if (event_id == ETHERNET_EVENT_CONNECTED) {
            ESP_LOGI(TAG, "Ethernet link up");
            if (eth_role == NET_ROLE_LAN) {
                net_bridge_port_up(BR_PORT_ETH);
            }
            if (eth_is_trunk()) {
                uplink_linked = true;
            }
        } else if (event_id == ETHERNET_EVENT_DISCONNECTED) {
            ESP_LOGI(TAG, "Ethernet link down");
            if (eth_role == NET_ROLE_LAN) {
                net_bridge_port_down(BR_PORT_ETH);
            }
            if (eth_is_trunk()) {
                uplink_down();
            }
        } else if (event_id == ETHERNET_EVENT_START) {
            ESP_LOGI(TAG, "Ethernet started");
        }
    }
}
#endif

/* The WAN interface or the bridge got an address */
static void uplink_ip_event_handler(void* arg, esp_event_base_t event_base,
                                    int32_t event_id, void* event_data)
{
    uplink_got_ip((ip_event_got_ip_t*) event_data);
}

#if WIFI_HAS_5GHZ
/**
 * Band-aware STA connection helper.
 *
 * When a band preference is configured (sta_band == STA_BAND_2G or STA_BAND_5G),
 * this function scans for the configured SSID, selects the best BSSID on the
 * preferred band, and sets it in the STA config before connecting.
 * Falls back to the other band if the preferred one is unavailable.
 *
 * When sta_band == STA_BAND_AUTO (or on non-5GHz chips) this just calls
 * esp_wifi_connect() directly.
 */
static esp_err_t wifi_connect_band_aware(void)
{
    if (sta_band == STA_BAND_AUTO || ssid == NULL || ssid[0] == '\0') {
        return esp_wifi_connect();
    }

    /* Targeted scan for our SSID only */
    wifi_scan_config_t scan_cfg = {
        .ssid = (uint8_t *)ssid,
        .bssid = NULL,
        .channel = 0,
        .show_hidden = true,
        .scan_type = WIFI_SCAN_TYPE_ACTIVE,
    };

    esp_err_t err = esp_wifi_scan_start(&scan_cfg, true);  /* blocking */
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "Band-aware scan failed (%s), falling back", esp_err_to_name(err));
        return esp_wifi_connect();
    }

    uint16_t ap_count = 0;
    esp_wifi_scan_get_ap_num(&ap_count);
    if (ap_count == 0) {
        ESP_LOGI(TAG, "No APs found for SSID '%s', connecting normally", ssid);
        return esp_wifi_connect();
    }

    wifi_ap_record_t *ap_list = malloc(sizeof(wifi_ap_record_t) * ap_count);
    if (ap_list == NULL) {
        return esp_wifi_connect();
    }
    esp_wifi_scan_get_ap_records(&ap_count, ap_list);

    /* Find best BSSID on preferred band, and best on any band as fallback */
    int best_preferred = -1;
    int best_fallback = -1;
    for (int i = 0; i < ap_count; i++) {
        bool is_5g = (ap_list[i].primary > 14);
        bool matches_pref = (sta_band == STA_BAND_5G) ? is_5g : !is_5g;

        if (matches_pref) {
            if (best_preferred < 0 || ap_list[i].rssi > ap_list[best_preferred].rssi)
                best_preferred = i;
        } else {
            if (best_fallback < 0 || ap_list[i].rssi > ap_list[best_fallback].rssi)
                best_fallback = i;
        }
    }

    int chosen = (best_preferred >= 0) ? best_preferred : best_fallback;
    if (chosen < 0) {
        free(ap_list);
        return esp_wifi_connect();
    }

    if (best_preferred < 0) {
        ESP_LOGW(TAG, "Preferred band (%s) unavailable, falling back to %s",
                 (sta_band == STA_BAND_5G) ? "5 GHz" : "2.4 GHz",
                 (sta_band == STA_BAND_5G) ? "2.4 GHz" : "5 GHz");
    }

    ESP_LOGI(TAG, "Connecting to BSSID %02X:%02X:%02X:%02X:%02X:%02X (ch %d, %s, %d dBm)",
             ap_list[chosen].bssid[0], ap_list[chosen].bssid[1],
             ap_list[chosen].bssid[2], ap_list[chosen].bssid[3],
             ap_list[chosen].bssid[4], ap_list[chosen].bssid[5],
             ap_list[chosen].primary,
             ap_list[chosen].primary > 14 ? "5 GHz" : "2.4 GHz",
             ap_list[chosen].rssi);

    /* Update STA config with the chosen BSSID */
    wifi_config_t sta_cfg;
    esp_wifi_get_config(WIFI_IF_STA, &sta_cfg);
    memcpy(sta_cfg.sta.bssid, ap_list[chosen].bssid, 6);
    sta_cfg.sta.bssid_set = true;
    sta_cfg.sta.channel = ap_list[chosen].primary;
    esp_wifi_set_config(WIFI_IF_STA, &sta_cfg);

    free(ap_list);
    return esp_wifi_connect();
}
#endif /* WIFI_HAS_5GHZ */

#if WIFI_HAS_5GHZ
/* Allow both bands. The WiFi chip keeps the band mode in its own flash, so it
 * may still be limited to one band by other firmware. Needs a started WiFi. */
static void wifi_enable_both_bands(void)
{
    wifi_band_mode_t band_mode = WIFI_BAND_MODE_AUTO;
    if (esp_wifi_get_band_mode(&band_mode) == ESP_OK && band_mode != WIFI_BAND_MODE_AUTO) {
        esp_err_t err = esp_wifi_set_band_mode(WIFI_BAND_MODE_AUTO);
        ESP_LOGW(TAG, "WiFi was limited to %s, enabling both bands: %s",
                 band_mode == WIFI_BAND_MODE_5G_ONLY ? "5 GHz" : "2.4 GHz", esp_err_to_name(err));
    }
}
#endif

static void sta_schedule_reconnect(void);

static void sta_connect(void)
{
#if WIFI_HAS_5GHZ
    esp_err_t err = wifi_connect_band_aware();
#else
    esp_err_t err = esp_wifi_connect();
#endif
    if (err != ESP_OK) {
        /* No disconnect event will follow that would trigger the next attempt */
        ESP_LOGW(TAG, "STA connect failed: %s", esp_err_to_name(err));
        sta_schedule_reconnect();
    }
}

static void sta_reconnect_timer_cb(void* arg)
{
    ESP_LOGI(TAG, "reconnect backoff expired (%"PRIu32" ms), attempting STA connect", sta_reconnect_delay_ms);
    sta_connect();
    /* Double the delay for next time, capped at max */
    if (sta_reconnect_delay_ms < STA_RECONNECT_MAX_MS) {
        sta_reconnect_delay_ms *= 2;
        if (sta_reconnect_delay_ms > STA_RECONNECT_MAX_MS) {
            sta_reconnect_delay_ms = STA_RECONNECT_MAX_MS;
        }
    }
}

static void sta_schedule_reconnect(void)
{
    /* Stop any pending reconnect timer before starting a new one */
    esp_timer_stop(sta_reconnect_timer);
    ESP_LOGI(TAG, "scheduling STA reconnect in %"PRIu32" ms", sta_reconnect_delay_ms);
    esp_timer_start_once(sta_reconnect_timer, (uint64_t)sta_reconnect_delay_ms * 1000);
}

static void wifi_event_handler(void* arg, esp_event_base_t event_base,
                                int32_t event_id, void* event_data)
{
    if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_START)
    {
#if WIFI_HAS_5GHZ
        wifi_enable_both_bands();
#endif
        sta_connect();
    }
    else if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_CONNECTED)
    {
        /* Reset backoff on successful connection */
        sta_reconnect_delay_ms = STA_RECONNECT_INITIAL_MS;
        esp_timer_stop(sta_reconnect_timer);
        uplink_linked = true;
        if (sta_role == NET_ROLE_LAN) {
            net_bridge_port_up(BR_PORT_STA);
        }
    }
    else if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_DISCONNECTED)
    {
        ESP_LOGI(TAG,"disconnected - retry to connect to the AP");
        if (sta_role == NET_ROLE_LAN) {
            net_bridge_port_down(BR_PORT_STA);
        }
        uplink_down();
        if (wifi_scan_active) {
            ESP_LOGI(TAG, "scan in progress - deferring reconnect");
        } else {
            sta_schedule_reconnect();
        }
    }
    else if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_SCAN_DONE)
    {
        if (wifi_scan_active) {
            /* Just clear the flag — don't reconnect here.
             * Reconnection is handled by the caller (CLI after reading results,
             * or the disconnect handler once wifi_scan_active is cleared). */
            wifi_scan_active = false;
            ESP_LOGI(TAG, "scan complete");
        }
    }
    else if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_AP_START)
    {
        ESP_LOGI(TAG, "AP started");
        if (net_lan_is_bridged()) {
            net_bridge_port_up(BR_PORT_AP);
            return;
        }
        // Initialize AP netif hooks now that interface is ready
        init_ap_netif_hooks();
        /* Re-enable NAPT on every AP start: covers the initial start and any
         * restart caused by the band-aware scan forcing a channel change. */
        if (ap_nat_enabled && my_ap_ip != 0)
            ip_napt_enable(my_ap_ip, 1);
    }
    else if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_AP_STOP)
    {
        if (net_lan_is_bridged()) {
            net_bridge_port_down(BR_PORT_AP);
        }
    }
    else if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_AP_STACONNECTED)
    {
        wifi_event_ap_staconnected_t* event = (wifi_event_ap_staconnected_t*) event_data;

        /* Check if this MAC is blacklisted (reservation with IP 0.0.0.0), or
         * unknown while "known clients only" is on */
        if (is_mac_blocked(event->mac)) {
            const char* name = lookup_device_name_by_mac(event->mac);
            ESP_LOGW(TAG, "Blocked client: %02X:%02X:%02X:%02X:%02X:%02X%s%s",
                     event->mac[0], event->mac[1], event->mac[2],
                     event->mac[3], event->mac[4], event->mac[5],
                     name ? " (" : "", name ? name : "");
            esp_wifi_deauth_sta(event->aid);
            return;
        }

        connect_count++;
        if (net_lan_is_bridged()) {
            net_bridge_ap_client(event->mac, true);
        }
        client_stats_on_connect(event->mac);

        /* Look up device name from DHCP reservations */
        const char* name = lookup_device_name_by_mac(event->mac);
        if (name) {
            ESP_LOGI(TAG, "Client connected: %02X:%02X:%02X:%02X:%02X:%02X (%s) - %d total",
                     event->mac[0], event->mac[1], event->mac[2],
                     event->mac[3], event->mac[4], event->mac[5],
                     name, connect_count);
        } else {
            ESP_LOGI(TAG, "Client connected: %02X:%02X:%02X:%02X:%02X:%02X - %d total",
                     event->mac[0], event->mac[1], event->mac[2],
                     event->mac[3], event->mac[4], event->mac[5],
                     connect_count);
        }
    }
    else if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_AP_STADISCONNECTED)
    {
        wifi_event_ap_stadisconnected_t* event = (wifi_event_ap_stadisconnected_t*) event_data;
        if (net_lan_is_bridged()) {
            net_bridge_ap_client(event->mac, false);
        }
        /* Blocked MACs are deauthed on connect without ever being counted, and
         * that deauth raises this event. Decrement only for clients that were
         * counted on connect — asking is_mac_blocked() here instead would miss
         * clients blocked (or made unknown) while connected. */
        if (client_stats_on_disconnect(event->mac) && connect_count > 0) {
            connect_count--;
        }

        /* Look up device name from DHCP reservations */
        const char* name = lookup_device_name_by_mac(event->mac);
        if (name) {
            ESP_LOGI(TAG, "Client disconnected: %02X:%02X:%02X:%02X:%02X:%02X (%s) - %d remain",
                     event->mac[0], event->mac[1], event->mac[2],
                     event->mac[3], event->mac[4], event->mac[5],
                     name, connect_count);
        } else {
            ESP_LOGI(TAG, "Client disconnected: %02X:%02X:%02X:%02X:%02X:%02X - %d remain",
                     event->mac[0], event->mac[1], event->mac[2],
                     event->mac[3], event->mac[4], event->mac[5],
                     connect_count);
        }
    }
}

#if CONFIG_ETH_INTERFACE
/* Start the AP (WiFi client off) and move it to the configured channel, if any.
 *
 * On dual-band chips the channel can't be part of the AP config: before the
 * start, esp_wifi_set_config() replaces a 5 GHz channel with channel 1, and
 * fails for a 2.4 GHz one if the band mode is still 5 GHz only. The AP therefore starts on auto, where it also
 * stays if the channel can't be used. */
static esp_err_t ap_wifi_start(void)
{
    esp_err_t err = esp_wifi_start();
#if WIFI_HAS_5GHZ
    if (err == ESP_OK) {
        wifi_enable_both_bands();
    }
    if (err == ESP_OK && ap_channel > 0) {
        /* The world-safe domain "01" does not allow an AP on 5 GHz */
        if (ap_channel > 14 && strcmp(wifi_country_code, "01") == 0) {
            ESP_LOGW(TAG, "AP channel %d needs a country code (set_wifi_country), using auto", ap_channel);
            return ESP_OK;
        }
        uint8_t actual = 0;
        wifi_second_chan_t second = WIFI_SECOND_CHAN_NONE;
        esp_err_t ch_err = esp_wifi_set_country_code(wifi_country_code, true);
        if (ch_err == ESP_OK) ch_err = esp_wifi_set_channel(ap_channel, WIFI_SECOND_CHAN_NONE);
        if (ch_err == ESP_OK) ch_err = esp_wifi_get_channel(&actual, &second);
        if (ch_err == ESP_OK && actual == ap_channel) {
            ESP_LOGI(TAG, "AP running on channel %d (%s)", actual, actual > 14 ? "5 GHz" : "2.4 GHz");
        } else {
            ESP_LOGW(TAG, "AP channel %d not available with country code %s (0x%x), using auto",
                     ap_channel, wifi_country_code, ch_err);
        }
    }
#endif
    return err;
}
#endif

void ap_set_enabled(bool enabled)
{
    if (enabled) {
#if CONFIG_ETH_INTERFACE
        if (sta_role == NET_ROLE_OFF) {
            ap_wifi_start();
        } else
#endif
        {
            esp_wifi_set_mode(WIFI_MODE_APSTA);
        }
        if (ap_nat_enabled && !net_is_bridge()) {
            ip_napt_enable(my_ap_ip, 1);
            /* Portmaps restored while NAPT was off were dropped; re-add them */
            delete_portmap_tab();
            apply_portmap_tab();
        }
    } else {
        connect_count = 0;
        if (sta_role == NET_ROLE_OFF) {
            esp_wifi_stop();
        } else {
            esp_wifi_set_mode(WIFI_MODE_STA);
        }
    }
    ap_disabled = !enabled;
    set_config_param_int("ap_disabled", ap_disabled ? 1 : 0);
    ESP_LOGI(TAG, "AP interface %s", enabled ? "enabled" : "disabled");
}

static wifi_auth_mode_t get_ap_authmode(void)
{
    switch (ap_authmode) {
        case 1: return WIFI_AUTH_WPA2_PSK;
        case 2: return WIFI_AUTH_WPA3_PSK;
        default: return WIFI_AUTH_WPA2_WPA3_PSK;
    }
}

#if CONFIG_ETH_INTERFACE
/* Install the Ethernet driver and attach it to the bridge or to a new ethNetif.
 * esp_eth_start() brings it up. */
static void eth_init(bool bridged)
{
#if CONFIG_ETH_USES_SPI
    spi_bus_config_t bus_cfg = {
        .miso_io_num = CONFIG_ETH_SPI_MISO_GPIO,
        .mosi_io_num = CONFIG_ETH_SPI_MOSI_GPIO,
        .sclk_io_num = CONFIG_ETH_SPI_SCLK_GPIO,
        .quadwp_io_num = -1,
        .quadhd_io_num = -1,
    };
    ESP_ERROR_CHECK(spi_bus_initialize(SPI2_HOST, &bus_cfg, SPI_DMA_CH_AUTO));

    spi_device_interface_config_t dev_cfg = {
        .mode = 0,
        .clock_speed_hz = CONFIG_ETH_SPI_CLOCK_MHZ * 1000 * 1000,
        .spics_io_num = CONFIG_ETH_SPI_CS_GPIO,
        .queue_size = 20,
    };
#if CONFIG_ETH_PHY_TYPE_DM9051
    eth_dm9051_config_t spi_eth_config = ETH_DM9051_DEFAULT_CONFIG(SPI2_HOST, &dev_cfg);
    dm9051_spi_install(&spi_eth_config);
#else
    eth_w5500_config_t spi_eth_config = ETH_W5500_DEFAULT_CONFIG(SPI2_HOST, &dev_cfg);
#endif
    spi_eth_config.int_gpio_num = CONFIG_ETH_SPI_INT_GPIO;
#if CONFIG_ETH_SPI_INT_GPIO >= 0
    esp_err_t isr_err = gpio_install_isr_service(0);
    if (isr_err != ESP_ERR_INVALID_STATE) {  // Already installed is fine
        ESP_ERROR_CHECK(isr_err);
    }
#else
    spi_eth_config.poll_period_ms = CONFIG_ETH_SPI_POLL_MS;
#endif
    eth_mac_config_t mac_config = ETH_MAC_DEFAULT_CONFIG();
    if (bridged) {
        mac_config.rx_task_stack_size = 6144;   // Forwards, filters and captures frames
    }

    eth_phy_config_t phy_config = ETH_PHY_DEFAULT_CONFIG();
    phy_config.reset_gpio_num = CONFIG_ETH_PHY_RESET_GPIO;
#if CONFIG_ETH_PHY_TYPE_DM9051
    phy_config.phy_addr = 1;    // Internal PHY, fixed address
    esp_eth_mac_t *eth_mac = esp_eth_mac_new_dm9051(&spi_eth_config, &mac_config);
    esp_eth_phy_t *phy = esp_eth_phy_new_dm9051(&phy_config);
#else
    esp_eth_mac_t *eth_mac = esp_eth_mac_new_w5500(&spi_eth_config, &mac_config);
    esp_eth_phy_t *phy = esp_eth_phy_new_w5500(&phy_config);
#endif
#else
    // Power on the PHY before EMAC init (e.g. GPIO16 on WT32-ETH01)
#if CONFIG_ETH_PHY_POWER_GPIO >= 0
    gpio_config_t phy_power_cfg = {
        .pin_bit_mask = (1ULL << CONFIG_ETH_PHY_POWER_GPIO),
        .mode = GPIO_MODE_OUTPUT,
    };
    gpio_config(&phy_power_cfg);
    gpio_set_level(CONFIG_ETH_PHY_POWER_GPIO, 1);
    vTaskDelay(pdMS_TO_TICKS(20));  // Let PHY power stabilize
#endif

    eth_mac_config_t mac_config = ETH_MAC_DEFAULT_CONFIG();
    if (bridged) {
        mac_config.rx_task_stack_size = 6144;   // Forwards, filters and captures frames
    }
    eth_esp32_emac_config_t emac_config = ETH_ESP32_EMAC_DEFAULT_CONFIG();
    emac_config.smi_gpio.mdc_num = CONFIG_ETH_MDC_GPIO;
    emac_config.smi_gpio.mdio_num = CONFIG_ETH_MDIO_GPIO;
#if defined(CONFIG_ETH_RMII_CLK_OUTPUT_GPIO) && CONFIG_ETH_RMII_CLK_OUTPUT_GPIO >= 0
    emac_config.clock_config.rmii.clock_mode = EMAC_CLK_OUT;
    emac_config.clock_config.rmii.clock_gpio = CONFIG_ETH_RMII_CLK_OUTPUT_GPIO;
#endif
    esp_eth_mac_t *eth_mac = esp_eth_mac_new_esp32(&emac_config, &mac_config);

    eth_phy_config_t phy_config = ETH_PHY_DEFAULT_CONFIG();
    phy_config.phy_addr = CONFIG_ETH_PHY_ADDR;
    phy_config.reset_gpio_num = CONFIG_ETH_PHY_RESET_GPIO;  // -1 on boards that only have the power GPIO above
#if CONFIG_ETH_PHY_TYPE_IP101
    esp_eth_phy_t *phy = esp_eth_phy_new_ip101(&phy_config);
#else
    esp_eth_phy_t *phy = esp_eth_phy_new_lan87xx(&phy_config);
#endif
#endif

    esp_eth_config_t config = ETH_DEFAULT_CONFIG(eth_mac, phy);
    esp_err_t err = esp_eth_driver_install(&config, &eth_handle);
    if (err != ESP_OK) {
        // Keep running without Ethernet, so the board stays reachable over the AP
        ESP_LOGE(TAG, "Ethernet driver install failed: %s", esp_err_to_name(err));
        eth_handle = NULL;
    }
#if CONFIG_ETH_USES_SPI
    if (eth_handle != NULL) {
        // The W5500 has no address of its own, the DM9051 only with an EEPROM
        uint8_t eth_addr[6];
        ESP_ERROR_CHECK(esp_read_mac(eth_addr, ESP_MAC_ETH));
        ESP_ERROR_CHECK(esp_eth_ioctl(eth_handle, ETH_CMD_S_MAC_ADDR, eth_addr));
#if CONFIG_ETH_PHY_TYPE_DM9051
        // Frames arrive faster than SPI takes them: have the switch pause instead of
        // overflowing the 13 KB receive buffer. The driver reads the flag as uint32_t.
        uint32_t flow_ctrl = true;
        ESP_ERROR_CHECK(esp_eth_ioctl(eth_handle, ETH_CMD_S_FLOW_CTRL, &flow_ctrl));
#endif
    }
#endif

    if (bridged) {
        if (eth_handle != NULL) {
            net_bridge_attach_eth(eth_handle);
        }
    } else {
        esp_netif_config_t netif_cfg = ESP_NETIF_DEFAULT_ETH();
        ethNetif = esp_netif_new(&netif_cfg);
        if (eth_handle != NULL) {
            esp_netif_attach(ethNetif, esp_eth_new_netif_glue(eth_handle));
        }
    }

    ESP_ERROR_CHECK(esp_event_handler_register(ETH_EVENT, ESP_EVENT_ANY_ID, &eth_event_handler, NULL));
}
#endif

/* Hostname and static address of the WAN interface */
static void uplink_configure(void)
{
    // Set DHCP client hostname (Option 12)
    esp_netif_set_hostname(uplinkNetif, hostname);

    if (strlen(static_ip) == 0 || strlen(subnet_mask) == 0 || strlen(gateway_addr) == 0) {
        return;
    }
    if (uplink_is_sta() && strlen(ssid) == 0) {
        return;
    }
    has_static_ip = true;
    esp_netif_ip_info_t ip_info;
    ip_info.ip.addr = esp_ip4addr_aton(static_ip);
    ip_info.gw.addr = esp_ip4addr_aton(gateway_addr);
    ip_info.netmask.addr = esp_ip4addr_aton(subnet_mask);
    esp_netif_dhcpc_stop(uplinkNetif); // Don't run a DHCP client
    esp_netif_set_ip_info(uplinkNetif, &ip_info);
    apply_portmap_tab();
    // No DHCP to supply DNS — set it explicitly
    esp_netif_dns_info_t static_dns = {};
    const char *eff_dns = effective_ap_dns();
    const char *dns_src = eff_dns ? eff_dns : DEFAULT_DNS;
    static_dns.ip.u_addr.ip4.addr = esp_ip4addr_aton(dns_src);
    static_dns.ip.type = ESP_IPADDR_TYPE_V4;
    esp_netif_set_dns_info(uplinkNetif, ESP_NETIF_DNS_MAIN, &static_dns);
    ESP_LOGI(TAG, "Static IP: DNS set to %s", dns_src);
}

/* Credentials, MAC and WPA2-Enterprise settings of the WiFi client */
static void sta_configure(void)
{
    if (strlen(ssid) == 0) {
        return;
    }
    wifi_config_t wifi_config = { 0 };
    //Set SSID
    strlcpy((char*)wifi_config.sta.ssid, ssid, sizeof(wifi_config.sta.ssid));
    //Set password
    if(strlen(ent_username) == 0) {
        ESP_LOGI(TAG, "STA regular connection");
        strlcpy((char*)wifi_config.sta.password, passwd, sizeof(wifi_config.sta.password));
    }
    ESP_ERROR_CHECK(esp_wifi_set_config(ESP_IF_WIFI_STA, &wifi_config) );
    if(strlen(ent_username) != 0) {
        ESP_LOGI(TAG, "STA enterprise connection");
        if(strlen(ent_identity) != 0) {
            esp_eap_client_set_identity((uint8_t *)ent_identity, strlen(ent_identity));
        } else {
            esp_eap_client_set_identity((uint8_t *)ent_username, strlen(ent_username));
        }
        esp_eap_client_set_username((uint8_t *)ent_username, strlen(ent_username));
        esp_eap_client_set_password((uint8_t *)passwd, strlen(passwd));

        // Set TTLS phase 2 method
        if (ttls_phase2 >= 0 && ttls_phase2 <= 3) {
            esp_eap_client_set_ttls_phase2_method(ttls_phase2);
        }

        // Use CA certificate bundle for server validation
#ifdef CONFIG_MBEDTLS_CERTIFICATE_BUNDLE
        if (use_cert_bundle) {
            esp_eap_client_use_default_cert_bundle(true);
        }
#endif

        // Disable certificate time check
        if (disable_time_check) {
            esp_eap_client_set_disable_time_check(true);
        }

        esp_wifi_sta_enterprise_enable();
    }

    if (mac != NULL) {
        ESP_ERROR_CHECK(esp_wifi_set_mac(ESP_IF_WIFI_STA, mac));
    }
}

/* Address, DHCP server and DNS of the LAN */
static void lan_configure(void)
{
    my_ap_ip = esp_ip4addr_aton(ap_ip);

    esp_netif_ip_info_t ipInfo_ap;
    ipInfo_ap.ip.addr = my_ap_ip;
    ipInfo_ap.gw.addr = my_ap_ip;
    esp_netif_set_ip4_addr(&ipInfo_ap.netmask, 255,255,255,0);
    esp_netif_dhcps_stop(lanNetif); // stop before setting ip
    esp_netif_set_ip_info(lanNetif, &ipInfo_ap);
    esp_netif_dhcps_start(lanNetif);

    // Enable DNS (offer) for dhcp server
    dhcps_offer_t dhcps_dns_value = OFFER_DNS;
    esp_netif_dhcps_option(lanNetif,ESP_NETIF_OP_SET, ESP_NETIF_DOMAIN_NAME_SERVER, &dhcps_dns_value, sizeof(dhcps_dns_value));

    // Set DNS server address for DHCP clients.
    // When no STA is configured, point clients at the AP itself so the
    // captive-portal DNS server (if started, see start_webserver) can
    // intercept all queries.
    esp_netif_dns_info_t dnsserver;
    if (uplink_is_eth() || strlen(ssid) > 0) {
        const char *eff_dns = effective_ap_dns();
        const char *dns_src = eff_dns ? eff_dns : "1.1.1.1";
        dnsserver.ip.u_addr.ip4.addr = esp_ip4addr_aton(dns_src);
    } else {
        dnsserver.ip.u_addr.ip4.addr = my_ap_ip;
    }
    dnsserver.ip.type = ESP_IPADDR_TYPE_V4;
    esp_netif_set_dns_info(lanNetif, ESP_NETIF_DNS_MAIN, &dnsserver);
}

/* Address of the device in the bridged network */
static void get_bridge_mac(uint8_t out[6])
{
    if (sta_role == NET_ROLE_LAN) {
        // The only address the WiFi client can use
        ESP_ERROR_CHECK(esp_wifi_get_mac(WIFI_IF_STA, out));
        return;
    }
#if CONFIG_ETH_INTERFACE
    if (net_is_bridge() && eth_handle != NULL &&
        esp_eth_ioctl(eth_handle, ETH_CMD_G_MAC_ADDR, out) == ESP_OK) {
        return;
    }
#endif
    if (esp_wifi_get_mac(WIFI_IF_AP, out) != ESP_OK) {
        ESP_ERROR_CHECK(esp_read_mac(out, ESP_MAC_WIFI_SOFTAP));
    }
}

/* Create and start the interfaces according to their roles */
static void network_init(void)
{
    const bool sta_active = (sta_role != NET_ROLE_OFF);

    wifi_event_group = xEventGroupCreate();

    esp_netif_init();
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    if (net_is_bridge()) {
        uplinkNetif = net_bridge_create();
    } else {
        lanNetif = net_lan_is_bridged() ? net_bridge_create() : esp_netif_create_default_wifi_ap();
    }
    if (uplink_is_sta()) {
        wifiSTA = uplinkNetif = esp_netif_create_default_wifi_sta();
    }
#if CONFIG_ETH_INTERFACE
    if (eth_role != NET_ROLE_OFF) {
        eth_init(eth_role == NET_ROLE_LAN);
    }
    if (uplink_is_eth()) {
        uplinkNetif = ethNetif;
    }
#endif
    uplink_configure();
    if (lanNetif != NULL) {
        lan_configure();
    }

    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, &wifi_event_handler, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, uplink_is_sta() ? IP_EVENT_STA_GOT_IP : IP_EVENT_ETH_GOT_IP,
                                               &uplink_ip_event_handler, NULL));

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    /* By default the WiFi client sleeps between beacons of its access point, which
     * delays everything towards our own clients by up to 100 ms */
    ESP_ERROR_CHECK_WITHOUT_ABORT(esp_wifi_set_ps(WIFI_PS_NONE));

    wifi_config_t ap_config = {
        .ap = {
            .channel = 0,
            .authmode = get_ap_authmode(),
            .ssid_hidden = ap_ssid_hidden,
            .max_connection = AP_MAX_CONNECTIONS,
            .beacon_interval = 100,
        }
    };
#if CONFIG_ETH_INTERFACE && !WIFI_HAS_5GHZ
    if (!sta_active) {
        ap_config.ap.channel = ap_channel;  // Dual-band chips: see ap_wifi_start()
    }
#endif
    strlcpy((char*)ap_config.ap.ssid, ap_ssid, sizeof(ap_config.ap.ssid));
    if (strlen(ap_passwd) < 8) {
        ap_config.ap.authmode = WIFI_AUTH_OPEN;
    } else {
        strlcpy((char*)ap_config.ap.password, ap_passwd, sizeof(ap_config.ap.password));
    }

    // With the WiFi client, always use APSTA mode so scanning works even
    // without an uplink configured
    wifi_mode_t mode = !sta_active ? WIFI_MODE_AP : ap_disabled ? WIFI_MODE_STA : WIFI_MODE_APSTA;
    ESP_ERROR_CHECK(esp_wifi_set_mode(mode));

    if (sta_active) {
        sta_configure();
    }
    if (mode != WIFI_MODE_STA) {
        ESP_ERROR_CHECK(esp_wifi_set_config(ESP_IF_WIFI_AP, &ap_config));
        if (ap_mac != NULL) {
            ESP_ERROR_CHECK(esp_wifi_set_mac(ESP_IF_WIFI_AP, ap_mac));
        }
    }

    if (net_lan_is_bridged()) {
        uint8_t bridge_mac[6];
        get_bridge_mac(bridge_mac);
        net_bridge_start(bridge_mac);
        if (lanNetif != NULL) {
            init_ap_netif_hooks();
        }
    }

    if (sta_active) {
        ESP_ERROR_CHECK(esp_wifi_start());
    }
#if CONFIG_ETH_INTERFACE
    else if (!ap_disabled) {
        ESP_ERROR_CHECK(ap_wifi_start());
    } else {
        ESP_LOGI(TAG, "AP interface disabled at boot");
    }
    if (eth_handle != NULL) {
        ESP_ERROR_CHECK(esp_eth_start(eth_handle));
    }
#endif

    if (sta_active && strlen(ssid) > 0) {
        ESP_LOGI(TAG, "connect to ap SSID: %s ", ssid);
    }
    ESP_LOGI(TAG, "Network initialized: %s", net_mode_name(sta_role, eth_role));
}

char* param_set_default(const char* def_val) {
    char * retval = malloc(strlen(def_val)+1);
    if (retval == NULL) {
        ESP_LOGE(TAG, "Failed to allocate memory for default parameter");
        return NULL;
    }
    strcpy(retval, def_val);
    return retval;
}

/* Antenna (RF) switch control.
 *
 * Boards with both an on-board and an external antenna route the RF path
 * through a switch that is driven by a GPIO: the Waveshare ESP32-C5-Zero uses
 * GPIO 26 (low = on-board, high = external IPEX-1), the XIAO ESP32-C6 uses
 * GPIO 14 for the selection plus GPIO 3 to enable the switch.  Both pin
 * numbers are configuration, not compile-time constants, so any board with
 * such a switch can be driven from the console or the web UI. */
esp_err_t antenna_switch_apply(void)
{
    if (antenna_gpio < 0) {
        return ESP_OK;
    }
    if (!GPIO_IS_VALID_OUTPUT_GPIO(antenna_gpio)) {
        ESP_LOGE(TAG, "Antenna switch: GPIO%d is not usable as output", antenna_gpio);
        return ESP_ERR_INVALID_ARG;
    }

    if (antenna_en_gpio >= 0) {
        if (!GPIO_IS_VALID_OUTPUT_GPIO(antenna_en_gpio)) {
            ESP_LOGE(TAG, "Antenna switch: enable GPIO%d is not usable as output",
                     antenna_en_gpio);
            return ESP_ERR_INVALID_ARG;
        }
        gpio_reset_pin((gpio_num_t)antenna_en_gpio);
        gpio_set_direction((gpio_num_t)antenna_en_gpio, GPIO_MODE_OUTPUT);
        gpio_set_level((gpio_num_t)antenna_en_gpio, 0);  // Active-low: power the RF switch
        vTaskDelay(pdMS_TO_TICKS(10));
    }

    gpio_reset_pin((gpio_num_t)antenna_gpio);
    gpio_set_direction((gpio_num_t)antenna_gpio, GPIO_MODE_OUTPUT);
    gpio_set_level((gpio_num_t)antenna_gpio, antenna_state);

    ESP_LOGI(TAG, "Antenna switch: GPIO%d = %d (%s antenna)",
             antenna_gpio, antenna_state,
             antenna_state ? "external" : "on-board");
    return ESP_OK;
}

esp_err_t antenna_switch_set(int gpio, int state, int en_gpio)
{
    if (gpio >= 0 && !GPIO_IS_VALID_OUTPUT_GPIO(gpio)) {
        return ESP_ERR_INVALID_ARG;
    }
    if (gpio >= 0 && en_gpio >= 0 && !GPIO_IS_VALID_OUTPUT_GPIO(en_gpio)) {
        return ESP_ERR_INVALID_ARG;
    }
    if (gpio >= 0 && gpio == en_gpio) {
        return ESP_ERR_INVALID_ARG;
    }

    if (gpio < 0) {
        gpio = -1;
        en_gpio = -1;
    }
    if (en_gpio < 0) {
        en_gpio = -1;
    }

    /* Hand any pin we were driving but no longer use back to its default state */
    if (antenna_gpio >= 0 && antenna_gpio != gpio && antenna_gpio != en_gpio) {
        gpio_reset_pin((gpio_num_t)antenna_gpio);
    }
    if (antenna_en_gpio >= 0 && antenna_en_gpio != gpio && antenna_en_gpio != en_gpio) {
        gpio_reset_pin((gpio_num_t)antenna_en_gpio);
    }

    antenna_gpio = gpio;
    antenna_en_gpio = en_gpio;
    antenna_state = (state != 0) ? 1 : 0;

    esp_err_t err = set_config_param_int("ant_gpio", antenna_gpio);
    if (err == ESP_OK) {
        err = set_config_param_int("ant_en", antenna_en_gpio);
    }
    if (err == ESP_OK) {
        err = set_config_param_int("ant_sel", antenna_state);
    }
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Antenna switch: failed to save settings: %s", esp_err_to_name(err));
        return err;
    }

    return antenna_switch_apply();
}

void app_main(void)
{
    initialize_nvs();
    load_log_level();  // Apply saved log level early

    /* Restore timezone from NVS */
    {
        char *tz = NULL;
        if (get_config_param_str("tz", &tz) == ESP_OK && tz[0] != '\0') {
            setenv("TZ", tz, 1);
            tzset();
            ESP_LOGI(TAG, "Timezone set to: %s", tz);
        }
        free(tz);
    }

    /* OTA rollback support: confirm the running firmware is valid */
    const esp_partition_t *running = esp_ota_get_running_partition();
    esp_ota_img_states_t ota_state;
    if (esp_ota_get_state_partition(running, &ota_state) == ESP_OK) {
        if (ota_state == ESP_OTA_IMG_PENDING_VERIFY) {
            ESP_LOGI(TAG, "OTA: confirming new firmware on partition '%s'", running->label);
            esp_ota_mark_app_valid_cancel_rollback();
        }
    }

#if CONFIG_STORE_HISTORY
    initialize_filesystem();
    ESP_LOGI(TAG, "Command history enabled");
#else
    erase_stale_history();
    ESP_LOGI(TAG, "Command history disabled");
#endif

    get_config_param_blob("mac", &mac, 6);
    get_config_param_str("ssid", &ssid);
    if (ssid == NULL) {
        ssid = param_set_default("");
    }
    net_roles_load(ssid[0] != '\0');
    get_config_param_str("ent_username", &ent_username);
    if (ent_username == NULL) {
        ent_username = param_set_default("");
    }
    get_config_param_str("ent_identity", &ent_identity);
    if (ent_identity == NULL) {
        ent_identity = param_set_default("");
    }
    get_config_param_str("passwd", &passwd);
    if (passwd == NULL) {
        passwd = param_set_default("");
    }
    get_config_param_str("static_ip", &static_ip);
    if (static_ip == NULL) {
        static_ip = param_set_default("");
    }
    get_config_param_str("subnet_mask", &subnet_mask);
    if (subnet_mask == NULL) {
        subnet_mask = param_set_default("");
    }
    get_config_param_str("gateway_addr", &gateway_addr);
    if (gateway_addr == NULL) {
        gateway_addr = param_set_default("");
    }
    get_config_param_blob("ap_mac", &ap_mac, 6);
    get_config_param_str("ap_ssid", &ap_ssid);
    if (ap_ssid == NULL) {
        ap_ssid = param_set_default("ESP32_NAT_Router");
    }
    get_config_param_str("ap_passwd", &ap_passwd);
    if (ap_passwd == NULL) {
        ap_passwd = param_set_default("");
    }
    get_config_param_str("ap_ip", &ap_ip);
    if (ap_ip == NULL) {
        ap_ip = param_set_default(DEFAULT_AP_IP);
    }
    get_config_param_str("ap_dns", &ap_dns);
    if (ap_dns == NULL) {
        ap_dns = param_set_default("");
    }
    get_config_param_str("hostname", &hostname);
    if (hostname == NULL || hostname[0] == '\0') {            
        free(hostname);                                       
        hostname = param_set_default(DEFAULT_HOSTNAME);
    }

    get_portmap_tab();
    get_dhcp_reservations();
    load_acl_rules();

    // Load LED GPIO setting from NVS (default -1 = disabled)
    int led_gpio_setting = -1;
    if (get_config_param_int("led_gpio", &led_gpio_setting) == ESP_OK) {
        led_gpio = led_gpio_setting;
    }
    // led_gpio remains -1 (disabled) if not set in NVS

    // Load LED low-active setting from NVS (default 0 = active-high)
    int led_lowactive_setting = 0;
    if (get_config_param_int("led_low", &led_lowactive_setting) == ESP_OK) {
        led_lowactive = (led_lowactive_setting != 0) ? 1 : 0;
    }
    if (led_lowactive) {
        ESP_LOGI(TAG, "LED low-active mode enabled");
    }

    // Load addressable LED strip GPIO from NVS (default -1 = disabled)
    int led_strip_gpio_setting = -1;
    if (get_config_param_int("ls_gpio", &led_strip_gpio_setting) == ESP_OK) {
        led_strip_gpio = led_strip_gpio_setting;
    }

    // Antenna (RF) switch: select pin, optional enable pin and the selected
    // antenna. Disabled (GPIO -1) unless configured, so untouched boards keep
    // every pin free.
    int ant_gpio_setting = -1;
    if (get_config_param_int("ant_gpio", &ant_gpio_setting) == ESP_OK) {
        antenna_gpio = ant_gpio_setting;

        int ant_en_setting = -1;
        get_config_param_int("ant_en", &ant_en_setting);
        antenna_en_gpio = ant_en_setting;

        int ant_sel_setting = 0;
        get_config_param_int("ant_sel", &ant_sel_setting);
        antenna_state = (ant_sel_setting != 0) ? 1 : 0;
    }
#if defined(CONFIG_IDF_TARGET_ESP32C6)
    else {
        // Legacy XIAO ESP32-C6 key: GPIO3 enables the switch, GPIO14 selects
        int rf_switch_setting = 0;
        if (get_config_param_int("rf_switch", &rf_switch_setting) == ESP_OK && rf_switch_setting) {
            antenna_gpio = 14;
            antenna_en_gpio = 3;
            antenna_state = 1;
        }
    }
#endif
    antenna_switch_apply();

    // Load per-client stats enabled flag from NVS (default 0 = disabled)
    int cstats_setting = 0;
    if (get_config_param_int("cstats_en", &cstats_setting) == ESP_OK) {
        client_stats_enabled = (cstats_setting != 0);
    }
    if (client_stats_enabled) {
        ESP_LOGI(TAG, "Per-client stats enabled");
    }

    // Load TTL override setting from NVS (default 0 = disabled)
    int ttl_setting = 0;
    if (get_config_param_int("sta_ttl", &ttl_setting) == ESP_OK) {
        if (ttl_setting >= 0 && ttl_setting <= 255) {
            sta_ttl_override = (uint8_t)ttl_setting;
        }
    }
    if (sta_ttl_override > 0) {
        ESP_LOGI(TAG, "TTL override enabled: %d", sta_ttl_override);
    }

    // Load reconnect watchdog timeout from NVS (default 0 = disabled)
    int wd_setting = 0;
    if (get_config_param_int("wd_s", &wd_setting) == ESP_OK && wd_setting >= 0 && wd_setting <= 65535) {
        reconnect_watchdog_s = (uint16_t)wd_setting;
    }
    if (reconnect_watchdog_s > 0) {
        ESP_LOGI(TAG, "Reconnect watchdog: %d s", reconnect_watchdog_s);
    }

    // Load AP disabled setting from NVS (default 0 = enabled)
    int ap_disabled_setting = 0;
    if (get_config_param_int("ap_disabled", &ap_disabled_setting) == ESP_OK) {
        ap_disabled = (ap_disabled_setting != 0);
    }
    if (ap_disabled) {
        ESP_LOGI(TAG, "AP interface disabled (NVS)");
    }

    // Load AP NAT setting from NVS (default 1 = NAT enabled)
    int ap_nat_setting = 1;
    if (get_config_param_int("ap_nat", &ap_nat_setting) == ESP_OK) {
        ap_nat_enabled = (ap_nat_setting != 0) ? 1 : 0;
    }
    if (!ap_nat_enabled) {
        ESP_LOGI(TAG, "AP NAT disabled (routed mode)");
    }

    // Load AP SSID hidden setting from NVS (default 0 = visible)
    int hidden_setting = 0;
    if (get_config_param_int("ap_hidden", &hidden_setting) == ESP_OK) {
        ap_ssid_hidden = (hidden_setting != 0) ? 1 : 0;
    }
    if (ap_ssid_hidden) {
        ESP_LOGI(TAG, "AP SSID hidden enabled");
    }

    // Load "known clients only" setting from NVS (default 0 = all clients allowed)
    int known_only_setting = 0;
    if (get_config_param_int("ap_known_only", &known_only_setting) == ESP_OK) {
        ap_known_only = (known_only_setting != 0) ? 1 : 0;
    }
    if (ap_known_only) {
        ESP_LOGI(TAG, "AP known clients only enabled");
    }

    // Load AP auth mode from NVS (default 0 = WPA2/WPA3)
    int authmode_setting = 0;
    if (get_config_param_int("ap_authmode", &authmode_setting) == ESP_OK) {
        if (authmode_setting >= 0 && authmode_setting <= 2) {
            ap_authmode = (uint8_t)authmode_setting;
        }
    }
    if (ap_authmode > 0) {
        ESP_LOGI(TAG, "AP auth mode: %s", ap_authmode == 1 ? "WPA2" : "WPA3");
    }

#if CONFIG_ETH_INTERFACE
    // Load AP channel setting from NVS (default 0 = auto)
    int channel_setting = 0;
    if (get_config_param_int("ap_channel", &channel_setting) == ESP_OK) {
        if (ap_channel_is_valid(channel_setting)) ap_channel = (uint8_t)channel_setting;
    }
    if (ap_channel > 0) {
        ESP_LOGI(TAG, "AP WiFi channel: %d", ap_channel);
    }
#endif

    // Load WiFi country code from NVS (default "01" = world-safe)
    char *saved_cc = NULL;
    if (get_config_param_str("wifi_cc", &saved_cc) == ESP_OK && saved_cc != NULL) {
        if (strlen(saved_cc) == 2) {
            wifi_country_code[0] = saved_cc[0];
            wifi_country_code[1] = saved_cc[1];
            wifi_country_code[2] = '\0';
        }
        free(saved_cc);
    }
    ESP_LOGI(TAG, "WiFi country code: %s", wifi_country_code);

#if WIFI_HAS_5GHZ
    // Load STA band preference from NVS (default 0 = auto)
    int sta_band_setting = STA_BAND_AUTO;
    if (get_config_param_int("sta_band", &sta_band_setting) == ESP_OK) {
        if (sta_band_setting >= STA_BAND_AUTO && sta_band_setting <= STA_BAND_5G) {
            sta_band = (uint8_t)sta_band_setting;
        }
    }
    if (sta_band != STA_BAND_AUTO) {
        ESP_LOGI(TAG, "STA band preference: %s", sta_band == STA_BAND_2G ? "2.4 GHz" : "5 GHz");
    }
#endif

    // Load WPA2-Enterprise settings from NVS (defaults: 0)
    int eap_setting = 0;
    if (get_config_param_int("eap_method", &eap_setting) == ESP_OK) {
        eap_method = (int32_t)eap_setting;
    }
    int phase2_setting = 0;
    if (get_config_param_int("ttls_phase2", &phase2_setting) == ESP_OK) {
        ttls_phase2 = (int32_t)phase2_setting;
    }
    int cert_bundle_setting = 0;
    if (get_config_param_int("cert_bundle", &cert_bundle_setting) == ESP_OK) {
        use_cert_bundle = (int32_t)cert_bundle_setting;
    }
    int time_check_setting = 0;
    if (get_config_param_int("no_time_chk", &time_check_setting) == ESP_OK) {
        disable_time_check = (int32_t)time_check_setting;
    }

    // Load WireGuard VPN settings from NVS
    int vpn_setting = 0;
    if (get_config_param_int("vpn_enabled", &vpn_setting) == ESP_OK) {
        vpn_enabled = (int32_t)vpn_setting;
    }
    get_config_param_str("vpn_privkey", &vpn_private_key);
    if (vpn_private_key == NULL) vpn_private_key = param_set_default("");
    get_config_param_str("vpn_pubkey", &vpn_public_key);
    if (vpn_public_key == NULL) vpn_public_key = param_set_default("");
    get_config_param_str("vpn_psk", &vpn_preshared_key);
    if (vpn_preshared_key == NULL) vpn_preshared_key = param_set_default("");
    get_config_param_str("vpn_endpoint", &vpn_endpoint);
    if (vpn_endpoint == NULL) vpn_endpoint = param_set_default("");
    int vpn_port_setting = 51820;
    if (get_config_param_int("vpn_port", &vpn_port_setting) == ESP_OK) {
        vpn_port = (int32_t)vpn_port_setting;
    }
    get_config_param_str("vpn_ip", &vpn_address);
    if (vpn_address == NULL) vpn_address = param_set_default("");
    get_config_param_str("vpn_mask", &vpn_netmask);
    if (vpn_netmask == NULL) vpn_netmask = param_set_default("255.255.255.0");
    get_config_param_str("vpn_dns", &vpn_dns);
    if (vpn_dns == NULL) vpn_dns = param_set_default("");
    int vpn_ka_setting = 0;
    if (get_config_param_int("vpn_ka", &vpn_ka_setting) == ESP_OK) {
        vpn_keepalive = (int32_t)vpn_ka_setting;
    }
    int vpn_mtu_setting = VPN_MTU_DEFAULT;
    if (get_config_param_int("vpn_mtu", &vpn_mtu_setting) == ESP_OK) {
        if (vpn_mtu_setting < VPN_MTU_MIN) vpn_mtu_setting = VPN_MTU_MIN;
        if (vpn_mtu_setting > VPN_MTU_MAX) vpn_mtu_setting = VPN_MTU_MAX;
        vpn_mtu = (int32_t)vpn_mtu_setting;
    }
    int vpn_ks_setting = 1;  // Default on
    if (get_config_param_int("vpn_ks", &vpn_ks_setting) == ESP_OK) {
        vpn_killswitch = (int32_t)vpn_ks_setting;
    }
    int vpn_rall_setting = 1;  // Default: route all through VPN
    if (get_config_param_int("vpn_rall", &vpn_rall_setting) == ESP_OK) {
        vpn_route_all = (int32_t)vpn_rall_setting;
    }
    // Cache VPN subnet for kill switch packet filtering
    if (vpn_address && vpn_address[0]) {
        ip_addr_t addr, mask;
        if (ipaddr_aton(vpn_address, &addr) && ipaddr_aton(
                (vpn_netmask && vpn_netmask[0]) ? vpn_netmask : "255.255.255.0", &mask)) {
            vpn_set_subnet(ip_2_ip4(&addr)->addr & ip_2_ip4(&mask)->addr,
                           ip_2_ip4(&mask)->addr);
        }
    }
    // Pre-set MSS/PMTU when VPN is enabled (before WiFi connects)
    if (vpn_enabled) {
        ap_mss_clamp = (uint16_t)(vpn_mtu - 40);
        ap_pmtu = (uint16_t)vpn_mtu;
        ESP_LOGI(TAG, "VPN enabled, MSS=%u PMTU=%u pre-set", ap_mss_clamp, ap_pmtu);
    }

    /* Create one-shot timer for STA reconnect backoff */
    const esp_timer_create_args_t reconnect_timer_args = {
        .callback = sta_reconnect_timer_cb,
        .name = "sta_reconnect",
    };
    ESP_ERROR_CHECK(esp_timer_create(&reconnect_timer_args, &sta_reconnect_timer));

    network_init();

    // Initialise addressable LED strip (if configured)
    led_strip_status_init();

    // Apply TX power setting from NVS (must be after esp_wifi_start)
    int tx_power_dbm = 0;
    if (get_config_param_int("tx_power", &tx_power_dbm) == ESP_OK && tx_power_dbm >= 2 && tx_power_dbm <= 20) {
        int8_t power_qdbm = (int8_t)(tx_power_dbm * 4);
        esp_err_t ret = esp_wifi_set_max_tx_power(power_qdbm);
        if (ret == ESP_OK) {
            int8_t actual = 0;
            esp_wifi_get_max_tx_power(&actual);
            ESP_LOGI(TAG, "TX power set to %.1f dBm", actual * 0.25);
        } else {
            ESP_LOGW(TAG, "Failed to set TX power: %s", esp_err_to_name(ret));
        }
    }

    // Apply WiFi country code (must be after esp_wifi_init, works after esp_wifi_start too)
    {
        esp_err_t ret = esp_wifi_set_country_code(wifi_country_code, true);
        if (ret == ESP_OK) {
            ESP_LOGI(TAG, "WiFi country code applied: %s", wifi_country_code);
        } else {
            ESP_LOGW(TAG, "Failed to apply WiFi country code %s: %s", wifi_country_code, esp_err_to_name(ret));
        }
    }

    pthread_t t1;
    pthread_create(&t1, NULL, led_status_thread, NULL);

    if (net_is_bridge()) {
        ESP_LOGI(TAG, "NAT is not used in bridge mode");
    } else if (!ap_disabled || net_lan_is_bridged()) {
        if (ap_nat_enabled) {
            ip_napt_enable(my_ap_ip, 1);
            /* The uplink may have got its IP before NAPT allocated its
             * tables, in which case the GOT_IP portmap restore was a no-op.
             * Delete first: ip_portmap_add() would duplicate existing entries. */
            delete_portmap_tab();
            apply_portmap_tab();
            ESP_LOGI(TAG, "NAT is enabled");
        } else {
            ESP_LOGI(TAG, "NAT is disabled (routed mode)");
        }
    }

    char* web_disabled = NULL;
    get_config_param_str("web_disabled", &web_disabled);
    if (web_disabled == NULL) {
        web_disabled = param_set_default("0");
    }
    int web_port_setting = 80;
    if (strcmp(web_disabled, "0") ==0) {
        get_config_param_int("web_port", &web_port_setting);
        ESP_LOGI(TAG,"Starting web server on port %d", web_port_setting);
        start_webserver((uint16_t)web_port_setting);
    }

    // mDNS is disabled on ESP32-C5 to keep the image inside the app partition.
#if !defined(CONFIG_IDF_TARGET_ESP32C5)
    // Initialize mDNS responder. The espressif/mdns component, with the
    // default predefined-netif config (STA/AP/ETH all enabled), automatically
    // answers queries on whichever interface received them and replies with
    // that interface's own IP address. So <hostname>.local resolves to the
    // STA/ETH address from the uplink side and to the AP address from
    // downstream clients with no per-netif binding code.
    if (hostname && hostname[0]) {
        esp_err_t merr = mdns_init();
        if (merr == ESP_OK) {
            if (lanNetif != NULL && net_lan_is_bridged()) {
                // The bridge raises none of the events that enable the others
                mdns_netif_action(lanNetif, MDNS_EVENT_ENABLE_IP4);
            }
            mdns_hostname_set(hostname);
            mdns_instance_name_set(hostname);
            if (strcmp(web_disabled, "0") == 0) {
                mdns_service_add(NULL, "_http", "_tcp",
                                 (uint16_t)web_port_setting, NULL, 0);
            }
            ESP_LOGI(TAG, "mDNS responder up: %s.local", hostname);
        } else {
            ESP_LOGW(TAG, "mdns_init failed: %s", esp_err_to_name(merr));
        }
    }
#endif

    free(web_disabled);

    // Initialize PCAP capture (TCP server on port 19000)
    pcap_init();

    // Initialize remote console (SSH server, port 22 by default, disabled by default)
    remote_console_init();

    // Initialize syslog client (UDP forwarding, disabled by default)
    syslog_init();

    // Initialize OLED display (ESP32-S3 defaults to enabled on GPIO17/18)
    oled_display_init();

    initialize_console();

    /* Register commands */
    esp_console_register_help_command();
    register_system();
    register_router();

#if CONFIG_MQTT_HOMEASSISTANT
    mqtt_ha_init();
#endif

    /* Prompt to be printed before each line.
     * This can be customized, made dynamic, etc.
     */
    const char* prompt = LOG_COLOR_I "esp32> " LOG_RESET_COLOR;

    printf("\n"
           "ESP32 NAT ROUTER\n"
           "Type 'help' to get the list of commands.\n"
           "Use UP/DOWN arrows to navigate through command history.\n"
           "Press TAB when typing command name to auto-complete.\n");

    printf("\nMode: %s\n", net_mode_name(sta_role, eth_role));
    if (sta_role == NET_ROLE_OFF) {
        printf("Configure AP using 'set_ap' and restart.\n");
    } else if (strlen(ssid) == 0) {
         printf("\n"
               "Unconfigured WiFi\n"
               "Configure using 'set_sta' and 'set_ap' and restart.\n");
    }

    /* Figure out if the terminal supports escape sequences */
    int probe_status = linenoiseProbe();
    if (probe_status) { /* zero indicates success */
        printf("\n"
               "Your terminal application does not support escape sequences.\n"
               "Line editing and history features are disabled.\n"
               "On Windows, try using Putty instead.\n");
        linenoiseSetDumbMode(1);
#if CONFIG_LOG_COLORS
        /* Since the terminal doesn't support escape sequences,
         * don't use color codes in the prompt.
         */
        prompt = "esp32> ";
#endif //CONFIG_LOG_COLORS
    }

    /* Main loop */
    while(true) {
        /* Get a line using linenoise.
         * The line is returned when ENTER is pressed.
         */
        char* line = linenoise(prompt);
        if (line == NULL) { /* Empty line, or no input available */
#if CONFIG_ESP_CONSOLE_USB_SERIAL_JTAG
            /* While no USB host is attached (board powered from a charger),
             * ESP-IDF's USB-Serial-JTAG read() returns -1 at once instead of
             * blocking (IDF-14303), so linenoise() never waits. Without this
             * the loop spins at priority 1: it starves the idle task, which
             * then never frees deleted tasks (each ping leaked ~4.6 KB), and
             * floods the prompt into captured SSH command output. */
            while (!usb_serial_jtag_is_connected()) {
                vTaskDelay(pdMS_TO_TICKS(500));
            }
#endif
            vTaskDelay(pdMS_TO_TICKS(10));   /* never busy-loop, whatever the cause */
            continue;
        }
        /* Add the command to the history */
        linenoiseHistoryAdd(line);
#if CONFIG_STORE_HISTORY
        /* Save command history to filesystem */
        linenoiseHistorySave(HISTORY_PATH);
#endif

        /* Try to run the command */
        int ret;
        esp_err_t err = esp_console_run(line, &ret);
        if (err == ESP_ERR_NOT_FOUND) {
            printf("Unrecognized command\n");
        } else if (err == ESP_ERR_INVALID_ARG) {
            // command was empty
        } else if (err == ESP_OK && ret != ESP_OK) {
            printf("Command returned non-zero error code: 0x%x (%s)\n", ret, esp_err_to_name(ret));
        } else if (err != ESP_OK) {
            printf("Internal error: %s\n", esp_err_to_name(err));
        }
        /* linenoise allocates line buffer on the heap, so need to free it */
        linenoiseFree(line);
    }
}
