# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

ESP-IDF (5.5.x) firmware that turns an ESP32 into a NAT router or a transparent bridge between its access point, WiFi client (STA) and Ethernet. Each interface has a runtime role (WAN, LAN or off). Router: WiFi STA or Ethernet upstream, optional WireGuard uplink. Configured via web UI, serial console, remote TCP console, and an MCP bridge. User docs live in the GitHub wiki; a local copy is in `wiki/` (untracked here, published separately).

## Build

ESP-IDF environment must be sourced first (`. $IDF_PATH/export.sh`).

```bash
idf.py build                       # default target from ./sdkconfig
idf.py flash monitor

# Single variant, same layout the release script uses:
idf.py -B build_eth -D SDKCONFIG=sdkconfig.eth \
  -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.eth_common;sdkconfig.defaults.wt32_eth01" build

./build_all_targets.sh             # all 10 variants, clean builds, copies to firmware_*/
```

- Variants: `esp32`, `esp32s3`, `esp32c3`, `esp32c5`, `esp32c6` (no Ethernet) and, with Ethernet as the default uplink, `wt32_eth01`, `esp32_poe_iso` (chip esp32), `p4_nano_wifi6_db` (chip esp32p4 with an ESP32-C5 as WiFi co-processor), `esp32_s3_eth` (chip esp32s3, W5500), `wt32_eth01_evo` (chip esp32c3, DM9051). Each has its own `build_<x>/` dir and `sdkconfig.<x>` file; the mapping is in `build_all_targets.sh` and, for the VS Code extension, in `CMakePresets.json`; keep both in step.
- `sdkconfig*` (except `sdkconfig.defaults*`) and `build*/` are gitignored — change defaults in `sdkconfig.defaults*`, not in generated sdkconfig files.
- No test suite; verification is building the affected targets and testing on hardware.
- **Flash budget:** the app must fit `ota_0` (1536 KiB, `partitions_example.csv`; 4 MiB on the P4 and S3-ETH boards, `partitions_16mb.csv`). C3/C5 and the WT32-ETH01 EVO are close to the limit; the build script warns above 95%. Check `idf.py size-components` when adding code.

## Releases

- Version is `PROJECT_VER` in the top-level `CMakeLists.txt`; also bump `version` in `manifest_*.json` (web installer).
- `firmware_*/` hold committed release binaries produced by `build_all_targets.sh`. Don't touch them in normal code commits; they're regenerated in separate "firmware build" commits.

## Architecture

- `main/esp32_nat_router.c` — `app_main`, NVS/console init, WiFi/ETH init and event handlers, STA reconnect logic, LED status thread, antenna switch.
- `main/netif_hooks.c` — **the packet hot path.** Wraps lwIP `netif->input`/`linkoutput` of the uplink and AP netifs for byte counting, per-client stats, ACL, PCAP, TTL rewrite, MSS clamping, Path MTU (ICMP Frag Needed), VPN kill switch. Keep it fast: `IRAM_ATTR`, no logging/allocation per packet, compiled `-O2` while the rest of `main` is `-Os` (see `main/CMakeLists.txt`).
- `main/portmap.c`, `dhcp_manager.c` (DHCP reservations), `vpn_manager.c` (WireGuard via the `esp_wireguard` managed component), `led_strip_status.c` (C5 uses a bit-bang WS2812 driver; other targets use `espressif/led_strip`).
- `components/`:
  - `cmd_router` — almost all console commands, plus the NVS accessors `get/set_config_param_{str,int,blob}` (declared in `include/wifi_config.h`).
  - `cmd_system` — system commands (heap, tasks, restart, …).
  - `http_server` — web UI. Pages are C string macros in `pages/page_*.h`, streamed in chunks; handlers and `/api/*` endpoints (config export/import, VPN import, OTA upload) in `http_server.c`.
  - `acl` (firewall), `pcap_capture` (ring buffer + TCP stream on port 19000), `remote_console` (CLI over SSH, default port 22; own minimal SSH server in `ssh_transport.c` built on mbedTLS), `dhcpserver` (patched copy of the lwIP/IDF DHCP server), `mqtt_ha`, `oled_display`, `syslog`.
- `include/` — shared headers across main and components (`router_config.h` has global tuning vars and `AP_MAX_CONNECTIONS`, which is 5 on C3/C5 and 8 elsewhere).
- `esp_nat_bridge.py` — MCP server (fastmcp + asyncssh) that drives the router through the remote console (one SSH exec per command) and **parses console output with regexes**. If you change the text of a console command's output, update the bridge too.

### Build-time configuration
- `CONFIG_ETH_INTERFACE` (Kconfig `main/Kconfig.projbuild`): the board has Ethernet (LAN87xx/IP101 on the internal MAC, or W5500/DM9051 over SPI). `CONFIG_DEFAULT_WAN_*` only sets the role after a factory reset. Without Ethernet, `eth_role` is a constant so the compiler drops those branches.
- Don't add per-target behaviour: which interface does what is decided at runtime, see below.
- ESP32-P4 has no radio: `esp_wifi_*` calls go through `esp_wifi_remote`/`esp_hosted` (SDIO) to the co-processor. The `esp_hosted` version in `main/idf_component.yml` is pinned to the co-processor firmware (README, P4 build); change both together. esp_hosted 3.x holds back received frames unless the default WiFi netifs exist, so `net_bridge.c` installs its own channel (`take_hosted_channel()`).
- Per-chip differences use `CONFIG_IDF_TARGET_*` (e.g. mDNS not on C5); 5 GHz support is `WIFI_HAS_5GHZ` (C5 as main chip or as co-processor).

### Interface roles, router and bridge
- `include/net_roles.h`, `main/net_roles.c`: `sta_role`/`eth_role` (NVS `role_sta`/`role_eth`, console `set_role`, web "Operating Mode"), read once at boot. One WAN = router with NAT; no WAN = bridge (`net_is_bridge()`), where NAT, port forwarding, VPN and the DHCP server are unused and `my_ap_ip` is 0. The AP is always LAN while enabled.
- `uplinkNetif` is the WAN's esp_netif, or the bridge's own in bridge mode. `lanNetif` is the LAN side (NULL in bridge mode). `wifiSTA`/`ethNetif` only exist if that interface is the WAN.
- `main/net_bridge.c`: own software bridge, used as soon as STA or Ethernet is LAN (also for the shared LAN of a router). Its ports work at driver level without an esp_netif; it learns hosts only on ports other than the "trunk". A bridged STA is always the trunk, and all hosts share its MAC address (source rewritten, replies matched by IP, so IPv4 only). lwIP's bridgeif isn't used because it can't do that and breaks when a port goes down.
- Firewall, capture and counters: `netif_hooks.c` hooks the lwIP netifs in a router; in bridge mode the bridge calls `bridge_frame_filter()` for each port.
- A bridge whose trunk is down for 2 minutes restarts as a router (`net_recovery`) so its AP stays usable, and returns once the uplink is back.
- Testing: never put a board with Ethernet as LAN and an active DHCP server (`sta=wan eth=lan`) on an existing network, and don't bridge WiFi client and Ethernet into the same network (loop).

### Configuration storage
- All settings live in NVS namespace `esp32_nat` (`PARAM_NAMESPACE`). Keys are ≤15 chars.
- A new setting usually needs: NVS key + console command in `cmd_router.c` + web UI field + `wiki/NVS-Storage.md` and `wiki/CLI-Reference.md` entries (and the MCP bridge if it should be exposed there).
- Config export (`nvs_export_to_json_robust` in `http_server.c`) dumps every key; secrets are excluded from plaintext exports by an explicit list — add any new credential key there.

## Conventions and gotchas

- RAM is the tightest resource. Features are off by default and must allocate nothing when disabled.
- lwIP state (netif list, routes, NAPT) is not safe to walk from console or HTTP tasks (no core locking); snapshot it on the tcpip thread via `esp_netif_tcpip_exec` (see `show routes` in `cmd_router.c`).
- Stack sizes are tuned (main 7168, sys_evt 4096 in `sdkconfig.defaults`); `ESP_LOG` in event handlers is expensive on stack. Be careful adding large locals in callbacks.
- Web UI output must HTML-escape user-controlled strings (SSIDs, hostnames, etc.) with `html_escape()` in `http_server.c`; passwords must never be echoed back into pages.
- Web handlers that restart the device return `reboot_with_page()`; scripts call `rebootWait()` (`pages/page_reboot.h`), which waits for a new boot id from `/api/boot`.
- Commit messages are short, often reference the GitHub issue (`- issue #276`).
