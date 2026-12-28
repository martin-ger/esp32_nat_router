# ESP32 NAT Router

This is a firmware to use the ESP32 as WiFi NAT router. It routes between the network of the AP interface and the STA or ETH interface as uplink network. It can also work as a VPN router using WireGuard as uplink.

## Video

A video introduction to the project is on YouTube:

[![ESP32 NAT Router video](https://img.youtube.com/vi/LYB6vbwZsc0/hqdefault.jpg)](https://youtu.be/LYB6vbwZsc0)

[Watch on YouTube](https://youtu.be/LYB6vbwZsc0)

## Other WiFi Router/Repeater Projects
This firmware can do the job of the first three itself, see [Operating Modes](#operating-modes). Starting from this code base I started several spin-off projects with slightly differrent scope. These are all (ab)using the ESP as a minimal network device. 

- **Layer 2 WiFi Repeater**: Finally we have it - the **WiFi Repeater**, a layer 2 network bridge between STA and AP (no NAT, no DHCP, just plain frame forwarding in one broadcast domain, i.e. one IP network segment). You currently find it's sources in the [esp32_wifi_repeater](https://github.com/martin-ger/esp32_nat_router/tree/esp32_wifi_repeater) branch of this repo, that is still under development, but it works generally with good performance and makes it a >2$ WiFi extender.
- **WiFi Access Point**: If you have a **W32-ET01 board** and you are looking for a plain ESP32 **Ethernet AP**, or correctly for an **Ethernet to WiFi Layer 2 Bridge**, check out [esp32_eth_wifi_bridge](https://github.com/martin-ger/esp32_eth_wifi_bridge). 
- **Ethernet Router**: If you are looking for an ESP32 NAT router with reverse direction, i.e. **WiFi STA as uplink** (Internet) and **Ethernet as downlink** (LAN), check out [esp32_ethernet_router](https://github.com/martin-ger/esp32_ethernet_router). Here I also experiment with support for the common WIZnet W5500 SPI Ethernet NIC.
- **PPPoE Router**: If you ever consider using the ESP32 as an open-source ISP router, have a look at the [esp32_PPPoE_router](https://github.com/martin-ger/esp32_PPPoE_router). It adds PPPoE as additional Ethernet uplink option. So it could be used directly on an ISP modem.
- **VPN Gateway**: If you need more than a WireGuard uplink, check out the [esp32_vpn_gateway](https://github.com/martin-ger/esp32_vpn_gateway). It adds a **WireGuard server** for up to 8 clients (keys, configs and QR codes generated on the device), so phones and laptops can dial *in* and reach the AP network, and a **LAN gateway** that lets machines on your VPN reach hosts on the uplink network. It runs on the dual-core ESP32 and ESP32-S3 (incl. WT32-ETH01 and ESP32-POE-ISO) and is meant for remote access to IoT networks with low traffic demands.
- **ESP8266 NAT Router/Repeater**: The *grandfather* of all these projects, a feature monster once build on the NONOS-SDK for the [ESP8266](https://github.com/martin-ger/esp_wifi_repeater).

## Use cases for the NAT Router:
- Simple range extender for an existing WiFi network
- An additional WiFi network with different SSID/password and restricted access for guests or IoT devices
- VPN-Router using WireGuard
- Converter from a corporate (WPA2-Enterprise) network to a regular (WPA-PSK) network for simple devices
- Classic WiFi router with Ethernet uplink
- MCP-server to control your network using agentic AI
- Presence detection and network monitoring in a Home Assistant IoT network
- Debugging and monitoring of WiFi devices

## Key Features

- **NAT Routing**: Full WiFi NAT router with IP forwarding (15+ Mbps throughput)
- **WireGuard VPN**: Optional VPN tunnel for upstream traffic with automatic MSS clamping and Path MTU
- **DHCP Reservations**: Assign fixed IPs to specific MAC addresses
- **Port Forwarding**: Map external ports to internal devices
- **Firewall**: Define ACL to restrict or monitor traffic
- **PCAP Capture**: Live packet capture can be streamed to Wireshark or other network tools
- **WPA2-Enterprise Support**: Connect to corporate networks (PEAP, TTLS, TLS) and convert them to WPA2-PSK
- **5 GHz WiFi**: Dual-band support on ESP32-C5 with configurable band preference (auto/2.4 GHz/5 GHz)
- **Router or Bridge**: Choose at runtime what each interface is used for: WiFi or Ethernet as uplink, Ethernet as LAN, or a transparent bridge (repeater, Ethernet access point, WiFi-to-Ethernet adapter). See [Operating Modes](#operating-modes)
- **Ethernet Support**: WT32-ETH01 (LAN8720), WT32-ETH01 EVO (ESP32-C3 with DM9051), Waveshare ESP32-P4-NANO-WIFI6-DB (IP101, ESP32-C5 co-processor, 2.4 or 5 GHz AP) and Waveshare ESP32-S3-ETH (W5500)
- **Web Interface**: Web UI with password protection for easy configuration
- **Serial Console**: Full CLI for advanced configuration
- **SSH Console**: Network-accessible CLI via SSH (encrypted connection, per-interface binding)
- **LED Status Indicator**: Visual feedback via plain GPIO LED or addressable LED strip (WS2812/SK6812) with color-coded status
- **OLED Display**: Status display on 72x40 I2C SSD1306 OLEDs (as found on some ESP32-C3 mini boards)
- **MQTT Home Assistant**: Publish telemetry and per-client stats to MQTT with HA auto-discovery
- **MCP Bridge (AI-Ready)**: BETA - Control the router from AI assistants (Claude, etc.) via the Model Context Protocol
- **mDNS**: The router is reachable as `esp32-nat-router.local` via mDNS/Bonjour — no need to look up the IP address.
- **OTA Updates**: Flash new firmware directly from the Web UI

The maximum number of simultaniously connected WiFi clients is 8 (5 on the ESP32c3) due to RAM limitations (uses about 5KB per client). Each of the features: Web Interface, PCAP Capture, Wireguard VPN, SSH Console, WPA Enterprise and MQTT Home Assistant require several KB of additional RAM. So using all of them at once will probably burst the ESP32's ressources. Unused/disabled features are optimized for minimal to no RAM usage. Have a look at remaining heap size if in doubt.

## Operating Modes

Select the mode on the web interface's configuration page or with `set_role`, then restart:

| Mode | Console | Notes |
|------|---------|-------|
| Router, uplink WiFi | `set_role sta wan`, `set_role eth off` | Default on boards without Ethernet |
| Router, uplink Ethernet | `set_role eth wan` | Default on boards with Ethernet |
| Router, uplink WiFi, Ethernet and AP as LAN | `set_role sta wan`, `set_role eth lan` | Runs a DHCP server on Ethernet: don't connect it to an existing network |
| Bridge, Ethernet + AP | `set_role eth lan`, `set_role sta off` | Plain WiFi access point |
| Bridge, WiFi client + AP | `set_role sta lan`, `set_role eth off` | WiFi repeater |
| Bridge, WiFi client + Ethernet (+ AP) | `set_role sta lan`, `set_role eth lan` | WiFi adapter for wired devices. Don't connect both to the same network, that is a loop |

Boards without Ethernet only need the `sta` command. `set_role` without arguments shows the stored roles. The access point can be turned off with `ap disable` in any mode.

In a bridge, all devices are part of the main network and get their addresses from there, as does the ESP32 itself (`show status`, or your router's client list). NAT, port forwarding, DHCP reservations and the VPN are not used; the firewall and packet capture still work. If the WiFi client is part of the bridge, the devices behind it all appear with its MAC address, and only IPv4 is passed on.

If a bridge has no connection for 2 minutes, it restarts as a router, so you can reach its web interface over the access point's own network. It goes back to bridging once the connection is available again. This needs the access point to be enabled.

## First Boot

After first boot the ESP32 NAT Router will offer a WiFi network with an open AP and the ssid "ESP32_NAT_Router". Configuration can either be done via a web interface or via the serial console.

1. Connect to the **ESP32_NAT_Router** WiFi network
2. Open **http://esp32-nat-router.local** (or http://192.168.4.1) in your browser
3. Configure your upstream WiFi and AP settings on the Getting Started page
4. Click **Save & Reboot**

<img src="https://raw.githubusercontent.com/martin-ger/esp32_nat_router/master/UI_Index.png">

## Flashing Pre-built Binaries

### Web Installer (Easiest)

Flash directly from your browser — no tools or command line required:

**[Open Web Installer](https://martin-ger.github.io/esp32_nat_router/)**

Requires a browser with Web Serial API. Select your firmware variant (WiFi or Ethernet) and click "Connect & Install".

### esptool (Command Line)

Install [esptool](https://github.com/espressif/esptool) and flash using the pre-built binaries from the `firmware_*` directories. Example for ESP32:

```bash
esptool.py --chip esp32 \
--before default_reset --after hard_reset write_flash \
-z --flash_mode dio --flash_freq 40m --flash_size detect \
0x1000 firmware_esp32/bootloader.bin \
0x8000 firmware_esp32/partition-table.bin \
0xf000 firmware_esp32/ota_data_initial.bin \
0x20000 firmware_esp32/esp32_nat_router.bin
```

Pre-built binaries are available for: **ESP32**, **ESP32-C3**, **ESP32-C5**, **ESP32-C6**, **ESP32-S3**, and **WT32-ETH01** (Ethernet).

See the [Installation](https://github.com/martin-ger/esp32_nat_router/wiki/Installation) wiki page for all chip-specific commands.

## Documentation

Full documentation is available in the [Wiki](https://github.com/martin-ger/esp32_nat_router/wiki):

| Page | Description |
|------|-------------|
| [Web Interface](https://github.com/martin-ger/esp32_nat_router/wiki/Web-Interface) | Web UI pages, security, backup/restore |
| [WiFi and Network](https://github.com/martin-ger/esp32_nat_router/wiki/WiFi-and-Network) | DHCP reservations, port forwarding, WPA2-Enterprise, TTL, DNS |
| [Firewall](https://github.com/martin-ger/esp32_nat_router/wiki/Firewall) | ACL packet filtering rules and configuration |
| [Packet Capture](https://github.com/martin-ger/esp32_nat_router/wiki/Packet-Capture) | PCAP streaming to Wireshark |
| [WireGuard VPN](https://github.com/martin-ger/esp32_nat_router/wiki/WireGuard-VPN) | VPN tunnel configuration and server setup |
| [Remote Console](https://github.com/martin-ger/esp32_nat_router/wiki/Remote-Console) | Network-accessible CLI via TCP |
| [Security](https://github.com/martin-ger/esp32_nat_router/wiki/Security) | Hardening guide: interface binding, VPN, ACL, credential handling |
| [MQTT Home Assistant](https://github.com/martin-ger/esp32_nat_router/wiki/MQTT-Home-Assistant) | MQTT telemetry with HA auto-discovery |
| [MCP Bridge](https://github.com/martin-ger/esp32_nat_router/wiki/MCP-Bridge) | AI assistant integration via Model Context Protocol |
| [CLI Reference](https://github.com/martin-ger/esp32_nat_router/wiki/CLI-Reference) | Full command listing for the serial/remote console |
| [NVS Storage](https://github.com/martin-ger/esp32_nat_router/wiki/NVS-Storage) | Reference of all persisted configuration keys |
| [Hardware](https://github.com/martin-ger/esp32_nat_router/wiki/Hardware) | LED status, OLED display, antenna switch, factory reset |
| [WT32-ETH01](https://github.com/martin-ger/esp32_nat_router/wiki/WT32-ETH01) | Ethernet uplink variant (LAN8720 PHY) |
| [Installation](https://github.com/martin-ger/esp32_nat_router/wiki/Installation) | Flashing pre-built binaries |
| [Building](https://github.com/martin-ger/esp32_nat_router/wiki/Building) | Compiling from source with ESP-IDF or PlatformIO |

## Building from Source

```bash
idf.py menuconfig    # Enable LWIP IP forwarding, NAT, and L2-to-L3 copy
idf.py build
idf.py flash monitor
```

### VS Code

With the ESP-IDF extension, run "ESP-IDF: Select Project Configuration" from the command palette and pick the board. This sets the chip, the options and a separate build directory for it. Then build, flash and monitor as usual.

### Waveshare ESP32-P4-NANO-WIFI6-DB

```bash
idf.py -B build_p4_nano -D SDKCONFIG=sdkconfig.p4_nano -D IDF_TARGET=esp32p4 \
  -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.eth_common;sdkconfig.defaults.p4_nano_wifi6_db" build
idf.py -B build_p4_nano -D SDKCONFIG=sdkconfig.p4_nano flash monitor
```

This flashes only the ESP32-P4. The ESP32-C5 needs ESP-Hosted co-processor firmware 3.1.0, the same version as in this build. The board ships with 2.12.x, which makes downloads over the AP very slow (below 1 Mbit/s).

To update the C5, build `examples/wifi/apsta/cp` of the [`esp_hosted` component](https://components.espressif.com/components/espressif/esp_hosted/versions/3.1.0) for `esp32c5` (SDIO is the default). For a WPA2-Enterprise uplink, also set `CONFIG_ESP_WIFI_ENTERPRISE_SUPPORT=y` and `CONFIG_ESP_HOSTED_CP_FEAT_WIFI_EXT_ENT=y`. Flash it with a 3.3 V serial adapter on the `C5_U0RXD`, `C5_U0TXD` and `C5_BOOT` header pins (`C5_BOOT` low during reset).

> **Do a full flash** (bootloader, partition table and app). The 2.x firmware has its partition table at 0xC000, the 3.1.0 example at 0x8000: updating only the app, e.g. with an ESP-Hosted OTA from the P4, leaves a C5 that doesn't start until it is flashed over serial.

The C5 has one radio, so the AP runs on either 2.4 or 5 GHz. For 5 GHz, set your country code first, then pick a channel (36-48 or 149-165, as allowed in your country) and restart:

```
set_wifi_country DE
set_ap_channel 36
restart
```

### Waveshare ESP32-S3-ETH

```bash
idf.py -B build_s3_eth -D SDKCONFIG=sdkconfig.s3_eth -D IDF_TARGET=esp32s3 \
  -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.esp32s3;sdkconfig.defaults.esp32_s3_eth" build
idf.py -B build_s3_eth -D SDKCONFIG=sdkconfig.s3_eth flash monitor
```

### WT32-ETH01 EVO

```bash
idf.py -B build_eth_evo -D SDKCONFIG=sdkconfig.eth_evo -D IDF_TARGET=esp32c3 \
  -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.esp32c3;sdkconfig.defaults.wt32_eth01_evo" build
idf.py -B build_eth_evo -D SDKCONFIG=sdkconfig.eth_evo flash monitor
```

The console is on UART0 (115200 baud), not on USB. The BOOT pin (GPIO9) is the chip select of the Ethernet chip, so the factory reset by button isn't available; use the `factory_reset` command. GPIO 3 and 6-10 are taken by Ethernet: don't use them for an LED or OLED display (the OLED default SCL is GPIO6, change it with `set_oled_gpio`).

### Other boards with SPI Ethernet

Other boards with a W5500 or DM9051 work too: set the pins under "Ethernet interface" in `menuconfig`.

See the [Building](https://github.com/martin-ger/esp32_nat_router/wiki/Building) wiki page for PlatformIO, WT32-ETH01, and multi-target build instructions.

## Performance

The performance of the Router depends on several factors, of course including WiFi signal strength and congestion of the used frequencies. Expect something in the range from 5 - 15 mbps under reasonable conditions. Single video streams should be possible, but it is not intended as a 2$ full replacement for a professional home router.

Internally the speed depends on the processing power of the used ESP32 chip (single core vs. dual core, clock speed) and available RAM for buffering. All "hot pathes", i.e. the direct routing of packets are optimized, any additional features, especially VPN, ACL processing, per client statistics, and packet capturing, introduce some delays. If you need maximum speed, dynamically disable all unused features in the configuration. However in default config everything is already disabled, the only major feature, that is running, is the web interface. Especially on the C3 and C5 with small RAM (and combined DRAM and IRAM) disabling it can result in an additional performance boost, due to the additional buffer space. If required, you can re-enable it via the remote console at any time (with a reboot).

## Licence

The WireGuard submodul has the following licence_
```
Copyright (c) 2021 Kenta Ida (fuga@fugafuga.org)

The original license is below:
Copyright (c) 2021 Daniel Hope (www.floorsense.nz)
All rights reserved.

Redistribution and use in source and binary forms, with or without modification,
are permitted provided that the following conditions are met:
* Redistributions of source code must retain the above copyright notice, this
  list of conditions and the following disclaimer.
* Redistributions in binary form must reproduce the above copyright notice, this
  list of conditions and the following disclaimer in the documentation and/or
  other materials provided with the distribution.
* Neither the name of "Floorsense Ltd", "Agile Workspace Ltd" nor the names of
  its contributors may be used to endorse or promote products derived from this
  software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR
ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

Author: Daniel Hope <daniel.hope@smartalock.com>
```
