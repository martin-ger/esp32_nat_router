/* SPI access for the ESP-IDF DM9051 driver that doesn't busy-wait on frames. */
#pragma once

#include "esp_eth.h"

/* Use it for this configuration, which must stay valid until the MAC is created */
void dm9051_spi_install(eth_dm9051_config_t *config);
