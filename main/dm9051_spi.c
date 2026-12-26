/* SPI access for the ESP-IDF DM9051 driver.
 *
 * The driver's own version polls for the end of every transfer. A full frame takes 0.3 ms
 * at 40 MHz, so under load it uses up the CPU of a single-core chip and starves the
 * low-priority tasks (task watchdog warnings). Here the calling task sleeps while a frame
 * is transferred; only register accesses poll, as they are shorter than a task switch.
 */
#include "sdkconfig.h"

#if CONFIG_ETH_PHY_TYPE_DM9051

#include <stdlib.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "driver/spi_master.h"
#include "dm9051_spi.h"

#define POLL_MAX_LEN     64     // Bytes, about 13 us at 40 MHz

typedef struct {
    spi_device_handle_t dev;
    SemaphoreHandle_t lock;
} dm9051_spi_t;

static void *dm9051_spi_init(const void *arg)
{
    const eth_dm9051_config_t *config = arg;
    dm9051_spi_t *spi = calloc(1, sizeof(*spi));
    if (spi == NULL) return NULL;

    spi_device_interface_config_t dev_cfg = *config->spi_devcfg;
    dev_cfg.command_bits = 1;   // Read or write
    dev_cfg.address_bits = 7;   // Register

    spi->lock = xSemaphoreCreateMutex();
    if (spi->lock == NULL || spi_bus_add_device(config->spi_host_id, &dev_cfg, &spi->dev) != ESP_OK) {
        if (spi->lock != NULL) vSemaphoreDelete(spi->lock);
        free(spi);
        return NULL;
    }
    return spi;
}

static esp_err_t dm9051_spi_deinit(void *ctx)
{
    dm9051_spi_t *spi = ctx;
    spi_bus_remove_device(spi->dev);
    vSemaphoreDelete(spi->lock);
    free(spi);
    return ESP_OK;
}

static esp_err_t transfer(dm9051_spi_t *spi, spi_transaction_t *trans, uint32_t len)
{
    // No timeout: transfers always end, but a busy higher-priority sender can hold off the
    // receive task for a while, and giving up inside a frame would lose the FIFO position
    xSemaphoreTake(spi->lock, portMAX_DELAY);
    esp_err_t err = len <= POLL_MAX_LEN ? spi_device_polling_transmit(spi->dev, trans)
                                        : spi_device_transmit(spi->dev, trans);
    xSemaphoreGive(spi->lock);
    return err;
}

static esp_err_t dm9051_spi_read(void *ctx, uint32_t cmd, uint32_t addr, void *data, uint32_t len)
{
    // Received data is written in multiples of 4 bytes, so short reads go through trans
    bool is_short = len <= sizeof(((spi_transaction_t *)0)->rx_data);
    spi_transaction_t trans = {
        .flags = is_short ? SPI_TRANS_USE_RXDATA : 0,
        .cmd = cmd,
        .addr = addr,
        .length = 8 * len,
    };
    if (!is_short) trans.rx_buffer = data;

    esp_err_t err = transfer(ctx, &trans, len);
    if (err == ESP_OK && is_short) memcpy(data, trans.rx_data, len);
    return err;
}

static esp_err_t dm9051_spi_write(void *ctx, uint32_t cmd, uint32_t addr, const void *data, uint32_t len)
{
    spi_transaction_t trans = {
        .cmd = cmd,
        .addr = addr,
        .length = 8 * len,
        .tx_buffer = data,
    };
    return transfer(ctx, &trans, len);
}

void dm9051_spi_install(eth_dm9051_config_t *config)
{
    config->custom_spi_driver = (eth_spi_custom_driver_config_t) {
        .config = config,
        .init = dm9051_spi_init,
        .deinit = dm9051_spi_deinit,
        .read = dm9051_spi_read,
        .write = dm9051_spi_write,
    };
}

#endif
