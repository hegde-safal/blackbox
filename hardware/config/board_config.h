/**
 * board_config.h
 * Hardware abstraction layer constants for ESP32-S3 Black Box
 * Matches pinout.yaml — keep both in sync.
 */

#pragma once

// ── I2C ─────────────────────────────────────────────────────
#define PIN_I2C_SDA         8
#define PIN_I2C_SCL         9
#define I2C_FREQ_HZ         400000
#define I2C_ADDR_MPU6050    0x69
#define I2C_ADDR_DS3231     0x68

// ── SPI / NOR Flash ──────────────────────────────────────────
#define PIN_SPI_MOSI        11
#define PIN_SPI_MISO        10
#define PIN_SPI_SCK         12
#define PIN_CS_NOR_FLASH    4

// ── 1-Wire Temperature ───────────────────────────────────────
#define PIN_DHT22_1         15
#define PIN_DHT22_2         16

// ── Digital I/O ──────────────────────────────────────────────
#define PIN_DOOR_SWITCH     13   // Active LOW reed switch
#define PIN_NEOPIXEL        48   // WS2812B Status LED

// ── Sensor Thresholds (tune per deployment) ──────────────────
#define TEMP_MIN_C          2.0f    // Cold-chain lower bound
#define TEMP_MAX_C          8.0f    // Cold-chain upper bound
#define TEMP_SENSOR_DELTA   1.0f    // Max diff between primary/secondary before fault
#define VIBRATION_IDLE_G    0.05f   // Max G when machine should be idle
#define VIBRATION_SHOCK_G   2.50f   // Shock event threshold
#define ACCEL_SAMPLE_HZ     50      // Accelerometer polling rate

// ── Logging ──────────────────────────────────────────────────
#define LOG_INTERVAL_MS     60000   // Periodic record every 60 s
#define LOG_RECORD_MAX_BYTES 512
#define HASH_SIZE_BYTES     32      // SHA-256

// ── NOR Flash Log Layout ─────────────────────────────────────
// Sector 0    : Device metadata + genesis block
// Sector 1–N  : Append-only log records (circular with seal)
#define NOR_SECTOR_SIZE     4096
#define NOR_METADATA_SECTOR 0
#define NOR_LOG_START_SECTOR 1

// ── Wi-Fi Upload ─────────────────────────────────────────────
#define WIFI_CONNECT_TIMEOUT_MS  10000
#define MQTT_CHECKPOINT_INTERVAL 300000  // Send checkpoint every 5 min when online

// ── Boot Counter NVS ─────────────────────────────────────────
#define NVS_NAMESPACE       "secure_log"
#define NVS_KEY_BOOT_CNT    "boot_cnt"
#define NVS_KEY_LAST_HASH   "last_hash"
