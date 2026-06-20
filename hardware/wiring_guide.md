# Complete Component Manifest & Wiring Guide

## Core Components
*   **Microcontroller:** ESP32-S3 (Dual-Core, Native USB)
*   **Kinematic Engine:** MPU6050 (6-Axis Gyroscope & Accelerometer)
*   **Perimeter Sensor:** Magnetic Reed Switch
*   **Primary Climate Sensor:** DHT22 (Internal Payload Monitor 1)
*   **Secondary Climate Sensor:** DHT22 (Internal Payload Monitor 2 - Redundancy)
*   **Cryptographic Ledger:** Winbond W25Q64 SPI NOR Flash Module (8MB)
*   **Hardware Clock:** RTC Module (e.g., DS3231) for offline timestamp generation
*   **Status Indicator:** WS2812B RGB LED (Adafruit NeoPixel)

---

## Master Pinout & Wiring Connections

### 1. The Power Bus
All peripheral modules should draw power from the main rails, ensuring common ground across all logic levels.
*   **3.3V Rail:** Connected to the ESP32 3.3V pin. Supplies power to the MPU6050, both DHT22s, the W25Q64 Flash, and the RTC.
*   **GND Rail:** Connected to the ESP32 GND pin. Routes to the ground pins of every single component.
*   **5V (VIN/VBUS):** Connected to the ESP32 5V pin. Supplies power only to the WS2812B NeoPixel.

### 2. The I2C Bus (Shared Logic)
The MPU6050 and the RTC module communicate via I2C. They safely share the exact same two wires because they have different hardcoded hardware addresses.
*   **GPIO 8 (SDA):** Connects to the SDA pin on the MPU6050 AND the SDA pin on the RTC.
*   **GPIO 9 (SCL):** Connects to the SCL pin on the MPU6050 AND the SCL pin on the RTC.

### 3. The SPI Bus (Cryptographic Storage)
The dedicated high-speed bus for the W25Q64 NOR Flash. Mapped safely away from the ESP32-S3 strapping pins.
*   **GPIO 4 (CS):** Connects to CS (Chip Select).
*   **GPIO 12 (CLK):** Connects to CLK (Clock).
*   **GPIO 11 (MOSI):** Connects to DI (Data In).
*   **GPIO 10 (MISO):** Connects to DO (Data Out).

### 4. The Climate Subsystem
Both DHT sensors monitor the internal environment. They require separate digital pins as they communicate via a proprietary single-wire protocol.
*   **GPIO 15:** Connects to the DATA pin of DHT22 #1.
*   **GPIO 16:** Connects to the DATA pin of DHT22 #2.

### 5. The Perimeter Subsystem
The reed switch acts as a simple continuity breaker utilizing the ESP32's internal pull-up resistors.
*   **GPIO 13:** Connects to one leg of the Reed Switch.
*   **GND:** Connects to the other leg of the Reed Switch.

### 6. The Visual Indicator
The onboard or external addressable LED for immediate threat state feedback.
*   **GPIO 48:** Connects to the DATA (DIN) pin of the NeoPixel.
