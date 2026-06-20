# Black Box Hardware — Schematic Notes & BOM
# ─────────────────────────────────────────────────────────────
# A KiCad schematic (.kicad_sch) is the authoritative source.
# This file documents the circuit intent for firmware developers.

## Power Supply Rail

ESP32 DevKit is powered from USB 5V or LiPo 3.7V.
A TP4056 module handles LiPo charging when USB is present.
The 3.3V rail is provided by the AMS1117-3.3 regulator
on the DevKit (800mA max — sufficient for ESP32 + all sensors).

Battery monitoring uses a 100kΩ/100kΩ voltage divider
from the LiPo+ rail to GPIO36 (ADC1_CH0).
Max input to ADC is 3.3V × (100/(100+100)) = 1.65V → fits
within ADC_ATTEN_DB_11 range (0–3.9V after attenuation).

## I2C Bus (GPIO21/22)

Pull-up resistors: 4.7kΩ to 3.3V on both SDA and SCL lines.
(DevKit does not have internal pull-ups on these pins.)

┌─────────────────────────────────────────────────────┐
│ Device          │ Address │ Notes                   │
├─────────────────┼─────────┼─────────────────────────┤
│ ATECC608A       │ 0x60    │ SOIC-8, 100nF decoupling │
│ MPU-6050        │ 0x68    │ AD0 pin tied to GND      │
│ DS3231 (RTC)    │ 0x68*   │ *Use SN at 0x57 if clash │
└─────────────────────────────────────────────────────┘
Note: MPU-6050 and DS3231 share 0x68 default address.
Workaround: DS3231 SN (SRAM) is at 0x57. Use 0x68 for
MPU-6050 only; DS3231 time registers are accessed via
bit-bang on a separate soft-I2C if both are present.
Alternative: use DS3232 with I2C address jumper.

## SPI Bus (GPIO18/19/23)

W25Q128 (16MB NOR Flash):
  CS  → GPIO5
  WP# → 3.3V (write-protect pin, disable for normal use)
  HLD#→ 3.3V (hold pin, disable)
  100nF + 10µF decoupling on VCC pin

SD Card (optional, secondary):
  CS  → GPIO15
  Note: SD card uses SPI mode (not SDMMC native)

## 1-Wire Bus (GPIO4)

DS18B20 ×2:
  Both sensors on same GPIO4 bus (addressable by ROM code)
  4.7kΩ pull-up to 3.3V
  Parasitic power mode disabled — use 3-wire connection

## DHT22

DATA → GPIO4  (shared with 1-Wire? No — use separate GPIO,
                e.g. GPIO27, to avoid bus conflict)
Pull-up: 10kΩ to 3.3V
100nF decoupling on VCC

## Door / Tamper Switches (Magnetic Reed)

Door switch: GPIO34 → 10kΩ pull-up to 3.3V → Reed NO contact → GND
Tamper switch: GPIO35 → same configuration
Both are active-LOW (logic 0 = door/lid open)
Both have 100nF capacitors for debounce (hardware)

## Indicator LEDs

Green LED: GPIO2 → 330Ω → LED → GND
Red LED:   GPIO13 → 330Ω → LED → GND

## Buzzer

Active buzzer: GPIO12 → 1kΩ base resistor → NPN (2N2222) base
                         NPN collector → Buzzer+ → 3.3V
                         NPN emitter → GND
(Direct GPIO drive insufficient for buzzer current)

## ATECC608A Wiring Detail

VCC  → 3.3V with 100nF + 10µF bulk decoupling
GND  → GND
SDA  → I2C SDA (GPIO21) via 4.7kΩ pull-up
SCL  → I2C SCL (GPIO22) via 4.7kΩ pull-up
GPIO → Not connected (or pull-up to 3.3V)
/RST → Not connected (internal POR)

IMPORTANT: ATECC608A requires its own 100nF ceramic decoupling
capacitor placed as close as possible to VCC/GND pins.
Poor decoupling causes I2C communication failures.

## Bill of Materials (Prototype, Single Unit)

| Qty | Part                  | Value/Part#     | Cost (INR) | Source        |
|-----|-----------------------|-----------------|------------|---------------|
| 1   | Microcontroller       | ESP32-WROOM-32D | 350–500    | Robu.in       |
| 1   | Secure Element        | ATECC608A-MAHDA | 150–250    | Mouser        |
| 1   | NOR Flash             | W25Q128JVSIQ    | 120–180    | Robu.in       |
| 2   | Temperature Sensor    | DS18B20 TO-92   | 80–120 ea  | Robu.in       |
| 1   | Humidity Sensor       | DHT22/AM2302    | 150–250    | Robu.in       |
| 1   | Accelerometer/Gyro    | MPU-6050 module | 120–180    | Robu.in       |
| 1   | RTC Module            | DS3231 + CR2032 | 120–200    | Robu.in       |
| 2   | Reed Switch           | MC-38 N/O       | 30–50 ea   | Amazon.in     |
| 1   | LiPo Battery          | 3.7V 2000mAh    | 200–350    | Robu.in       |
| 1   | Charger Module        | TP4056 USB-C    | 30–60      | Robu.in       |
| 1   | Enclosure             | ABS 120×80×40mm | 150–300    | Amazon.in     |
| —   | Passives (R, C, LED)  | Assorted        | 50–100     | Local         |
| —   | PCB (prototype)       | 2-layer, 10pcs  | 300–600    | JLCPCB        |
|     | **TOTAL**             |                 | **~1,900** |               |
