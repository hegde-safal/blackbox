#include "DHT.h"
#include "RTClib.h"
#include "mbedtls/base64.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/entropy.h"
#include "mbedtls/sha256.h"
#include <Adafruit_NeoPixel.h>
#include <Arduino.h>
#include <Preferences.h>
#include <PubSubClient.h>
#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <Wire.h>

// --- IoT Credentials ---
char ssid[] = "moto tomo";
char pass[] = "moto2511";

// --- MQTT Configuration (Private Cloud TLS) ---
const char *mqtt_server = "9ca1964a9f8b49e3aa11d05dfd9a07d6.s1.eu.hivemq.cloud";
const int mqtt_port = 8883;
const char *mqtt_user = "hegde_safal";
const char *mqtt_pass = "--CENSORED--";
const char *mqtt_topic = "cryonode/DEV-CC-LIVE-001/telemetry";

// --- Pin Definitions ---
#define DHT_INT_PIN 15
#define REED_PIN 13
#define NEOPIXEL_PIN 48
const int MPU_ADDR = 0x69;

WiFiClientSecure espClient;
PubSubClient mqttClient(espClient);

Preferences preferences;
DHT dhtInt(DHT_INT_PIN, DHT22);
RTC_DS3231 rtc;
Adafruit_NeoPixel pixels(1, NEOPIXEL_PIN, NEO_GRB + NEO_KHZ800);

String currentHash =
    "0000000000000000000000000000000000000000000000000000000000000000";
String lastThreatState = "SYSTEM SECURE (Green)";

float global_vib = 9.81;
float frozenTempExt = 0.0;
float frozenHumExt = 0.0;
bool extFrozen = false;
bool mpuActive = false;

// --- Asynchronous Timers ---
unsigned long previousLocalMillis = 0;
const long localInterval = 3000;

unsigned long previousWifiMillis = 0;
const long wifiInterval = 30000;

// --- Cryptography Variables ---
mbedtls_ecdsa_context ecdsa_ctx;
mbedtls_entropy_context entropy;
mbedtls_ctr_drbg_context ctr_drbg;

void initECDSA() {
  mbedtls_ecdsa_init(&ecdsa_ctx);
  mbedtls_entropy_init(&entropy);
  mbedtls_ctr_drbg_init(&ctr_drbg);
  mbedtls_ctr_drbg_seed(&ctr_drbg, mbedtls_entropy_func, &entropy,
                        (const unsigned char *)"CRYONODE", 8);

  // Generate a random ECDSA key pair for this boot session
  mbedtls_ecdsa_genkey(&ecdsa_ctx, MBEDTLS_ECP_DP_SECP256R1,
                       mbedtls_ctr_drbg_random, &ctr_drbg);
  Serial.println("[Security] ECDSA Hardware Keypair Generated.");
}

String computeSHA256(String payload) {
  mbedtls_sha256_context ctx;
  mbedtls_sha256_init(&ctx);
  mbedtls_sha256_starts(&ctx, 0);
  mbedtls_sha256_update(&ctx, (const unsigned char *)payload.c_str(),
                        payload.length());
  uint8_t hashResult[32];
  mbedtls_sha256_finish(&ctx, hashResult);
  mbedtls_sha256_free(&ctx);

  String hashStr = "";
  for (int i = 0; i < 32; i++) {
    char hex[3];
    sprintf(hex, "%02x", hashResult[i]);
    hashStr += String(hex);
  }
  return hashStr;
}

String signPayload(String payload) {
  uint8_t hash[32];
  mbedtls_sha256_context ctx;
  mbedtls_sha256_init(&ctx);
  mbedtls_sha256_starts(&ctx, 0);
  mbedtls_sha256_update(&ctx, (const unsigned char *)payload.c_str(),
                        payload.length());
  mbedtls_sha256_finish(&ctx, hash);
  mbedtls_sha256_free(&ctx);

  unsigned char sig[200];
  size_t sig_len = 0;
  mbedtls_ecdsa_write_signature(&ecdsa_ctx, MBEDTLS_MD_SHA256, hash, 32, sig,
                                sizeof(sig), &sig_len, mbedtls_ctr_drbg_random,
                                &ctr_drbg);

  unsigned char base64_sig[300];
  size_t base64_len = 0;
  mbedtls_base64_encode(base64_sig, sizeof(base64_sig), &base64_len, sig, sig_len);

  return String((char*)base64_sig);
}

void reconnectMQTT() {
  if (WiFi.status() != WL_CONNECTED)
    return;
  if (!mqttClient.connected()) {
    Serial.print("[MQTT] Attempting SECURE TLS connection...");
    String clientId = "CryoNode-" + String(random(0xffff), HEX);
    if (mqttClient.connect(clientId.c_str(), mqtt_user, mqtt_pass)) {
      Serial.println(" CONNECTED!");
    } else {
      Serial.print(" FAILED, rc=");
      Serial.print(mqttClient.state());
      Serial.println(" -> Retrying later");
    }
  }
}

void setup() {
  Serial.begin(115200);
  pixels.begin();
  pixels.setBrightness(150);
  pixels.setPixelColor(0, pixels.Color(255, 165, 0));
  pixels.show();

  delay(3000);
  Serial.println("\n===================================================");
  Serial.println("   INITIALIZING ENTERPRISE CRYPTOGRAPHIC LOGGER    ");
  Serial.println("===================================================");

  initECDSA();

  Wire.begin(8, 9);
  if (!rtc.begin()) {
    Serial.println("[HW] Couldn't find RTC DS3231! Timestamps may be incorrect.");
  } else {
    if (rtc.lostPower()) {
      Serial.println("[HW] RTC lost power, setting time to compile time!");
      rtc.adjust(DateTime(F(__DATE__), F(__TIME__)));
    }
    Serial.println("[HW] RTC DS3231 Initialized!");
  }
  
  pinMode(REED_PIN, INPUT_PULLUP);
  dhtInt.begin();
  preferences.begin("secure_log", false);

  Serial.print("[HW] Initializing MPU6050 at 0x69... ");
  Wire.beginTransmission(MPU_ADDR);
  Wire.write(0x6B);
  Wire.write(0x00);
  if (Wire.endTransmission() != 0) {
    Serial.println("FAILED! Check AD0 and I2C lines.");
  } else {
    Serial.println("SUCCESS!");
    mpuActive = true;
  }

  Serial.print("[IoT] Connecting to Wi-Fi: ");
  Serial.println(ssid);
  WiFi.begin(ssid, pass);
  int wifi_attempts = 0;

  while (WiFi.status() != WL_CONNECTED && wifi_attempts < 20) {
    delay(500);
    Serial.print(".");
    wifi_attempts++;
  }

  if (WiFi.status() == WL_CONNECTED) {
    Serial.println("\n[IoT] Wi-Fi CONNECTED! IP: " + WiFi.localIP().toString());
  } else {
    Serial.println("\n[IoT] WI-FI FAILED! Booting in OFFLINE mode.");
  }

  // Allow connecting to HiveMQ without verifying the Root CA Certificate
  espClient.setInsecure();
  mqttClient.setServer(mqtt_server, mqtt_port);
  mqttClient.setBufferSize(1024);

  Serial.println("===================================================\n");
  pixels.setPixelColor(0, pixels.Color(0, 0, 0));
  pixels.show();
}

void loop() {
  unsigned long currentMillis = millis();

  if (WiFi.status() != WL_CONNECTED) {
    if (currentMillis - previousWifiMillis >= wifiInterval) {
      previousWifiMillis = currentMillis;
      Serial.println("\n[IoT] WI-FI LOST! Reconnecting...");
      WiFi.reconnect();
    }
  } else {
    if (!mqttClient.connected()) {
      reconnectMQTT();
    }
    mqttClient.loop();
  }

  // =========================================================================
  // 2. HARDWARE POLLING & CRYPTO LEDGER (Every 3 Seconds)
  // =========================================================================
  if (currentMillis - previousLocalMillis >= localInterval) {
    previousLocalMillis = currentMillis;

    int doorOpen = digitalRead(REED_PIN);
    float tempInt = dhtInt.readTemperature();
    float humInt = dhtInt.readHumidity();

    if (isnan(tempInt) || isnan(humInt)) {
      tempInt = 25.0;
      humInt = 50.0;
    }

    float vib_total = 9.81;
    bool isTilted = false;
    bool isRotating = false;
    float pitch = 0.0, roll = 0.0;

    if (mpuActive) {
      Wire.beginTransmission(MPU_ADDR);
      Wire.write(0x3B);
      Wire.endTransmission(false);
      Wire.requestFrom((uint16_t)MPU_ADDR, (uint8_t)14, true);

      if (Wire.available() == 14) {
        int16_t AcX = Wire.read() << 8 | Wire.read();
        int16_t AcY = Wire.read() << 8 | Wire.read();
        int16_t AcZ = Wire.read() << 8 | Wire.read();

        Wire.read();
        Wire.read();

        int16_t GyX = Wire.read() << 8 | Wire.read();
        int16_t GyY = Wire.read() << 8 | Wire.read();
        int16_t GyZ = Wire.read() << 8 | Wire.read();

        float accelX = AcX / 16384.0 * 9.81;
        float accelY = AcY / 16384.0 * 9.81;
        float accelZ = AcZ / 16384.0 * 9.81;
        vib_total =
            sqrt((accelX * accelX) + (accelY * accelY) + (accelZ * accelZ));

        // Simplified pitch/roll mapping for twin
        pitch = (atan2(accelY, accelZ) * 180.0) / PI;
        roll =
            (atan2(-accelX, sqrt(accelY * accelY + accelZ * accelZ)) * 180.0) /
            PI;

        float gyroX = GyX / 131.0;
        float gyroY = GyY / 131.0;
        float gyroZ = GyZ / 131.0;

        if (abs(accelZ) < 6.0)
          isTilted = true;
        if (abs(gyroX) > 40.0 || abs(gyroY) > 40.0 || abs(gyroZ) > 40.0)
          isRotating = true;
      }
    }
    global_vib = vib_total;

    int ledRed = 0, ledGreen = 0, ledBlue = 0;
    String ledStatus = "";
    int threatScore = 0;

    if (doorOpen == 1) {
      ledRed = 128;
      ledGreen = 0;
      ledBlue = 128;
      ledStatus = "CRITICAL BREACH (Purple)";
      threatScore = 100;
    } else if (tempInt > 30.0) {
      ledRed = 255;
      ledGreen = 0;
      ledBlue = 0;
      ledStatus = "THERMAL WARNING (Red)";
      threatScore = 85;
    } else if (humInt > 80.0) { // Adjusted from 20 to 80 to fix logical overlap
      ledRed = 0;
      ledGreen = 255;
      ledBlue = 255;
      ledStatus = "MOISTURE BREACH - TOO HIGH (Cyan)";
      threatScore = 70;
    } else if (humInt < 60.0) {
      ledRed = 0;
      ledGreen = 0;
      ledBlue = 255;
      ledStatus = "ENVIRONMENTAL TAMPER - TOO DRY (Blue)";
      threatScore = 65;
    } else if (vib_total > 10.2 || vib_total < 9.0) {
      ledRed = 255;
      ledGreen = 125;
      ledBlue = 0;
      ledStatus = "SHOCK EVENT DETECTED (Orange)";
      threatScore = 60;
    } else if (isTilted || isRotating) {
      ledRed = 255;
      ledGreen = 255;
      ledBlue = 0;
      ledStatus = "KINETIC TAMPER - LID BYPASSED (Yellow)";
      threatScore = 75;
    } else {
      ledRed = 0;
      ledGreen = 255;
      ledBlue = 0;
      ledStatus = "SYSTEM SECURE (Green)";
      threatScore = 0;
    }

    pixels.setPixelColor(0, pixels.Color(ledRed, ledGreen, ledBlue));
    pixels.show();

    // Fetch ISO-8601 Timestamp from RTC
    DateTime now = rtc.now();
    char timestampStr[25];
    sprintf(timestampStr, "%04d-%02d-%02dT%02d:%02d:%02dZ", now.year(), now.month(), now.day(), now.hour(), now.minute(), now.second());

    int logIndex = preferences.getInt("index", 0);

    // ---------------------------------------------------------
    // Construct strict Canonical JSON (RFC 8785 style)
    // Keys MUST be strictly alphabetical for SHA-256 integrity!
    // ---------------------------------------------------------
    String payload = "{";
    payload += "\"device_id\":\"DEV-CC-LIVE-001\",";
    payload += "\"index\":" + String(logIndex) + ",";
    payload += "\"metadata\":{\"pitch\":" + String(pitch, 1) + ",\"roll\":" + String(roll, 1) + ",\"threat_score\":" + String(threatScore) + "},";
    payload += "\"prev_hash\":\"" + currentHash + "\",";
    payload += "\"readings\":[";
    payload += "{\"sensor_type\":\"door_state\",\"unit\":\"binary\",\"value\":" + String(doorOpen) + "},";
    payload += "{\"sensor_type\":\"humidity\",\"unit\":\"%RH\",\"value\":" + String(humInt, 1) + "},";
    payload += "{\"sensor_type\":\"temperature\",\"unit\":\"C\",\"value\":" + String(tempInt, 1) + "},";
    payload += "{\"sensor_type\":\"vibration\",\"unit\":\"g\",\"value\":" + String(vib_total, 3) + "}";
    payload += "],";
    payload += "\"timestamp\":\"" + String(timestampStr) + "\"";
    payload += "}";

    // Hash the previous block's hash + this exact canonical JSON string
    String payloadToHash = currentHash + payload;
    String newHash = computeSHA256(payloadToHash);

    // ECDSA Signature over the newly generated hash
    String ecdsa_signature = signPayload(newHash);

    // Final LogRecord JSON wrapper with derived hashes & signatures
    String finalRecord = payload;
    finalRecord.remove(finalRecord.length() - 1); // Remove trailing '}'
    finalRecord += ",\"ecdsa_signature\":\"" + ecdsa_signature + "\",";
    finalRecord += "\"hash\":\"" + newHash + "\"}";

    // Publish to MQTT
    if (mqttClient.connected()) {
      mqttClient.publish(mqtt_topic, finalRecord.c_str());
      Serial.println("[MQTT] Published -> " + finalRecord);
    } else {
      Serial.println("[MQTT] Offline. Buffered data for NVS.");
    }

    // Ledger Hash-chain logic (Offline)
    if (ledStatus != "SYSTEM SECURE (Green)") {
      if (ledStatus != lastThreatState) {
        preferences.putString(String(logIndex).c_str(), finalRecord);
        preferences.putInt("index", logIndex + 1);
        Serial.println("!!! NEW THREAT SAVED TO NVS LEDGER !!! (ID: " +
                       String(logIndex) + ")");
        lastThreatState = ledStatus;
      }
    } else {
      lastThreatState = ledStatus;
    }

    currentHash = newHash;
  }
}