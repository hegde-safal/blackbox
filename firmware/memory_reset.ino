#include <Arduino.h>
#include <Preferences.h>
#include <Adafruit_NeoPixel.h>

#define NEOPIXEL_PIN 48
Adafruit_NeoPixel pixels(1, NEOPIXEL_PIN, NEO_GRB + NEO_KHZ800);

Preferences preferences;

void setup() {
  pixels.begin();
  pixels.setBrightness(100);
  
  // Turn LED PURPLE while wiping
  pixels.setPixelColor(0, pixels.Color(128, 0, 128)); 
  pixels.show();
  
  Serial.begin(115200);
  
  // Pause to let you open the Serial Monitor (Optional)
  delay(3000); 

  Serial.println("\n=============================================");
  Serial.println("      NVS LEDGER FORMAT UTILITY ENGAGED      ");
  Serial.println("=============================================");

  Serial.println("[!] Accessing internal NVS partition...");
  
  // 1. Open the exact namespace used by your main program
  preferences.begin("secure_log", false);

  // 2. Nuke the entire namespace (deletes all chained hashes and JSON blocks)
  Serial.println("[!] Erasing all cryptographic blocks...");
  preferences.clear();

  // 3. Force the log index back to absolute zero
  Serial.println("[!] Resetting Threat ID counter to 0...");
  preferences.putInt("index", 0);

  // 4. Close the memory
  preferences.end();

  Serial.println("=============================================");
  Serial.println(">>> SUCCESS: LEDGER COMPLETELY WIPED <<<");
  Serial.println("=============================================\n");

  // Turn LED GREEN to confirm it is done
  pixels.setPixelColor(0, pixels.Color(0, 255, 0)); 
  pixels.show();
}

void loop() {
  // Lock the processor. Do not loop.
  delay(1000);
}
