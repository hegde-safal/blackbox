#include <Arduino.h>
#include <Preferences.h>
#include <Adafruit_NeoPixel.h>

#define NEOPIXEL_PIN 48
Adafruit_NeoPixel pixels(1, NEOPIXEL_PIN, NEO_GRB + NEO_KHZ800);

Preferences preferences;

void setup() {
  pixels.begin();
  pixels.setBrightness(100);
  
  // Turn LED BLUE to show it is waiting for the Serial Monitor
  pixels.setPixelColor(0, pixels.Color(0, 0, 255)); 
  pixels.show();
  
  Serial.begin(115200);
  
  // Magic Lock: It will not print until you open the Serial Monitor!
  while (!Serial) {
    delay(10); 
  }
  delay(1000); 

  // Turn LED ORANGE while processing the extraction
  pixels.setPixelColor(0, pixels.Color(255, 165, 0)); 
  pixels.show();

  preferences.begin("secure_log", true); // "true" means Read-Only mode!
  
  int totalLogs = preferences.getInt("index", 0);

  Serial.println("\n--- BEGIN FORENSIC JSON EXPORT ---\n");
  
  Serial.println("{");
  Serial.println("  \"version\": \"1.0\",");
  Serial.println("  \"device_id\": \"DEV-CC-LIVE-001\",");
  Serial.println("  \"genesis_hash\": \"0000000000000000000000000000000000000000000000000000000000000000\",");
  Serial.print("  \"record_count\": "); Serial.print(totalLogs); Serial.println(",");
  Serial.println("  \"records\": [");

  for (int i = 0; i < totalLogs; i++) {
    String rawLog = preferences.getString(String(i).c_str(), "");
    
    if (rawLog != "") {
      // If we encounter legacy pipe-delimited logs, extract just the JSON part, otherwise print as-is
      int splitIndex = rawLog.indexOf('|');
      String blockData = (splitIndex != -1) ? rawLog.substring(splitIndex + 1) : rawLog;

      Serial.print("    ");
      Serial.print(blockData);
      
      // Handle trailing commas for the JSON array
      if (i < totalLogs - 1) {
        Serial.println(",");
      } else {
        Serial.println("");
      }
    }
  }

  // Close the JSON Array and Object
  Serial.println("  ]");
  Serial.println("}");
  
  Serial.println("\n--- END FORENSIC JSON EXPORT ---");

  preferences.end();

  // Turn LED GREEN to confirm extraction is complete
  pixels.setPixelColor(0, pixels.Color(0, 255, 0)); 
  pixels.show();
}

void loop() {
  // Lock the processor.
  delay(1000);
}
