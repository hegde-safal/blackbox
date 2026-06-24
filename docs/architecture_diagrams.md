# System Architecture & Workflow

Here are the high-level diagrams detailing the physical and software architecture of the Tamper-Evident Blackbox system.

## 1. System Block Diagram
This diagram outlines the physical hardware components, the secure transport layer, and the internal modules of the FastAPI Command & Control dashboard.

```mermaid
graph TD
    subgraph Hardware Edge Device ["ESP32-S3 Blackbox"]
        direction TB
        subgraph Sensors ["Sensor Array"]
            DHT1["DHT22 Primary"]
            DHT2["DHT22 Secondary"]
            IMU["MPU6050 (Pitch/Roll/Shock)"]
            REED["Magnetic Reed Switch"]
        end
        ESP["ESP32-S3 Core"]
        RTC["DS3231 RTC"]
        NVS[("W25Q64 SPI NOR Flash")]
        LED(("WS2812B NeoPixel"))
        Crypto["MbedTLS (SECP256R1)"]
        
        DHT1 -->|"GPIO 15"| ESP
        DHT2 -->|"GPIO 16"| ESP
        IMU <-->|"I2C (SDA 8, SCL 9)"| ESP
        REED -->|"GPIO 13"| ESP
        RTC <-->|"I2C (SDA 8, SCL 9)"| ESP
        ESP <-->|"SPI (CS 4, CLK 12, MOSI 11, MISO 10)"| NVS
        ESP -->|"GPIO 48"| LED
        ESP <--> Crypto
    end

    subgraph Secure Transport ["Secure Transport Layer"]
        WIFI(("Wi-Fi"))
        TLS["TLS/SSL (Port 8883)"]
        MQTT["HiveMQ Cloud Cluster"]
        
        WIFI <--> TLS
        TLS <--> MQTT
    end

    subgraph Command & Control ["FastAPI C2 Dashboard"]
        BG["Paho-MQTT Daemon Thread"]
        API["FastAPI Event Loop"]
        VERIFY["Offline ECDSA Verifier"]
        ANOMALY["Anomaly & Plausibility Engine"]
        MERKLE["Merkle Audit Engine"]
        SMS["Twilio SMS Webhook"]
        
        subgraph Web UI ["Frontend Client"]
            SSE["Server-Sent Events (SSE)"]
            THREED["Three.js 3D Digital Twin"]
            MAP["Leaflet.js Geospatial Map"]
            AUDIT["Merkle Audit Tool"]
        end
        
        BG <--> API
        API --> VERIFY
        API --> ANOMALY
        API --> SMS
        API --> SSE
        API <--> MERKLE
        MERKLE <--> AUDIT
        SSE --> THREED
        SSE --> MAP
    end

    ESP <--> WIFI
    MQTT <--> BG
```

## 2. Telemetry & Alert Workflow
This flowchart tracks the exact lifecycle of a single sensor reading, from physical detection all the way to cloud rendering, statistical anomaly processing, and SMS alerts.

```mermaid
flowchart TD
    Start(["Device Boot"]) --> Init["Init Sensors, SPI Flash & NVS"]
    Init --> GenerateKey["Generate ECDSA Keypair in Volatile RAM"]
    
    GenerateKey --> Poll["Poll Sensors (DHT, MPU, Reed)"]
    Poll --> Calc["Calculate Threat Score (0-100)"]
    Calc --> UpdateLED["Update Physical NeoPixel Color"]
    UpdateLED --> Construct["Construct JSON Telemetry Packet"]
    Construct --> HashSign["SHA-256 Hash & ECDSA Sign Packet"]
    HashSign --> CheckNet{"Wi-Fi Connected?"}
    
    CheckNet -- "Yes" --> Pub["Publish to HiveMQ via TLS"]
    CheckNet -- "No" --> SaveNVS["Save Signed Block to Offline NVS Ledger"]
    
    SaveNVS --> Wait["Wait Delay Interval"]
    Pub --> Wait
    Wait --> Poll
    
    subgraph Dashboard Cloud Processing
        direction TB
        Recv["Receive MQTT Payload"] --> Parse["Parse JSON & Verify Format"]
        Parse --> AnomalyCheck["Run Anomaly & Plausibility Check"]
        AnomalyCheck --> Stream["Push data + anomaly/plausibility status via SSE"]
        Stream --> Render["Rotate 3D Twin & Update Live Stats"]
        Parse --> CheckAlert{"Threat >= 50 or Door Open?"}
        
        CheckAlert -- "Yes" --> CheckThrottle{"Alert Sent Recently?"}
        CheckThrottle -- "No" --> SendSMS["Trigger Twilio SMS Alert"]
        CheckThrottle -- "Yes" --> WaitNext["Wait for next packet"]
        
        CheckAlert -- "No" --> WaitNext
        SendSMS --> WaitNext
    end
    
    Pub -.->|"Secure Payload Transfer"| Recv
```
