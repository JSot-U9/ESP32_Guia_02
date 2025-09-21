// esp32_exam_scanner_fixed.ino
// Versión corregida para evitar errores de tipos con getManufacturerData() y getServiceUUID()

#define USE_WIFI 1
#define USE_BLE 1

const int RSSI_THRESHOLD = -70;
const bool KEEP_STRONGER = true;

const int WIFI_CHANNEL_HOP_MS = 200;
const int WIFI_SNIFF_TIME_S = 6;
const int BLE_SCAN_TIME_S = 4;

#include <Arduino.h>
#include <vector>
#include <algorithm>
#include <string>

#if USE_BLE
  #include <BLEDevice.h>
  #include <BLEUtils.h>
  #include <BLEScan.h>
#endif

#if USE_WIFI
  #include "WiFi.h"
  #include "esp_wifi.h"
#endif

// ---------- Utilities ----------
uint32_t fnv1a_32(const char *s) {
  uint32_t h = 0x811c9dc5;
  while (*s) { h ^= (uint8_t)(*s++); h *= 16777619u; }
  return h;
}

String macBytesToString(uint8_t b[6]) {
  char buf[18];
  sprintf(buf, "%02X:%02X:%02X:%02X:%02X:%02X",
          b[0], b[1], b[2], b[3], b[4], b[5]);
  return String(buf);
}

String privateMacFromString(const String &macReal) {
  uint32_t h = fnv1a_32(macReal.c_str());
  uint8_t out[6];
  for (int i=0;i<6;i++) out[i] = (uint8_t)((h >> (8*(i%4))) & 0xFF) ^ (uint8_t)(i*31 + 0x5A);
  out[0] = (out[0] & 0xFE) | 0x02; // local-admin, unicast
  return macBytesToString(out);
}

// ---------- OUI table (small) ----------
struct OUIEntry { const char *prefix; const char *vendor; const char *model_hint; };
const OUIEntry ouiTable[] = {
  {"F4:5C:89", "Apple", "iPhone/iPad/AirPods"},
  {"D8:9E:0F", "Apple", "Apple device"},
  {"A4:5E:60", "Apple", "Apple device"},
  {"44:65:0D", "Google", "Pixel/Google Home"},
  {"24:6F:28", "Espressif", "ESP-based IoT"},
  {"5C:CF:7F", "Realtek", "Network/IoT"},
  {"38:2C:4A", "Samsung", "Samsung phone/tablet"},
  {"00:1E:65", "Huawei", "Huawei phone"},
  {"3C:5A:B4", "Xiaomi", "Xiaomi phone"},
  {"00:17:FA", "Intel", "PC/Module (Intel)"},
  {"00:0C:29", "VMware", "VMware/Virtual"},
};
const int OUI_TABLE_SIZE = sizeof(ouiTable)/sizeof(ouiTable[0]);

String vendorFromMacString(const String &mac) {
  String up = mac; up.toUpperCase();
  for (int i=0;i<OUI_TABLE_SIZE;i++) {
    String p(ouiTable[i].prefix);
    if (up.startsWith(p)) return String(ouiTable[i].vendor);
  }
  return String("Unknown");
}
String modelHintFromMacString(const String &mac) {
  String up = mac; up.toUpperCase();
  for (int i=0;i<OUI_TABLE_SIZE;i++) {
    String p(ouiTable[i].prefix);
    if (up.startsWith(p)) return String(ouiTable[i].model_hint);
  }
  return String("");
}

// ---------- Device record ----------
struct DeviceRecord {
  String realMac;
  String privateMac;
  String vendor;
  String modelHint;
  String type; // "WiFi" or "BLE"
  int rssi;
  unsigned long lastSeen;
  int count;
};
std::vector<DeviceRecord> deviceList;

void addOrUpdateRecord(const String &realMac, const String &vendor,
                       const String &modelHint, const String &type, int rssi) {
  unsigned long now = millis();
  for (auto &d : deviceList) {
    if (d.realMac == realMac) {
      if (rssi > d.rssi) d.rssi = rssi;
      d.lastSeen = now;
      d.count++;
      return;
    }
  }
  DeviceRecord rec;
  rec.realMac = realMac;
  rec.privateMac = privateMacFromString(realMac);
  rec.vendor = vendor;
  rec.modelHint = modelHint;
  rec.type = type;
  rec.rssi = rssi;
  rec.lastSeen = now;
  rec.count = 1;
  deviceList.push_back(rec);
}

void printRecords() {
  Serial.println(F("\n--- Results (privateMAC | vendor | modelHint | type | RSSI | cnt | secondsAgo) ---"));
  sort(deviceList.begin(), deviceList.end(), [](const DeviceRecord &a, const DeviceRecord &b){
    return a.lastSeen > b.lastSeen;
  });
  unsigned long now = millis();
  for (auto &d : deviceList) {
    unsigned long s = (now - d.lastSeen) / 1000;
    Serial.print(d.privateMac); Serial.print(" | ");
    Serial.print(d.vendor); Serial.print(" | ");
    Serial.print(d.modelHint.length()?d.modelHint:"(no model)"); Serial.print(" | ");
    Serial.print(d.type); Serial.print(" | ");
    Serial.print(d.rssi); Serial.print(" dBm | ");
    Serial.print(d.count); Serial.print(" | ");
    Serial.print(s); Serial.println("s");
  }
}

// ---------- Helpers ----------
String asciiSanitize(const uint8_t *buf, int len, int maxOut=64) {
  String out="";
  for (int i=0;i<len && (int)out.length()<maxOut;i++) {
    char c = (char)buf[i];
    if (c >= 32 && c <= 126) out += c;
    else out += ' ';
  }
  return out;
}

// ---------- BLE: iBeacon and manufacturer parsing (fixed) ----------
#if USE_BLE
class MyBLECallbacks: public BLEAdvertisedDeviceCallbacks {
  void onResult(BLEAdvertisedDevice advertisedDevice) {
    String mac = advertisedDevice.getAddress().toString().c_str();
    int rssi = advertisedDevice.getRSSI();

    if (KEEP_STRONGER) {
      if (rssi < RSSI_THRESHOLD) return;
    } else {
      if (rssi > RSSI_THRESHOLD) return;
    }

    String vendor = vendorFromMacString(mac);
    String modelHint = "";

    if (advertisedDevice.haveName()) {
      String nm = String(advertisedDevice.getName().c_str());
      String low = nm; low.toLowerCase();
      if (low.indexOf("iphone") >= 0) modelHint = "iPhone (from name)";
      else if (low.indexOf("ipad") >= 0) modelHint = "iPad (from name)";
      else if (low.indexOf("pixel") >= 0) modelHint = "Pixel (from name)";
      else if (low.indexOf("airpods") >= 0) modelHint = "AirPods (from name)";
      else if (nm.length() > 0 && nm.length() < 30) modelHint = nm.substring(0, min((int)nm.length(), 20));
    }

    // --- manufacturer data: handle both Arduino String and std::string ---
    if (advertisedDevice.haveManufacturerData()) {
      // getManufacturerData() can be String or std::string depending on the library version.
      // we capture it with auto then copy using c_str() + length() to std::string safely.
      auto mdSrc = advertisedDevice.getManufacturerData();
      std::string md;
      md.assign(mdSrc.c_str(), mdSrc.length()); // works whether mdSrc is Arduino String or std::string
      const uint8_t *buf = (const uint8_t*)md.data();
      size_t len = md.size();

      if (len >= 25) {
        if (buf[0] == 0x4C && buf[1] == 0x00 && buf[2] == 0x02 && buf[3] == 0x15) {
          char uuidStr[37];
          sprintf(uuidStr,
                  "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                  buf[4],buf[5],buf[6],buf[7], buf[8],buf[9], buf[10],buf[11],
                  buf[12],buf[13], buf[14],buf[15], buf[16],buf[17], buf[18],buf[19]);
          uint16_t major = (buf[20] << 8) | buf[21];
          uint16_t minor = (buf[22] << 8) | buf[23];
          int8_t tx = (int8_t)buf[24];
          if (modelHint.length() == 0) modelHint = String("iBeacon:") + String(uuidStr).substring(0,8);
          String manAscii = asciiSanitize(buf, min((int)len, 40));
          Serial.print("[BLE] iBeacon manAscii: "); Serial.println(manAscii);
        }
      } else {
        String manAscii = asciiSanitize((const uint8_t*)md.data(), min((int)md.size(), 40));
        if (manAscii.length() > 3 && modelHint.length()==0) {
          modelHint = manAscii.substring(0, min((int)manAscii.length(), 20));
        }
      }
    }

    // --- service UUID (single) : use getServiceUUID if present ---
    if (advertisedDevice.haveServiceUUID()) {
      BLEUUID su = advertisedDevice.getServiceUUID();
      String us = String(su.toString().c_str());
      if (us.indexOf("7905F431") >= 0) { // ANCS
        if (modelHint.length()==0) modelHint = "iPhone (ANCS)";
      }
    }

    if (modelHint.length() == 0) {
      String byoui = modelHintFromMacString(mac);
      if (byoui.length()) modelHint = byoui;
    }

    addOrUpdateRecord(mac, vendor, modelHint, "BLE", rssi);
  }
};
#endif

// ---------- WiFi: sniff and IE parsing ----------
#if USE_WIFI
void wifiSnifferCb(void* buf, wifi_promiscuous_pkt_type_t pktType) {
  (void)pktType;
  wifi_promiscuous_pkt_t *p = (wifi_promiscuous_pkt_t*)buf;
  int rssi = p->rx_ctrl.rssi;
  uint8_t *payload = p->payload;
  int len = p->rx_ctrl.sig_len;
  if (len < 16) return;

  char macbuf[18];
  sprintf(macbuf, "%02X:%02X:%02X:%02X:%02X:%02X",
          payload[10], payload[11], payload[12],
          payload[13], payload[14], payload[15]);
  String realMac = String(macbuf);

  if (KEEP_STRONGER) {
    if (rssi < RSSI_THRESHOLD) return;
  } else {
    if (rssi > RSSI_THRESHOLD) return;
  }

  String vendor = vendorFromMacString(realMac);
  String modelHint = modelHintFromMacString(realMac);

  // parse IE tags (very heuristic)
  for (int i=0;i+2 < len;i++) {
    uint8_t tag = payload[i];
    uint8_t tlen = payload[i+1];
    if (i + 2 + tlen > len) continue;
    if (tag == 0x00 && tlen > 0 && tlen <= 32) { // SSID
      bool printable = true;
      for (int j=0;j<tlen;j++) {
        uint8_t c = payload[i+2+j];
        if (!(c >= 32 && c <= 126)) { printable = false; break; }
      }
      if (printable) {
        String ssid = "";
        for (int j=0;j<tlen;j++) ssid += (char)payload[i+2+j];
        if (ssid.length()>0) {
          if (ssid.indexOf("iPhone")>=0 || ssid.indexOf("iPad")>=0) modelHint = ssid.substring(0, min((int)ssid.length(), 30));
          else if (modelHint.length() == 0 && ssid.length() < 30) {
            if (ssid.indexOf("iPhone")>=0 || ssid.indexOf("iPad")>=0) modelHint = ssid;
          }
        }
      }
    } else if (tag == 0xDD) {
      if (tlen >= 3) {
        String ascii = asciiSanitize(payload + i + 2, tlen, 40);
        if (ascii.indexOf("iPhone") >= 0 || ascii.indexOf("Apple") >= 0) {
          modelHint = ascii.substring(0, min((int)ascii.length(), 30));
        } else {
          if (modelHint.length() == 0 && ascii.indexOf("Android") >= 0) modelHint = "Android (from IE)";
        }
      }
    }
  }

  if (modelHint.length() == 0 && vendor == "Apple") modelHint = "Apple device (unknown model)";

  addOrUpdateRecord(realMac, vendor, modelHint, "WiFi", rssi);
}

void setChannel(int ch) {
  if (ch < 1) ch = 1;
  if (ch > 13) ch = 13;
  esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
}

void startWifiSniffing(int durationSeconds) {
  WiFi.mode(WIFI_MODE_STA);
  esp_wifi_set_promiscuous(true);
  esp_wifi_set_promiscuous_rx_cb(&wifiSnifferCb);
  unsigned long endt = millis() + (unsigned long)durationSeconds * 1000UL;
  int ch = 1;
  while (millis() < endt) {
    setChannel(ch);
    delay(WIFI_CHANNEL_HOP_MS);
    ch++;
    if (ch > 13) ch = 1;
  }
  esp_wifi_set_promiscuous(false);
}
#endif

// ---------- setup & loop ----------
void setup() {
  Serial.begin(115200);
  delay(200);
  Serial.println(F("=== ESP32 Scanner (fixed) - BLE/WiFi iPhone hints ==="));
#if USE_BLE
  BLEDevice::init("");
#endif
#if USE_WIFI
  WiFi.mode(WIFI_MODE_STA);
  delay(50);
#endif
}

void loop() {
#if USE_BLE
  BLEScan* pBLEScan = BLEDevice::getScan();
  static MyBLECallbacks *cb = nullptr;
  if (!cb) cb = new MyBLECallbacks();
  pBLEScan->setAdvertisedDeviceCallbacks(cb, false);
  pBLEScan->setActiveScan(true);
  pBLEScan->start(BLE_SCAN_TIME_S, false);
  pBLEScan->clearResults();
#endif

#if USE_WIFI
  startWifiSniffing(WIFI_SNIFF_TIME_S);
#endif

  printRecords();

  unsigned long now = millis();
  for (int i = (int)deviceList.size()-1; i >= 0; --i) {
    if ((now - deviceList[i].lastSeen) > (10UL * 60UL * 1000UL)) deviceList.erase(deviceList.begin() + i);
  }

  delay(500);
}
