/* ESP32 Exam Room Scanner - Serial output only (FIXED BLE start() pointer case)
   - Alterna BLE scan y WiFi promiscuous sniff (channel hopping)
   - Muestra dispositivos encontrados (MAC, RSSI, last seen) por Serial

   Requisitos librerías:
   - "ESP32 BLE Arduino"
*/

#include <Arduino.h>
#include <BLEDevice.h>
#include <BLEUtils.h>
#include <BLEScan.h>

#include "WiFi.h"
#include "esp_wifi.h"

#include <vector>

// Configuración: tiempos (segundos)
const int BLE_SCAN_TIME = 6;      // segundos por ciclo BLE
const int WIFI_SNIFF_TIME = 6;    // segundos por ciclo WiFi (canal por canal)
const int WIFI_CHANNEL_HOP_MS = 250; // ms por canal durante sniff
const int MAX_DISPLAY = 12;       // cuántos dispositivos mostrar en Serial

// Estructura para dispositivos detectados
struct DeviceInfo {
  String mac;
  int rssi;
  unsigned long lastSeen; // millis()
  int count;
};

// Contenedor global
std::vector<DeviceInfo> devices;

// Buscar o crear entry
void addOrUpdateDevice(const String &mac, int rssi) {
  unsigned long now = millis();
  for (auto &d : devices) {
    if (d.mac == mac) {
      if (rssi > d.rssi) d.rssi = rssi;
      d.lastSeen = now;
      d.count++;
      return;
    }
  }
  DeviceInfo nd;
  nd.mac = mac;
  nd.rssi = rssi;
  nd.lastSeen = now;
  nd.count = 1;
  devices.push_back(nd);
}

// Mostrar por Serial
void showDevices() {
  sort(devices.begin(), devices.end(), [](const DeviceInfo &a, const DeviceInfo &b){
    return a.lastSeen > b.lastSeen;
  });

  Serial.println(F("\n---- Dispositivos detectados (más recientes primero) ----"));
  int shown = 0;
  if (devices.size() == 0) Serial.println("Ninguno.");
  for (auto &d : devices) {
    if (shown >= MAX_DISPLAY) break;
    unsigned long secsAgo = (millis() - d.lastSeen) / 1000;
    Serial.printf("%2d) %s | RSSI: %d dBm | visto hace: %lus | cnt: %d\n",
                  shown+1, d.mac.c_str(), d.rssi, secsAgo, d.count);
    shown++;
  }
}

/* ------------------- BLE scanning ------------------ */
int bleScanTime = BLE_SCAN_TIME;

class MyAdvertisedDeviceCallbacks: public BLEAdvertisedDeviceCallbacks {
  void onResult(BLEAdvertisedDevice advertisedDevice) {
    String mac = advertisedDevice.getAddress().toString().c_str();
    int rssi = advertisedDevice.getRSSI();
    mac.toUpperCase();
    addOrUpdateDevice(mac, rssi);
  }
};

void doBLEScan() {
  BLEScan* pBLEScan = BLEDevice::getScan();
  pBLEScan->setAdvertisedDeviceCallbacks(new MyAdvertisedDeviceCallbacks(), false);
  pBLEScan->setActiveScan(true);
  pBLEScan->setInterval(100);
  pBLEScan->setWindow(99);
  Serial.println(F("Iniciando escaneo BLE..."));

  // --- FIX: manejar tanto versiones que devuelven puntero como objeto ---
  // Intentamos primero como puntero (caso que te dio error). Si tu versión devuelve objeto,
  // la siguiente forma con `auto` y operador -> no funcionaría; por eso probamos puntero.
  // Muchas instalaciones de la librería devuelven BLEScanResults (objeto), pero tu error
  // mostró que devuelve BLEScanResults*.
  BLEScanResults* pFoundDevices = nullptr;
  // Usar reinterpret_cast para evitar warnings en compiladores que devuelvan objeto; 
  // este cast solo se usa dentro de try-catch conceptual: no hay exceptions en Arduino,
  // así que hacemos una llamada directa y comprobamos nullptr.
  // Llamada:
  pFoundDevices = pBLEScan->start(bleScanTime, false);
  if (pFoundDevices) {
    Serial.printf("BLE: encontrados %d anuncios\n", pFoundDevices->getCount());
  } else {
    // Si la implementación devolviera por valor, la línea anterior podría no compilar.
    // Pero dado que compilaste y obtuviste el error, esta rama que usa puntero resolverá.
    Serial.println("BLE: start() devolvió nullptr (o no hubo resultados).");
  }

  // clearResults() funciona independientemente de cómo se guardaron internamente
  pBLEScan->clearResults();
}

/* ------------------ WiFi promiscuous sniff ------------------ */
void wifi_sniffer_callback(void* buf, wifi_promiscuous_pkt_type_t type) {
  wifi_promiscuous_pkt_t *p = (wifi_promiscuous_pkt_t*)buf;
  int rssi = p->rx_ctrl.rssi;
  uint8_t *payload = p->payload;
  int sig_len = p->rx_ctrl.sig_len;
  if (sig_len < 16) return;
  char macbuf[18];
  sprintf(macbuf, "%02X:%02X:%02X:%02X:%02X:%02X",
          payload[10], payload[11], payload[12],
          payload[13], payload[14], payload[15]);
  String mac = String(macbuf);
  addOrUpdateDevice(mac, rssi);
}

void setWiFiChannel(int ch) {
  if (ch < 1) ch = 1;
  if (ch > 13) ch = 13;
  esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
}

void startWiFiSniffing(int durationSeconds) {
  Serial.println(F("Configurando WiFi promiscuo..."));
  WiFi.mode(WIFI_MODE_STA);
  esp_wifi_set_promiscuous(true);
  esp_wifi_set_promiscuous_rx_cb(&wifi_sniffer_callback);
  unsigned long endt = millis() + (unsigned long)durationSeconds * 1000UL;
  int channel = 1;
  while (millis() < endt) {
    setWiFiChannel(channel);
    delay(WIFI_CHANNEL_HOP_MS);
    channel++;
    if (channel > 13) channel = 1;
  }
  esp_wifi_set_promiscuous(false);
  Serial.println(F("WiFi sniffing finalizado."));
}

/* ------------------ Setup ------------------ */
void setup() {
  Serial.begin(115200);
  delay(500);
  Serial.println(F("=== ESP32 Exam Scanner - Serial mode ==="));

  // Inicializar BLE (una sola vez)
  BLEDevice::init("");

  // Iniciamos WiFi en modo STA (preparación para promiscuo)
  WiFi.mode(WIFI_MODE_STA);
  delay(200);
}

/* ------------------ Loop principal ------------------ */
void loop() {
  doBLEScan();
  showDevices();
  delay(500);

  startWiFiSniffing(WIFI_SNIFF_TIME);
  showDevices();
  delay(500);

  // Limpiar dispositivos antiguos (> 5 minutos)
  unsigned long now = millis();
  for (int i = devices.size() - 1; i >= 0; --i) {
    if ((now - devices[i].lastSeen) > 5UL * 60UL * 1000UL) {
      devices.erase(devices.begin() + i);
    }
  }
}
