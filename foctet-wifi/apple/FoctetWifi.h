#pragma once
#include <stdint.h>
typedef void (*WifiCommand)(uint64_t, int32_t, uint64_t, const uint8_t * _Nullable, int32_t);
void foctet_wifi_install(WifiCommand _Nonnull command);
void foctet_wifi_event(uint64_t key, int32_t code, uint64_t operation,
                      const uint8_t * _Nullable bytes, int32_t length);
