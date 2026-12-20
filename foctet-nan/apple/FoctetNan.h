#pragma once
#include <stdint.h>
typedef void (*NanCommand)(uint64_t, int32_t, uint64_t, const uint8_t * _Nullable, int32_t);
void foctet_nan_install(NanCommand _Nonnull command);
void foctet_nan_event(uint64_t key, int32_t code, uint64_t operation,
                      const uint8_t * _Nullable bytes, int32_t length);
