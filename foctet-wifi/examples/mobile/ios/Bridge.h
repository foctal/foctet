#include "../../../apple/FoctetWifi.h"
#include <stdbool.h>

char * _Nonnull check_pin(void);
char * _Nonnull check_status(void);
void check_free(char * _Nonnull text);
void check_start(const char * _Nonnull peer, bool central, int32_t options);
void check_cancel(void);
bool check_running(void);
