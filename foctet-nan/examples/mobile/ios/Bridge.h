#include <stdbool.h>

char * _Nonnull check_pin(void);
char * _Nonnull check_status(void);
void check_free(char * _Nonnull text);
void check_start(const char * _Nonnull peer, bool subscriber, bool extended);
void check_cancel(void);
bool check_running(void);
#include "../../../apple/FoctetNan.h"
void check_offline(void);
void check_apple_host(void);
