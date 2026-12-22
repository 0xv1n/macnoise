#include <stdint.h>

int mediaAuthorizationStatus(int kind);
int mediaHasUsageDescription(int kind);
void mediaRequestAccess(int kind, uint64_t token);
extern void mediaRequestCallback(uint64_t token, int granted);
