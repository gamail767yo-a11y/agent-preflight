#ifndef AP_WINDOWS_CLASSIFY_H
#define AP_WINDOWS_CLASSIFY_H
#include <stddef.h>
#include <stdint.h>

enum ap_family { AP_V4 = 4, AP_V6 = 6 };
typedef struct {
    unsigned family;
    uint8_t addr[16]; /* network byte order, first 4 bytes for IPv4 */
    uint16_t port; /* already host byte order */
    uint32_t scope; /* already host byte order; ::1/::/mapped expected zero */
    uint32_t state;
    uint32_t pid; /* context-bind PID only; never printed */
} ap_row;
typedef struct {
    unsigned complete4, complete6, invalid, wildcard, exact;
    uint32_t binder; /* only to compare a single exact observation across reads */
} ap_snapshot;
enum ap_reason {
    AP_INVALID_INPUT,
    AP_SCOPE_UNKNOWN,
    AP_CHANGED,
    AP_NO_VISIBLE,
    AP_AMBIGUOUS,
    AP_BINDER_UNAVAILABLE,
    AP_BIND_CONTEXT_OBSERVED
};
int ap_parse_endpoint(const char *address, const char *portstr,
                      unsigned *family, uint16_t *port);
void ap_add(ap_snapshot *s, unsigned family, uint16_t port, const ap_row *row);
int ap_table_fits(size_t bytes, size_t table_offset, size_t row_size, size_t count);
enum ap_reason ap_classify(const ap_snapshot *a, const ap_snapshot *b);
const char *ap_reason_string(enum ap_reason r);
int ap_exit_code(enum ap_reason r);
#endif
