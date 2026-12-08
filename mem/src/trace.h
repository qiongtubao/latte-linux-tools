#ifndef MEM_TRACE_USER_H
#define MEM_TRACE_USER_H

#include <stdbool.h>

struct output;
struct tracing;

struct tracing *trace_open(void);
void trace_report(struct tracing *trace, struct output *out, const char *inactive_reason);
void trace_close(struct tracing *trace);

#endif
