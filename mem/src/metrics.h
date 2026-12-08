#ifndef MEM_METRICS_H
#define MEM_METRICS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

enum metric_unit { COUNT, BYTES, LIMIT };

struct metric {
	char *name;
	uint64_t value;
	enum metric_unit unit;
};

struct metrics {
	struct metric *items;
	size_t len;
	size_t capacity;
	bool available;
};

enum metric_format { MEMINFO, NODE_MEMINFO, COUNTERS, CGROUP_NUMA };

struct psi_line {
	bool available;
	double average[3];
	uint64_t total_us;
};

struct psi {
	struct psi_line some;
	struct psi_line full;
};

struct placement {
	struct metrics pages;
	struct metrics bytes;
	bool partial;
};

struct output {
	bool json;
	unsigned depth;
	bool first[12];
};

FILE *open_input(const char *path, bool quiet_missing);
bool parse_u64(const char *value, uint64_t *number);
char *read_string(const char *path, bool quiet_missing);
void put_metric(struct metrics *metrics, const char *name, uint64_t value, enum metric_unit unit);
const struct metric *get_metric(const struct metrics *metrics, const char *name);
void free_metrics(struct metrics *metrics);
struct metrics read_metrics(const char *path, enum metric_format format, bool quiet_missing);
struct psi read_psi(const char *path);
struct placement read_placement(const char *path);
void free_placement(struct placement *placement);
bool counter_delta(const struct metrics *now, const struct metrics *before,
		   const char *name, uint64_t *delta);

void out_begin(struct output *out, const char *key);
void out_end(struct output *out);
void out_null(struct output *out, const char *key);
void out_string(struct output *out, const char *key, const char *value);
void out_bool(struct output *out, const char *key, bool value);
void out_value(struct output *out, const char *key, uint64_t value, enum metric_unit unit);
void out_float(struct output *out, const char *key, double value);
void out_metrics(struct output *out, const char *key, const struct metrics *metrics,
		 const char *const *text_keys);
void out_rates(struct output *out, const struct metrics *now, const struct metrics *before,
	       double elapsed);
void out_psi(struct output *out, const struct psi *now, const struct psi *before, double elapsed);

#endif
