#define _POSIX_C_SOURCE 200809L
#include "metrics.h"

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

FILE *open_input(const char *path, bool quiet_missing)
{
	FILE *file = fopen(path, "r");

	if (!file && !(quiet_missing && errno == ENOENT))
		fprintf(stderr, "%s: %s\n", path, strerror(errno));
	return file;
}

static bool finish_input(FILE *file, const char *path)
{
	bool success = !ferror(file);

	if (!success)
		fprintf(stderr, "%s: read failed\n", path);
	fclose(file);
	return success;
}

bool parse_u64(const char *value, uint64_t *number)
{
	char *end;

	if (!value || !isdigit((unsigned char)*value))
		return false;
	errno = 0;
	uintmax_t parsed = strtoumax(value, &end, 10);
	if (errno || *end != '\0' || parsed > UINT64_MAX)
		return false;
	*number = (uint64_t)parsed;
	return true;
}

static char *trim(char *value)
{
	while (isspace((unsigned char)*value))
		value++;
	size_t len = strlen(value);
	while (len && isspace((unsigned char)value[len - 1]))
		value[--len] = '\0';
	return value;
}

char *read_string(const char *path, bool quiet_missing)
{
	FILE *file = open_input(path, quiet_missing);
	char *line = NULL;
	size_t capacity = 0;

	if (!file)
		return NULL;
	ssize_t length = getline(&line, &capacity, file);
	if (!finish_input(file, path) || length < 0) {
		free(line);
		return NULL;
	}
	char *text = trim(line);
	memmove(line, text, strlen(text) + 1);
	return line;
}

static void *checked_memory(void *pointer)
{
	if (!pointer) {
		fprintf(stderr, "mem_collect: out of memory\n");
		exit(EXIT_FAILURE);
	}
	return pointer;
}

void put_metric(struct metrics *metrics, const char *name, uint64_t value, enum metric_unit unit)
{
	if (metrics->len == metrics->capacity) {
		metrics->capacity = metrics->capacity ? metrics->capacity * 2 : 32;
		metrics->items = checked_memory(realloc(metrics->items,
			metrics->capacity * sizeof(*metrics->items)));
	}
	metrics->items[metrics->len++] = (struct metric){
		.name = checked_memory(strdup(name)), .value = value, .unit = unit,
	};
}

const struct metric *get_metric(const struct metrics *metrics, const char *name)
{
	if (!metrics)
		return NULL;
	for (size_t i = 0; i < metrics->len; i++) {
		if (!strcmp(metrics->items[i].name, name))
			return &metrics->items[i];
	}
	return NULL;
}

void free_metrics(struct metrics *metrics)
{
	for (size_t i = 0; i < metrics->len; i++)
		free(metrics->items[i].name);
	free(metrics->items);
	*metrics = (struct metrics){0};
}

static void parse_cgroup_numa(struct metrics *metrics, char *line)
{
	char *state, *type = strtok_r(line, " \t\n", &state);
	char *word;

	if (!type)
		return;
	while ((word = strtok_r(NULL, " \t\n", &state))) {
		char key[128];
		char *equals = strchr(word, '=');
		uint64_t node, value;

		if (!equals || word[0] != 'N')
			continue;
		*equals = '\0';
		if (parse_u64(word + 1, &node) && parse_u64(equals + 1, &value) &&
		    snprintf(key, sizeof(key), "%s.%s", type, word) < (int)sizeof(key))
			put_metric(metrics, key, value, BYTES);
	}
}

struct metrics read_metrics(const char *path, enum metric_format format, bool quiet_missing)
{
	struct metrics metrics = {0};
	FILE *file = open_input(path, quiet_missing);
	char *line = NULL;
	size_t capacity = 0;

	if (!file)
		return metrics;
	while (getline(&line, &capacity, file) >= 0) {
		char *name = line;
		if (format == CGROUP_NUMA) {
			parse_cgroup_numa(&metrics, name);
			continue;
		}
		if (format == NODE_MEMINFO) {
			char *space = strchr(line + strspn(line, " \t"), ' ');
			if (!space || !(space = strchr(space + 1, ' ')))
				continue;
			name = space + 1;
		}
		char *separator = format == COUNTERS ? strpbrk(name, " \t") : strchr(name, ':');
		if (!separator)
			continue;
		*separator = '\0';
		char *value = trim(separator + 1);
		char *unit = strpbrk(value, " \t");
		if (unit)
			*unit++ = '\0';
		uint64_t number;
		if (!parse_u64(value, &number))
			continue;
		if (!unit) {
			put_metric(&metrics, name, number, COUNT);
		} else if (!strcmp(trim(unit), "kB") && number <= UINT64_MAX / 1024) {
			put_metric(&metrics, name, number * 1024, BYTES);
		}
	}
	free(line);
	if (finish_input(file, path))
		metrics.available = true;
	else
		free_metrics(&metrics);
	return metrics;
}

struct psi read_psi(const char *path)
{
	struct psi result = {0};
	FILE *file = open_input(path, false);
	char line[512], scope[8];

	if (!file)
		return result;
	while (fgets(line, sizeof(line), file)) {
		struct psi_line row = {0};
		if (sscanf(line, "%7s avg10=%lf avg60=%lf avg300=%lf total=%" SCNu64,
			   scope, &row.average[0], &row.average[1], &row.average[2],
			   &row.total_us) != 5)
			continue;
		row.available = true;
		if (!strcmp(scope, "some"))
			result.some = row;
		else if (!strcmp(scope, "full"))
			result.full = row;
	}
	if (!finish_input(file, path))
		result = (struct psi){0};
	return result;
}

static void add_metric(struct metrics *metrics, const char *name, uint64_t value, enum metric_unit unit)
{
	for (size_t i = 0; i < metrics->len; i++) {
		if (!strcmp(metrics->items[i].name, name)) {
			metrics->items[i].value += value;
			return;
		}
	}
	put_metric(metrics, name, value, unit);
}

struct placement read_placement(const char *path)
{
	struct placement result = {0};
	FILE *file = open_input(path, false);
	char *line = NULL;
	size_t capacity = 0;

	if (!file)
		return result;
	while (getline(&line, &capacity, file) >= 0) {
		char *end = line + strlen(line);
		uint64_t page_kb = 0, page_size = 0;
		const char prefix[] = "kernelpagesize_kB=";

		/* The kernel ends each populated VMA with Nn fields and its page size. */
		while (end > line) {
			while (end > line && isspace((unsigned char)end[-1]))
				*--end = '\0';
			char *start = end;
			while (start > line && !isspace((unsigned char)start[-1]))
				start--;
			if (!strncmp(start, prefix, sizeof(prefix) - 1)) {
				if (parse_u64(start + sizeof(prefix) - 1, &page_kb) &&
				    page_kb <= UINT64_MAX / 1024)
					page_size = page_kb * 1024;
			} else {
				char *equals = strchr(start, '=');
				uint64_t node, count;
				if (start[0] != 'N' || !equals || !parse_u64(equals + 1, &count))
					break;
				*equals = '\0';
				if (!parse_u64(start + 1, &node))
					break;
				add_metric(&result.pages, start, count, COUNT);
				if (page_size && count <= UINT64_MAX / page_size)
					add_metric(&result.bytes, start, count * page_size, BYTES);
				else
					result.partial = true;
			}
			end = start;
		}
	}
	free(line);
	if (finish_input(file, path)) {
		result.pages.available = true;
		result.bytes.available = true;
	} else {
		free_placement(&result);
	}
	return result;
}

void free_placement(struct placement *placement)
{
	free_metrics(&placement->pages);
	free_metrics(&placement->bytes);
}

bool counter_delta(const struct metrics *now, const struct metrics *before,
		   const char *name, uint64_t *delta)
{
	const struct metric *previous = get_metric(before, name);
	const struct metric *current = get_metric(now, name);

	if (!previous || !current || current->value < previous->value)
		return false;
	*delta = current->value - previous->value;
	return true;
}

static void indent(unsigned depth)
{
	printf("%*s", (int)(depth * 2), "");
}

static size_t utf8_width(const unsigned char *text)
{
	unsigned char first = text[0];
	if (first < 0xc2 || first > 0xf4)
		return 0;
	size_t width = first < 0xe0 ? 2 : first < 0xf0 ? 3 : 4;
	for (size_t i = 1; i < width; i++) {
		if ((text[i] & 0xc0) != 0x80)
			return 0;
	}
	unsigned char second = text[1];
	if ((first == 0xe0 && second < 0xa0) || (first == 0xed && second > 0x9f) ||
	    (first == 0xf0 && second < 0x90) || (first == 0xf4 && second > 0x8f))
		return 0;
	return width;
}

static void json_string(const char *text)
{
	putchar('"');
	for (const unsigned char *p = (const unsigned char *)text; *p; p++) {
		if (*p == '"' || *p == '\\')
			printf("\\%c", *p);
		else if (*p < 32)
			printf("\\u%04x", (unsigned int)*p);
		else if (*p < 128)
			putchar(*p);
		else {
			size_t width = utf8_width(p);
			if (width) {
				fwrite(p, 1, width, stdout);
				p += width - 1;
			} else {
				fputs("\\ufffd", stdout);
			}
		}
	}
	putchar('"');
}

static void out_prefix(struct output *out, const char *key)
{
	if (!out->json) {
		indent(out->depth - 1);
		printf("%s: ", key);
	} else if (out->depth) {
		if (!out->first[out->depth - 1])
			putchar(',');
		out->first[out->depth - 1] = false;
		json_string(key);
		putchar(':');
	}
}

static void out_break(const struct output *out)
{
	if (!out->json)
		putchar('\n');
}

void out_begin(struct output *out, const char *key)
{
	if (out->json) {
		if (key)
			out_prefix(out, key);
		putchar('{');
	} else if (key) {
		indent(out->depth - 1);
		printf("%s:\n", key);
	}
	out->first[out->depth++] = true;
}

void out_end(struct output *out)
{
	out->depth--;
	if (out->json)
		putchar('}');
}

void out_null(struct output *out, const char *key)
{
	out_prefix(out, key);
	fputs(out->json ? "null" : "—", stdout);
	out_break(out);
}

void out_string(struct output *out, const char *key, const char *value)
{
	if (!value) {
		out_null(out, key);
		return;
	}
	out_prefix(out, key);
	if (out->json)
		json_string(value);
	else {
		for (const unsigned char *p = (const unsigned char *)value; *p; p++) {
			if (*p < 32 || *p == 127)
				printf("\\x%02x", (unsigned int)*p);
			else
				putchar(*p);
		}
	}
	out_break(out);
}

void out_bool(struct output *out, const char *key, bool value)
{
	out_prefix(out, key);
	fputs(value ? "true" : "false", stdout);
	out_break(out);
}

static void print_value(const struct output *out, uint64_t value, enum metric_unit unit)
{
	if (unit == LIMIT) {
		fputs(out->json ? "\"max\"" : "max", stdout);
	} else if (unit == BYTES && !out->json && value >= 1024) {
		const char *units[] = { "KiB", "MiB", "GiB", "TiB", "PiB", "EiB" };
		double amount = (double)value / 1024;
		size_t i = 0;
		while (amount >= 1024 && i + 1 < sizeof(units) / sizeof(units[0])) {
			amount /= 1024;
			i++;
		}
		printf("%.1f %s", amount, units[i]);
	} else {
		printf("%" PRIu64 "%s", value, unit == BYTES && !out->json ? " B" : "");
	}
}

void out_value(struct output *out, const char *key, uint64_t value, enum metric_unit unit)
{
	out_prefix(out, key);
	print_value(out, value, unit);
	out_break(out);
}

void out_float(struct output *out, const char *key, double value)
{
	out_prefix(out, key);
	printf("%.6g", value);
	out_break(out);
}

void out_metrics(struct output *out, const char *key, const struct metrics *metrics,
		 const char *const *text_keys)
{
	if (!metrics->available) {
		out_null(out, key);
		return;
	}
	out_begin(out, key);
	if (out->json) {
		for (size_t i = 0; i < metrics->len; i++) {
			const struct metric *metric = &metrics->items[i];
			out_value(out, metric->name, metric->value, metric->unit);
		}
	} else {
		size_t columns = 0;
		size_t limit = text_keys ? SIZE_MAX : metrics->len;
		for (size_t i = 0; i < limit; i++) {
			if (text_keys && !text_keys[i])
				break;
			const struct metric *metric = text_keys ? get_metric(metrics, text_keys[i]) :
				&metrics->items[i];
			if (!metric)
				continue;
			if (columns % 3 == 0)
				indent(out->depth - 1);
			else
				fputs("  ", stdout);
			printf("%s=", metric->name);
			print_value(out, metric->value, metric->unit);
			if (++columns % 3 == 0)
				putchar('\n');
		}
		if (columns % 3)
			putchar('\n');
	}
	out_end(out);
}

void out_rates(struct output *out, const struct metrics *now, const struct metrics *before,
	       double elapsed)
{
	if (!before || !before->available || !now->available || elapsed <= 0) {
		out_null(out, "changes");
		return;
	}
	out_begin(out, "changes");
	bool shown = false;
	for (size_t i = 0; i < now->len; i++) {
		const char *name = now->items[i].name;
		uint64_t change;
		if (!counter_delta(now, before, name, &change)) {
			out_null(out, name);
			shown = true;
		} else if (out->json) {
			out_begin(out, name);
			out_value(out, "delta", change, COUNT);
			out_float(out, "per_second", (double)change / elapsed);
			out_end(out);
		} else if (change) {
			out_prefix(out, name);
			printf("+%" PRIu64 " (%.2f/s)\n", change, (double)change / elapsed);
			shown = true;
		}
	}
	if (!out->json && !shown) {
		indent(out->depth - 1);
		puts("no changes");
	}
	out_end(out);
}

static void out_psi_line(struct output *out, const char *label, const struct psi_line *now,
			 const struct psi_line *before, double elapsed)
{
	if (!now->available) {
		out_null(out, label);
		return;
	}
	out_begin(out, label);
	out_float(out, "avg10_pct", now->average[0]);
	out_float(out, "avg60_pct", now->average[1]);
	out_float(out, "avg300_pct", now->average[2]);
	out_value(out, "total_us", now->total_us, COUNT);
	if (before && before->available && now->total_us >= before->total_us && elapsed > 0) {
		uint64_t delta = now->total_us - before->total_us;
		out_float(out, "interval_pct", (double)delta / (elapsed * 10000));
	} else {
		out_null(out, "interval_pct");
	}
	out_end(out);
}

void out_psi(struct output *out, const struct psi *now, const struct psi *before, double elapsed)
{
	if (!now->some.available && !now->full.available) {
		out_null(out, "psi");
		return;
	}
	out_begin(out, "psi");
	out_psi_line(out, "some", &now->some, before ? &before->some : NULL, elapsed);
	out_psi_line(out, "full", &now->full, before ? &before->full : NULL, elapsed);
	out_end(out);
}
