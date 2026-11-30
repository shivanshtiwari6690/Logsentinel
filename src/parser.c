#include "logsentinel.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

/**
 * Copy source string safely into a fixed-size destination buffer.
 */
static void safe_copy(char *dst, const char *src, size_t dst_size) {
    if (dst_size == 0) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    strncpy(dst, src, dst_size - 1);
    dst[dst_size - 1] = '\0';
}

/**
 * Trim leading and trailing whitespace/newlines in place.
 */
static void trim_whitespace(char *str) {
    if (str == NULL) {
        return;
    }
    size_t len = strlen(str);
    while (len > 0 && isspace((unsigned char)str[len - 1])) {
        str[--len] = '\0';
    }
    size_t start = 0;
    while (str[start] != '\0' && isspace((unsigned char)str[start])) {
        start++;
    }
    if (start > 0) {
        memmove(str, str + start, len - start + 1);
    }
}

/**
 * Split a CSV line in place into up to max_fields pointers and return field count.
 */
static int split_csv(char *line, char **fields, int max_fields) {
    int count = 0;
    char *cursor = line;

    while (cursor != NULL && count < max_fields) {
        fields[count++] = cursor;
        char *comma = strchr(cursor, ',');
        if (comma == NULL) {
            break;
        }
        *comma = '\0';
        cursor = comma + 1;
    }

    for (int i = 0; i < count; i++) {
        trim_whitespace(fields[i]);
    }
    return count;
}

int parse_time_minutes(const char *hhmm) {
    if (hhmm == NULL || strlen(hhmm) != 5 || hhmm[2] != ':') {
        return -1;
    }
    if (!isdigit((unsigned char)hhmm[0]) || !isdigit((unsigned char)hhmm[1]) ||
        !isdigit((unsigned char)hhmm[3]) || !isdigit((unsigned char)hhmm[4])) {
        return -1;
    }

    int hours = (hhmm[0] - '0') * 10 + (hhmm[1] - '0');
    int mins = (hhmm[3] - '0') * 10 + (hhmm[4] - '0');
    if (hours < 0 || hours > 23 || mins < 0 || mins > 59) {
        return -1;
    }
    return hours * 60 + mins;
}

int load_login_logs(SentinelContext *ctx, const char *filepath) {
    if (ctx == NULL || filepath == NULL) {
        return -1;
    }

    FILE *fp = fopen(filepath, "r");
    if (fp == NULL) {
        return -1;
    }

    ctx->login_count = 0;
    ctx->stats.total_login_records = 0;
    ctx->stats.login_success_count = 0;
    ctx->stats.login_failed_count = 0;

    char line[MAX_LINE_LEN];
    while (fgets(line, sizeof(line), fp) != NULL) {
        trim_whitespace(line);
        if (line[0] == '\0' || line[0] == '#') {
            continue;
        }
        if (ctx->login_count >= MAX_LOGIN_RECORDS) {
            break;
        }

        char *fields[6];
        int n = split_csv(line, fields, 6);
        if (n < 4) {
            continue;
        }

        int minutes = parse_time_minutes(fields[2]);
        if (minutes < 0) {
            continue;
        }

        LoginRecord *rec = &ctx->logins[ctx->login_count];
        safe_copy(rec->username, fields[0], sizeof(rec->username));
        safe_copy(rec->ip, fields[1], sizeof(rec->ip));
        safe_copy(rec->timestamp, fields[2], sizeof(rec->timestamp));
        rec->minutes_from_midnight = minutes;
        safe_copy(rec->status, fields[3], sizeof(rec->status));
        safe_copy(rec->service, (n >= 5 && fields[4][0] != '\0') ? fields[4] : "PORTAL",
                  sizeof(rec->service));

        ctx->login_count++;
        ctx->stats.total_login_records++;
        if (strcmp(rec->status, "SUCCESS") == 0) {
            ctx->stats.login_success_count++;
        } else if (strcmp(rec->status, "FAILED") == 0) {
            ctx->stats.login_failed_count++;
        }
    }

    fclose(fp);
    return ctx->login_count;
}

int load_proxy_logs(SentinelContext *ctx, const char *filepath) {
    if (ctx == NULL || filepath == NULL) {
        return -1;
    }

    FILE *fp = fopen(filepath, "r");
    if (fp == NULL) {
        return -1;
    }

    ctx->proxy_count = 0;
    ctx->stats.total_proxy_records = 0;
    ctx->stats.proxy_allowed_count = 0;
    ctx->stats.proxy_denied_count = 0;

    char line[MAX_LINE_LEN];
    while (fgets(line, sizeof(line), fp) != NULL) {
        trim_whitespace(line);
        if (line[0] == '\0' || line[0] == '#') {
            continue;
        }
        if (ctx->proxy_count >= MAX_PROXY_RECORDS) {
            break;
        }

        char *fields[7];
        int n = split_csv(line, fields, 7);
        if (n < 6) {
            continue;
        }

        int minutes = parse_time_minutes(fields[2]);
        if (minutes < 0) {
            continue;
        }

        ProxyRecord *rec = &ctx->proxies[ctx->proxy_count];
        safe_copy(rec->username, fields[0], sizeof(rec->username));
        safe_copy(rec->ip, fields[1], sizeof(rec->ip));
        safe_copy(rec->timestamp, fields[2], sizeof(rec->timestamp));
        rec->minutes_from_midnight = minutes;
        safe_copy(rec->proxy_type, fields[3], sizeof(rec->proxy_type));
        safe_copy(rec->resource, fields[4], sizeof(rec->resource));
        safe_copy(rec->status, fields[5], sizeof(rec->status));

        ctx->proxy_count++;
        ctx->stats.total_proxy_records++;
        if (strcmp(rec->status, "ALLOWED") == 0) {
            ctx->stats.proxy_allowed_count++;
        } else {
            ctx->stats.proxy_denied_count++;
        }
    }

    fclose(fp);
    return ctx->proxy_count;
}

int append_login_log(const char *filepath, const LoginRecord *rec) {
    if (filepath == NULL || rec == NULL) {
        return -1;
    }
    FILE *fp = fopen(filepath, "a");
    if (fp == NULL) {
        return -1;
    }
    fprintf(fp, "%s,%s,%s,%s,%s\n",
            rec->username, rec->ip, rec->timestamp, rec->status,
            rec->service[0] != '\0' ? rec->service : "PORTAL");
    fclose(fp);
    return 0;
}

int append_proxy_log(const char *filepath, const ProxyRecord *rec) {
    if (filepath == NULL || rec == NULL) {
        return -1;
    }
    FILE *fp = fopen(filepath, "a");
    if (fp == NULL) {
        return -1;
    }
    fprintf(fp, "%s,%s,%s,%s,%s,%s\n",
            rec->username, rec->ip, rec->timestamp,
            rec->proxy_type, rec->resource, rec->status);
    fclose(fp);
    return 0;
}
