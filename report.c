#include "logsentinel.h"

#include <stdio.h>
#include <string.h>

#define C_RESET  "\033[0m"
#define C_BOLD   "\033[1m"
#define C_DIM    "\033[2m"
#define C_CYAN   "\033[36m"
#define C_GREEN  "\033[32m"
#define C_YELLOW "\033[33m"
#define C_RED    "\033[31m"

static const char *col(const SentinelContext *ctx, const char *code) {
    return (ctx != NULL && ctx->config.use_color) ? code : "";
}

const char *severity_label(AlertSeverity sev) {
    switch (sev) {
        case SEV_CRITICAL: return "CRITICAL";
        case SEV_HIGH:     return "HIGH";
        case SEV_MEDIUM:   return "MEDIUM";
        default:           return "INFO";
    }
}

const char *category_label(AlertCategory cat) {
    switch (cat) {
        case ALERT_BRUTE_FORCE:           return "Brute-Force";
        case ALERT_SUSPICIOUS_IP_SPRAY:   return "Suspicious IP";
        case ALERT_UNUSUAL_MULTI_IP:      return "Unusual Account";
        case ALERT_ODD_HOUR_LOGIN:        return "Off-Hours Login";
        case ALERT_LIBRARY_PROXY_FAILURE: return "Library Proxy";
        case ALERT_CAMPUS_PROXY_DENIED:   return "Campus Web Proxy";
        default:                          return "General";
    }
}

static const char *severity_color(const SentinelContext *ctx, AlertSeverity sev) {
    if (ctx == NULL || !ctx->config.use_color) {
        return "";
    }
    switch (sev) {
        case SEV_CRITICAL: return C_RED;
        case SEV_HIGH:     return C_RED;
        case SEV_MEDIUM:   return C_YELLOW;
        default:           return C_CYAN;
    }
}

void print_banner(const SentinelContext *ctx) {
    printf("%s%s", col(ctx, C_CYAN), col(ctx, C_BOLD));
    printf("+======================================================================+\n");
    printf("|   LogSentinel - University Login & Proxy Security Monitoring System  |\n");
    printf("|   Pure Standard C Prototype  |  UPES Campus Log Analysis Engine      |\n");
    printf("+======================================================================+\n");
    printf("%s", col(ctx, C_RESET));
}

void print_login_summary(const SentinelContext *ctx) {
    printf("\n%s[ LOGIN ACTIVITY LOGS (%d records) ]%s\n",
           col(ctx, C_CYAN), ctx->login_count, col(ctx, C_RESET));
    printf("+----------------+-----------------+-------+----------+----------------+\n");
    printf("| Username       | Source IP       | Time  | Status   | Service        |\n");
    printf("+----------------+-----------------+-------+----------+----------------+\n");
    for (int i = 0; i < ctx->login_count; i++) {
        const LoginRecord *r = &ctx->logins[i];
        const char *st_col = (strcmp(r->status, "FAILED") == 0)
                                 ? col(ctx, C_RED)
                                 : col(ctx, C_GREEN);
        printf("| %-14s | %-15s | %-5s | %s%-8s%s | %-14s |\n",
               r->username, r->ip, r->timestamp,
               st_col, r->status, col(ctx, C_RESET),
               r->service);
    }
    printf("+----------------+-----------------+-------+----------+----------------+\n");
}

void print_proxy_summary(const SentinelContext *ctx) {
    printf("\n%s[ PROXY ACTIVITY LOGS (%d records) ]%s\n",
           col(ctx, C_CYAN), ctx->proxy_count, col(ctx, C_RESET));
    printf("+-------------+-----------------+-------+---------------+---------------------------+---------------+\n");
    printf("| Username    | Source IP       | Time  | Proxy Type    | Resource                  | Status        |\n");
    printf("+-------------+-----------------+-------+---------------+---------------------------+---------------+\n");
    for (int i = 0; i < ctx->proxy_count; i++) {
        const ProxyRecord *p = &ctx->proxies[i];
        const char *st_col = (strcmp(p->status, "ALLOWED") == 0)
                                 ? col(ctx, C_GREEN)
                                 : col(ctx, C_YELLOW);
        printf("| %-11s | %-15s | %-5s | %-13s | %-25s | %s%-13s%s |\n",
               p->username, p->ip, p->timestamp, p->proxy_type, p->resource,
               st_col, p->status, col(ctx, C_RESET));
    }
    printf("+-------------+-----------------+-------+---------------+---------------------------+---------------+\n");
}

void print_alerts(const SentinelContext *ctx) {
    printf("\n%s[ SECURITY ALERTS & CLASSIFICATIONS (%d detected) ]%s\n",
           col(ctx, C_BOLD), ctx->alert_count, col(ctx, C_RESET));

    if (ctx->alert_count == 0) {
        printf("%s  No suspicious patterns detected under current thresholds.%s\n",
               col(ctx, C_GREEN), col(ctx, C_RESET));
        return;
    }

    for (int i = 0; i < ctx->alert_count; i++) {
        const SecurityAlert *a = &ctx->alerts[i];
        const char *sc = severity_color(ctx, a->severity);
        printf("\n  %s[%s]%s #%d  %s (%s)\n",
               sc, severity_label(a->severity), col(ctx, C_RESET),
               i + 1, a->title, category_label(a->category));
        printf("  +------------------------------------------------------------------+\n");
        printf("  | Username       : %-47s |\n", a->username);
        printf("  | Source IP      : %-47s |\n", a->ip);
        printf("  | Service/Proxy  : %-47s |\n", a->service);
        if (a->window_minutes > 0) {
            printf("  | Observed Count : %-3d attempts across %-2d minute(s)                |\n",
                   a->event_count, a->window_minutes);
        } else {
            printf("  | Observed Count : %-47d |\n", a->event_count);
        }
        printf("  | Detection Rule : %-47s |\n", a->rule);
        printf("  +------------------------------------------------------------------+\n");
        printf("  %sRecommended IT Action:%s %s\n",
               col(ctx, C_DIM), col(ctx, C_RESET), a->recommendation);
    }
}

static void write_consolidated_body(FILE *out, const SentinelContext *ctx, int colored) {
    const char *c_cyan = colored ? C_CYAN : "";
    const char *c_bold = colored ? C_BOLD : "";
    const char *c_rst  = colored ? C_RESET : "";
    const char *c_grn  = colored ? C_GREEN : "";
    const char *c_red  = colored ? C_RED : "";

    fprintf(out, "\n%s%s==================== CONSOLIDATED SECURITY & ACTIVITY REPORT ====================%s\n",
            c_cyan, c_bold, c_rst);
    fprintf(out, "  Login Logs Analyzed : %-4d  (%sSUCCESS: %d%s | %sFAILED: %d%s)\n",
            ctx->stats.total_login_records,
            c_grn, ctx->stats.login_success_count, c_rst,
            c_red, ctx->stats.login_failed_count, c_rst);
    fprintf(out, "  Proxy Logs Analyzed : %-4d  (%sALLOWED: %d%s | %sDENIED/FAIL: %d%s)\n",
            ctx->stats.total_proxy_records,
            c_grn, ctx->stats.proxy_allowed_count, c_rst,
            c_red, ctx->stats.proxy_denied_count, c_rst);
    fprintf(out, "  Alerts Generated    : %-4d  (CRITICAL: %d | HIGH: %d | MEDIUM: %d)\n",
            ctx->stats.total_alerts,
            ctx->stats.critical_alerts,
            ctx->stats.high_alerts,
            ctx->stats.medium_alerts);
    fprintf(out, "  Active Rules        : Brute-Force = %d fails / %d min | Proxy = %d+ fails\n",
            ctx->config.brute_force_threshold,
            ctx->config.brute_force_window_min,
            ctx->config.proxy_fail_threshold);
    fprintf(out, "  Posture Note        : Alert-only prototype (IT verifies before account lockout)\n");
    fprintf(out, "-----------------------------------------------------------------------------------\n");

    for (int i = 0; i < ctx->alert_count; i++) {
        const SecurityAlert *a = &ctx->alerts[i];
        fprintf(out, "  %2d. [%-8s] %-16s | User: %-14s | IP: %-15s | Rule: %s\n",
                i + 1,
                severity_label(a->severity),
                category_label(a->category),
                a->username,
                a->ip,
                a->rule);
    }
    fprintf(out, "===================================================================================\n");
}

void print_consolidated_report(const SentinelContext *ctx) {
    write_consolidated_body(stdout, ctx, ctx->config.use_color);
}

int export_consolidated_report(const SentinelContext *ctx, const char *filepath) {
    if (ctx == NULL || filepath == NULL) {
        return -1;
    }
    FILE *fp = fopen(filepath, "w");
    if (fp == NULL) {
        return -1;
    }
    fprintf(fp, "LogSentinel - Consolidated University Security Monitoring Report\n");
    write_consolidated_body(fp, ctx, 0);
    fprintf(fp, "\nDetailed Alert Recommendations:\n");
    for (int i = 0; i < ctx->alert_count; i++) {
        const SecurityAlert *a = &ctx->alerts[i];
        fprintf(fp, "- #%d [%s] %s (%s @ %s): %s\n",
                i + 1, severity_label(a->severity), a->title,
                a->username, a->ip, a->recommendation);
    }
    fclose(fp);
    return 0;
}
