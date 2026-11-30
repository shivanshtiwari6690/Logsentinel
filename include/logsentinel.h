#ifndef LOGSENTINEL_H
#define LOGSENTINEL_H

#include <stdio.h>

#define MAX_LOGIN_RECORDS 1000
#define MAX_PROXY_RECORDS 1000
#define MAX_ALERTS 500
#define MAX_LINE_LEN 256
#define MAX_STR_LEN 64

#define DEFAULT_BF_THRESHOLD 5
#define DEFAULT_BF_WINDOW_MIN 10
#define DEFAULT_PROXY_FAIL_THRESHOLD 3
#define DEFAULT_SPRAY_USER_THRESHOLD 3

typedef enum {
    SEV_INFO = 0,
    SEV_MEDIUM = 1,
    SEV_HIGH = 2,
    SEV_CRITICAL = 3
} AlertSeverity;

typedef enum {
    ALERT_BRUTE_FORCE = 0,
    ALERT_SUSPICIOUS_IP_SPRAY = 1,
    ALERT_UNUSUAL_MULTI_IP = 2,
    ALERT_ODD_HOUR_LOGIN = 3,
    ALERT_LIBRARY_PROXY_FAILURE = 4,
    ALERT_CAMPUS_PROXY_DENIED = 5
} AlertCategory;

typedef struct {
    char username[MAX_STR_LEN];
    char ip[MAX_STR_LEN];
    char timestamp[16];
    int minutes_from_midnight;
    char status[16];   /* "SUCCESS" or "FAILED" */
    char service[32];  /* e.g., "ERP", "LMS", "PORTAL", "WIFI" */
} LoginRecord;

typedef struct {
    char username[MAX_STR_LEN];
    char ip[MAX_STR_LEN];
    char timestamp[16];
    int minutes_from_midnight;
    char proxy_type[32]; /* "LIBRARY_PROXY" or "CAMPUS_PROXY" */
    char resource[MAX_STR_LEN];
    char status[24];     /* "ALLOWED", "ACCESS_DENIED", "AUTH_FAILED" */
} ProxyRecord;

typedef struct {
    AlertSeverity severity;
    AlertCategory category;
    char title[96];
    char username[MAX_STR_LEN];
    char ip[MAX_STR_LEN];
    char service[64];
    int event_count;
    int window_minutes;
    char rule[64];
    char recommendation[160];
} SecurityAlert;

typedef struct {
    int total_login_records;
    int login_success_count;
    int login_failed_count;
    int total_proxy_records;
    int proxy_allowed_count;
    int proxy_denied_count;
    int total_alerts;
    int critical_alerts;
    int high_alerts;
    int medium_alerts;
} MonitoringStats;

typedef struct {
    int brute_force_threshold;
    int brute_force_window_min;
    int proxy_fail_threshold;
    int spray_user_threshold;
    int use_color;
} SentinelConfig;

typedef struct {
    LoginRecord logins[MAX_LOGIN_RECORDS];
    int login_count;
    ProxyRecord proxies[MAX_PROXY_RECORDS];
    int proxy_count;
    SecurityAlert alerts[MAX_ALERTS];
    int alert_count;
    MonitoringStats stats;
    SentinelConfig config;
} SentinelContext;

/* Initialization */
void sentinel_init(SentinelContext *ctx, int use_color);

/* Parser functions (src/parser.c) */
int parse_time_minutes(const char *hhmm);
int load_login_logs(SentinelContext *ctx, const char *filepath);
int load_proxy_logs(SentinelContext *ctx, const char *filepath);
int append_login_log(const char *filepath, const LoginRecord *rec);
int append_proxy_log(const char *filepath, const ProxyRecord *rec);

/* Detection & analysis engine (src/detector.c) */
void run_full_analysis(SentinelContext *ctx);
void detect_brute_force(SentinelContext *ctx);
void detect_suspicious_ips(SentinelContext *ctx);
void detect_unusual_accounts(SentinelContext *ctx);
void detect_proxy_issues(SentinelContext *ctx);

/* Reporting & UI (src/report.c) */
const char *severity_label(AlertSeverity sev);
const char *category_label(AlertCategory cat);
void print_banner(const SentinelContext *ctx);
void print_login_summary(const SentinelContext *ctx);
void print_proxy_summary(const SentinelContext *ctx);
void print_alerts(const SentinelContext *ctx);
void print_consolidated_report(const SentinelContext *ctx);
int export_consolidated_report(const SentinelContext *ctx, const char *filepath);

#endif
