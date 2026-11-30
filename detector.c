#include "logsentinel.h"

#include <stdio.h>
#include <string.h>

void sentinel_init(SentinelContext *ctx, int use_color) {
    if (ctx == NULL) {
        return;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->config.brute_force_threshold = DEFAULT_BF_THRESHOLD;
    ctx->config.brute_force_window_min = DEFAULT_BF_WINDOW_MIN;
    ctx->config.proxy_fail_threshold = DEFAULT_PROXY_FAIL_THRESHOLD;
    ctx->config.spray_user_threshold = DEFAULT_SPRAY_USER_THRESHOLD;
    ctx->config.use_color = use_color;
}

/**
 * Append a new security alert to the context if capacity allows and update counters.
 */
static void add_alert(SentinelContext *ctx,
                      AlertSeverity sev,
                      AlertCategory cat,
                      const char *title,
                      const char *username,
                      const char *ip,
                      const char *service,
                      int count,
                      int window_min,
                      const char *rule,
                      const char *recommendation) {
    if (ctx->alert_count >= MAX_ALERTS) {
        return;
    }

    SecurityAlert *a = &ctx->alerts[ctx->alert_count++];
    memset(a, 0, sizeof(*a));
    a->severity = sev;
    a->category = cat;
    snprintf(a->title, sizeof(a->title), "%s", title);
    snprintf(a->username, sizeof(a->username), "%s", username);
    snprintf(a->ip, sizeof(a->ip), "%s", ip);
    snprintf(a->service, sizeof(a->service), "%s", service);
    a->event_count = count;
    a->window_minutes = window_min;
    snprintf(a->rule, sizeof(a->rule), "%s", rule);
    snprintf(a->recommendation, sizeof(a->recommendation), "%s", recommendation);

    ctx->stats.total_alerts++;
    if (sev == SEV_CRITICAL) {
        ctx->stats.critical_alerts++;
    } else if (sev == SEV_HIGH) {
        ctx->stats.high_alerts++;
    } else if (sev == SEV_MEDIUM) {
        ctx->stats.medium_alerts++;
    }
}

/**
 * Check if an alert with the same category, username, and IP already exists.
 */
static int has_alert(const SentinelContext *ctx,
                     AlertCategory cat,
                     const char *username,
                     const char *ip) {
    for (int i = 0; i < ctx->alert_count; i++) {
        const SecurityAlert *a = &ctx->alerts[i];
        if (a->category == cat &&
            strcmp(a->username, username) == 0 &&
            strcmp(a->ip, ip) == 0) {
            return 1;
        }
    }
    return 0;
}

void detect_brute_force(SentinelContext *ctx) {
    int threshold = ctx->config.brute_force_threshold;
    int window = ctx->config.brute_force_window_min;

    for (int i = 0; i < ctx->login_count; i++) {
        const LoginRecord *anchor = &ctx->logins[i];
        if (strcmp(anchor->status, "FAILED") != 0) {
            continue;
        }
        if (has_alert(ctx, ALERT_BRUTE_FORCE, anchor->username, anchor->ip)) {
            continue;
        }

        int fail_count = 0;
        int max_min = anchor->minutes_from_midnight;

        for (int j = i; j < ctx->login_count; j++) {
            const LoginRecord *cur = &ctx->logins[j];
            int delta = cur->minutes_from_midnight - anchor->minutes_from_midnight;
            if (delta < 0 || delta > window) {
                continue;
            }
            if (strcmp(cur->status, "FAILED") == 0 &&
                strcmp(cur->username, anchor->username) == 0 &&
                strcmp(cur->ip, anchor->ip) == 0) {
                fail_count++;
                if (cur->minutes_from_midnight > max_min) {
                    max_min = cur->minutes_from_midnight;
                }
            }
        }

        if (fail_count >= threshold) {
            int span = max_min - anchor->minutes_from_midnight + 1;
            char rule_buf[64];
            snprintf(rule_buf, sizeof(rule_buf), "%d failures / %d min", threshold, window);

            add_alert(ctx,
                      SEV_CRITICAL,
                      ALERT_BRUTE_FORCE,
                      "Brute-force activity suspected",
                      anchor->username,
                      anchor->ip,
                      anchor->service,
                      fail_count,
                      span,
                      rule_buf,
                      "Verify user login difficulty, inspect source IP, and apply MFA/lockout if justified.");
        }
    }
}

void detect_suspicious_ips(SentinelContext *ctx) {
    int user_threshold = ctx->config.spray_user_threshold;

    for (int i = 0; i < ctx->login_count; i++) {
        const LoginRecord *anchor = &ctx->logins[i];
        if (strcmp(anchor->status, "FAILED") != 0) {
            continue;
        }
        if (has_alert(ctx, ALERT_SUSPICIOUS_IP_SPRAY, "MULTIPLE_USERS", anchor->ip)) {
            continue;
        }

        char seen_users[64][MAX_STR_LEN];
        int unique_users = 0;
        int total_ip_fails = 0;

        for (int j = 0; j < ctx->login_count; j++) {
            const LoginRecord *cur = &ctx->logins[j];
            if (strcmp(cur->ip, anchor->ip) == 0 && strcmp(cur->status, "FAILED") == 0) {
                total_ip_fails++;
                int already = 0;
                for (int k = 0; k < unique_users; k++) {
                    if (strcmp(seen_users[k], cur->username) == 0) {
                        already = 1;
                        break;
                    }
                }
                if (!already && unique_users < 64) {
                    snprintf(seen_users[unique_users++], MAX_STR_LEN, "%s", cur->username);
                }
            }
        }

        if (unique_users >= user_threshold) {
            char rule_buf[64];
            snprintf(rule_buf, sizeof(rule_buf), "%d+ distinct accounts failed from 1 IP", user_threshold);

            add_alert(ctx,
                      SEV_HIGH,
                      ALERT_SUSPICIOUS_IP_SPRAY,
                      "Suspicious IP password-spray pattern",
                      "MULTIPLE_USERS",
                      anchor->ip,
                      anchor->service,
                      total_ip_fails,
                      0,
                      rule_buf,
                      "Check if IP is a shared campus Wi-Fi NAT or an external scanning host.");
        }
    }
}

void detect_unusual_accounts(SentinelContext *ctx) {
    for (int i = 0; i < ctx->login_count; i++) {
        const LoginRecord *anchor = &ctx->logins[i];

        /* Rule A: Account accessed from 3+ distinct IPs */
        if (!has_alert(ctx, ALERT_UNUSUAL_MULTI_IP, anchor->username, "MULTIPLE_IPS")) {
            char seen_ips[32][MAX_STR_LEN];
            int unique_ips = 0;

            for (int j = 0; j < ctx->login_count; j++) {
                const LoginRecord *cur = &ctx->logins[j];
                if (strcmp(cur->username, anchor->username) == 0) {
                    int already = 0;
                    for (int k = 0; k < unique_ips; k++) {
                        if (strcmp(seen_ips[k], cur->ip) == 0) {
                            already = 1;
                            break;
                        }
                    }
                    if (!already && unique_ips < 32) {
                        snprintf(seen_ips[unique_ips++], MAX_STR_LEN, "%s", cur->ip);
                    }
                }
            }

            if (unique_ips >= 3) {
                add_alert(ctx,
                          SEV_HIGH,
                          ALERT_UNUSUAL_MULTI_IP,
                          "Unusual multi-IP account activity",
                          anchor->username,
                          "MULTIPLE_IPS",
                          "MULTI_SERVICE",
                          unique_ips,
                          0,
                          "3+ distinct source IPs for 1 account",
                          "Confirm whether user roamed across networks or credentials are compromised.");
            }
        }

        /* Rule B: Privileged or off-hours login (00:00 - 04:59) */
        if (anchor->minutes_from_midnight < 300 &&
            !has_alert(ctx, ALERT_ODD_HOUR_LOGIN, anchor->username, anchor->ip)) {
            add_alert(ctx,
                      SEV_MEDIUM,
                      ALERT_ODD_HOUR_LOGIN,
                      "Off-hours login activity (00:00-05:00)",
                      anchor->username,
                      anchor->ip,
                      anchor->service,
                      1,
                      0,
                      "Login recorded during restricted night window",
                      "Verify scheduled maintenance or legitimate off-hours access with IT admin.");
        }
    }
}

void detect_proxy_issues(SentinelContext *ctx) {
    int proxy_threshold = ctx->config.proxy_fail_threshold;

    for (int i = 0; i < ctx->proxy_count; i++) {
        const ProxyRecord *anchor = &ctx->proxies[i];
        if (strcmp(anchor->status, "ALLOWED") == 0) {
            continue;
        }

        int is_library = (strcmp(anchor->proxy_type, "LIBRARY_PROXY") == 0);
        AlertCategory cat = is_library ? ALERT_LIBRARY_PROXY_FAILURE : ALERT_CAMPUS_PROXY_DENIED;
        if (has_alert(ctx, cat, anchor->username, anchor->ip)) {
            continue;
        }

        int fail_count = 0;
        for (int j = 0; j < ctx->proxy_count; j++) {
            const ProxyRecord *cur = &ctx->proxies[j];
            if (strcmp(cur->username, anchor->username) == 0 &&
                strcmp(cur->proxy_type, anchor->proxy_type) == 0 &&
                strcmp(cur->status, "ALLOWED") != 0) {
                fail_count++;
            }
        }

        if (fail_count >= proxy_threshold) {
            char rule_buf[64];
            snprintf(rule_buf, sizeof(rule_buf), "%d+ proxy failures/denials", proxy_threshold);

            add_alert(ctx,
                      is_library ? SEV_MEDIUM : SEV_HIGH,
                      cat,
                      is_library ? "Recurring library proxy auth failure"
                                 : "Recurring campus proxy access-denied",
                      anchor->username,
                      anchor->ip,
                      anchor->proxy_type,
                      fail_count,
                      0,
                      rule_buf,
                      is_library ? "Check student library database entitlement or expired credentials."
                                 : "Review blocked destination policy and inspect endpoint for bypass tools.");
        }
    }
}

void run_full_analysis(SentinelContext *ctx) {
    if (ctx == NULL) {
        return;
    }
    ctx->alert_count = 0;
    ctx->stats.total_alerts = 0;
    ctx->stats.critical_alerts = 0;
    ctx->stats.high_alerts = 0;
    ctx->stats.medium_alerts = 0;

    detect_brute_force(ctx);
    detect_suspicious_ips(ctx);
    detect_unusual_accounts(ctx);
    detect_proxy_issues(ctx);
}
