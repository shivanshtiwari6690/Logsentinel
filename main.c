#include "logsentinel.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LOGIN_LOG_PATH  "data/login_logs.txt"
#define PROXY_LOG_PATH  "data/proxy_logs.txt"
#define REPORT_OUT_PATH "security_report.txt"

static void read_line_trimmed(char *buf, size_t size) {
    if (fgets(buf, (int)size, stdin) == NULL) {
        buf[0] = '\0';
        return;
    }
    size_t len = strlen(buf);
    while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r')) {
        buf[--len] = '\0';
    }
}

static int read_int_choice(void) {
    char buf[32];
    read_line_trimmed(buf, sizeof(buf));
    if (buf[0] == '\0') {
        return -1;
    }
    char *end = NULL;
    long val = strtol(buf, &end, 10);
    if (end == buf || *end != '\0') {
        return -1;
    }
    return (int)val;
}

static void handle_add_login_event(SentinelContext *ctx) {
    LoginRecord rec;
    memset(&rec, 0, sizeof(rec));

    printf("  Enter username (e.g., student102): ");
    read_line_trimmed(rec.username, sizeof(rec.username));
    printf("  Enter source IP (e.g., 192.168.1.20): ");
    read_line_trimmed(rec.ip, sizeof(rec.ip));
    printf("  Enter timestamp HH:MM (e.g., 10:06): ");
    read_line_trimmed(rec.timestamp, sizeof(rec.timestamp));
    if (parse_time_minutes(rec.timestamp) < 0) {
        printf("  [!] Invalid timestamp format. Expected HH:MM (00:00 - 23:59).\n");
        return;
    }
    printf("  Enter status (SUCCESS or FAILED): ");
    read_line_trimmed(rec.status, sizeof(rec.status));
    printf("  Enter service (e.g., ERP_PORTAL, LMS, CAMPUS_WIFI): ");
    read_line_trimmed(rec.service, sizeof(rec.service));

    if (append_login_log(LOGIN_LOG_PATH, &rec) == 0) {
        load_login_logs(ctx, LOGIN_LOG_PATH);
        run_full_analysis(ctx);
        printf("  [+] Event appended to %s and re-analyzed.\n", LOGIN_LOG_PATH);
    } else {
        printf("  [!] Could not write to %s.\n", LOGIN_LOG_PATH);
    }
}

static void handle_configure_threshold(SentinelContext *ctx) {
    printf("  Current brute-force rule: %d failures / %d min\n",
           ctx->config.brute_force_threshold, ctx->config.brute_force_window_min);
    printf("  Enter new failure threshold (2-20): ");
    int t = read_int_choice();
    if (t >= 2 && t <= 20) {
        ctx->config.brute_force_threshold = t;
    } else {
        printf("  [!] Keeping existing threshold.\n");
    }

    printf("  Enter new time window in minutes (1-60): ");
    int w = read_int_choice();
    if (w >= 1 && w <= 60) {
        ctx->config.brute_force_window_min = w;
    } else {
        printf("  [!] Keeping existing window.\n");
    }
    run_full_analysis(ctx);
    printf("  [+] Updated rule: %d failures / %d min.\n",
           ctx->config.brute_force_threshold, ctx->config.brute_force_window_min);
}

static void print_menu(void) {
    printf("\n+-------------------------- LOGSENTINEL MENU --------------------------+\n");
    printf("|  1. View Login Activity Logs                                         |\n");
    printf("|  2. View Library & Campus Proxy Logs                                 |\n");
    printf("|  3. Run Full Security Analysis & Show Alerts                         |\n");
    printf("|  4. Display Consolidated Monitoring Report                           |\n");
    printf("|  5. Simulate / Append New Login Log Record                           |\n");
    printf("|  6. Configure Brute-Force Threshold & Window                         |\n");
    printf("|  7. Export Consolidated Report to security_report.txt                |\n");
    printf("|  8. Reload Logs from Disk                                            |\n");
    printf("|  0. Exit                                                             |\n");
    printf("+----------------------------------------------------------------------+\n");
    printf("Select an option: ");
}

static int run_demo_mode(SentinelContext *ctx) {
    print_banner(ctx);
    print_login_summary(ctx);
    print_proxy_summary(ctx);
    run_full_analysis(ctx);
    print_alerts(ctx);
    print_consolidated_report(ctx);
    if (export_consolidated_report(ctx, REPORT_OUT_PATH) == 0) {
        printf("\n[+] Report exported successfully to %s\n", REPORT_OUT_PATH);
    }
    return 0;
}

int main(int argc, char **argv) {
    int use_color = 1;
    int demo_mode = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--no-color") == 0) {
            use_color = 0;
        } else if (strcmp(argv[i], "--demo") == 0) {
            demo_mode = 1;
        }
    }

    SentinelContext ctx;
    sentinel_init(&ctx, use_color);

    int loaded_logins = load_login_logs(&ctx, LOGIN_LOG_PATH);
    int loaded_proxies = load_proxy_logs(&ctx, PROXY_LOG_PATH);
    if (loaded_logins < 0 || loaded_proxies < 0) {
        fprintf(stderr, "Error: Ensure '%s' and '%s' exist in the working directory.\n",
                LOGIN_LOG_PATH, PROXY_LOG_PATH);
        return 1;
    }

    run_full_analysis(&ctx);

    if (demo_mode) {
        return run_demo_mode(&ctx);
    }

    print_banner(&ctx);
    printf("Loaded %d login records and %d proxy records. Initial scan found %d alert(s).\n",
           loaded_logins, loaded_proxies, ctx.alert_count);

    int choice = -1;
    do {
        print_menu();
        choice = read_int_choice();

        switch (choice) {
            case 1:
                print_login_summary(&ctx);
                break;
            case 2:
                print_proxy_summary(&ctx);
                break;
            case 3:
                run_full_analysis(&ctx);
                print_alerts(&ctx);
                break;
            case 4:
                run_full_analysis(&ctx);
                print_consolidated_report(&ctx);
                break;
            case 5:
                handle_add_login_event(&ctx);
                break;
            case 6:
                handle_configure_threshold(&ctx);
                break;
            case 7:
                run_full_analysis(&ctx);
                if (export_consolidated_report(&ctx, REPORT_OUT_PATH) == 0) {
                    printf("  [+] Consolidated report saved to %s\n", REPORT_OUT_PATH);
                } else {
                    printf("  [!] Failed to save %s\n", REPORT_OUT_PATH);
                }
                break;
            case 8:
                loaded_logins = load_login_logs(&ctx, LOGIN_LOG_PATH);
                loaded_proxies = load_proxy_logs(&ctx, PROXY_LOG_PATH);
                run_full_analysis(&ctx);
                printf("  [+] Reloaded %d login and %d proxy records (%d alerts).\n",
                       loaded_logins, loaded_proxies, ctx.alert_count);
                break;
            case 0:
                printf("Exiting LogSentinel. Stay secure!\n");
                break;
            default:
                printf("  [!] Invalid selection. Enter a number from 0 to 8.\n");
                break;
        }
    } while (choice != 0);

    return 0;
}
