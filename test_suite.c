#include "logsentinel.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_time_parsing(void) {
    assert(parse_time_minutes("00:00") == 0);
    assert(parse_time_minutes("10:05") == 605);
    assert(parse_time_minutes("23:59") == 1439);
    assert(parse_time_minutes("24:00") == -1);
    assert(parse_time_minutes("10:60") == -1);
    assert(parse_time_minutes("bad") == -1);
}

static void test_upes_dataset_detection(void) {
    SentinelContext ctx;
    sentinel_init(&ctx, 0);

    int logins = load_login_logs(&ctx, "data/login_logs.txt");
    int proxies = load_proxy_logs(&ctx, "data/proxy_logs.txt");
    assert(logins == 19);
    assert(proxies == 11);

    run_full_analysis(&ctx);

    int found_bf = 0;
    int found_spray = 0;
    int found_multi_ip = 0;
    int found_odd_hour = 0;
    int found_lib_proxy = 0;
    int found_campus_proxy = 0;

    for (int i = 0; i < ctx.alert_count; i++) {
        const SecurityAlert *a = &ctx.alerts[i];
        if (a->category == ALERT_BRUTE_FORCE && strcmp(a->username, "student102") == 0) {
            assert(a->event_count == 5);
            assert(strcmp(a->ip, "192.168.1.20") == 0);
            found_bf = 1;
        } else if (a->category == ALERT_SUSPICIOUS_IP_SPRAY && strcmp(a->ip, "172.16.9.77") == 0) {
            found_spray = 1;
        } else if (a->category == ALERT_UNUSUAL_MULTI_IP && strcmp(a->username, "student114") == 0) {
            found_multi_ip = 1;
        } else if (a->category == ALERT_ODD_HOUR_LOGIN && strcmp(a->username, "admin_sys") == 0) {
            found_odd_hour = 1;
        } else if (a->category == ALERT_LIBRARY_PROXY_FAILURE && strcmp(a->username, "student104") == 0) {
            found_lib_proxy = 1;
        } else if (a->category == ALERT_CAMPUS_PROXY_DENIED && strcmp(a->username, "student112") == 0) {
            found_campus_proxy = 1;
        }
    }

    assert(found_bf == 1);
    assert(found_spray == 1);
    assert(found_multi_ip == 1);
    assert(found_odd_hour == 1);
    assert(found_lib_proxy == 1);
    assert(found_campus_proxy == 1);
}

int main(void) {
    test_time_parsing();
    test_upes_dataset_detection();
    printf("All LogSentinel unit & integration tests passed!\n");
    return 0;
}
