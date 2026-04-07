#include <stdio.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_log.h"
#include "esp_system.h"

extern int test_p0_main(void);
extern int test_p1_main(void);
extern int test_p2_main(void);
extern int test_p3_main(void);
extern int test_p4_main(void);

static const char *TAG = "qosign_test";

void app_main(void)
{
    int total_failures = 0;

    ESP_LOGI(TAG, "=== Qosign-C Test Suite on ESP32 ===");
    ESP_LOGI(TAG, "Free heap: %lu bytes", (unsigned long)esp_get_free_heap_size());

    ESP_LOGI(TAG, "--- Running P0 Tests ---");
    total_failures += test_p0_main();

    ESP_LOGI(TAG, "--- Running P1 Tests ---");
    total_failures += test_p1_main();

    ESP_LOGI(TAG, "--- Running P2 Tests ---");
    total_failures += test_p2_main();

    ESP_LOGI(TAG, "--- Running P3 Tests ---");
    total_failures += test_p3_main();

    ESP_LOGI(TAG, "--- Running P4 Tests ---");
    total_failures += test_p4_main();

    ESP_LOGI(TAG, "=== All suites complete: %d total failures ===", total_failures);
    ESP_LOGI(TAG, "Free heap after tests: %lu bytes", (unsigned long)esp_get_free_heap_size());
    ESP_LOGI(TAG, "Stack high water mark: %u bytes",
             (unsigned)uxTaskGetStackHighWaterMark(NULL) * sizeof(StackType_t));
}
