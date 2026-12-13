#include <stdio.h>
#include <string.h>

/*
 * SAFE EXAMPLE (Task 2 - Memory & Bounds Safety):
 * Demonstrates explicit bounds validation before copying or indexing.
 */

static int safe_copy(char *dest, size_t dest_size, const char *src) {
    if (dest == NULL || src == NULL || dest_size == 0) {
        return -1;
    }
    if (strlen(src) >= dest_size) {
        return -1;
    }
    snprintf(dest, dest_size, "%s", src);
    return 0;
}

static int safe_get_element(const int *arr, size_t len, size_t index, int *out) {
    if (arr == NULL || out == NULL || index >= len) {
        return -1;
    }
    *out = arr[index];
    return 0;
}

int main(void) {
    char dest[8];
    int values[3] = {10, 20, 30};
    int value = 0;

    if (safe_copy(dest, sizeof(dest), "ok") == 0) {
        printf("PASS valid copy: %s\n", dest);
    }

    if (safe_copy(dest, sizeof(dest), "OVERFLOW_INPUT_STRING") != 0) {
        printf("PASS oversized copy rejected safely\n");
    }

    if (safe_get_element(values, 3, 1, &value) == 0) {
        printf("PASS valid index[1]: %d\n", value);
    }

    if (safe_get_element(values, 3, 5, &value) != 0) {
        printf("PASS out-of-bounds index[5] rejected safely\n");
    }

    return 0;
}
