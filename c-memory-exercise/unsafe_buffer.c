#include <stdio.h>
#include <string.h>

/*
 * UNSAFE EXAMPLE (Task 2 - Memory & Bounds Safety):
 * Demonstrates unchecked buffer copy and unchecked array indexing.
 * Do NOT use these patterns in production code.
 */

static void unsafe_copy(const char *input) {
    char dest[8];
    /* BUG: strcpy does not check whether strlen(input) < sizeof(dest). */
    strcpy(dest, input);
    printf("unsafe_copy output: %s\n", dest);
}

static int unsafe_read_index(const int *arr, size_t index) {
    /* BUG: No check that index < array length; reads out-of-bounds memory. */
    return arr[index];
}

int main(int argc, char *argv[]) {
    const char *sample = (argc > 1) ? argv[1] : "safe";
    int values[3] = {10, 20, 30};

    unsafe_copy(sample);
    printf("unsafe_read_index(0): %d\n", unsafe_read_index(values, 0));
    return 0;
}
