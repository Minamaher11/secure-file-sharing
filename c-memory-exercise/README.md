# C Memory & Bounds Safety Exercise (Task 2)

Minimal standalone comparison between unsafe C memory operations and bounds-checked alternatives.

## Files
- `unsafe_buffer.c`: Uses unchecked `strcpy` into a fixed `char[8]` buffer and unchecked array indexing (`arr[index]`). Passing an argument longer than 7 characters triggers a stack buffer overflow.
- `safe_buffer.c`: Validates pointer non-nullability, string length against destination capacity (`strlen(src) >= dest_size`), and array bounds (`index >= len`) before copying via `snprintf` or reading elements.

## Build & Run (MinGW GCC)
```powershell
gcc -Wall -Wextra -o c-memory-exercise/unsafe_buffer.exe c-memory-exercise/unsafe_buffer.c
gcc -Wall -Wextra -o c-memory-exercise/safe_buffer.exe c-memory-exercise/safe_buffer.c
.\c-memory-exercise\safe_buffer.exe
```
