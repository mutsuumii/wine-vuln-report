# Security audit: wine-mirror/wine

Date: 2026-12-13 | Auditor: [mutsuumii](https://github.com/mutsuumii)

## Summary

Found 233 issue(s): 38 critical, 195 high.

## Findings

### 1. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/init.c` line 181

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(glyph_set_name, "%x", count);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 2. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/init.c` line 207

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(data + off + glyph_set->name_off, glyph_set_name);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 3. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/init.c` line 241

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(data + off + font_mtx->name_off, afmle->afm->FontName);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 4. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/init.c` line 242

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(data + off + font_mtx->glyph_set_name_off, glyph_set_name);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 5. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/wineps.drv/init.c` line 192

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(data);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 6. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/wineps.drv/init.c` line 225

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(data);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 7. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/wineps.drv/init.c` line 165

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
data = calloc(size, 1);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 8. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/wineps.drv/init.c` line 189

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
new_data = realloc(data, size);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 9. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/wineps.drv/init.c` line 222

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
new_data = realloc(data, size);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 10. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/ntoskrnl.exe/ntoskrnl.c` line 103

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
if (!(drv_name.Buffer = malloc( drv_name.Length + sizeof(WCHAR) )))
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 11. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/ntoskrnl.exe/ntoskrnl.c` line 4931

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
if (!(new_contexts = realloc(contexts, sizeof(*contexts) * cpu_count)))
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 12. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/ntoskrnl.exe/ntoskrnl.c` line 431

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( irp_data );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 13. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/ntoskrnl.exe/ntoskrnl.c` line 2593

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( image );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 14. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/ntoskrnl.exe/ntoskrnl.c` line 567

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
sec_ctx = malloc( sizeof(*sec_ctx) );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 15. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/dbgeng/tests/dbgeng.c` line 242

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(path_name, "%s dbgeng target %s %s", argv[0], event_name, event_target_ready_name);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 16. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/qedit/nullrenderer.c` line 54

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(filter);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 17. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/winewayland.drv/window.c` line 70

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
if (!(data = calloc(1, sizeof(*data)))) return NULL;
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 18. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/winewayland.drv/window.c` line 333

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
if (!(list = malloc(count * sizeof(*list)))) return NULL;
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 19. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/winewayland.drv/window.c` line 80

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(data);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 20. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/winewayland.drv/window.c` line 104

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(data);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 21. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/winewayland.drv/window.c` line 336

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(list);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 22. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/winewayland.drv/window.c` line 356

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(list);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 23. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/user32/input.c` line 493

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
if (!(handleA = malloc( offsetof(DEV_BROADCAST_HANDLE, dbch_data[sizeW * 3 + 1]) ))) return 0;
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 24. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/user32/input.c` line 483

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( ifaceA );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 25. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/user32/input.c` line 503

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( handleA );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 26. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/d3d8/device.c` line 498

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
if (!(new_entries = realloc(t->entries, new_size * sizeof(*t->entries))))
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 27. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/d3d8/device.c` line 2901

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
if (!(d3d8_declaration = malloc(sizeof(*d3d8_declaration))))
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 28. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/d3d8/device.c` line 3789

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
if (!(device->decls = malloc(device->declArraySize * sizeof(*device->decls))))
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 29. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/d3d8/device.c` line 640

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(device);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 30. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/d3d8/device.c` line 1138

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(object);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 31. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/d3d8/device.c` line 1180

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(object);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 32. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/d3d8/device.c` line 1212

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(object);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 33. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/d3d8/device.c` line 1249

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(object);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 34. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/d3d8/device.c` line 1276

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(object);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 35. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/d3d8/device.c` line 2847

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(object);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 36. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/d3d8/device.c` line 2861

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(object);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 37. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/d3d8/device.c` line 2907

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(d3d8_declaration);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 38. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/d3d8/device.c` line 3218

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(object);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 39. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/d3d8/device.c` line 3231

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(object);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 40. [HIGH] Integer overflow in size calculation

**CWE-190** | `libs/icui18n/olsontz.cpp` line 747

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
UDate* times = (UDate*)uprv_malloc(sizeof(UDate)*transCount); /* large enough to store all transition times */
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 41. [HIGH] Use-after-free pattern

**CWE-416** | `libs/icui18n/olsontz.cpp` line 685

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
uprv_free(historicRules);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 42. [HIGH] Use-after-free pattern

**CWE-416** | `libs/icui18n/olsontz.cpp` line 775

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
uprv_free(times);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 43. [HIGH] Use-after-free pattern

**CWE-416** | `libs/icui18n/olsontz.cpp` line 793

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
uprv_free(times);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 44. [HIGH] Missing NULL check after allocation

**CWE-476** | `libs/icui18n/olsontz.cpp` line 747

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
UDate* times = (UDate*)uprv_malloc(sizeof(UDate)*transCount); /* large enough to store all transition times */
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 45. [HIGH] Missing NULL check after allocation

**CWE-476** | `libs/icui18n/olsontz.cpp` line 771

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
historicRules = (TimeArrayTimeZoneRule**)uprv_malloc(sizeof(TimeArrayTimeZoneRule*)*historicRuleCount);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 46. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/atl/atl30.c` line 314

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(wci->m_szAutoName, "ATL:%p", wci);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 47. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/atl/atl30.c` line 124

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(tmp);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 48. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/d3dx9_36/line.c` line 78

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(line);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 49. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `programs/reg/tests/add.c` line 34

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(cmdline, cmd);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 50. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/dmusic/band.c` line 265

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
if (!(entry = calloc(1, sizeof(*entry)))) return E_OUTOFMEMORY;
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 51. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/dmusic/band.c` line 462

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
if (!(obj = calloc(1, sizeof(*obj)))) return E_OUTOFMEMORY;
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 52. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/dmusic/band.c` line 536

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
if (!(entry = calloc(1, sizeof(*entry)))) return E_OUTOFMEMORY;
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 53. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/dmusic/band.c` line 72

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(entry);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 54. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/dmusic/band.c` line 141

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(This);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 55. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/msvcrt/tests/data.c` line 144

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(filepath, "%s*\\*", tmppath);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 56. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/msvcrt/tests/data.c` line 146

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(filepath, "%swine_test/*", tmppath);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 57. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/msvcrt/tests/data.c` line 162

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(filepath, "%s*\\*", tmppath);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 58. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/msvcrt/tests/data.c` line 164

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(filepath, "%swine_test/a", tmppath);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 59. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/msvcrt/tests/data.c` line 167

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(filepath, "%swine_test/test", tmppath);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 60. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/msvcrt/tests/data.c` line 171

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(filepath, "%swine_test/test", tmppath);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 61. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/msvcrt/tests/data.c` line 183

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(filepath, "%swine_test/b", tmppath);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 62. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/msvcrt/tests/data.c` line 203

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(cmdline, "%s data %s*\\* %swine_test/*", name, tmppath, tmppath);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 63. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/msvcrt/tests/data.c` line 205

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(filepath, "%swine_test", tmppath);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 64. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/msvcrt/tests/data.c` line 208

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(filepath, "%swine_test\\a", tmppath);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 65. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/msvcrt/tests/data.c` line 212

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(filepath, "%swine_test\\test", tmppath);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 66. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/msvcrt/tests/data.c` line 223

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(filepath, "%swine_test\\a", tmppath);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 67. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/msvcrt/tests/data.c` line 225

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(filepath, "%swine_test", tmppath);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 68. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/shlwapi/ordinal.c` line 462

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(xguid, "{%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 69. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/shlwapi/ordinal.c` line 1938

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(string, "CLSID\\");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 70. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/shlwapi/ordinal.c` line 1940

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcat(string, "\\InProcServer32");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 71. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/shlwapi/ordinal.c` line 2986

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(ptr+1, new_mod);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 72. [CRITICAL] Format string vulnerability

**CWE-134** | `dlls/shlwapi/ordinal.c` line 4536

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
swprintf(strW, ARRAY_SIZE(strW), compatpathW, clsid_str);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 73. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/shlwapi/ordinal.c` line 341

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
format = formatList = malloc(dwCount * sizeof(FORMATETC));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 74. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/shlwapi/ordinal.c` line 2650

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
buf = malloc(outLen * sizeof(WCHAR));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 75. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/shlwapi/ordinal.c` line 3767

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
path = malloc(size_key + size_subkey + size_user + sizeof(WCHAR));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 76. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/shlwapi/ordinal.c` line 4013

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
szText = malloc((len + 1) * sizeof(WCHAR));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 77. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/shlwapi/ordinal.c` line 4138

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
sidlist = malloc(cUserPerm * sizeof(PSID));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 78. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/shlwapi/ordinal.c` line 4352

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
bufW = malloc(sizeof(WCHAR) * size);
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 79. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/shlwapi/ordinal.c` line 365

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(formatList);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 80. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/shlwapi/ordinal.c` line 393

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(formatList);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 81. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/shlwapi/ordinal.c` line 2662

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(buf);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 82. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/shlwapi/ordinal.c` line 3787

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(path);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 83. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/shlwapi/ordinal.c` line 4033

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(szText);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 84. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/shlwapi/ordinal.c` line 4235

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(sidlist);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 85. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/shlwapi/ordinal.c` line 4358

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(bufW);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 86. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/shlwapi/ordinal.c` line 341

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
format = formatList = malloc(dwCount * sizeof(FORMATETC));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 87. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/shlwapi/ordinal.c` line 1828

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
info->mem = _recalloc(info->mem, 1, size);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 88. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/shlwapi/ordinal.c` line 1832

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
info->mem = calloc(1, size);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 89. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/shlwapi/ordinal.c` line 2650

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
buf = malloc(outLen * sizeof(WCHAR));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 90. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/shlwapi/ordinal.c` line 3767

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
path = malloc(size_key + size_subkey + size_user + sizeof(WCHAR));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 91. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/shlwapi/ordinal.c` line 4013

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
szText = malloc((len + 1) * sizeof(WCHAR));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 92. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/shlwapi/ordinal.c` line 4138

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
sidlist = malloc(cUserPerm * sizeof(PSID));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 93. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/shlwapi/ordinal.c` line 4352

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
bufW = malloc(sizeof(WCHAR) * size);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 94. [HIGH] Use-after-free pattern

**CWE-416** | `libs/icucommon/uvectr32.cpp` line 69

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
uprv_free(elements);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 95. [HIGH] Missing NULL check after allocation

**CWE-476** | `libs/icucommon/uvectr32.cpp` line 60

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
elements = (int32_t *)uprv_malloc(sizeof(int32_t)*initialCapacity);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 96. [HIGH] Missing NULL check after allocation

**CWE-476** | `libs/icucommon/uvectr32.cpp` line 231

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
int32_t* newElems = (int32_t *)uprv_realloc(elements, sizeof(int32_t)*newCap);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 97. [HIGH] Missing NULL check after allocation

**CWE-476** | `libs/icucommon/uvectr32.cpp` line 259

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
int32_t* newElems = (int32_t *)uprv_realloc(elements, sizeof(int32_t)*maxCapacity);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 98. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/dnsapi/main.c` line 264

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
if (!(instance = calloc( 1, sizeof(*instance) ))) return NULL;
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 99. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/dnsapi/main.c` line 306

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( instance );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 100. [CRITICAL] Format string vulnerability

**CWE-134** | `libs/icucommon/caniter.cpp` line 545

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
//if (PROGRESS) printf("  buffer: %s\n", UToS(Tr(UnicodeString(cp))));
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 101. [HIGH] Integer overflow in size calculation

**CWE-190** | `libs/icucommon/caniter.cpp` line 186

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
pieces_lengths = (int32_t*)uprv_malloc(1 * sizeof(int32_t));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 102. [HIGH] Integer overflow in size calculation

**CWE-190** | `libs/icucommon/caniter.cpp` line 188

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
current = (int32_t*)uprv_malloc(1 * sizeof(int32_t));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 103. [HIGH] Integer overflow in size calculation

**CWE-190** | `libs/icucommon/caniter.cpp` line 231

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
pieces = (UnicodeString **)uprv_malloc(list_length * sizeof(UnicodeString *));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 104. [HIGH] Integer overflow in size calculation

**CWE-190** | `libs/icucommon/caniter.cpp` line 233

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
pieces_lengths = (int32_t*)uprv_malloc(list_length * sizeof(int32_t));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 105. [HIGH] Integer overflow in size calculation

**CWE-190** | `libs/icucommon/caniter.cpp` line 234

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
current = (int32_t*)uprv_malloc(list_length * sizeof(int32_t));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 106. [HIGH] Use-after-free pattern

**CWE-416** | `libs/icucommon/caniter.cpp` line 96

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
uprv_free(pieces);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 107. [HIGH] Use-after-free pattern

**CWE-416** | `libs/icucommon/caniter.cpp` line 101

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
uprv_free(pieces_lengths);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 108. [HIGH] Use-after-free pattern

**CWE-416** | `libs/icucommon/caniter.cpp` line 105

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
uprv_free(current);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 109. [HIGH] Missing NULL check after allocation

**CWE-476** | `libs/icucommon/caniter.cpp` line 185

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
pieces = (UnicodeString **)uprv_malloc(sizeof(UnicodeString *));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 110. [HIGH] Missing NULL check after allocation

**CWE-476** | `libs/icucommon/caniter.cpp` line 186

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
pieces_lengths = (int32_t*)uprv_malloc(1 * sizeof(int32_t));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 111. [HIGH] Missing NULL check after allocation

**CWE-476** | `libs/icucommon/caniter.cpp` line 188

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
current = (int32_t*)uprv_malloc(1 * sizeof(int32_t));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 112. [HIGH] Missing NULL check after allocation

**CWE-476** | `libs/icucommon/caniter.cpp` line 231

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
pieces = (UnicodeString **)uprv_malloc(list_length * sizeof(UnicodeString *));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 113. [HIGH] Missing NULL check after allocation

**CWE-476** | `libs/icucommon/caniter.cpp` line 233

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
pieces_lengths = (int32_t*)uprv_malloc(list_length * sizeof(int32_t));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 114. [HIGH] Missing NULL check after allocation

**CWE-476** | `libs/icucommon/caniter.cpp` line 234

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
current = (int32_t*)uprv_malloc(list_length * sizeof(int32_t));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 115. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/wldap32/extended.c` line 63

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( oidW );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 116. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/wldap32/extended.c` line 96

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( oidU );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 117. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/wldap32/extended.c` line 97

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( dataU );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 118. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/wldap32/extended.c` line 131

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( oidW );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 119. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/wldap32/extended.c` line 169

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
ldap_memfree( retoidU );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 120. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/wldap32/extended.c` line 176

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
ber_bvfree( retdataU );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 121. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/wldap32/extended.c` line 180

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( oidU );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 122. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/wldap32/extended.c` line 181

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( dataU );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 123. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tools/tools.h` line 160

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
return strcpy( xmalloc( strlen(str)+1 ), str );
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 124. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tools/tools.h` line 296

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy( str, array.str[0] );
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 125. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tools/tools.h` line 299

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcat( str, sep );
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 126. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tools/tools.h` line 300

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcat( str, array.str[i] );
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 127. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tools/tools.h` line 410

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy( ret, base );
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 128. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tools/tools.h` line 411

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
while (dotdots--) strcat( ret, "/.." );
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 129. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tools/tools.h` line 414

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcat( ret, "/" );
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 130. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tools/tools.h` line 415

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcat( ret, start );
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 131. [HIGH] Integer overflow in size calculation

**CWE-190** | `tools/tools.h` line 146

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
static inline void *xrealloc (void *ptr, size_t size)
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 132. [HIGH] Integer overflow in size calculation

**CWE-190** | `tools/tools.h` line 207

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
array->data = xrealloc( array->data, array->size * elem_size );
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 133. [HIGH] Integer overflow in size calculation

**CWE-190** | `tools/tools.h` line 240

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
array->str = xrealloc( array->str, sizeof(array->str[0]) * array->size );
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 134. [HIGH] Integer overflow in size calculation

**CWE-190** | `tools/tools.h` line 409

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
ret = xmalloc( strlen(base) + 3 * dotdots + strlen(start) + 2 );
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 135. [HIGH] Use-after-free pattern

**CWE-416** | `tools/tools.h` line 186

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( p );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 136. [HIGH] Use-after-free pattern

**CWE-416** | `tools/tools.h` line 274

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( buf );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 137. [HIGH] Use-after-free pattern

**CWE-416** | `tools/tools.h` line 445

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( name );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 138. [HIGH] Use-after-free pattern

**CWE-416** | `tools/tools.h` line 484

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( name );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 139. [HIGH] Use-after-free pattern

**CWE-416** | `tools/tools.h` line 526

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( path );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 140. [HIGH] Use-after-free pattern

**CWE-416** | `tools/tools.h` line 542

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( data );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 141. [HIGH] Use-after-free pattern

**CWE-416** | `tools/tools.h` line 727

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( spec );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 142. [HIGH] Use-after-free pattern

**CWE-416** | `tools/tools.h` line 739

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( spec );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 143. [HIGH] Use-after-free pattern

**CWE-416** | `tools/tools.h` line 757

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( spec );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 144. [HIGH] Use-after-free pattern

**CWE-416** | `tools/tools.h` line 770

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( name );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 145. [HIGH] Use-after-free pattern

**CWE-416** | `tools/tools.h` line 789

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( path );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 146. [HIGH] Use-after-free pattern

**CWE-416** | `tools/tools.h` line 795

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( path );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 147. [HIGH] Use-after-free pattern

**CWE-416** | `tools/tools.h` line 928

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( output_buffer );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 148. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/tools.h` line 136

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
void *res = malloc( size ? size : 1 );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 149. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/tools.h` line 148

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
void *res = realloc( ptr, size );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 150. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/tools.h` line 160

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
return strcpy( xmalloc( strlen(str)+1 ), str );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 151. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/tools.h` line 179

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
char *p = xmalloc( size );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 152. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/tools.h` line 207

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
array->data = xrealloc( array->data, array->size * elem_size );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 153. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/tools.h` line 240

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
array->str = xrealloc( array->str, sizeof(array->str[0]) * array->size );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 154. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/tools.h` line 269

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
char *buf = xstrdup( str );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 155. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/tools.h` line 273

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
strarray_add( &array, xstrdup( tok ));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 156. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/tools.h` line 293

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
if (!array.count) return xstrdup("");
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 157. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/tools.h` line 295

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
str = xmalloc( len );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 158. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/tools.h` line 356

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
return xstrdup( ret ? ret + 1 : file );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 159. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/tools.h` line 369

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
if (!end) return xstrdup( "." );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 160. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/tools.h` line 409

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ret = xmalloc( strlen(base) + 3 * dotdots + strlen(start) + 2 );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 161. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/tools.h` line 513

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
path = xstrdup( dir );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 162. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/tools.h` line 538

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
data = xmalloc( st.st_size );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 163. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/tools.h` line 716

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
char *p, *spec = xstrdup( name );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 164. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/tools.h` line 786

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
char *path = xmalloc( path_size );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 165. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/tools.h` line 792

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
char *path = xmalloc( path_size );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 166. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/tools.h` line 862

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
output_buffer = xrealloc( output_buffer, output_buffer_size );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 167. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/tools.h` line 870

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
output_buffer = xmalloc( output_buffer_size );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 168. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/wbemprox/query.c` line 35

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
if (!(tmp = realloc( view->table, (view->table_count + 1) * sizeof(*tmp) ))) return E_OUTOFMEMORY;
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 169. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/wbemprox/query.c` line 492

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
if (!(ret = malloc( len * sizeof(WCHAR) ))) return NULL;
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 170. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/wbemprox/query.c` line 515

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
if (!(ret = malloc( len * sizeof(WCHAR) ))) return NULL;
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 171. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/wbemprox/query.c` line 549

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
if ((ret = malloc( len * sizeof(WCHAR ) )))
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 172. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/wbemprox/query.c` line 711

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
if (!(view->result = malloc( len * sizeof(UINT) ))) return E_OUTOFMEMORY;
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 173. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/wbemprox/query.c` line 723

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
if (!(tmp = realloc( view->result, len * sizeof(UINT) ))) return E_OUTOFMEMORY;
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 174. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/wbemprox/query.c` line 755

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
if (!(query = malloc( sizeof(*query) ))) return NULL;
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 175. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/wbemprox/query.c` line 829

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
if (!(values = malloc( count * sizeof(BSTR) ))) return NULL;
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 176. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/wbemprox/query.c` line 63

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( view );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 177. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/wbemprox/query.c` line 68

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( view );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 178. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/wbemprox/query.c` line 77

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( view );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 179. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/wbemprox/query.c` line 94

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( view );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 180. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/wbemprox/query.c` line 505

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( query );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 181. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/wbemprox/query.c` line 592

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( str );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 182. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/wbemprox/query.c` line 593

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( fullpath );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 183. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/wbemprox/query.c` line 642

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( str );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 184. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/wbemprox/query.c` line 768

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
LIST_FOR_EACH_SAFE( mem, next, &query->mem ) { free( mem ); }
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 185. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/wbemprox/query.c` line 769

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( query );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 186. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/wbemprox/query.c` line 857

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( values );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 187. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/wbemprox/query.c` line 1312

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( ret );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 188. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/wbemprox/query.c` line 44

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
struct view *view = calloc( 1, sizeof(*view) );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 189. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/gdiplus/matrix.c` line 402

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
ptsF = malloc(sizeof(GpPointF) * count);
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 190. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/gdiplus/matrix.c` line 482

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
ptsF = malloc(sizeof(GpPointF) * count);
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 191. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/gdiplus/matrix.c` line 166

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(matrix);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 192. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/gdiplus/matrix.c` line 418

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(ptsF);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 193. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/gdiplus/matrix.c` line 498

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(ptsF);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 194. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/gdiplus/matrix.c` line 67

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
*matrix = malloc(sizeof(GpMatrix));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 195. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/gdiplus/matrix.c` line 131

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
*clone = malloc(sizeof(GpMatrix));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 196. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/gdiplus/matrix.c` line 146

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
*matrix = malloc(sizeof(GpMatrix));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 197. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/gdiplus/matrix.c` line 402

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ptsF = malloc(sizeof(GpPointF) * count);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 198. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/gdiplus/matrix.c` line 482

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ptsF = malloc(sizeof(GpPointF) * count);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 199. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/ieframe/dochost.c` line 472

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
This->travellog.log = malloc(4 * sizeof(*This->travellog.log));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 200. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/ieframe/dochost.c` line 480

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
new_travellog = realloc(This->travellog.log, This->travellog.size * 2 * sizeof(*This->travellog.log));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 201. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/ieframe/dochost.c` line 309

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(task);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 202. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/ieframe/dochost.c` line 333

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(task);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 203. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/ieframe/dochost.c` line 322

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ready_state_task_t *task = malloc(sizeof(ready_state_task_t));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 204. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/ieframe/dochost.c` line 371

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
task = malloc(sizeof(*task));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 205. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/ieframe/dochost.c` line 472

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
This->travellog.log = malloc(4 * sizeof(*This->travellog.log));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 206. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/ieframe/dochost.c` line 480

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
new_travellog = realloc(This->travellog.log, This->travellog.size * 2 * sizeof(*This->travellog.log));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 207. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/winhttp/handle.c` line 97

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
if (!(p = calloc( 1, sizeof(*p) * num ))) goto end;
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 208. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/mshtml/htmlselect.c` line 371

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ret = calloc(1, sizeof(HTMLOptionElement));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 209. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/mshtml/htmlselect.c` line 1244

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ret = calloc(1, sizeof(HTMLSelectElement));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 210. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/d3d8/volume.c` line 195

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(volume);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 211. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/d3dx10_43/mesh.c` line 74

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(mesh);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 212. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/user32/tests/wsprintf.c` line 211

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(partial00, stars_mb);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 213. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/user32/tests/wsprintf.c` line 213

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(partialFF, stars_mb);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 214. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/msctf/threadmgr.c` line 261

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
if (!(reconv = calloc(1, sizeof(*reconv)))) return E_OUTOFMEMORY;
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 215. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/msctf/threadmgr.c` line 1074

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
newkey->description = malloc(cchDesc * sizeof(WCHAR));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 216. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/msctf/threadmgr.c` line 207

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
if (!(ret = InterlockedDecrement(&reconv->ref))) free(reconv);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 217. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/msctf/threadmgr.c` line 361

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(key);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 218. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/msctf/threadmgr.c` line 369

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(mgr);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 219. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/msctf/threadmgr.c` line 376

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(wnd);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 220. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/msctf/threadmgr.c` line 381

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(This);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 221. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/msctf/threadmgr.c` line 506

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(mgrentry);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 222. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/msctf/threadmgr.c` line 1077

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(newkey);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 223. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/msctf/threadmgr.c` line 1112

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(key);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 224. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/msctf/threadmgr.c` line 1585

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(This);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 225. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/msctf/threadmgr.c` line 1736

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(mgrentry);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 226. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/msctf/threadmgr.c` line 494

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
mgrentry = malloc(sizeof(DocumentMgrEntry));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 227. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/msctf/threadmgr.c` line 644

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
wnd = malloc(sizeof(AssociatedWindow));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 228. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/msctf/threadmgr.c` line 1064

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
newkey = malloc(sizeof(PreservedKey));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 229. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/msctf/threadmgr.c` line 1074

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
newkey->description = malloc(cchDesc * sizeof(WCHAR));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 230. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/msctf/threadmgr.c` line 1543

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
This = calloc(1, sizeof(ThreadMgr));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 231. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/msctf/threadmgr.c` line 1710

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
This = calloc(1, sizeof(EnumTfDocumentMgr));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 232. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `server/ptrace.c` line 125

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf( buffer, "signal=%d", sig );
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 233. [CRITICAL] Format string vulnerability

**CWE-134** | `server/ptrace.c` line 125

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf( buffer, "signal=%d", sig );
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---
