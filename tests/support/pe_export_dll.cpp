// Exports for the PE hook tests, listed in pe_export_dll.def: shng_test_export by name,
// shng_test_by_ordinal by ordinal only, and shng_test_forward forwarded to
// kernel32.GetTickCount.

extern "C" auto __cdecl shng_test_export(int x) -> int {
    return x + 1;
}

extern "C" auto __cdecl shng_test_by_ordinal(int x) -> int {
    return x * 2;
}
