// Imports shng_test_by_ordinal from shng_pe_export.dll by ordinal (the export is NONAME), so
// the PE hook tests have an ordinal import to find without the test executables linking the
// export DLL.

extern "C" __declspec(dllimport) auto __cdecl shng_test_by_ordinal(int x) -> int;

/// Calls shng_test_by_ordinal through this DLL's IAT.
extern "C" __declspec(dllexport) auto __cdecl shng_test_call_by_ordinal(int x) -> int {
    return shng_test_by_ordinal(x);
}
