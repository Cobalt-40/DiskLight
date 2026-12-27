# Removes MinGW-w64's auto-linked default-manifest.o so res/DiskLight.manifest
# (asInvoker, PerMonitorV2 DPI, longPathAware, Common Controls v6) is the sole manifest.
*endfile:
%{mdaz-ftz:crtfastmath.o%s;Ofast|ffast-math|funsafe-math-optimizations:%{!shared:%{!mno-daz-ftz:crtfastmath.o%s}}} %{fvtable-verify=none:%s; fvtable-verify=preinit:vtv_end.o%s; fvtable-verify=std:vtv_end.o%s} crtend.o%s
