<<<<<<< HEAD
# protrace
=======
# proctrace

tiny windows kernel telemetry driver + cpp viewer.
hooks proc/thread create+exit and dll/sys loads, buffers into a 512-slot nonpaged ring, serves events to admin usermode over `\\.\ProcTrace0`.

- `shared/proctrace_shared.h` - structs, filters, ioctls
- `src/proctrace.c` - wdm driver (rundown protection, buffered ioctls, admin-only acl)
- `client/proctrace_cli.cpp` - cli viewer (`wait` + batch `drain`)
- `proctrace.inf` - install manifest
- `scripts/load.ps1` - sc.exe wrapper

## build

driver: vs + wdk, link `wdmsec.lib`, linker flag `/INTEGRITYCHECK`. vm only w/ `bcdedit /set testsigning on`.

client:
```bat
cl /std:c++20 /W4 /EHsc client\proctrace_cli.cpp /Fe:proctrace_cli.exe
>>>>>>> 5fc842d (Inital commit)
