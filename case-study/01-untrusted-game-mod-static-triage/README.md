# Static Triage: Untrusted Game Mod Loader & DLL
> [!NOTE]
> **Verdict: Benign (Greyware).** `RDR2Loader.exe` is a textbook `LoadLibraryA` injector and `FamilyRDR2.dll` is a rebranded fork of open-source YimMenu/HorseMenu. Static analysis found no networking, persistence, or credential-theft indicators.

## 1. Overview & Verdict
  
I grabbed this package from UnknownCheats, a well-known game-cheating forum, to check whether it was hiding anything malicious. Plenty of "free" multiplayer hacks turn out to be bundled with malware like infostealers, RATs, or crypto miners, so I ran a static triage on both binaries. I came up empty on threats: `RDR2Loader.exe` is just a textbook `LoadLibraryA` DLL injector, and `FamilyRDR2.dll` is a rebranded fork of the open-source YimMenu/HorseMenu project. No networking, persistence, or credential-theft indicators found.

| File | Size | SHA-256 |
| :--- | :--- | :--- |
| `RDR2Loader.exe` | 217.50 KiB | `D18A611A31C984A8642EC9B046D26BA726FAEC58EDC2F13C05508065477D57C2` |
| `FamilyRDR2.dll` | 8.49 MiB | `52CB59C08B9F7B06692DA45349DC10CC350F6A84DC24A19930651110991A7FA8` |

## 2. Initial Triage & False Positives

![Detect It Easy - Loader](./images/01a-die-loader.png)
![Detect It Easy - DLL](./images/01b-die-dll.png)

- Both binaries are unpacked 64-bit MSVC C++ files with no obfuscator or protector. `RDR2Loader.exe` (217.50 KiB) is a Visual Studio 2019 console binary, and `FamilyRDR2.dll` (8.49 MiB) is a Visual Studio 2022 DLL linked against Direct3D and Vulkan (matching RDR2's graphics APIs).
- DiE flagged the DLL with `(Heur) Protection: Generic [No EAT]` in red, because its heuristic assumes a normal DLL without exports might've had its headers stripped or hidden by a packer. In reality, for an injected DLL, having no EAT is completely normal and not a sign of obfuscation because it runs itself from `DllMain`.
- Originally checking the SHA of `RDR2Loader.exe` on VirusTotal got 9 hits. That happens because its main job is much more straightforward: first it grabs `SeDebugPrivilege` then runs `OpenProcess` -> `VirtualAllocEx` -> `WriteProcessMemory` -> `CreateRemoteThread`. That exact sequence is textbook process injection. Trojans, RATs and infostealers use those exact same APIs to hide inside legitimate Windows processes like `explorer.exe`. An anti-virus scanner cannot tell whether you're injecting a game mod or a keylogger, so 9 engines flag it on sight as a hacktool or a trojan. 
- The DLL though only showed 1 hit, as it only imports graphics libraries (`vulkan-1`, `d3dcompiler_47`), basic Windows UI/system DLLs (`user32`, `kernel32`, `winmm`, `imm32`) and standard MSVC C++ runtime libraries. A file like that appears more likely to be a generic graphics plugin or overlay.
- Running standalone `capa.exe` worked fine on the small 217.50 KiB loader (flagging expected process discovery and injection rules), but hung for 15+ minutes on the 8.49 MiB DLL. Because standalone `capa` runs a pure-Python analysis engine (`vivisect`) that bogs down on large unpacked C++ binaries, I moved straight into IDA Pro instead.


## 3. Loader Analysis (`RDR2Loader.exe`)

![Loader injection routine in IDA](./images/02-loader-injection.png)

- Lines 152-157 - Elevates its own token using `SeDebugPrivilege` (`LUID 20`) via `OpenProcessToken` & `AdjustTokenPrivileges` so it has permission to access the game's process.
- Lines 158-168 - Calls `GetModuleFileNameA` to grab its own path and strip off the executable name so it can build the full path to `FamilyRDR2.dll` in the same folder.
- Lines 169-174 - Calls `GetRDR2Pid()` which loops through running processes using `CreateToolhelp32Snapshot`, `Process32First`/`Next` and `lstrcmpA` to match `RDR2.exe`. If the game isn't found, it sleeps 10ms and retries once.
- Lines 175-206 - Runs textbook `LoadLibraryA` DLL injection - opens the game with `OpenProcess(PROCESS_ALL_ACCESS)`, allocates memory inside of it (`VirtualAllocEx`), then writes the path (`WriteProcessMemory`) and lastly resolves `KERNEL32.DLL!LoadLibraryA` then triggers it with `CreateRemoteThread`.

- Noted bugs:  
   - Leaks handles (`TokenHandle` and `hProcess` on success), forgets `+ 1` for the null terminator in `WriteProcessMemory` (this works only because newly allocated pages are zeroed), and prints "Injection completed" even if `OpenProcess` fails.

## 4. DLL Analysis (`FamilyRDR2.dll`)

![YimMenu::Main startup in IDA](./images/03a-dll-main-startup.png)

- Starting from `DllEntryPoint`, I traced through Microsoft's CRT dispatcher (`dllmain_dispatch`) into `UserDllMain`, which spawns the main worker thread (`YimMenu_Main`).
- Lines 95-96 leak the original source path (`src\main.cpp`) and function signature (`YimMenu::Main`), which proves this DLL isn't written from scratch and is a rebranded fork of `YimMenu/HorseMenu`.
- Right after logging the welcome banner and decrypting two strings, lines 126-129 spin up the core menu subsystems (`Pointers_Init`, `Renderer_Init`, and `Hooking_Init`) to scan RDR2 memory for game pointers, hook the `DX12`/`Vulkan` renderer for the overlay, and install the game hooks.

![Unload polling loop in IDA](./images/03b-dll-unload-loop.png)

- Once loaded, the thread loops while `g_Running` is true, polling `GetAsyncKeyState(0x23)` (END) every 10ms. Pressing it flips `g_Running` to `0` to exit the loop, unhooks and tears down every subsystem in reverse order, closes its handle, and cleanly ejects the DLL via `FreeLibraryAndExitThread`.

## 5. Encrypted String Analysis

![AES decryptor and Xrefs in IDA](./images/04-aes-decryptor-xrefs.png)

- In `YimMenu_Main`, two 44-character Base64 strings get passed into `DecryptString` before being logged.
- Inside `DecryptString`, it runs `Base64Decode`, loads two hardcoded 16-byte strings from `.data` (`Key="1f96139a02e47ac5"`, `IV="gfdertfghjkuyrtg"`) into `AES_SetKeyAndIV`, runs `AES-128-CBC`, and strips `PKCS#7` padding at the end.
- Checking Xrefs on `DecryptString` showed 3 results total: 2 inside `YimMenu_Main` and 1 `.pdata` exception entry. That confirms the decryptor isn't hiding any C2 URLs or extra payloads anywhere else in the binary.

Standalone decryption script: [`scripts/decrypt.py`](./scripts/decrypt.py)

![Python decryption output](./images/05-python-decryption.png)

- Running `decrypt.py` against both Base64 strings gave `Free Application` and `hxxps://discord[.]gg/...`, confirming they are just anti-reseller banner strings rather than hidden C2 endpoints.

## 6. Import Audit & Risk Caveat

- Checking the Imports tab in IDA for `FamilyRDR2.dll` only turned up graphics, UI, and standard runtime libraries: `d3dcompiler_47`, `imm32`, `kernel32`, `msvcp140`, `user32`, `vcruntime140`, `vcruntime140_1`, `winmm`, the `api-ms-win-crt-*` libraries, and `vulkan-1`.
- There are zero networking or credential-theft libraries imported (no `ws2_32`, `winhttp`, `wininet`, or `crypt32`).
- One heads-up: because the menu loads scripts from a local `Lua` folder using standard Lua, dropping untrusted third-party `.lua` scripts into it is still a risk.
