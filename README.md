# Binary Triage & Reverse Engineering Write-Ups

Static analysis and malware triage notes on untrusted Windows binaries, greyware, and reverse-engineering challenges. No binaries are hosted in this repository.

## Case Studies

| # | Case Study | Target Type | Focus |
| :--- | :--- | :--- | :--- |
| 01 | [Untrusted Game Mod Loader & DLL](./case-study/01-untrusted-game-mod-static-triage/README.md) | PE64 EXE + DLL (MSVC C++) | False-positive triage, `LoadLibraryA` injection, `AES-128-CBC` string decryption |
