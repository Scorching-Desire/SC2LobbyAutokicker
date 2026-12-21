# SC2 Lobby Autokicker
## For StarCraft II 5.0.17.98745 x64

Run SC2LobbyAutokicker.exe to open the lobby roster and blacklist.
If multiple supported clients are running, use --game-pid PID.

Settings location:
%LOCALAPPDATA%\SC2DevTool\lobby-blacklist.xml

To rebuild, run .\build-lobby-guard.ps1 in PowerShell. It uses the x64
.NET Framework 4 C# compiler and compiles the four local source files only.
