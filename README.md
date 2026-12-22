# SC2 Lobby Autokicker
## For StarCraft II 5.0.17.98745 x64

SC2LobbyAutokicker is a tool for dealing with trolls in your Arcade lobbies.
You can blacklist users from the lobby directly or via inputting the handles manually.
Kicking is almost instantaneous, fast enough to deal with the issue where trolls join the near-full lobby instantly before you can even react.

If multiple clients are running, use --game-pid PID.

Settings location:
%LOCALAPPDATA%\SC2DevTool\lobby-blacklist.xml

To rebuild, run .\build-lobby-guard.ps1 in PowerShell. It uses the x64
.NET Framework 4 C# compiler and compiles the four local source files only.
