$ErrorActionPreference = 'Stop'

$compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path -LiteralPath $compiler -PathType Leaf)) {
    throw 'The x64 .NET Framework 4 C# compiler is required.'
}

# Keep this list explicit so unrelated source does not join the standalone build.
$sources = @(
    'LobbyRuntime.cs'
    'Worker.cs'
    'LobbyGuard.cs'
    'LobbyGuardImage.cs'
) | ForEach-Object { Join-Path $PSScriptRoot $_ }

$destination = Join-Path $PSScriptRoot 'SC2LobbyAutokicker.exe'
$compilerArgs = @(
    '/nologo'
    '/main:Sc2LocalObserver.LobbyGuardProgram'
    '/target:winexe'
    '/platform:x64'
    '/optimize+'
    '/codepage:65001'
    '/reference:System.Windows.Forms.dll'
    '/reference:System.Drawing.dll'
    '/reference:System.Web.Extensions.dll'
    '/reference:System.Xml.dll'
    ('/out:' + $destination)
)

& $compiler $compilerArgs $sources
if ($LASTEXITCODE -ne 0) {
    throw 'Lobby-only build failed.'
}
