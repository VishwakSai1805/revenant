# Builds dist\revenant.exe (console tool) and dist\revenant-agent.exe (windowless agent).
# Run from the agent folder:  powershell -ExecutionPolicy Bypass -File packaging\build.ps1
$ErrorActionPreference = "Stop"
python -m pip install --upgrade pip pyinstaller
python -m pip install ".[photo]"
$common = @("--onefile", "--noconfirm", "--clean", "--collect-submodules", "revenant", "--paths", ".",
            "--hidden-import", "pystray._win32")
python -m PyInstaller @common --name revenant packaging\revenant_cli.py
python -m PyInstaller @common --noconsole --name revenant-agent packaging\revenant_agent.py
Get-ChildItem dist
