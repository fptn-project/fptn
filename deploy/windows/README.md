# Setup Guide

##3 Python 3.13

1. Install Python 3.13 as admin.
2. Add Python and `pip` to the global `PATH` environment variable.
3. Install the required Python packages:

```bash

pip install requests conan==2.24.0 numpy
pip install clang-tidy
pip install clang-format
pip install cmake-format
```


### Inno Setup

1. Download and install [Inno Setup](https://jrsoftware.org/download.php/is.exe?site=1).
2. Add the Inno Setup installer folder to the global PATH environment variable. By default, this is: `C:\Program Files (x86)\Inno Setup 6`


### Visual Studio Community

1. Download and install [Visual Studio Community 2022](https://visualstudio.microsoft.com/vs/community/).
2. During installation, ensure you select the C++ development tools and CMake components.
3. Add cmake to the global PATH environment variable. By default, this is: `C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin`


### Windows SDK

Download and install the [Windows SDK](https://go.microsoft.com/fwlink/?linkid=2272610).


### Remove python aliases


1. Open Settings
2. Search for 'Manage app execution alias'
3. Turn Off the python aliases
4. Run powershell as Admin and run

```
Set-ExecutionPolicy Unrestricted

Remove-Item $env:USERPROFILE\AppData\Local\Microsoft\WindowsApps\python*.exe
Remove-Item $env:USERPROFILE\AppData\Local\Microsoft\WindowsApps\Microsoft.DesktopAppInstaller_*\python*.exe
```

# Install Powershell

Download and install [PowerShell](https://github.com/PowerShell/PowerShell/releases/download/v7.4.6/PowerShell-7.4.6-win-x64.msi)

# Install NASM

download and install [NASM](https://labs.bilimedtech.com/nasm/windows-install/2.html#download-netwide-assembler-nasm) and add it system PATH


### Add conanan

Need to add conan to global PATH, for example `C:\Users\user\AppData\Local\Programs\Python\Python313\Scripts`


### Install Cppcheck

Install and need to add to global PATH https://cppcheck.sourceforge.io/

### Restart computer


#### Github CI

Build and test jobs run on GitHub's hosted Windows 2022 runner. No self-hosted runner is required.


### Test Build

Clone the project repository and its submodules:

```powershell
git clone https://github.com/akamsalimzadeh/fptn-akam.git
cd fptn-akam
git submodule update --init --recursive
python -m pip install conan==2.24.0
conan profile detect --force
conan install . --output-folder=build --build=missing -o with_gui_client=True -o qt/*:with_md4c=False --settings build_type=Release -s compiler.cppstd=20
cmake -S . -B build -G "Visual Studio 17 2022" -DCMAKE_TOOLCHAIN_FILE="build/conan_toolchain.cmake"
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
cmake --build build --config Release --target build-installer
```
