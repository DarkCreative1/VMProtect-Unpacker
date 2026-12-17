# VMProtect Unpacker

A Windows C++ command-line tool for analyzing and unpacking selected VMProtect 3.x protected PE files. It offers static decompression, import-table recovery, runtime dumping, process-module dumping, and an experimental VM lifting report.

Use it only on software you own or are authorized to analyze. This project is for interoperability, recovery, and security research; it does not grant permission to bypass licensing or access controls.

## Capabilities

- Decompress a supported PE image and attempt import-table recovery.
- Save decompressed output without import recovery.
- Dump a running process or a named module from a process.
- Produce a static VM lifting report for review.
- Optionally strip the VMProtect section from supported output.

Compatibility depends on the protected binary and VMProtect build. The tool may fail on unsupported samples; preserve the original file and analyze results in an isolated environment.

## Requirements

- Windows 10 or later, x64 recommended.
- Visual Studio 2022 with the **Desktop development with C++** workload (MSVC v143 and Windows 10 SDK).
- vcpkg with the x64 Windows packages for **Unicorn**, **Zydis**, and **Zycore** installed.
- C++17 support.

The project reads the vcpkg location from the `VCPKG_ROOT` environment variable. The project file also accepts an explicit MSBuild `VcpkgRoot` property.

## Build

Clone the repository:

```powershell
git clone https://github.com/DarkCreative1/VMProtect-Unpacker.git
cd VMProtect-Unpacker
```

Install the required vcpkg libraries for the x64 Windows triplet, then build the x64 Release configuration from a Visual Studio Developer PowerShell:

```powershell
msbuild .\VMProtect.sln /m /p:Configuration=Release /p:Platform=x64
```

If vcpkg is not configured through `VCPKG_ROOT`, pass its location explicitly:

```powershell
msbuild .\VMProtect.sln /m /p:Configuration=Release /p:Platform=x64 /p:VcpkgRoot=C:\path\to\vcpkg
```

The executable is written under the solution's configured build output directory.

## Usage

```text
VMProtect.exe [--wait ms] [--decompress-only] [--strip-vmp] <input.exe> <output.exe>
VMProtect.exe --runtime [--wait ms] [--strip-vmp] <input.exe> <output.exe>
VMProtect.exe --pid <pid> [--module name] [--strip-vmp] <output.exe>
VMProtect.exe --lift [--vmenter address] [--max-ops count] <input.exe> [output-directory]
```

### Examples

Decompress a file and attempt offline import recovery:

```powershell
.\VMProtect.exe .\packed.exe .\unpacked.exe
```

Save the decompressed image without import recovery:

```powershell
.\VMProtect.exe --decompress-only .\packed.exe .\decompressed.exe
```

Dump a running process (use a PID you are authorized to inspect):

```powershell
.\VMProtect.exe --pid 1234 .\dump.exe
```

Generate a VM lifting report. By default, the report is written to a directory next to the input file with the `.lift` suffix:

```powershell
.\VMProtect.exe --lift .\virtualized.exe
```

### Options

| Option | Purpose |
|---|---|
| `--decompress-only` | Save the decompressed image and skip import-table recovery. |
| `--runtime` | Use runtime recovery for an input file. |
| `--pid <pid>` | Dump a process by its process ID. |
| `--module <name>` | Select a named module when dumping a process. |
| `--wait <ms>` | Set the wait interval used by recovery. Defaults differ by mode. |
| `--strip-vmp` | Request removal of the VMProtect section in supported output paths. |
| `--lift` | Write a static VM lifting report instead of an unpacked executable. |
| `--vmenter <address>` | Supply a VM entry address to the lifting mode. |
| `--max-ops <count>` | Limit operations considered by the lifting mode (default: 256). |

Runtime and process-dump modes may need elevated access depending on the target process. Run with the least privileges needed. Do not test unknown binaries on a production machine.

## Troubleshooting

If offline import recovery fails, the program reports that no partial output was written and suggests `--decompress-only` or `--runtime`. A successful decompression or dump does not guarantee that the output will run correctly.

For reproducible bug reports, include the command, tool build/configuration, Windows version, and a description of the sample's origin. Do not attach commercial or third-party binaries unless you have permission to share them.

## License

This project is licensed under the GNU General Public License v3.0. See [LICENSE](LICENSE).
