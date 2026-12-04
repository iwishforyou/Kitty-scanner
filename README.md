# Kitty Scanner

A cute Windows scanner for Minecraft that checks a running `javaw` process for known cheat signatures and suspicious client artifacts.

The scanner is a desktop app built in Rust with egui. It scans JVM memory, checks the mods folder used by the selected process's game directory, reads loaded library contents, verifies/checks mods and libraries online, checks the Windows DNS cache for any known cheat website and inspects JVM args. It also subtracts signature matches found in Minecraft's `logs/latest.log` so normal game output does not become a false detection.

## Features

- Scans the selected Minecraft/Java process's memory for signature strings
- Reads the actual mods folder used by the process and skips `*.disabled` jars
- Verifies enabled mods against Modrinth
- Reads loaded library provenance from the JVM and verifies jars against Maven/Mojang
- Checks JVM arguments for suspicious agents and launch flags
- Detects command-line and loaded JVM agents, with launcher-agent whitelisting
- Lists native modules loaded by the process and flags unknown DLLs
- Scans executable memory for manually mapped PE images
- Detects writable-executable (RWX) memory regions
- Flags runtime-added JARs, hidden classes, classes without a code source, and classes loaded from directories
- Matches every loaded class against the vanilla client jar and every loaded mod/library
- Compares class-file bytes for vanilla replacements and external source matches
- Flags unknown classes and classes from unverified mods or libraries
- Recursively scans JAR-in-JAR contents, including Fabric, Quilt, Forge, and NeoForge layouts
- Flags every mixin whose source mod or library is not verified
- Flags bytecode/classloader manipulation in unverified classes
- Samples runtime Java stacks and attributes unverified frames in game, render, and network paths
- Captures final bytecode hashes for classes loaded during the sampling window
- Checks JIT code-cache-aware native integrity, unbacked executable memory, and patched module entry points
- Automatically skips JVM agent attach for mods with anti-scan/native-payload indicators, so the scanner stays usable without restarting the game
- Recursively inspects nested JARs for anti-tampering mods and reports the full `outer.jar!/nested.jar` path
- Falls back to classpath hashing and online verification when JVM agent access is blocked
- Checks the Windows DNS resolver cache for known client domains
- Checks the Windows hosts file for known client domains
- Filters signature matches found in `logs/latest.log`
- Exports flagged detections to timestamped `.txt`, `.json`, or `.html` reports

## How it works

1. Select a running `javaw`/`java` process.
2. Select which checks you want to run.
3. The scanner scans the process for cheat signature strings and cross checks matches against the latest Minecraft log.
4. It reads the running Game directory's mods folder and skips disabled jars.
5. It attaches a small Java agent to read loaded library jar contents and sources.
6. It checks for command-line and loaded JVM agents.
7. It lists native modules, scans executable memory for manually mapped PE images, and checks for RWX memory regions.
8. It checks class provenance for runtime-added JARs, hidden classes, classes without a code source, and classes loaded from directories.
9. It maps every loaded class to its code source, compares vanilla-named classes against the loaded Minecraft jar, and compares other classes against every enabled mod and loaded library.
10. It recursively scans nested JARs and reads mixin configs from mods and libraries, flagging every mixin entry whose source is not verified.
11. It flags classloader and bytecode-manipulation indicators in unverified classes, including dynamic class definition, hidden-class APIs, Unsafe use, instrumentation, retransformation, and dynamic agent loading.
12. It samples runtime Java stacks, attributes unverified frames in game/render/network paths, and records final bytecode hashes for classes loaded during the sampling window.
13. It maps JVM JIT code-cache ranges, excludes them from RWX and unbacked-memory findings, and flags patched module entry points or executable memory outside known modules and the JIT cache.
14. It checks the DNS cache and hosts file.
15. It verifies hashes online (if possible).
16. All flagged detections are shown in the results window and can be exported as TXT, JSON, or HTML.

The scanner is read only. It does not modify minecraft files, mods, settings or anything else on your computer.

## Signature data

This repository does **not** include signature strings, detection data, known cheat client hashes, or DNS target lists (this is to prevent signature check leaks and to prevent developers from making bypasses for these).

The following files are intentionally empty placeholders:

- `assets/scan_patterns.tsv`
- `assets/scan_jvm_args.tsv`
- `assets/scan_hashes.txt`
- `assets/scan_dns.txt`

Add your own signature data locally before building if you want detections. Do not commit real signature data to a public repository.

Expected formats:

- `scan_patterns.tsv`: `confidence<TAB>clients<TAB>pattern`
- `scan_jvm_args.tsv`: `severity<TAB>argument`
- `scan_hashes.txt`: one SHA-256 hash per line
- `scan_dns.txt`: one domain or term per line

## Requirements

- Windows 10 or Windows 11
- Administrator access (the app requests UAC elevation on launch)
- Rust toolchain
- A JDK with the attach API for loaded library provenance and runtime sampling
- Optional `jcmd` from a JDK for JIT code-cache bounds
- Internet access for Modrinth/Maven/Mojang verification (this is only optional, offline scans will still work)

## Build

```sh
cargo build --release
```

Once built, the executable will be at:

```text
target/release/kittyscanner.exe
```

The prebuilt Java agent assets are in `assets/agent`. Their Java sources are in `assets/agent/src`.

## Usage

1. Run `kittyscanner.exe`.
2. Accept the Windows administrator prompt.
3. Pick the Minecraft/Java process to scan.
4. Select the checks you want.
5. Click **Scan**.
6. Review the results overlay.
7. Use **TXT**, **JSON**, or **HTML** to save all flagged detections to your Downloads folder.

If more than one Java process is running, the app shows a process picker. The scan button stays locked until a Java process is found.

## Privacy and network access

The Scanner runs locally. It reads process memory and the DNS cache, and it reads Minecraft's `logs/latest.log` for log filtering (the scanner does NOT modify or change any of your files).

When online verification is enabled, the scanner sends file hashes only to Modrinth, Maven repositories, or Mojang library repositorys to check whether a mod or library is legit. It does not upload process memory, logs, or detection results anywhere.

## Limitations

- Signature-based detection is not a replacement for server-side anticheat.
- A clean scan does not guarantee a clean client.
- Native module detection lists third-party DLLs for review; some legitimate overlays and drivers are unsigned or unusual.
- Manually mapped PE detection only catches images with intact PE headers.
- Class matching uses the class files from each loaded class's code source. The JDK does not expose currently transformed bytecode, so runtime mixin transformations are audited through the mixin scan instead.
- Class and mixin verification is strict: offline checks, unknown hashes, and mods/libraries missing from Modrinth or the checked Maven repositories are reported.
- Bytecode heuristics only report dangerous API use when the containing class comes from an unverified source, which keeps verified libraries from being flagged for normal reflection or instrumentation use.
- If an unsafe anti-scan/native-payload mod is detected in the mods folder or nested inside another mod, the scanner skips JVM agent attach to avoid crashing or killing the game. The finding includes the outer jar and nested entry path.
- When agent access is blocked, top-level mod hashes, nested mod hashes, and classpath library hashes still use the local hash database and online Modrinth/Maven checks. Mods, mixins, memory, native code, DNS, hosts, and JVM arguments still run.
- Runtime attribution covers a short sampling window; short-lived or idle cheat threads may not be observed.
- Final bytecode capture covers classes loaded or transformed during that sampling window. Classes already loaded before the agent attaches are attributed through their code source.
- JIT code-cache exclusion requires `jcmd`; without it, unbacked executable detection is skipped to avoid flagging JIT pages.
- Nested JAR scanning is depth-limited to avoid pathological archives.
- DNS cache results depend on whether Windows allows the cache to be read.
- The scanner needs administrator access to inspect protected processes and the DNS cache.

## License

MIT License with an attribution requirement. See [LICENSE](LICENSE).

You must credit **iwishforyou and fastanchor** and link back to the original Kitty Scanner repository if you use, copy, modify, distribute, or incorporate this project or a substantial portion of it.

## Credits

by **iwishforyou** and **fastanchor**

---
