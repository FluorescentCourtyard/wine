"""Bundle WineForge's Mach-O dependencies and audit the resulting install tree."""

import os
import re
import shutil
import subprocess
import sys
from collections import deque
from pathlib import Path

SYSTEM = ("/usr/lib/", "/System/Library/")
BREW = Path("/usr/local")
PREFIX = Path("/opt/wineforge")
DYLD_COMMANDS = {
    "LC_LOAD_DYLIB", "LC_LOAD_WEAK_DYLIB", "LC_REEXPORT_DYLIB",
    "LC_LOAD_UPWARD_DYLIB", "LC_LAZY_LOAD_DYLIB",
}
MAGIC = {b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe",
         b"\xca\xfe\xba\xbf", b"\xbe\xba\xfe\xca", b"\xbf\xba\xfe\xca"}
GST_REQUIRED = (
    "app", "audioconvert", "audioresample", "coreelements", "isomp4", "libav",
    "playback", "typefindfunctions", "videoconvertscale",
)
GST_OPTIONAL = (
    "asf", "audioparsers", "flac", "matroska", "ogg", "opus", "videoparsersbad", "vorbis", "vpx",
)


def run(*args):
    return subprocess.check_output(args, text=True)


def macho(path):
    if path.is_symlink() or not path.is_file():
        return False
    with path.open("rb") as stream:
        return stream.read(4) in MAGIC


def commands(path):
    output = run("/usr/bin/otool", "-arch", "x86_64", "-l", path)
    return re.findall(
        r"(?m)^\s*cmd (LC_\w+)\n(?:(?!^Load command \d+)[^\n]*\n)*?"
        r"^\s*(?:name|path) (.+?) \(offset \d+\)$", output
    )


def loader_path(path, parent):
    return "@loader_path/" + os.path.relpath(path, parent)


def expand(path, parent, executable_dir):
    for token, base in (("@loader_path", parent), ("@executable_path", executable_dir)):
        if path == token or path.startswith(token + "/"):
            return base / path[len(token) + 1:]
    return Path(path)


def candidates(name, parent, executable_dir, rpaths):
    if name.startswith("@rpath/"):
        return [
            expand(rpath, parent, executable_dir) / name.removeprefix("@rpath/")
            for rpath in rpaths
        ]
    return [expand(name, parent, executable_dir)]


def configure_dlopen(config, manifest):
    """Use LC_RPATH for libraries that Wine opens by name at runtime."""
    text = config.read_text()
    required = {"FREETYPE", "GNUTLS", "SDL2", "VULKAN"}
    libraries = {}
    for key, name in re.findall(r'^#define SONAME_LIB(\w+) "([^"]+)"$', text, re.M):
        candidate = Path(name) if name.startswith("/") else BREW / "lib" / name
        if candidate.is_file() and candidate.resolve().is_relative_to(BREW):
            if Path(name).suffix != ".dylib":
                raise ValueError(f"Unexpected dynamic library name: {name}")
            alias = Path(name).name
            libraries[alias] = candidate.resolve()
            text = text.replace(f'#define SONAME_LIB{key} "{name}"',
                                f'#define SONAME_LIB{key} "@rpath/{alias}"')
            required.discard(key)
    if required:
        raise ValueError("Missing bundled Wine features: " + ", ".join(sorted(required)))
    config.write_text(text)
    manifest.write_text("".join(f"{alias}\t{source}\n" for alias, source in sorted(libraries.items())))


def configure_gstreamer(source):
    """Make the installed Wine module discover its plugins even via plain bin/wine."""
    text = source.read_text()
    header = '#include "config.h"'
    init = '    if (!gst_init_check(&argc, &argv, &err))'
    if text.count(header) != 1 or text.count(init) != 1:
        raise ValueError(f"Cannot locate the GStreamer initialization in {source}")
    text = text.replace(header, header + "\n\n#ifdef __APPLE__\n#include <dlfcn.h>\n#endif")
    text = text.replace(init, """#ifdef __APPLE__
    {
        Dl_info module;

        if (dladdr(wg_init_gstreamer, &module))
        {
            gchar *parent = g_path_get_dirname(module.dli_fname);
            gchar *dir = g_canonicalize_filename(parent, NULL);
            gchar *plugins = g_canonicalize_filename("../../portable/gstreamer-1.0", dir);
            gchar *scanner = g_canonicalize_filename("../../portable/gst-plugin-scanner", dir);

            if (g_file_test(plugins, G_FILE_TEST_IS_DIR))
                g_setenv("GST_PLUGIN_SYSTEM_PATH_1_0", plugins, FALSE);
            if (g_file_test(scanner, G_FILE_TEST_IS_EXECUTABLE))
                g_setenv("GST_PLUGIN_SCANNER_1_0", scanner, FALSE);
            g_free(scanner);
            g_free(plugins);
            g_free(dir);
            g_free(parent);
        }
    }
#endif

""" + init)
    source.write_text(text)


def audit(root, include_gptk=False):
    for path in root.rglob("*"):
        if path.is_symlink():
            if not path.resolve(strict=True).is_relative_to(root):
                raise ValueError(f"Symlink escapes the install tree: {path}")
            continue
        if not macho(path):
            continue
        graphics = path.is_relative_to(root / "lib/d3dmetal")
        if graphics and not include_gptk:
            continue
        entries = commands(path)
        rpaths = [name for kind, name in entries if kind == "LC_RPATH"]
        if not entries:
            raise ValueError(f"Missing x86_64 load commands in {path}")
        for kind, name in entries:
            if name.startswith(SYSTEM):
                continue
            if kind == "LC_RPATH":
                target = expand(name, path.parent, root / "bin")
                if target.is_absolute() and target.resolve().is_relative_to(root):
                    continue
                raise ValueError(f"{path}: non-portable rpath {name}")
            if kind == "LC_ID_DYLIB":
                if not graphics and name.startswith("/"):
                    raise ValueError(f"{path}: non-portable install name {name}")
                continue
            if kind not in DYLD_COMMANDS:
                continue
            search = candidates(name, path.parent, root / "bin", rpaths)
            # Apple frameworks are loaded from external/ by the GPTK launcher.
            if graphics and not name.startswith("/"):
                external = root / "lib/d3dmetal/external"
                search.extend((external / name.rsplit("/", 1)[-1],
                               external / name.removeprefix("@rpath/")))
            if not any(target.is_file() and target.resolve().is_relative_to(root) for target in search):
                raise ValueError(f"{path}: unresolved or external dependency {name}")


def bundle(root, manifest, gstreamer=None):
    lib = root / "lib/portable"
    lib.mkdir(parents=True)
    queue = deque((path, path) for path in root.rglob("*") if macho(path))
    copied = {}

    def stage_binary(source, destination):
        if not source.is_relative_to(BREW) or not macho(source):
            raise ValueError(f"Missing or invalid Homebrew Mach-O file: {source}")
        shutil.copyfile(source, destination)
        destination.chmod(0o755)
        queue.append((destination, source))

    def copy_library(source):
        source = source.resolve(strict=True)
        if not source.is_relative_to(BREW) or not macho(source):
            raise ValueError(f"Unsupported library source: {source}")
        destination = lib / source.name
        if destination in copied:
            if copied[destination] != source:
                raise ValueError(f"Library name collision: {source} and {copied[destination]}")
        else:
            stage_binary(source, destination)
            copied[destination] = source
        return destination

    for line in manifest.read_text().splitlines():
        alias, path = line.split("\t", 1)
        destination = copy_library(Path(path))
        if alias != destination.name:
            link = lib / alias
            if link.is_symlink() and link.readlink() == Path(destination.name):
                continue
            link.symlink_to(destination.name)

    if gstreamer:
        plugins = lib / "gstreamer-1.0"
        plugins.mkdir()
        for name in GST_REQUIRED + GST_OPTIONAL:
            filename = f"libgst{name}.dylib"
            source = gstreamer / "lib/gstreamer-1.0" / filename
            if name in GST_REQUIRED or source.is_file():
                stage_binary(source.resolve(), plugins / filename)
        stage_binary((gstreamer / "libexec/gstreamer-1.0/gst-plugin-scanner").resolve(),
                     lib / "gst-plugin-scanner")

    while queue:
        target, source = queue.popleft()
        entries = commands(source)
        rpaths = [name for kind, name in entries if kind == "LC_RPATH"]
        options = []
        for kind, name in entries:
            if kind == "LC_RPATH":
                current = expand(name, source.parent, root / "bin")
                if not current.resolve().is_relative_to(root) and not name.startswith(SYSTEM):
                    options.extend(("-delete_rpath", name))
            elif kind == "LC_ID_DYLIB":
                install_name = "@rpath/" + target.name
                if name != install_name:
                    options.extend(("-id", install_name))
            elif kind in DYLD_COMMANDS and not name.startswith(SYSTEM):
                search = candidates(name, source.parent, root / "bin", rpaths)
                search = [root / candidate.relative_to(PREFIX) if candidate.is_relative_to(PREFIX)
                          else candidate for candidate in search]
                if not name.startswith("/"):
                    search.extend((source.parent / Path(name).name, BREW / "lib" / Path(name).name))
                dependency = next((p.resolve() for p in search if p.is_file()), None)
                if dependency is None:
                    raise ValueError(f"{source}: could not resolve {name}")
                if not dependency.is_relative_to(root):
                    dependency = copy_library(dependency)
                replacement = loader_path(dependency, target.parent)
                if replacement != name:
                    options.extend(("-change", name, replacement))
        if source == target:
            runtime_rpath = loader_path(lib, target.parent)
            if runtime_rpath not in rpaths:
                options.extend(("-add_rpath", runtime_rpath))
        if options:
            signed = subprocess.run(
                ["/usr/bin/codesign", "--display", target],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            ).returncode == 0
            run("/usr/bin/install_name_tool", *options, target)
            preserve = ["--preserve-metadata=identifier,entitlements,flags"] if signed else []
            run("/usr/bin/codesign", "--force", "--sign", "-", *preserve, target)
    audit(root)


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "configure":
        configure_dlopen(Path(sys.argv[2]), Path(sys.argv[3]))
    elif mode == "configure-gstreamer":
        configure_gstreamer(Path(sys.argv[2]))
    elif mode == "bundle":
        gstreamer = Path(sys.argv[4]).resolve() if len(sys.argv) > 4 else None
        bundle(Path(sys.argv[2]).resolve(), Path(sys.argv[3]), gstreamer)
    elif mode == "audit":
        audit(Path(sys.argv[2]).resolve(), include_gptk=True)
    else:
        raise SystemExit(f"Unknown mode: {mode}")
