"""Read symbols and DWARF source locations directly from an ELF file.

Replaces the historical `nm -Sl` pass. The `-l` flag asks nm to translate
every symbol's address to a source line via libbfd's DWARF walk, which costs
O(N) full DWARF traversals and dominates startup on large ELFs (issue #101).
Here we walk the symbol table once and the DWARF DIE tree once.
"""

import multiprocessing
import os
import re

from elftools.dwarf.locationlists import LocationExpr, LocationParser
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

# Each worker re-parses some CU overhead; below this many CUs we stay serial
# rather than pay for process startup and IPC.
_PARALLEL_MIN_CUS = 64
# Cap to avoid pathological IPC overhead on very large core counts; the walk
# itself scales linearly with workers up to this point.
_PARALLEL_MAX_WORKERS = 16

# Compiler/linker clone-suffixes appended to symbol names after the DIE was
# emitted, so the symbol-table name no longer matches the DIE name. Examples:
# .lto_priv.0, .constprop.1, .part.0, .isra.0, .cold.
_CLONE_SUFFIX_RE = re.compile(r"\.(lto_priv|constprop|part|isra|cold)(\.\d+)?$")


def _strip_clone_suffixes(name):
    while True:
        new = _CLONE_SUFFIX_RE.sub("", name)
        if new == name:
            return name
        name = new


def _extract_trailing_identifier(mangled):
    """Walk <length><name> chunks of an Itanium ABI mangled name and return
    the last one. For `_ZL20font_bold_13x22_data` that's `font_bold_13x22_data`;
    for `_ZZL23fooE36my_static` it's `my_static`.
    """
    last = None
    i = 0
    n = len(mangled)
    while i < n:
        if not mangled[i].isdigit():
            i += 1
            continue
        j = i
        while j < n and mangled[j].isdigit():
            j += 1
        length = int(mangled[i:j])
        if length == 0 or j + length > n:
            break
        last = mangled[j : j + length]
        i = j + length
    return last

DW_OP_ADDR = 0x03

# DIE tags we recurse into when searching for global/static-storage variables.
# We deliberately skip the entire DW_TAG_subprogram subtree: its descendants
# (lexical blocks, inlined subroutines, formal parameters, local types) account
# for the majority of DIEs in a C++ binary and rarely contribute new globals.
# This costs us C function-local statics — accepted trade-off, measured 40x+
# speedup on the Prusa firmware ELF.
_VAR_CONTAINER_TAGS = frozenset({
    "DW_TAG_compile_unit",
    "DW_TAG_partial_unit",
    "DW_TAG_namespace",
    "DW_TAG_class_type",
    "DW_TAG_structure_type",
    "DW_TAG_union_type",
})


# ---- Fast DIE walker -----------------------------------------------------
#
# pyelftools constructs a fully-parsed DIE object for every entry it visits,
# which costs tens of microseconds in Python per DIE. On a firmware DWARF tree
# of ~1.24 M DIEs that dominates the walk. The variant below decodes only the
# abbrev code and the byte size of each attribute, advancing past non-variable
# DIEs without ever materializing them. Only DW_TAG_variable hits trigger the
# full pyelftools DIE construction for attribute access.

def _read_uleb128(data, pos):
    result = 0
    shift = 0
    while True:
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if b < 0x80:
            return result, pos
        shift += 7


def _skip_leb128(data, pos):
    while data[pos] >= 0x80:
        pos += 1
    return pos + 1


_FORM_FIXED_SIZE = {
    "DW_FORM_data1": 1, "DW_FORM_ref1": 1, "DW_FORM_flag": 1,
    "DW_FORM_strx1": 1, "DW_FORM_addrx1": 1,
    "DW_FORM_data2": 2, "DW_FORM_ref2": 2, "DW_FORM_strx2": 2, "DW_FORM_addrx2": 2,
    "DW_FORM_strx3": 3, "DW_FORM_addrx3": 3,
    "DW_FORM_data4": 4, "DW_FORM_ref4": 4, "DW_FORM_strx4": 4, "DW_FORM_addrx4": 4,
    "DW_FORM_data8": 8, "DW_FORM_ref8": 8, "DW_FORM_ref_sig8": 8,
    "DW_FORM_data16": 16,
    "DW_FORM_flag_present": 0, "DW_FORM_implicit_const": 0,
}
_FORM_ULEB128 = frozenset({
    "DW_FORM_udata", "DW_FORM_ref_udata", "DW_FORM_strx", "DW_FORM_addrx",
    "DW_FORM_loclistx", "DW_FORM_rnglistx", "DW_FORM_sdata",
    "DW_FORM_GNU_str_index", "DW_FORM_GNU_addr_index",
})
_FORM_DWARF_SIZE = frozenset({
    "DW_FORM_strp", "DW_FORM_line_strp", "DW_FORM_sec_offset", "DW_FORM_ref_addr",
    "DW_FORM_strp_sup", "DW_FORM_GNU_ref_alt", "DW_FORM_GNU_strp_alt",
})


def _skip_form(data, pos, form, addr_size, dwarf_size, byte_order):
    sz = _FORM_FIXED_SIZE.get(form)
    if sz is not None:
        return pos + sz
    if form == "DW_FORM_addr":
        return pos + addr_size
    if form in _FORM_DWARF_SIZE:
        return pos + dwarf_size
    if form in _FORM_ULEB128:
        return _skip_leb128(data, pos)
    if form == "DW_FORM_exprloc" or form == "DW_FORM_block":
        length, pos = _read_uleb128(data, pos)
        return pos + length
    if form == "DW_FORM_block1":
        return pos + 1 + data[pos]
    if form == "DW_FORM_block2":
        return pos + 2 + int.from_bytes(data[pos:pos + 2], byte_order)
    if form == "DW_FORM_block4":
        return pos + 4 + int.from_bytes(data[pos:pos + 4], byte_order)
    if form == "DW_FORM_string":
        return data.index(0, pos) + 1
    raise ValueError(f"Unsupported DW_FORM in fast walker: {form}")


def _classify_symbol(sym):
    st_type = sym.entry["st_info"]["type"]
    if st_type == "STT_FUNC":
        return "function"
    if st_type == "STT_OBJECT":
        return "variable"
    return None


def _decode_addr_expr(raw, pointer_size, little_endian):
    """Decode a DWARF location expression starting with DW_OP_addr.

    Returns the absolute address as an int, or None for any other shape
    (frame-relative locals, register locations, multi-op expressions).
    """
    if not raw:
        return None
    if isinstance(raw, list):
        raw = bytes(raw)
    if not isinstance(raw, (bytes, bytearray)):
        return None
    if len(raw) < 1 + pointer_size or raw[0] != DW_OP_ADDR:
        return None
    return int.from_bytes(raw[1 : 1 + pointer_size], "little" if little_endian else "big")


def _resolve_variable_address(
    loc_attr, die, location_parser, cu_version, pointer_size, little_endian
):
    """Get a variable's absolute address from its DW_AT_location attribute.

    Handles both inline location expressions (DW_FORM_exprloc / DW_FORM_block*)
    and references into location lists (DW_FORM_sec_offset / DW_FORM_loclist*).
    """
    if location_parser is None or not LocationParser.attribute_has_location(loc_attr, cu_version):
        return _decode_addr_expr(loc_attr.value, pointer_size, little_endian)
    try:
        parsed = location_parser.parse_from_attribute(loc_attr, cu_version, die=die)
    except (KeyError, AttributeError, TypeError, ValueError):
        return None
    except Exception:
        # pyelftools raises DWARFError for malformed entries; treat as unresolvable.
        return None
    if isinstance(parsed, LocationExpr):
        return _decode_addr_expr(parsed.loc_expr, pointer_size, little_endian)
    if isinstance(parsed, list):
        for entry in parsed:
            expr = getattr(entry, "loc_expr", None)
            if expr is None:
                continue
            addr = _decode_addr_expr(expr, pointer_size, little_endian)
            if addr is not None:
                return addr
    return None


def _decode(name):
    if isinstance(name, bytes):
        return name.decode("utf-8", errors="replace")
    return name or ""


def _resolve_decl_file(line_program, decl_file_idx, comp_dir):
    """Map a DW_AT_decl_file index to a filesystem path string."""
    if not decl_file_idx or line_program is None:
        return None
    header = line_program.header
    file_entries = header["file_entry"]
    include_dirs = header["include_directory"]
    is_v5 = header.version >= 5

    # DWARF v5 file_entry is 0-indexed; v4 and earlier are 1-indexed
    file_idx = decl_file_idx if is_v5 else decl_file_idx - 1
    if file_idx < 0 or file_idx >= len(file_entries):
        return None
    entry = file_entries[file_idx]
    name = _decode(entry.name)
    dir_idx = entry.dir_index

    if is_v5:
        directory = _decode(include_dirs[dir_idx]) if 0 <= dir_idx < len(include_dirs) else ""
    elif dir_idx == 0:
        # v4: dir_index 0 refers to the CU's comp_dir
        directory = ""
    elif 0 < dir_idx <= len(include_dirs):
        directory = _decode(include_dirs[dir_idx - 1])
    else:
        directory = ""

    if os.path.isabs(name):
        return name
    if directory and os.path.isabs(directory):
        return os.path.join(directory, name)
    if directory and comp_dir:
        return os.path.join(comp_dir, directory, name)
    if directory:
        return os.path.join(directory, name)
    if comp_dir:
        return os.path.join(comp_dir, name)
    return name


def _iter_variable_dies(cu):
    """Yield DW_TAG_variable DIEs that may have static storage.

    Walks the CU's .debug_info bytes directly: decodes each DIE's abbrev code,
    looks up the cached (tag, has_children, attr forms) from the abbrev table,
    and advances past non-variable DIEs by summing form-byte-sizes. pyelftools
    DIE objects (with parsed attribute values) are constructed only at variable
    hits — typically ~1% of DIEs in a C++ firmware.

    The interior of DW_TAG_subprogram subtrees is skipped: those descendants
    (locals, lexical blocks, inlined subroutines, formal parameters, local
    types) make up the bulk of DIEs and rarely contribute new globals. C/C++
    function-local statics are an accepted casualty.
    """
    structs = cu.structs
    dwarf_format = structs.dwarf_format
    dwarf_size = 8 if dwarf_format == 64 else 4
    addr_size = cu["address_size"]
    initial_length = 12 if dwarf_format == 64 else 4
    cu_end = cu.cu_offset + initial_length + cu["unit_length"]
    stream = cu.dwarfinfo.debug_info_sec.stream
    stream.seek(cu.cu_die_offset)
    data = stream.read(cu_end - cu.cu_die_offset)
    byte_order = "little" if cu.dwarfinfo.config.little_endian else "big"

    abbrev_table = cu.get_abbrev_table()
    cache = {}
    depth = 0
    skip_stack = []
    pos = 0
    base = cu.cu_die_offset
    n = len(data)

    while pos < n:
        die_offset = base + pos
        code, pos = _read_uleb128(data, pos)
        if code == 0:
            depth -= 1
            while skip_stack and skip_stack[-1] > depth:
                skip_stack.pop()
            if depth < 0:
                break
            continue

        cached = cache.get(code)
        if cached is None:
            decl = abbrev_table.get_abbrev(code)
            tag = decl.decl["tag"]
            has_children = decl.decl["children_flag"] == "DW_CHILDREN_yes"
            forms = [spec[1] for spec in decl.iter_attr_specs()]
            cached = (tag, has_children, forms)
            cache[code] = cached
        tag, has_children, forms = cached

        for form in forms:
            pos = _skip_form(data, pos, form, addr_size, dwarf_size, byte_order)

        skipping = bool(skip_stack)
        if not skipping and tag == "DW_TAG_variable":
            yield cu._get_cached_DIE(die_offset)
        if has_children:
            depth += 1
            if not skipping and tag not in _VAR_CONTAINER_TAGS:
                skip_stack.append(depth)


def _variable_lookup_names(die):
    """Return (linkage_name, short_name) extracted from a variable DIE.

    Either may be None. Returning both lets us index variables by their full
    mangled name when present and by their bare identifier as a fallback for
    matching against linker-renamed symbols (e.g. `.lto_priv.0` clones).
    """
    linkage = die.attributes.get("DW_AT_linkage_name") or die.attributes.get(
        "DW_AT_MIPS_linkage_name"
    )
    short = die.attributes.get("DW_AT_name")
    linkage_val = _decode(linkage.value) if linkage is not None else None
    short_val = _decode(short.value) if short is not None else None
    return linkage_val or None, short_val or None


_AMBIGUOUS = object()


def _index_name(target, key, entry):
    """Record key → entry; mark as ambiguous if two distinct entries collide."""
    if not key:
        return
    existing = target.get(key)
    if existing is None:
        target[key] = entry
    elif existing is _AMBIGUOUS or existing == entry:
        return
    else:
        target[key] = _AMBIGUOUS


def _process_cu(cu, dwarf, location_parser, pointer_size, little_endian, addr_map, name_map):
    """Walk one CU's variable DIEs and append to addr_map / name_map in-place."""
    cu_version = cu["version"]
    top_die = cu.get_top_DIE()
    comp_dir_attr = top_die.attributes.get("DW_AT_comp_dir")
    comp_dir = _decode(comp_dir_attr.value) if comp_dir_attr else ""
    line_program = dwarf.line_program_for_CU(cu)
    for die in _iter_variable_dies(cu):
        decl_file_attr = die.attributes.get("DW_AT_decl_file")
        decl_line_attr = die.attributes.get("DW_AT_decl_line")
        if not decl_file_attr or not decl_line_attr:
            continue
        file_path = _resolve_decl_file(line_program, decl_file_attr.value, comp_dir)
        if not file_path:
            continue
        entry = (file_path, int(decl_line_attr.value))
        loc_attr = die.attributes.get("DW_AT_location")
        if loc_attr is not None:
            addr = _resolve_variable_address(
                loc_attr, die, location_parser, cu_version, pointer_size, little_endian
            )
            if addr is not None:
                addr_map[addr] = entry
                continue
        linkage_name, short_name = _variable_lookup_names(die)
        _index_name(name_map, linkage_name, entry)
        _index_name(name_map, short_name, entry)


def _walk_dwarf_for_cus(elf_path, cu_offsets):
    """Worker: open the ELF, process only the CUs whose offsets are in
    `cu_offsets`, and return (addr_map, serialized_name_map). The sentinel
    `_AMBIGUOUS` doesn't survive pickling, so we substitute None and restore
    it during merge.
    """
    addr_map = {}
    name_map = {}
    targets = set(cu_offsets)
    with open(elf_path, "rb") as f:
        elffile = ELFFile(f)
        if not elffile.has_dwarf_info():
            return addr_map, name_map
        dwarf = elffile.get_dwarf_info()
        pointer_size = elffile.elfclass // 8
        little_endian = elffile.little_endian
        location_lists = dwarf.location_lists()
        location_parser = LocationParser(location_lists) if location_lists is not None else None
        for cu in dwarf.iter_CUs():
            if cu.cu_offset not in targets:
                continue
            _process_cu(
                cu, dwarf, location_parser, pointer_size, little_endian, addr_map, name_map
            )
    # _AMBIGUOUS is a per-process sentinel; replace with the string marker so it
    # survives pickling and we can detect it on the merge side.
    return addr_map, {k: ("__AMBIGUOUS__" if v is _AMBIGUOUS else v) for k, v in name_map.items()}


def _merge_worker_results(results):
    addr_map = {}
    name_map = {}
    for am, nm in results:
        addr_map.update(am)
        for key, entry in nm.items():
            if entry == "__AMBIGUOUS__":
                name_map[key] = _AMBIGUOUS
            else:
                _index_name(name_map, key, entry)
    return addr_map, name_map


def _read_dwarf_variable_locations(elffile, elf_path=None):
    """Return (addr_map, name_map) describing static-storage variables.

    `addr_map` is keyed by absolute address (only populated when DW_AT_location
    yields a direct DW_OP_addr expression). `name_map` is keyed by both the
    variable's mangled linkage name and its bare identifier (DW_AT_name);
    ambiguous identifiers are dropped at lookup time.

    Dispatches the per-CU walk across a multiprocessing pool on large ELFs.
    """
    addr_map = {}
    name_map = {}
    if not elffile.has_dwarf_info():
        return addr_map, name_map
    dwarf = elffile.get_dwarf_info()
    cu_offsets = [cu.cu_offset for cu in dwarf.iter_CUs()]
    cpu_count = os.cpu_count() or 1
    workers = min(_PARALLEL_MAX_WORKERS, cpu_count, max(1, len(cu_offsets) // 32))
    if elf_path and workers > 1 and len(cu_offsets) >= _PARALLEL_MIN_CUS:
        chunks = [cu_offsets[i::workers] for i in range(workers)]
        ctx = multiprocessing.get_context("fork" if hasattr(os, "fork") else "spawn")
        with ctx.Pool(workers) as pool:
            results = pool.starmap(_walk_dwarf_for_cus, [(elf_path, chunk) for chunk in chunks])
        return _merge_worker_results(results)

    pointer_size = elffile.elfclass // 8
    little_endian = elffile.little_endian
    location_lists = dwarf.location_lists()
    location_parser = LocationParser(location_lists) if location_lists is not None else None
    for cu in dwarf.iter_CUs():
        _process_cu(cu, dwarf, location_parser, pointer_size, little_endian, addr_map, name_map)
    return addr_map, name_map


def _lookup_variable_location(name, addr, var_locations_by_addr, var_locations_by_name):
    entry = var_locations_by_addr.get(addr)
    if entry is not None:
        return entry
    candidates = (name, _strip_clone_suffixes(name), _extract_trailing_identifier(name))
    seen = set()
    for key in candidates:
        if not key or key in seen:
            continue
        seen.add(key)
        entry = var_locations_by_name.get(key)
        if entry is _AMBIGUOUS or entry is None:
            continue
        return entry
    return None


def read_symbols(elf_path):
    """Yield dicts {name, address, size, type, file, line} for each symbol of interest.

    - Symbols are taken from `.symtab` (fallback `.dynsym`).
    - Size-0 symbols and undefined references are skipped, matching `nm -S`.
    - Function file/line is left unset; it is filled in from the objdump
      source-interleaved disassembly pass.
    - Variable file/line is populated from DWARF DIE decl_file/decl_line.
    """
    with open(elf_path, "rb") as f:
        elffile = ELFFile(f)
        symtab = elffile.get_section_by_name(".symtab") or elffile.get_section_by_name(".dynsym")
        if not isinstance(symtab, SymbolTableSection):
            return
        hex_width = (elffile.elfclass // 8) * 2
        # ARM Thumb function symbols are stored with bit 0 set to indicate Thumb
        # mode; the actual instruction address is the even value. objdump emits
        # the even address, so we mask the Thumb bit on functions to keep the
        # two passes in sync.
        is_arm = elffile.get_machine_arch() in ("ARM",)
        var_locations_by_addr, var_locations_by_name = _read_dwarf_variable_locations(
            elffile, elf_path
        )
        for sym in symtab.iter_symbols():
            sym_type = _classify_symbol(sym)
            if sym_type is None:
                continue
            name = sym.name
            if not name:
                continue
            shndx = sym.entry["st_shndx"]
            if shndx == "SHN_UNDEF":
                continue
            size = sym.entry["st_size"]
            if size == 0:
                continue
            addr = sym.entry["st_value"]
            if is_arm and sym_type == "function":
                addr &= ~1
            if sym_type == "variable":
                file_line = _lookup_variable_location(
                    name, addr, var_locations_by_addr, var_locations_by_name
                )
            else:
                file_line = None
            yield {
                "name": name,
                "address": format(addr, f"0{hex_width}x"),
                "size": size,
                "type": sym_type,
                "file": file_line[0] if file_line else None,
                "line": file_line[1] if file_line else None,
            }
