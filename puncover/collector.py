import os
import pathlib
import re
import sys

NAME = "name"
DISPLAY_NAME = "display_name"
SIZE = "size"
PATH = "path"
BASE_FILE = "base_file"
LINE = "line"
ASM = "asm"
STACK_SIZE = "stack_size"
STACK_QUALIFIERS = "stack_qualifiers"
ADDRESS = "address"
TYPE = "type"
TYPE_FUNCTION = "function"
TYPE_VARIABLE = "variable"
TYPE_FILE = "file"
TYPE_FOLDER = "folder"
PREV_FUNCTION = "prev_function"
NEXT_FUNCTION = "next_function"
FUNCTIONS = "functions"
VARIABLES = "variables"
SYMBOLS = "symbols"
FILE = "file"
FILES = "files"
FOLDER = "folder"
ROOT = "root"
ANCESTORS = "ancestors"
SUB_FOLDERS = "sub_folders"
COLLAPSED_NAME = "collapsed_name"
COLLAPSED_SUB_FOLDERS = "collapsed_sub_folders"
CALLEES = "callees"
CALLERS = "callers"

CALLS_FLOAT_FUNCTION = "calls_float_function"
PERFORMS_INDIRECT_CALL = "performs_indirect_call"
UNRESOLVED_CALLS_IN_CALL_TREE = "unresolved_calls_in_call_tree"
MISSING_STACKSIZE_IN_CALL_TREE = "missing_stacksize_in_call_tree"
UNBOUND_STACKSIZE_IN_CALL_TREE = "unbound_stacksize_in_call_tree"

DEEPEST_CALLEE_TREE = "deepest_callee_tree"
DEEPEST_CALLER_TREE = "deepest_caller_tree"

PYTHON_VER = {"major": sys.version_info[0], "minor": sys.version_info[1]}
SUPPORTED_REPORT_TYPES = ["json"]


def warning(*objs):
    print("WARNING: ", *objs, file=sys.stderr)


def left_strip_from_list(lines):
    if len(lines) <= 0:
        return lines

    # detect longest common sequence of white spaces
    longest_match = re.match(r"^\s*", lines[0]).group(0)

    for line in lines:
        while not line.startswith(longest_match):
            longest_match = longest_match[:-1]

    # remove from each string
    return list([line[len(longest_match) :] for line in lines])


class StubGccTool:
    """Stub gcc_tools container, for tests"""

    #  934:    f7ff bba8       b.w     88 <jump_to_pbl_function>
    # 8e4:     f000 f824       bl      930 <app_log>
    #
    # but not:
    # 805bbac: 2471 0805 b64b 0804 b3c9 0804 b459 0804     q$..K.......Y...
    enhance_call_tree_pattern = re.compile(
        r"^\s*[\da-f]+:\s+[\d\sa-f]{9}\s+BL?(EQ|NE|CS|HS|CC|LO|MI|PL|VS|VC|HI|LS|GE|LT|GT|LE|AL)?(\.W|\.N)?\s+([\d\sa-f]+)",
        re.IGNORECASE,
    )

    indirect_call_pattern = None

    def get_symbols(self, elf_file):
        return iter(())


class Collector:
    def __init__(self, gcc_tools, verbose_stack_usage=False):
        if gcc_tools is None:
            self.gcc_tools = StubGccTool()
        else:
            self.gcc_tools = gcc_tools

        self.symbols = {}
        self.file_elements = {}
        self.symbols_by_qualified_name = None
        self.symbols_by_name = None
        self.user_defined_stack_report = None
        self.verbose_stack_usage = verbose_stack_usage
        self.unmatched_stack_usage_count = 0

    def reset(self):
        self.unmatched_stack_usage_count = 0
        self.symbols = {}
        self.file_elements = {}
        self.symbols_by_qualified_name = None
        self.symbols_by_name = None

    def qualified_symbol_name(self, symbol):
        if BASE_FILE in symbol:
            html_path = pathlib.Path.joinpath(symbol[PATH], symbol[NAME])
            return str(html_path)
        return symbol[NAME]

    def symbol(self, name, qualified=True):
        self.build_symbol_name_index()
        index = self.symbols_by_qualified_name if qualified else self.symbols_by_name
        return index.get(name, None)

    def symbol_by_addr(self, addr):
        int_addr = int(addr, 16)
        return self.symbols.get(int_addr, None)

    def add_symbol(
        self,
        name,
        address,
        size=None,
        file=None,
        line=None,
        assembly_lines=None,
        type=None,
        stack_size=None,
    ):
        int_address = int(address, 16)
        sym = self.symbols.get(int_address, {})
        if NAME in sym and sym[NAME] != name:
            # warning("Name for symbol at %s inconsistent (was '%s', now '%s')" % (address, sym[NAME], name))
            pass
        else:
            sym[NAME] = name
        if size:
            sym[SIZE] = int(size)
        if file:
            sym[PATH] = self.source_path(file)
            sym[BASE_FILE] = sym[PATH].name
        if line:
            sym[LINE] = line
        if assembly_lines:
            assembly_lines = left_strip_from_list(assembly_lines)

            sym[ASM] = assembly_lines
            sym[TYPE] = TYPE_FUNCTION
        if type:
            sym[TYPE] = type
        if stack_size:
            sym[STACK_SIZE] = stack_size

        sym[ADDRESS] = address

        self.symbols[int_address] = sym
        return sym

    # 00000098 <pbl_table_addr>:
    # 00000098 <pbl_table_addr.constprop.0>:
    parse_assembly_text_function_start_pattern = re.compile(r"^([\da-f]{8,16})\s+<(.+)>:")

    # Accept both POSIX and Windows source paths, regardless of the host OS.
    # A line number may be followed by an objdump discriminator.
    parse_assembly_text_c_reference_pattern = re.compile(
        r"^((?:[A-Za-z]:[\\/]|/)[^\r\n]+?)(?::(\d+)(?:\s+.*)?|\s*)$"
    )

    @staticmethod
    def source_path(file):
        # A Windows ELF or .su file can also be inspected on a POSIX host.
        path = str(file)
        if re.match(r"^[A-Za-z]:[\\/]", path):
            path = pathlib.PureWindowsPath(path).as_posix()
        return pathlib.Path(path)

    def parse_assembly_text(self, assembly):
        # print(assembly)
        name = None
        addr = None
        symbol_file = None
        symbol_line = None
        assembly_lines = []
        found_symbols = 0

        def flush_current_symbol():
            if name and addr:
                self.add_symbol(
                    name, addr, assembly_lines=assembly_lines, file=symbol_file, line=symbol_line
                )
                return 1
            return 0

        for line in assembly.split("\n"):
            match = self.parse_assembly_text_function_start_pattern.match(line)
            if match:
                # A disassembly label is not necessarily a function entry.
                # Use the known ELF function extent to retain internal labels.
                current = self.symbol_by_addr(addr) if addr else None
                label_addr = int(match.group(1), 16)
                label_symbol = self.symbols.get(label_addr, {})
                if (
                    current
                    and current.get(TYPE) == TYPE_FUNCTION
                    and int(addr, 16) < label_addr < int(addr, 16) + current.get(SIZE, 0)
                    and label_symbol.get(TYPE) != TYPE_FUNCTION
                ):
                    assembly_lines.append(line)
                    continue
                found_symbols += flush_current_symbol()
                addr = match.group(1)
                name = match.group(2)
                symbol_file = None
                symbol_line = None
                assembly_lines = []
            else:
                file_match = self.parse_assembly_text_c_reference_pattern.match(line)
                if not file_match and line.strip() != "":
                    assembly_lines.append(line)
                elif file_match and not symbol_file:
                    symbol_file = file_match.group(1)
                    if file_match.group(2):
                        symbol_line = int(file_match.group(2))

        found_symbols += flush_current_symbol()
        return found_symbols

    # puncover.c:8:43:dynamic_stack2	16	dynamic
    # puncover.c:14:40:0	16	dynamic,bounded
    # puncover.c:8:43:dynamic_stack2	16	dynamic
    parse_stack_usage_line_pattern = re.compile(
        r"^(.*?\.[ch](pp)?):(\d+):(\d+):([^\t]+)\t+(\d+)\s+([a-z,]+)"
    )

    def _parse_stack_usage_record(self, line):
        """Parse a GCC stack-usage record without assigning it to a symbol."""
        match = self.parse_stack_usage_line_pattern.match(line)
        if not match:
            return None

        return (
            self.source_path(match.group(1)),
            int(match.group(3)),
            match.group(5),
            int(match.group(6)),
            match.group(7),
        )

    def parse_stack_usage_line(self, line):
        record = self._parse_stack_usage_record(line)
        if record is None:
            return False

        file, line, symbol_name, stack_size, stack_qualifier = record
        return self.add_stack_usage(file, line, symbol_name, stack_size, stack_qualifier)

    # TODO: handle operators, e.g. String::operator=(char const*)
    # TODO: handle templates, e.g. void LinkedList<T>::clear() [with T = Loggable]
    re_cpp_display_name = re.compile(r"^(\w[^\(\s]*\s)*(\w+::~?)?(\w+)(\([^\)]*\))?(\sconst)?$")

    def display_name_simplified(self, name):
        # .su files have elements such as "virtual size_t Print::write(const uint8_t*, size_t)"
        # c++filt gives us "Print::write(unsigned char const*, unsigned int)"

        m = self.re_cpp_display_name.match(name)
        if m:
            groups = list(m.groups(""))

            def replace_identifiers(m):
                # these values were derived from an ARM 32Bit target
                # it could be that they need further adjustments
                # yes, we are treating int as long works only for 32bit platforms
                # right now, our sample projects use both types unpredictably in the same binary (oh, dear)
                mapping = {
                    "const": "",  # we ignore those as a feasible simplification
                    "size_t": "unsigned long",
                    "uint8_t": "unsigned char",
                    "int8_t": "signed char",
                    "uint16_t": "unsigned short",
                    "int16_t": "short",
                    "uint32_t": "unsigned long",
                    "int32_t": "long",
                    "uint64_t": "unsigned long long",
                    "int64_t": "long long",
                    "byte": "unsigned char",
                    "int": "long",
                }

                return mapping.get(m.group(), m.group())

            # in case, we have parameters, simplify those
            groups[3] = re.sub(r"\w+", replace_identifiers, groups[3])

            # TODO: C allows you to write the same C types in many different notations
            # http://ieng9.ucsd.edu/~cs30x/Std.C/types.html#Basic%20Integer%20Types
            # applies to tNMEA2000::SetProductInformation or Print::printNumber

            # remove leading "virtual size_t" etc.
            # non-matching groups should be empty strings
            name = "".join(groups[1:])

        # remove white space artifacts from previous replacements
        for k, v in [
            ("   ", " "),
            ("  ", " "),
            ("( ", "("),
            (" )", ")"),
            ("< ", "<"),
            (" >", ">"),
            (" *", "*"),
            (" &", "&"),
        ]:
            name = name.replace(k, v)

        return name

    def display_names_match(self, a, b):
        if a is None or b is None:
            return False

        if a == b:
            return True

        simplified_a = self.display_name_simplified(a)
        simplified_b = self.display_name_simplified(b)
        return simplified_a == simplified_b

    gcc_clone_suffix_pattern = re.compile(r"(?:\.(?:constprop|isra|part|lto_priv)(?:\.\d+)?)+$")
    gcc_clone_component_pattern = re.compile(r"(\.(?:constprop|isra|part|lto_priv))(\.\d+)?")

    @classmethod
    def gcc_clone_names_match(cls, elf_name, su_name, lto=False):
        """Match GCC's abbreviated clone names without ignoring explicit clone numbers."""
        suffix = cls.gcc_clone_suffix_pattern.search(elf_name)
        if not suffix:
            return False

        pattern = re.escape(elf_name[: suffix.start()])
        for clone, number in cls.gcc_clone_component_pattern.findall(suffix.group()):
            component = re.escape(clone)
            if number:
                component += rf"(?:{re.escape(number)})?"
            # GCC LTO stack reports can omit the private-linkage suffix entirely.
            if lto and clone == ".lto_priv":
                component = rf"(?:{component})?"
            pattern += component
        return re.fullmatch(pattern, su_name) is not None

    @staticmethod
    def _stack_source_rank(file, symbol):
        """Rank full/suffix source-path matches above a basename-only match."""
        if symbol.get(BASE_FILE) != file.name:
            return 0
        path = symbol.get(PATH)
        if path:

            def parts(value):
                # enhance() can make the ELF path relative to the source root.
                value = re.sub(r"^[A-Za-z][:_]/", "", value.as_posix())
                return value.strip("/").split("/")

            expected = parts(file)
            actual = parts(path)
            common = min(len(expected), len(actual))
            if common > 1 and expected[-common:] == actual[-common:]:
                return 2
        return 1

    def _stack_usage_match(self, file, line, symbol_name, lto=False):
        """Return a unique symbol and match rank, or report ambiguity."""
        functions = [s for s in self.symbols.values() if s.get(TYPE) != TYPE_VARIABLE]
        local = [s for s in functions if s.get(BASE_FILE) == file.name]
        candidates = functions if lto else local

        # Match the full symbol name before considering abbreviations. In LTO
        # reports, however, an omitted private suffix can look like an exact
        # match for a different function. Prefer name matches in the source
        # file before attempting the path-independent fallback.
        matches = []
        rank = 0
        for pool in (local, candidates) if lto else (local,):
            matches = [s for s in pool if symbol_name == s.get(NAME)]
            rank = 4
            if not matches:
                matches = [s for s in pool if symbol_name == s.get(DISPLAY_NAME)]
                rank = 3
            if not matches and pool is local:
                matches = [
                    s for s in pool if self.display_names_match(symbol_name, s.get(DISPLAY_NAME))
                ]
                rank = 2
            if not matches:
                matches = [
                    s
                    for s in pool
                    if any(
                        name and self.gcc_clone_names_match(name, symbol_name, lto)
                        for name in (s.get(NAME), s.get(DISPLAY_NAME))
                    )
                ]
                rank = 1
            if matches:
                if lto and pool is candidates and rank > 1:
                    # Without a matching source file, an exact name might
                    # also be a private clone whose suffix GCC omitted.
                    matches.extend(
                        s
                        for s in pool
                        if all(s is not match for match in matches)
                        and any(
                            name and self.gcc_clone_names_match(name, symbol_name, lto)
                            for name in (s.get(NAME), s.get(DISPLAY_NAME))
                        )
                    )
                break
        if not matches:
            # Keep the legacy line-only fallback for unnamed entries, but do
            # not infer identities from unreliable LTO source locations.
            matches = [
                s
                for s in local
                if not lto
                and s.get(LINE) == line
                and (not (s.get(NAME) or s.get(DISPLAY_NAME)) or symbol_name == "0")
            ]
            rank = 0

        ambiguous = len(matches) > 1
        if matches:
            source_rank = max(self._stack_source_rank(file, s) for s in matches)
            matches = [s for s in matches if self._stack_source_rank(file, s) == source_rank]
            # In LTO builds DWARF lines may describe an inlined callee rather
            # than the actual function. Do not use them to guess a clone.
            if len(matches) > 1 and not lto:
                matches = [s for s in matches if s.get(LINE) == line]
            if len(matches) == 1:
                return matches[0], (rank, source_rank)

        self._unmatched_stack_usage(file, line, symbol_name, ambiguous)
        return None, None

    def _unmatched_stack_usage(self, file, line, symbol_name, ambiguous=False):
        """Report an unassigned stack-usage record."""
        self.unmatched_stack_usage_count += 1
        location = f"{file.name}:{line}:{symbol_name}"
        if ambiguous:
            warning(f"Ambiguous stack-usage entry for {location}; no unique ELF symbol")
        elif self.verbose_stack_usage:
            warning(f"Couldn't find symbol for {location} - may be optimized out?")

    def add_stack_usage(self, base_file_name, line, symbol_name, stack_size, stack_qualifier):
        file = self.source_path(base_file_name)
        symbol, _ = self._stack_usage_match(file, line, symbol_name)
        if symbol is None:
            return False

        symbol[STACK_SIZE] = stack_size
        symbol[STACK_QUALIFIERS] = stack_qualifier
        return True

    def _parse_lto_stack_usage(self, files):
        """Match final LTO records in a batch to detect competing assignments."""
        assignments = {}
        for file in files:
            with file.open(encoding="utf-8") as source:
                for line in source:
                    record = self._parse_stack_usage_record(line)
                    if record is None:
                        continue
                    symbol, rank = self._stack_usage_match(*record[:3], lto=True)
                    if symbol is not None:
                        assignments.setdefault(id(symbol), []).append((rank, symbol, record))

        for candidates in assignments.values():
            best_rank = max(rank for rank, _, _ in candidates)
            best = [entry for entry in candidates if entry[0] == best_rank]
            if len(best) == 1:
                _, symbol, record = best[0]
                symbol[STACK_SIZE], symbol[STACK_QUALIFIERS] = record[3:]
            else:
                warning(
                    f"Ambiguous LTO stack-usage records for {best[0][1].get(NAME)}; "
                    "no unique stack-usage record"
                )
            for rank, _, record in candidates:
                if len(best) != 1 or rank != best_rank:
                    self.unmatched_stack_usage_count += 1
                    if self.verbose_stack_usage:
                        warning(f"Unused LTO stack-usage record: {record[0]}:{record[1]}:{record[2]}")

    windows_path_pattern = re.compile(r"^([a-zA-Z])(:)([\\/])(.+)$")

    def normalize_files_paths(self, base_dir):
        base_dir = pathlib.Path(base_dir).absolute() if base_dir else pathlib.Path(".")
        for s in self.all_symbols():
            path = s.get(PATH, None)
            if path:
                str_path = str(path)
                abs_win_path = self.windows_path_pattern.match(str_path)
                if base_dir in path.parents:
                    path = path.relative_to(base_dir)
                # Remove root from path
                elif str_path.startswith("/"):
                    str_path = str_path[1:]
                    path = pathlib.Path(str_path)
                elif abs_win_path:
                    str_path = abs_win_path.group(1) + "_" + abs_win_path.group(4)
                    path = pathlib.Path(str_path)
                s[PATH] = path

    def unmangle_cpp_names(self):
        symbol_names = list(symbol[NAME] for symbol in self.all_symbols())

        unmangled_names = self.gcc_tools.get_unmangled_names(symbol_names)

        for s in self.all_symbols():
            s[DISPLAY_NAME] = unmangled_names[s[NAME]]

    def parse_elf(self, elf_file):
        print("parsing ELF at %s" % elf_file)

        # Load the symbol table before parsing objdump so function boundaries,
        # names and sizes are available when internal labels are encountered.
        for record in self.gcc_tools.get_symbols(elf_file):
            self.add_symbol(
                record["name"],
                address=record["address"],
                size=record["size"],
                file=record["file"],
                line=record["line"],
                type=record["type"],
            )

        self.parse_assembly_text("".join(self.gcc_tools.get_assembly_lines(elf_file)))
        self.elf_mtime = os.path.getmtime(elf_file)

    lto_stack_usage_pattern = re.compile(r"\.ltrans\d+\.ltrans\.su$")

    def _stack_usage_files(self, su_dir, elf_file):
        """Select only final LTO partitions belonging to the analyzed ELF."""
        files = sorted(pathlib.Path(su_dir).rglob("*.su"))
        lto_files = [file for file in files if self.lto_stack_usage_pattern.search(file.name)]
        if elf_file:
            elf = pathlib.Path(elf_file).resolve()
            prefix_files = [
                file
                for file in lto_files
                if self.lto_stack_usage_pattern.sub("", file.name) == elf.name
            ]
            matching = [file for file in prefix_files if file.parent.resolve() == elf.parent]
            # A separate --build_dir may contain copied .su files. Only accept
            # a single location, and never another target directory alongside
            # an ELF located within the analyzed build tree.
            if not matching and not elf.is_relative_to(pathlib.Path(su_dir).resolve()):
                parents = {file.parent.resolve() for file in prefix_files}
                if len(parents) == 1:
                    matching = prefix_files
                elif len(parents) > 1:
                    warning(f"Ambiguous LTO stack-usage locations for {elf.name}")
                    return [], False

            if matching:
                print(f"Using {len(matching)} final LTO stack-usage file(s) for {elf.name}")
                return matching, True

        # Do not mix final LTO records from other targets into normal builds.
        return [file for file in files if file not in lto_files], False

    def parse_su_dir(self, su_dir, elf_file=None):
        """Parse final LTO stack usage when available, otherwise compilation-unit data."""
        if su_dir:
            print("parsing stack usages starting at %s" % su_dir)
            self.unmatched_stack_usage_count = 0
            files, lto = self._stack_usage_files(su_dir, elf_file)
            if lto:
                for symbol in self.all_functions():
                    symbol.pop(STACK_SIZE, None)
                    symbol.pop(STACK_QUALIFIERS, None)
                self._parse_lto_stack_usage(files)
            else:
                for file in files:
                    with file.open(encoding="utf-8") as source:
                        for line in source:
                            self.parse_stack_usage_line(line)
            if self.unmatched_stack_usage_count:
                warning(
                    f"{self.unmatched_stack_usage_count} stack-usage entries could not be "
                    "assigned to ELF symbols (e.g. discarded functions). "
                    "Use --verbose-stack-usage for details."
                )
            functions = self.all_functions()
            missing = sum(STACK_SIZE not in f for f in functions)
            if missing:
                warning(f"{missing}/{len(functions)} ELF functions have no stack-usage data.")

    def sorted_by_size(self, symbols):
        return sorted(symbols, key=lambda k: k.get("size", 0), reverse=True)

    def all_symbols(self):
        return self.sorted_by_size(self.symbols.values())

    def all_functions(self):
        return list([f for f in self.all_symbols() if f.get(TYPE, None) == TYPE_FUNCTION])

    def all_variables(self):
        return list([f for f in self.all_symbols() if f.get(TYPE, None) == TYPE_VARIABLE])

    def enhance_assembly(self):
        for key, symbol in self.symbols.items():
            if ASM in symbol:
                symbol[ASM] = list([self.enhanced_assembly_line(line) for line in symbol[ASM]])

    def add_function_call(self, caller, callee):
        if caller != callee:
            if callee not in caller[CALLEES]:
                caller[CALLEES].append(callee)
            if caller not in callee[CALLERS]:
                callee[CALLERS].append(caller)
                caller_file = caller.get("file", None)
                callee_file = callee.get("file", None)
                if callee_file and caller_file and callee_file != caller_file:
                    callee["called_from_other_file"] = True

    def add_function_call_from_assembly_line(self, function, line):
        if "<" not in line:
            return False

        match = self.gcc_tools.enhance_call_tree_pattern.match(line)

        if match:
            callee = self.symbol_by_addr(match.group(3))
            if callee:
                self.add_function_call(function, callee)
                return True

        return False

    def annotate_indirect_call(self, function, line):
        if self.gcc_tools.indirect_call_pattern is None:
            return False

        match = self.gcc_tools.indirect_call_pattern.match(line)
        if match:
            function[PERFORMS_INDIRECT_CALL] = True
            return True

        return False

    def enhance_call_tree_from_assembly_line(self, function, line):
        self.add_function_call_from_assembly_line(function, line)
        self.annotate_indirect_call(function, line)

    def enhance_call_tree(self):
        for f in self.all_functions():
            for k in [CALLERS, CALLEES]:
                f[k] = f.get(k, [])

        for f in self.all_functions():
            if ASM in f:
                [self.enhance_call_tree_from_assembly_line(f, line) for line in f[ASM]]

    def enhance(self, src_root):
        self.normalize_files_paths(src_root)
        print("enhancing function sizes")
        self.enhance_function_size_from_assembly()
        print("deriving folders")
        self.derive_folders()
        print("enhancing file elements")
        self.enhance_file_elements()
        print("enhancing assembly")
        self.enhance_assembly()
        print("enhancing call tree")
        self.enhance_call_tree()
        print("enhancing siblings")
        self.enhance_sibling_symbols()
        self.enhance_symbol_flags()
        print("unmangling c++ symbols")
        self.unmangle_cpp_names()

    #   98: a8a8a8a8  bl 98
    enhanced_assembly_line_pattern = re.compile(
        r"^\s*[\da-f]+:\s+[\d\sa-f]{9}\s+bl\s+([\d\sa-f]+)\s*$"
    )

    def enhanced_assembly_line(self, line):
        match = self.enhanced_assembly_line_pattern.match(line)
        if match:
            symbol = self.symbol_by_addr(match.group(1))
            if symbol:
                return line + " <%s>" % (symbol["name"])
        return line

    # 88a:	ebad 0d03 	sub.w	sp, sp, r3
    count_assembly_code_bytes_re = re.compile(r"^\s*[\da-f]+:\s+([\d\sa-f]{9})")

    def count_assembly_code_bytes(self, line):
        match = self.count_assembly_code_bytes_re.match(line)
        if match:
            return len(match.group(1).replace(" ", "")) // 2
        return 0

    def enhance_function_size_from_assembly(self):
        for f in self.all_symbols():
            if ASM in f and SIZE not in f:
                f[SIZE] = sum([self.count_assembly_code_bytes(line) for line in f[ASM]])

    def enhance_sibling_symbols(self):
        for f in self.all_functions():
            if SIZE in f:
                addr = int(f.get(ADDRESS), 16) + f.get(SIZE)
                next_symbol = self.symbol_by_addr(hex(addr))
                if next_symbol and next_symbol.get(TYPE, None) == TYPE_FUNCTION:
                    f[NEXT_FUNCTION] = next_symbol

        for f in self.all_functions():
            n = f.get(NEXT_FUNCTION, None)
            if n:
                n[PREV_FUNCTION] = f

    def derive_folders(self):
        for s in self.all_symbols():
            unknown_path = pathlib.Path("<unknown>/<unknown>")
            p = s.get(PATH, unknown_path)
            if p != unknown_path:
                posix_root_path = str(p).startswith("\\")
                windows_os = os.name == "nt"
                # Detects if parsing posix paths in elf in a windows machine
                win_parsing_posix = windows_os and posix_root_path
                if not win_parsing_posix:
                    resolved_path = p.resolve(strict=False)
                else:
                    resolved_path = p
                if windows_os and PYTHON_VER["major"] == 3 and PYTHON_VER["minor"] < 10:
                    pathlib_prepends_cwd = False
                else:
                    pathlib_prepends_cwd = True

                if not p.is_absolute() and not win_parsing_posix and pathlib_prepends_cwd:
                    # pathlib prepends cwd if it couldnt
                    # resolve locally the file
                    cwd = pathlib.Path().absolute()
                    p = resolved_path.relative_to(cwd)
                else:
                    p = resolved_path
            s[PATH] = p
            s[BASE_FILE] = p.name
            s[FILE] = self.file_for_path(p)
            s[FILE][SYMBOLS].append(s)

    def file_element_for_path(self, path, type, default_values):
        if not path:
            return None

        result = self.file_elements.get(path, None)
        if not result:
            parent_len = len(path.parents)
            if parent_len > 0:
                parent_dir = path.parents[0]
            else:
                parent_dir = path
            parent_available = parent_len > 0 and parent_dir != pathlib.Path(".")
            parent_folder = self.folder_for_path(parent_dir) if parent_available else None
            result = {
                TYPE: type,
                PATH: path,
                FOLDER: parent_folder,
                NAME: os.path.basename(path),
            }
            for k, v in default_values.items():
                result[k] = v
            self.file_elements[path] = result

        return result if result[TYPE] == type else None

    def file_for_path(self, path):
        return self.file_element_for_path(path, TYPE_FILE, {SYMBOLS: []})

    def folder_for_path(self, path):
        return self.file_element_for_path(
            path, TYPE_FOLDER, {FILES: [], SUB_FOLDERS: [], COLLAPSED_SUB_FOLDERS: []}
        )

    def file_items_ancestors(self, item):
        while item.get(FOLDER):
            item = item[FOLDER]
            yield item

    def enhance_file_elements(self):
        for f in self.all_files():
            parent = f.get(FOLDER, None)
            if parent:
                parent[FILES].append(f)

            f[SYMBOLS] = sorted(f[SYMBOLS], key=lambda s: s[NAME])
            f[FUNCTIONS] = list([s for s in f[SYMBOLS] if s.get(TYPE, None) == TYPE_FUNCTION])
            f[VARIABLES] = list([s for s in f[SYMBOLS] if s.get(TYPE, None) == TYPE_VARIABLE])

        for f in self.all_folders():
            parent = f.get(FOLDER, None)
            if parent:
                parent[SUB_FOLDERS].append(f)
            ancestors = list(self.file_items_ancestors(f))
            f[ANCESTORS] = ancestors
            if len(ancestors) > 0:
                f[ROOT] = ancestors[-1]

            collapsed_name = f[NAME]
            for a in ancestors:
                if len(f[FILES]) > 0:
                    a[COLLAPSED_SUB_FOLDERS].append(f)
                if len(a[FILES]) > 0:
                    break
                collapsed_name = os.path.join(a[NAME], collapsed_name)
            f[COLLAPSED_NAME] = collapsed_name

        for f in self.all_folders():
            for k in [FILES, SUB_FOLDERS]:
                f[k] = sorted(f[k], key=lambda s: s[NAME])
            f[COLLAPSED_SUB_FOLDERS] = sorted(
                f[COLLAPSED_SUB_FOLDERS], key=lambda s: s[COLLAPSED_NAME]
            )

    def all_files(self):
        return [f for f in self.file_elements.values() if f[TYPE] == TYPE_FILE]

    def all_folders(self):
        return [f for f in self.file_elements.values() if f[TYPE] == TYPE_FOLDER]

    def root_folders(self):
        return [f for f in self.all_folders() if not f[FOLDER]]

    def collapsed_root_folders(self):
        result = []

        def non_empty_leafs(f):
            if len(f[FILES]) > 0:
                result.append(f)
            else:
                for s in f[SUB_FOLDERS]:
                    non_empty_leafs(s)

        for f in self.root_folders():
            non_empty_leafs(f)

        return result

    def enhance_symbol_flags(self):
        is_float_function_pattern = re.compile(r"^__aeabi_(f.*|.*2f)|__addsf3$")

        def is_float_function_name(n):
            return is_float_function_pattern.match(n)

        float_functions = [f for f in self.all_functions() if is_float_function_name(f[NAME])]
        for f in self.all_functions():
            callees = f[CALLEES]
            f[CALLS_FLOAT_FUNCTION] = any([ff in callees for ff in float_functions])

        for file in self.all_files():
            file[CALLS_FLOAT_FUNCTION] = any([f[CALLS_FLOAT_FUNCTION] for f in file[FUNCTIONS]])

        def folder_calls_float_function(folder):
            result = any([f[CALLS_FLOAT_FUNCTION] for f in folder[FILES]])
            for sub_folder in folder[SUB_FOLDERS]:
                if folder_calls_float_function(sub_folder):
                    result = True
            folder[CALLS_FLOAT_FUNCTION] = result
            return result

        for folder in self.root_folders():
            folder_calls_float_function(folder)

    def build_symbol_name_index(self):
        if not self.symbols_by_name or not self.symbols_by_qualified_name:
            self.symbols_by_name = {}
            self.symbols_by_qualified_name = {}

            for s in self.symbols.values():
                name = s[NAME]
                if name:
                    self.symbols_by_name[name] = s

                qualified_name = self.qualified_symbol_name(s)
                if qualified_name:
                    self.symbols_by_qualified_name[qualified_name] = s

    def report_max_static_stack_usages_from_function_names(
        self, function_names_and_opt_max_stack, report_type
    ):
        if report_type not in SUPPORTED_REPORT_TYPES:
            print(
                f"ERROR - requested report type {report_type} not supported, select one of {SUPPORTED_REPORT_TYPES}"
            )
            return {}

        # Parse "name" or "name:::limit" entries; use ::: to avoid confusion with C++ ::
        function_names = []
        function_max_stacks = {}
        for entry in function_names_and_opt_max_stack or []:
            if ":::" in entry:
                fn_name, limit = entry.split(":::", 1)
                try:
                    parsed_limit = int(limit)
                except ValueError:
                    print(f"ERROR: stack limit for '{fn_name}' must be an integer, got '{limit}'")
                    return {}
                function_names.append(fn_name)
                function_max_stacks[fn_name] = parsed_limit
            else:
                function_names.append(entry)
                function_max_stacks[entry] = None

        report_max_map = {}
        for sym in self.symbols.values():
            name = sym["display_name"]
            if name not in function_names:
                continue

            base_stack_size = sym.get("stack_size", 0) or 0
            max_callee_tree_stack_size = sym["deepest_callee_tree"][0]
            max_caller_tree_stack_size = sym["deepest_caller_tree"][0]
            # base_stack_size is counted in both callee and caller trees, so subtract once
            max_static_stack_size = (
                max_callee_tree_stack_size + max_caller_tree_stack_size - base_stack_size
            )
            # caller_tree[1] = [sym, caller, grandcaller, ...]; reverse for top-down order
            # callee_tree[1] = [sym, callee, leaf, ...]; skip sym (already in reversed caller tree)
            ordered = (
                list(reversed(sym["deepest_caller_tree"][1])) + sym["deepest_callee_tree"][1][1:]
            )
            entry = {
                "max_static_stack_size": max_static_stack_size,
                "call_stack": [
                    {
                        "function": f["display_name"],
                        "name": f["name"],
                        "stack_size": f.get("stack_size", "???"),
                    }
                    for f in ordered
                ],
            }
            if function_max_stacks.get(name) is not None:
                entry["max_stack_size"] = function_max_stacks[name]

            report_max_map[name] = entry

        for function_name in function_names:
            if function_name not in report_max_map:
                print(f"WARNING: Couldn't find symbol '{function_name}' to report")

        self.user_defined_stack_report = report_max_map
        return report_max_map

    def prepare_report_for_json_export(self, export_json_data):
        fn_symbols = []
        var_symbols = []
        if not self.symbols_by_qualified_name:
            self.build_symbol_name_index()
        for full_path, sym in self.symbols_by_qualified_name.items():
            # if we use the plain symbols there are circular references
            # and memory explodes into 10's of GB's serializing it so make
            # symbols non-circular before serializing them to the database
            non_circular_sym = {}
            for sym_ele in sym.keys():
                if sym_ele in [
                    "line",
                    "type",
                    "size",
                    "called_from_other_file",
                    "calls_float_function",
                    "performs_indirect_call",  # TODO add for manual resolution
                    "stack_size",
                    "stack_qualifiers",
                    UNRESOLVED_CALLS_IN_CALL_TREE,
                    MISSING_STACKSIZE_IN_CALL_TREE,
                    UNBOUND_STACKSIZE_IN_CALL_TREE,
                ]:
                    non_circular_sym[sym_ele] = sym[sym_ele]
                elif sym_ele == "name":
                    # do not override display name if it came first
                    if "name" not in non_circular_sym:
                        non_circular_sym[sym_ele] = sym[sym_ele]
                elif sym_ele == "address":
                    non_circular_sym[sym_ele] = int(sym[sym_ele], 16)
                elif sym_ele == "asm":
                    non_circular_sym["disasm"] = sym[sym_ele]
                elif sym_ele == "display_name":
                    non_circular_sym["name"] = sym[sym_ele]
                elif sym_ele == "file":
                    filepath = "/" + sym["file"]["path"].as_posix().lstrip("/")
                    non_circular_sym[sym_ele] = filepath
                elif sym_ele in ["callees"]:
                    callexs = []
                    for callex in sym[sym_ele]:
                        from_addr = int(sym["address"], 16)
                        to_addr = int(callex["address"], 16)
                        call = {"from": from_addr, "to": to_addr, "dynamic": False}
                        callexs += [call]
                    non_circular_sym[sym_ele] = callexs
                elif sym_ele in [
                    "next_function",
                    "prev_function",
                    "path",
                    "callers",
                    "base_file",
                    "deepest_callee_tree",
                    "deepest_caller_tree",
                ]:
                    # todo nothing?
                    pass
                else:
                    print("unknown key " + sym_ele)
            # add flatten symbol to list
            symbols = fn_symbols if non_circular_sym["type"] == "function" else var_symbols
            non_circular_sym.pop("type")
            symbols += [non_circular_sym]
        # if file exist
        export_json_data["functions"] = fn_symbols
        export_json_data["variables"] = var_symbols
