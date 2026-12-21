[![](https://img.shields.io/badge/GitHub-HBehrens/puncover-8da0cb?style=flat-square&logo=github)](https://github.com/HBehrens/puncover)
[![](https://img.shields.io/github/actions/workflow/status/HBehrens/puncover/ci.yml?style=flat-square&branch=master)](https://github.com/HBehrens/puncover/actions?query=branch%3Amaster+)
[![](https://img.shields.io/codecov/c/github/HBehrens/puncover/master?style=flat-square)](https://codecov.io/gh/HBehrens/puncover)
[![](https://img.shields.io/pypi/v/puncover?style=flat-square)](https://pypi.org/project/puncover)
[![](https://img.shields.io/pypi/pyversions/puncover?style=flat-square)](https://pypi.org/project/puncover)
[![](https://img.shields.io/github/license/HBehrens/puncover?color=blue&style=flat-square)](https://github.com/HBehrens/puncover)

# puncover

![puncover logo](images/puncover-logo.png)

![](https://raw.githubusercontent.com/HBehrens/puncover/master/images/overview.png)

Analyzes C/C++ binaries for code size, static variables and stack usages. It
creates a report with disassembler and call-stack analysis per directory, file,
or function.

## Installation and Usage

Install with pip:

```bash
pip install puncover
```

Run it by passing the binary to analyze:

```bash
puncover project.elf
...
* Running on http://127.0.0.1:5000/ (Press CTRL+C to quit)
```

Open the link in your browser to view the analysis.

You can also use `uvx` to run the script without installing globally:

```bash
uvx puncover project.elf
```

### Analysing stack usage

In order to evaluate the stack usage of function and call trees, it is necessary to build with the `-fstack-usage` flag.

This tells GCC to generate stack usage files (.su) for each compilation unit.

For puncover to evaluate these .su files the `--build_dir` option needs to point to the build folder of the firmware.

For GCC LTO builds, final `<ELF filename>.ltrans<N>.ltrans.su` files take precedence over compilation-unit `.su` files.
If matching final LTO files are available, only these files are used, including all LTO partitions belonging to the ELF.
Keep the final LTO files from the same clean build as the ELF, since obsolete partitions of the same target cannot be distinguished reliably by filename.
Unrelated targets' LTO files are ignored.
For final LTO records, a unique symbol name (including GCC clone suffixes) can also be matched when the DWARF source path differs due to inlining.
Ambiguous symbols or competing, equally ranked final records are left without stack-usage data.

Stack-usage entries which cannot be assigned to an ELF symbol are summarized, as
the linker may have discarded the corresponding functions.
Use `--verbose-stack-usage` to see individual unmatched entries.
Ambiguous assignments are always reported, as is the number of ELF functions
without stack-usage data.
These diagnostics do not establish that a calculated call-tree stack size is complete.

### Report export and non-interactive usage

To monitor firmware changes in CI it can be useful to run puncover and save a
JSON report.

To generate a report add these flags
`--generate-report --non-interactive --report-type json` and for a
distinguishing entry to save more than one report in one file also add a report
tag `--report-tag $COMMIT_FEATURE`. The report is saved under this tag as an
object entry.

### Optional cikit integration

With Python 3.12 or newer, install Puncover with its optional `cikit` extra.
For development from this repository, use `uv sync --extra cikit`.
In the consuming project, install Puncover and cikit in the same environment.

```bash
cikit --name firmware puncover --elf build/app.elf --build-dir build --function main:::16384
```

Use `--gcc-tools-base` if the GCC tools are not on PATH.
The command registers a fresh `puncover.json` metadata artifact for the active run.
The command also evaluates requested stack budgets and registers an individual RST report.
Static stack estimates are not proven upper bounds; known analysis gaps are reported explicitly.
The individual and overview RST reports distinguish budget comparisons from analysis completeness.
A budget marked "Within estimate" only means the calculated estimate does not exceed the specified limit.
"Complete" means no known gaps were detected in the analyzed call graph, not that stack safety is proven.
An incomplete analysis retains the estimate and explicitly identifies missing stack data, unresolved calls,
unbounded stack sizes or call graph cycles.
Estimated reserve and utilization are not verified safety margins.

Use the overview command to compare registered Puncover reports across logical cikit runs:

```bash
cikit puncover_overview
cikit puncover_overview --run firmware-a --run firmware-b --function main
```

By default, the overview includes all registered Puncover runs and all functions reported by them.
Use repeatable `--run` and `--function` options to restrict the comparison.
The overview must use a separate run alias from its input analyses.
It reads the original JSON reports from the local cikit artifact registry and does not rebuild or analyze ELF files.
It registers `overview.rst`, `puncover_overview.csv`, and `puncover_overview.json` with estimates, budgets, reserves, utilization and analysis diagnostics.
The RST overview uses compact per-function tables with stack estimate, utilization, budget and analysis status.
A common stack limit is shown above the table; different or missing limits are shown per run.
Run names link to individual RST reports or to the original JSON when no individual report is registered.
Detailed reserve values and diagnostics remain available in the individual reports and the CSV and JSON exports.
Missing function reports appear as unavailable and are not treated as zero stack usage.
Budget violations and incomplete analyses are retained in the overview without failing the aggregation itself.
If the input runs were executed in different CI jobs, restore their registered artifacts before generating the overview.


## Running Tests Locally

### Setup

To run the tests locally, you need to install the development dependencies. This
project uses `uv` to manage the python environment.

```bash
uv venv && source .venv/bin/activate
uv sync
```

### Running Tests

Then you can run the tests with `tox` (note that this will fail if any of the
supported python versions aren't found, see [`tox.ini`](tox.ini)):

```bash
tox
```

or, to target only the current `python` on `$PATH`:

```bash
tox -e py
```

## Publishing Release

### Release Script

See `release.sh` for a script that automates the above steps. Requires
[uv](https://github.com/astral-sh/uv) to be installed. This example will work
with the PyPi tokens (now required):

```bash
PUNCOVER_VERSION=0.3.5 PYPI_TOKEN=<pypi token> ./release.sh
```

### Manual Steps

Only for reference, the release script should take care of all of this.

<details><summary>Click to expand</summary>

1. Update the version in `puncover/__version__.py`.
2. Commit the version update:

   ```bash
   git add . && git commit -m "Bump version to x.y.z"
   ```

3. Create an annotated tag:

   ```bash
   git tag -a {-m=,}x.y.z
   ```

4. Push the commit and tag:

   ```bash
   git push && git push --tags
   ```

5. Either wait for the GitHub Action to complete and download the release
   artifact for uploading: https://github.com/HBehrens/puncover/actions OR Build
   the package locally: `python setup.py sdist bdist_wheel`

6. Upload the package to PyPI:

   ```bash
   twine upload dist/*
   ```

7. Create GitHub releases:
   - `gh release create --generate-notes x.y.z`
   - attach the artifacts to the release too: `gh release upload x.y.z dist/*`

</details>

## Contributing

Contributions are welcome! Please open an issue or pull request on GitHub.
