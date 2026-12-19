# Kali Linux / Debian-based source setup (primary)

Prometheus is a personal project run directly from its checkout. Kali Linux
(rolling) is the primary host. This route uses system Python and apt-installed
runtime libraries; it requires no virtual environment, pipx, wheel, editable
install or published Python package.

## Set up and run

If you do not already have a checkout, install Git and clone the repository:

```sh
sudo apt update
sudo apt install -y git
git clone https://github.com/rsihcahna/Prometheus.git Prometheus
cd Prometheus
```

From the checkout:

```sh
sudo apt update
xargs -r sudo apt install -y -- < requirements-kali.txt
python3 run_prometheus.py --check-dependencies
python3 run_prometheus.py --help
python3 run_prometheus.py mcp status
```

`requirements-kali.txt` contains apt package names, including Python itself.
`requirements.txt` contains the corresponding core Python library constraints.
The launcher validates Python 3.11 through 3.14 and the installed libraries before
loading this checkout's CLI. Missing/incompatible libraries produce exit code 2
and apt guidance. It never installs dependencies, creates an environment, starts
services or downloads models. An incomplete checkout is refused rather than
falling back to another installed copy of Prometheus.

Keep the checkout as the working directory for ordinary commands so relative
configuration, skills and artifact paths retain their existing meaning. Existing
guides use the shorter `prometheus` command; for this source setup replace that
prefix with `python3 run_prometheus.py`, or install the persistent command below.
An explicit `PROMETHEUS_HOME` changes application paths; use a prepared home with
the required skills/configuration rather than pointing it at an empty directory.

## Persistent command and optional Tab autocomplete

Run once as the user who will use Prometheus:

```sh
python3 run_prometheus.py --install-command
```

This creates the executable source launcher `~/.local/bin/prometheus` and
persists its PATH entry in `.profile`, `.bashrc` and `.zshrc`, preserving their
existing contents. It refuses to overwrite a different existing launcher.
Open a new terminal and run:

```sh
prometheus --help
prometheus help
prometheus help all
```

The first two commands show the same styled menu. `help all` shows styled
command-family panels with descriptions and examples. `prometheus help GROUP
COMMAND` and `prometheus GROUP COMMAND --help` show the same detailed help.
The launcher uses this checkout and the interpreter that installed it; keep both
in place. It runs from the checkout, so use absolute paths for files elsewhere.
It installs for the current user: running the installer as root configures root.

Tab autocomplete is a separate optional shell feature:

```sh
prometheus completion install zsh
# Use bash instead if that is your shell.
```

This replaces the confusing root `--install-completion` flag, which never
installed the application command. `prometheus completion show zsh` prints the
autocomplete script for manual configuration; it performs no installation.
See `prometheus completion --help` for supported shells and option details.

Do not use `sudo pip` or `--break-system-packages` to work around a dependency
error. Check the available OS package versions with `apt-cache policy`. Other
Debian-based distributions are intended targets, but older releases may not
provide the required versions. A compatible system Python and libraries are
required; acceptance on one distribution does not establish another's support.

## First offline checks

```sh
python3 run_prometheus.py license
python3 run_prometheus.py engagement list
python3 run_prometheus.py native status
python3 run_prometheus.py program validate --file config/programs/example-program.yaml
python3 run_prometheus.py recon run --program config/programs/example-program.yaml \
  --target https://app.example.test/ --plan-only
```

The example host is reserved and the plan sends no target request. Commands that
use models, RAG or external tools need those components configured separately.

## Additional components

The core apt list deliberately contains only the runtime libraries needed by the
CLI. It does not install test tooling, RAG libraries, the MCP SDK, Ollama, model
weights or third-party tools. The existing optional dependency declarations in
`pyproject.toml` identify the library/version contracts for those features;
`uv.lock` remains contributor tooling, not a runtime requirement. Core CLI
availability is not evidence that an optional integration is ready.

Ollama is a separately managed service. Model IDs are read from configuration;
model downloads and training require explicit operator authorization. Check its
configured status with `python3 run_prometheus.py models status` after preparing
the service and the chosen models.

Native tools must be installed on the host and available on `PATH`, or configured
by explicit path. Kali's ProjectDiscovery HTTPx package is `httpx-toolkit`, which
is distinct from the Python `httpx` library. Install the Caido MCP server
separately and expose `caido-mcp-server` on `PATH` or set
`PROMETHEUS_CAIDO_MCP_COMMAND`. Install HexStrike and its stdio launcher separately
and set `PROMETHEUS_HEXSTRIKE_MCP_COMMAND` to the installed command/path. Prometheus
does not bundle these tools or their environments. Installation/discovery never
grants execution authority.

## Native verification gate

After installing the core libraries on native Kali, run:

```sh
bash tools/qa/kali_install_check.sh "$PWD"
```

The QA helper uses system Python without installing this project. It copies
public runtime inputs byte-for-byte into an external temporary workspace, runs
offline source commands from a separate directory, isolates user data and tool
discovery, and retains `results.json`, raw command logs and audit-event logs under
`/tmp/prometheus-source-*/`. It rejects virtual-environment execution and any
network/child-tool attempt, even a caught denial. Checkout/runtime-directory
mutations also fail the check. Keep other repository writers paused during it.

Record the actual distribution/kernel/Python and dependency versions, source
digest, commands and results. The Debian system-Python CI job is labelled
Kali-equivalent and does not replace a native Kali run. This core check does not
prove optional integrations, model quality, live assessment behavior or full
regression acceptance. Native Kali/Debian acceptance remains pending until actual
host output is recorded. Windows verification cannot close that gate.

Host-native bundle tooling remains an existing secondary development path. A
bundle build is unnecessary for running this personal source checkout.
