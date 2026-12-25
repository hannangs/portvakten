# Portvakten

An SSH brute-force detector written in Bash. Portvakten reads a log file, counts
failed SSH logins per IP address, and flags the ones that exceed a threshold - a
simple way to spot brute-force attacks against SSH.

## Purpose and goals

Servers with SSH open to the internet face constant automated login attempts
(brute force). The log files are long and hard to read by hand. Portvakten
automates the analysis: it finds the IP addresses responsible for an unusual
number of failed attempts, so an administrator can quickly see which ones are
suspected attackers. Maps to MITRE ATT&CK T1110 (Brute Force).

## Flowchart

![Flowchart of Portvakten's logic](Flowchart.png)

Blue = core function, yellow = extension (automatic blocking).

## System requirements, installation and usage

**Requirements:** Linux with Bash and GNU grep (for `grep -oP`). Runs as a normal user.

**Installation:**
```bash
git clone https://github.com/hannangs/portvakten.git
cd portvakten
chmod +x portvakten.sh
```

**Usage:**
```bash
# Analyse a log file with threshold 5
./portvakten.sh -f test-auth.log -t 5

# Defaults: /var/log/auth.log and threshold 5
./portvakten.sh

# Help and version
./portvakten.sh --help
./portvakten.sh --version
```

### Real-time monitoring

Watch a log file for new failed logins and alert as an IP crosses the threshold.
Use `Ctrl+C` to stop.

```bash
./portvakten.sh -f /var/log/auth.log -t 5 --follow
```

![Live monitoring alert](example-run_follow.png)

## Flags

| Flag | Long form | Description | Default |
|---|---|---|---|
| `-f` | `--file` | Log file to analyse | `/var/log/auth.log` |
| `-t` | `--threshold` | Failed attempts before an alert | `5` |
| `-w` | `--follow` | Watch the log in real time with tail -F; Ctrl+C to stop | off |
| `-v` | `--version` | Show version and exit | |
| `-h` | `--help` | Show help text and exit | |

Invalid input (missing file, non-numeric threshold, unknown flag) prints a clear
error message to stderr and exits with code 1 - no uncontrolled crashes.

## Example run

One-time scan (`demo.png`):

![Portvakten running](demo.png)

Portvakten flags IP addresses over the threshold, most attempts first. The IP is
taken from after "from" in the log line, which protects against log injection (an
attacker using another IP as the username).

## Testing

Run the stress-test harness to generate a large synthetic auth log (50,000 lines
by default, using documentation IP ranges only), measure the run time, and verify
that every attacker IP is flagged with its exact per-IP attempt count while normal
IPs and the injected fake IP are not:

```bash
./tests/stress-test.sh
```

Optional: `./tests/stress-test.sh -n 100000 -t 5` (or set `STRESS_LINES` and
`STRESS_THRESHOLD`).

To run the full generate + detect + assert cycle at several sizes in one run and
print a size -> run time summary table, use `--sizes` with a space-separated list
(overrides `-n` / `STRESS_LINES`; every size must meet the minimum for the
threshold):

```bash
./tests/stress-test.sh --sizes "10000 100000"
```

The harness cleans up its temporary files afterwards.
