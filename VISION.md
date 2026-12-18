# Vision

## Problem area

SSH is one of the most common ways to administer Linux servers, which makes it a
constant target. Any server with SSH exposed to the internet receives a steady
stream of automated brute-force login attempts - attackers trying thousands of
username and password combinations. These attempts are recorded in the system log,
but the logs are long and noisy, so spotting the real attackers by hand is slow and
error-prone. Portvakten addresses this: it automates the analysis and surfaces the
IP addresses behind brute-force attacks (MITRE ATT&CK T1110).

## Vision and target picture

Portvakten aims to be a lightweight, dependency-free SSH defence tool that an
administrator can drop onto any Linux server. The long-term goal is to move from
simply detecting attacks after the fact, to monitoring them in real time, and
eventually responding automatically - while staying small, readable, and safe
enough to run without special privileges where possible.

## Roadmap

- **1.0 - One-time analysis (current).** Reads a given log file, counts failed
  logins per IP, and flags those over a threshold. Includes flags, input
  validation, and log-injection protection.
- **1.2 - Active monitoring loop.** Follows the log in real time and reacts to new
  attempts as they arrive, for a more realistic deployment.
- **1.3 - Threat intelligence (AbuseIPDB).** Enriches flagged IPs with an AbuseIPDB
  reputation score, so known attackers stand out from one-off mistakes.
- **1.4 - Automatic blocking.** Optionally blocks confirmed attackers (e.g. via
  nftables), with a whitelist and a dry-run default so legitimate users are never
  locked out by accident.

## Testing and robustness

Portvakten must stay reliable as log volumes grow, so testing goes beyond a few
sample lines. Planned stress testing:
- **Generated load:** a helper script produces thousands of fake "Failed password"
  lines from many IP addresses, to confirm Portvakten counts correctly and keeps up
  at scale, and to measure how long an analysis takes.
- **Realistic attacks:** running a brute-force tool such as Hydra against SSH on an
  isolated lab VM, to validate detection end-to-end against real log output.

This matters most for the 1.2 monitoring loop, where the tool must handle a
continuous stream of events without falling behind.

## Open questions and future risks

None blocking at the moment. Risks to watch as the project grows: false positives
in the monitoring loop, AbuseIPDB API rate limits, and the safety of automatic
blocking (whitelisting and a dry-run default to prevent lockouts).
