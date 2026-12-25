# Security Notes

Portvakten is a defensive tool for detecting SSH brute-force activity. These
notes describe its security-relevant behaviour and its limits.

## Log-injection protection
Portvakten reads the source IP only from the trusted `from <ip> port` field of each log line, using an anchored pattern that also validates each IPv4 octet.
Text an attacker controls, such as the username they tried, cannot inject a second IP into the results.

## Scope and limitations
- IPv4 only, by design. IPv6 source addresses are not parsed.
- Only lines containing "Failed password" are counted. Username-enumeration and pre-auth disconnect patterns are not yet counted (tracked in a separate issue).
- Portvakten detects and alerts. It does not block or firewall IPs.

## Privacy
Portvakten reads local log files only. It does not send data anywhere.

## Reporting
Found a problem? Please open an issue on this repository.

https://github.com/hannangs/portvakten
