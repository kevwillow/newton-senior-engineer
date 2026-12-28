# Dual-WAN health timing

Failover and restore times of `scripts/newton-wan-health.sh`. The rest is in the "Dual-WAN health tool" row in `../SKILL.md`.

Detection of a dead WAN takes at most `down_after*(interval+K*timeout)+interval` seconds (K is the number of probe targets: `probe_iface` pings each in turn with `-W timeout`, so a failed round with the sleep before it costs interval+K*timeout; the trailing interval is margin for per-round overhead); restoration of a healthy WAN takes at most `up_after*(interval+K*timeout)+interval` seconds. The bound assumes the other WANs in the same round answer promptly (each one that is also dead adds up to K*timeout to that round).

With the script's defaults (interval=5, timeout=2, down_after=3, K=1) the failover budget is 26 s; with K=2 it is 32 s.
